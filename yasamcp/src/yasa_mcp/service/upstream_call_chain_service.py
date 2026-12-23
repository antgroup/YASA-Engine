"""方法上游调用链反向追踪服务（trace_call_chain_upstream_by_method_name）。

从目标方法（链的终点 / sink）出发，反向 BFS 追溯所有可能到达它的上游调用链
（多层、多分支），直到遇到入口方法（如 Spring Controller / JAX-RS / RPC /
Public API）或达到深度/链数上限，返回每条链的入口标识、每一跳方法及调用行号。

核心特性：
1. 混合数据源：优先复用 CallGraph DuckDB（``cg_edges`` / ``cg_call_sites``）与
   CodeGraph SQLite（方法/类型/继承索引），并在无缓存 DB 或仅源码模式下降级为
   带关键字预筛的 tree-sitter（ast-grep）反向调用解析；
2. 多态向上溯源：若方法 ``Impl.foo`` 实现了接口/父类方法 ``Iface.foo``，反向追
   踪时自动把调用 ``Iface.foo`` 的上游方法也纳入调用链（覆盖 Spring DI 注入场景）；
3. 路径级环路检测：不同分支经过同一中间方法时彼此独立保留不丢分支；单条链遇到
   环路时立即剪枝并标记 ``truncated_reason="cycle"``；
4. 可扩展入口识别：支持 Spring ``@Controller`` / ``@RestController`` /
   ``@RequestMapping`` / ``@GetMapping`` 等注解及路由拼接，同时支持 JAX-RS、
   Servlet、RPC/MQ/Scheduled、``main`` 及 Python FastAPI/Flask 入口识别。
"""

from __future__ import annotations

import logging
import re
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from yasa_mcp.bin.param_utils import normalize_multivalue
from yasa_mcp.core.cache_status import CacheStatusMask
from yasa_mcp.core.context import YasaMcpContext
from yasa_mcp.core.enums import Language
from yasa_mcp.core.exceptions import InvalidParameterError
from yasa_mcp.repository.callgraph_query import CallgraphSqlAccessor
from yasa_mcp.repository.codegraph_repo import CodeGraphAnalysisRepository
from yasa_mcp.service import models
from yasa_mcp.service.repository_service import (
    get_callgraph_repository,
    get_codegraph_repository,
)
from yasa_mcp.tools.ast_grep.ast.ast_parser import (
    find_child_by_kind,
    node_text,
    parse_file,
)
from yasa_mcp.tools.ast_grep.util.fqn_builder import (
    build_java_fqn,
    build_javascript_fqn,
    build_python_fqn,
    find_java_package,
)
from yasa_mcp.util import log_util
from yasa_mcp.util.async_util import async_wrap
from yasa_mcp.util.codegraph_param_util import CodeGraphParamUtil
from yasa_mcp.util.timer_util import timed

logger = logging.getLogger(__name__)

# ── 常量定义 ────────────────────────────────────────────────────────────────

MAX_ALLOWED_DEPTH = 10
VALID_STOP_ENTRY_KINDS: frozenset[str] = frozenset({
    "any",
    "controller",
    "public_api",
    "none",
})

_SPRING_CONTROLLER_CLASS_ANNOTATIONS: frozenset[str] = frozenset({
    "Controller",
    "RestController",
})

_SPRING_METHOD_MAPPING_VERBS: dict[str, str] = {
    "GetMapping": "GET",
    "PostMapping": "POST",
    "PutMapping": "PUT",
    "DeleteMapping": "DELETE",
    "PatchMapping": "PATCH",
    "RequestMapping": "",
}

_JAXRS_VERB_ANNOTATIONS: frozenset[str] = frozenset({
    "GET",
    "POST",
    "PUT",
    "DELETE",
    "PATCH",
    "HEAD",
    "OPTIONS",
})

_SERVLET_HANDLER_METHODS: frozenset[str] = frozenset({
    "doGet",
    "doPost",
    "doPut",
    "doDelete",
    "doPatch",
    "doHead",
    "service",
})

_PUBLIC_API_CLASS_ANNOTATIONS: frozenset[str] = frozenset({
    "DubboService",
    "SofaService",
    "GrpcService",
    "WebService",
    "Endpoint",
})

_PUBLIC_API_METHOD_ANNOTATIONS: frozenset[str] = frozenset({
    "WebMethod",
    "KafkaListener",
    "RabbitListener",
    "RocketMQMessageListener",
    "JmsListener",
    "Scheduled",
    "EventListener",
    "QueryMapping",
    "MutationMapping",
    "SubscriptionMapping",
    "GraphQLQuery",
    "GraphQLMutation",
})

_TEST_DIR_SEGMENTS: frozenset[str] = frozenset({
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
})

_EXCLUDED_DIR_NAMES: frozenset[str] = frozenset({
    ".git",
    ".yasa",
    ".venv",
    "venv",
    "node_modules",
    "target",
    "build",
    "dist",
    "__pycache__",
})

_SOURCE_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "java": (".java",),
    "python": (".py",),
    "javascript": (".js", ".ts"),
}

_JAVA_LANG_TYPES: dict[str, str] = {
    "Object": "java.lang.Object",
    "String": "java.lang.String",
    "Integer": "java.lang.Integer",
    "Long": "java.lang.Long",
    "Double": "java.lang.Double",
    "Boolean": "java.lang.Boolean",
    "Runtime": "java.lang.Runtime",
    "System": "java.lang.System",
    "Class": "java.lang.Class",
    "Thread": "java.lang.Thread",
}


# ── 内部数据结构 ────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _MethodInfo:
    """调用链中的单个方法描述。"""

    dotted_fqn: str
    owner_dotted_fqn: str
    method_name: str
    file_path: str
    start_line: int
    end_line: int
    parameter_types: tuple[str, ...] = ()
    language: str = "java"
    cg_node_id: str | None = None

    @property
    def visit_key(self) -> str:
        """单条路径内用于判重和环路检测的稳定标识。"""
        if self.file_path and self.start_line > 0:
            return f"{self.dotted_fqn}@{self.file_path}:{self.start_line}"
        return self.dotted_fqn


@dataclass(frozen=True)
class _CallerEdge:
    """一条反向调用边：``caller`` 在 ``call_site_line`` 处调用了当前方法。"""

    caller: _MethodInfo
    call_site_line: int


@dataclass(frozen=True)
class _JavaFileContext:
    """单文件的包名、import 与局部类型映射（按请求缓存）。"""

    package_name: str
    explicit_imports: dict[str, str]
    wildcard_packages: list[str]
    static_imports: dict[str, str]
    local_types: dict[str, str]


@dataclass(frozen=True)
class _ReverseState:
    """反向 BFS 队列节点。

    ``path`` 从上游到下游排列：``path[0]`` 是当前最顶层待继续向上追溯的方法，
    ``path[-1]`` 始终是目标方法（``calls_next_at_line=None``）。
    """

    path: tuple[tuple[_MethodInfo, int | None], ...]
    visited: frozenset[str]


# ── 工具函数：FQN / 重载签名 / 路由 / 测试路径 ──────────────────────────────


def _to_dotted_fqn(raw: str) -> str:
    value = (raw or "").strip()
    if not value:
        return ""
    value = value.replace("::", ".").replace("\\", "/").lstrip("/").replace("/", ".")
    while ".." in value:
        value = value.replace("..", ".")
    return value.strip(".")


def _split_owner_and_method(dotted_fqn: str) -> tuple[str, str]:
    cleaned = _to_dotted_fqn(dotted_fqn)
    if "." not in cleaned:
        return "", cleaned
    owner, method = cleaned.rsplit(".", 1)
    return owner, method


def _strip_generics(type_text: str) -> str:
    out: list[str] = []
    depth = 0
    for ch in type_text:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(ch)
    return "".join(out).strip()


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    angle = paren = bracket = 0
    in_quote: str | None = None
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_quote is not None:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
            buf.append(ch)
            continue
        if ch == "<":
            angle += 1
        elif ch == ">":
            angle = max(0, angle - 1)
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "," and angle == 0 and paren == 0 and bracket == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _strip_leading_annotations(param: str) -> str:
    text = param.strip()
    while text.startswith("@"):
        idx = 1
        while idx < len(text) and (text[idx].isalnum() or text[idx] in "._$"):
            idx += 1
        while idx < len(text) and text[idx].isspace():
            idx += 1
        if idx < len(text) and text[idx] == "(":
            depth = 1
            idx += 1
            while idx < len(text) and depth > 0:
                if text[idx] == "(":
                    depth += 1
                elif text[idx] == ")":
                    depth -= 1
                idx += 1
        text = text[idx:].strip()
    while text.startswith("final "):
        text = text[len("final ") :].strip()
    return text


def _extract_param_type(param_decl: str) -> str:
    cleaned = _strip_leading_annotations(param_decl)
    if not cleaned:
        return ""
    if ":" in cleaned and not cleaned.startswith(":"):
        return cleaned.split(":", 1)[1].split("=", 1)[0].strip()
    cleaned = cleaned.split("=", 1)[0].strip()
    tokens: list[str] = []
    buf: list[str] = []
    angle = 0
    for ch in cleaned:
        if ch == "<":
            angle += 1
            buf.append(ch)
        elif ch == ">":
            angle = max(0, angle - 1)
            buf.append(ch)
        elif ch.isspace() and angle == 0:
            if buf:
                tokens.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
    if buf:
        tokens.append("".join(buf))
    if not tokens:
        return ""
    if len(tokens) == 1:
        return tokens[0]
    last = tokens[-1]
    if last.endswith("[]") and not last.startswith("["):
        return "".join(tokens[:-1]) + last[last.find("[") :]
    return "".join(tokens[:-1])


def _parse_param_types_from_signature(signature: str) -> tuple[str, ...]:
    if not signature:
        return ()
    open_idx = signature.find("(")
    close_idx = signature.rfind(")")
    if open_idx < 0 or close_idx <= open_idx:
        return ()
    inner = signature[open_idx + 1 : close_idx].strip()
    if not inner:
        return ()
    return tuple(
        ptype
        for part in _split_top_level_commas(inner)
        if (ptype := _extract_param_type(part))
    )


def _normalize_type_for_match(type_str: str) -> str:
    text = "".join(_strip_generics(type_str or "").split()).replace("::", ".")
    if text.endswith("..."):
        text = text[:-3] + "[]"
    return text


def _simple_type_name(normalized_type: str) -> str:
    suffix = ""
    base = normalized_type
    while base.endswith("[]"):
        suffix += "[]"
        base = base[:-2]
    if "." in base:
        base = base.rsplit(".", 1)[-1]
    return base + suffix


def _param_types_match(
    requested: tuple[str, ...],
    candidate: tuple[str, ...],
) -> bool:
    if len(requested) != len(candidate):
        return False
    for req, cand in zip(requested, candidate):
        rn = _normalize_type_for_match(req)
        cn = _normalize_type_for_match(cand)
        if rn == cn:
            continue
        if _simple_type_name(rn) == _simple_type_name(cn):
            rb = rn.rstrip("[]")
            cb = cn.rstrip("[]")
            if "." in rb and "." in cb and rb != cb:
                return False
            continue
        return False
    return True


def _normalize_parameter_types(
    parameter_types: list[str] | tuple[str, ...] | str | None,
) -> tuple[str, ...] | None:
    if parameter_types is None:
        return None
    if isinstance(parameter_types, str):
        stripped = parameter_types.strip()
        if not stripped:
            return None
        normalized = normalize_multivalue(stripped)
        if isinstance(normalized, list):
            return tuple(str(x).strip() for x in normalized if str(x).strip())
        return (str(normalized).strip(),) if str(normalized).strip() else None
    return tuple(str(x).strip() for x in parameter_types if str(x).strip())


def _is_test_file_path(file_path: str) -> bool:
    """判断相对文件路径是否属于测试代码。"""
    if not file_path:
        return False
    posix = file_path.replace("\\", "/")
    parts = [p for p in posix.split("/") if p]
    if any(part.lower() in _TEST_DIR_SEGMENTS for part in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    stem = Path(name).stem
    if re.match(r"^(Test|.*Test|.*Tests|.*IT)$", stem) and name.endswith(".java"):
        return True
    if name.startswith("test_") or name.endswith(("_test.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts")):
        return True
    return False


def _join_http_paths(prefix: str, suffix: str) -> str:
    """规范拼接类级路由前缀与方法级路由后缀。"""
    p = (prefix or "").strip()
    s = (suffix or "").strip()
    if not p and not s:
        return ""
    if not p:
        return s if s.startswith("/") else f"/{s}"
    if not s:
        return p if p.startswith("/") else f"/{p}"
    left = p.rstrip("/")
    right = s.lstrip("/")
    joined = f"{left}/{right}" if right else left
    return joined if joined.startswith("/") else f"/{joined}"


def _parse_annotation_name(ann_text: str) -> str:
    """提取注解短名：``@org.springframework.web.bind.annotation.GetMapping("/x")`` -> ``GetMapping``。"""
    m = re.match(r"^@\s*([A-Za-z_][\w.$]*)", ann_text.strip())
    if not m:
        return ""
    return m.group(1).rsplit(".", 1)[-1]


def _extract_annotation_route_path(ann_text: str) -> str:
    """从 Spring/JAX-RS 路由注解提取首个路径字面量。"""
    open_idx = ann_text.find("(")
    close_idx = ann_text.rfind(")")
    if open_idx < 0 or close_idx <= open_idx:
        return ""
    args = ann_text[open_idx + 1 : close_idx].strip()
    if not args:
        return ""
    # 优先显式 value= / path= 属性
    m_named = re.search(r'\b(?:value|path)\s*=\s*(?:\{\s*)?"([^"]*)"', args)
    if m_named:
        return m_named.group(1)
    # 位置参数：@GetMapping("/search") 或 @GetMapping({"/search", "/find"})
    m_pos = re.match(r'^(?:\{\s*)?"([^"]*)"', args)
    if m_pos:
        return m_pos.group(1)
    return ""


def _extract_request_mapping_verb(ann_text: str) -> str:
    """从 ``@RequestMapping(method = RequestMethod.POST)`` 提取 HTTP 方法。"""
    m = re.search(
        r"\bRequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b",
        ann_text,
    )
    return m.group(1) if m else ""


# ── 请求级反向追溯分析器 ────────────────────────────────────────────────────


class _UpstreamChainTracer:
    """单次 ``trace_call_chain_upstream_by_method_name`` 请求的有状态反向追踪器。"""

    def __init__(
        self,
        *,
        project_path: Path,
        language: Language,
        callgraph_repo: CallgraphSqlAccessor | None,
        codegraph_repo: CodeGraphAnalysisRepository | None,
        include_test_code: bool,
    ) -> None:
        self.project_path = project_path.resolve()
        self.language = language
        self.callgraph_repo = callgraph_repo
        self.codegraph_repo = codegraph_repo
        self.include_test_code = include_test_code

        self._all_source_files: list[Path] | None = None
        self._file_text_cache: dict[Path, str] = {}
        self._java_ctx_cache: dict[Path, _JavaFileContext] = {}
        self._entry_cache: dict[tuple[str, str, int], models.UpstreamEntryPoint | None] = {}
        self._callers_cache: dict[str, list[_CallerEdge]] = {}
        self._supertypes_cache: dict[str, list[str]] = {}

    # ── 顶层入口 ──────────────────────────────────────────────────────────

    def trace(
        self,
        *,
        method_full_name: str,
        parameter_types: tuple[str, ...] | None,
        max_depth: int,
        max_chains: int,
        stop_at_entry_kind: str,
    ) -> models.TraceUpstreamCallChainOutput:
        requested_dotted = _to_dotted_fqn(method_full_name)
        target = self._resolve_target_method(requested_dotted, parameter_types)
        if target is None:
            return models.TraceUpstreamCallChainOutput(
                target_method=requested_dotted,
                total_chains=0,
                max_depth_reached=0,
                chains=[],
                truncated=False,
                truncated_reason=None,
            )

        raw_chains: list[
            tuple[
                tuple[tuple[_MethodInfo, int | None], ...],
                models.UpstreamEntryPoint | None,
                Literal["cycle", "max_depth", "max_chains"] | None,
            ]
        ] = []
        seen_chain_sigs: set[
            tuple[tuple[tuple[str, int, int | None], ...], str | None]
        ] = set()

        hit_cycle = False
        hit_max_depth = False
        hit_max_chains = False

        # 限制总展开状态数，防止超密图爆炸
        max_expansions = max(max_chains * 40, 2000)
        expansions = 0

        initial_state = _ReverseState(
            path=((target, None),),
            visited=frozenset({target.visit_key}),
        )
        queue: deque[_ReverseState] = deque([initial_state])

        def _record_chain(
            path_items: tuple[tuple[_MethodInfo, int | None], ...],
            entry: models.UpstreamEntryPoint | None,
            reason: Literal["cycle", "max_depth", "max_chains"] | None,
        ) -> bool:
            nonlocal hit_max_chains
            sig = (
                tuple(
                    (m.dotted_fqn, m.start_line, call_line)
                    for m, call_line in path_items
                ),
                reason,
            )
            if sig in seen_chain_sigs:
                return False
            if len(raw_chains) >= max_chains:
                hit_max_chains = True
                return True
            seen_chain_sigs.add(sig)
            raw_chains.append((path_items, entry, reason))
            return False

        while queue:
            if expansions >= max_expansions:
                hit_max_chains = True
                break
            state = queue.popleft()
            expansions += 1

            head_method = state.path[0][0]
            depth = len(state.path)

            # 1) 向上已走至少 1 跳且遇到目标入口类型 -> 完整收口
            if depth > 1:
                entry = self._detect_entry_point(head_method)
                if entry is not None and self._matches_stop_entry_kind(
                    entry.entry_kind, stop_at_entry_kind
                ):
                    if _record_chain(state.path, entry, None):
                        break
                    continue

            # 2) 查找当前最顶层方法的直接调用者（含父接口/父类向上溯源）
            caller_edges = self._find_direct_callers(head_method)

            # 2a) 无上游调用者
            if not caller_edges:
                if depth == 1:
                    # 目标方法本身无任何上游调用者 -> 返回空链集合
                    continue
                entry = self._detect_entry_point(head_method)
                if _record_chain(state.path, entry, None):
                    break
                continue

            # 区分环路调用者与非环路调用者
            cyclic_edges: list[_CallerEdge] = []
            non_cyclic_edges: list[_CallerEdge] = []
            for edge in caller_edges:
                if edge.caller.visit_key in state.visited:
                    cyclic_edges.append(edge)
                else:
                    non_cyclic_edges.append(edge)

            # 2b) 检测循环调用 -> 记录 cycle 截断链，但不阻断同层其他非环分支
            if cyclic_edges:
                hit_cycle = True
                entry = self._detect_entry_point(head_method)
                if _record_chain(state.path, entry, "cycle"):
                    break

            if not non_cyclic_edges:
                continue

            # 2c) 已达深度上限且仍有非环上游调用者 -> 记录 max_depth 截断链
            if depth >= max_depth:
                hit_max_depth = True
                entry = self._detect_entry_point(head_method)
                if _record_chain(state.path, entry, "max_depth"):
                    break
                continue

            # 2d) 展开所有非环上游分支（按路径独立去重，保留菱形/多分支路径）
            for edge in non_cyclic_edges:
                next_path = ((edge.caller, edge.call_site_line),) + state.path
                next_visited = state.visited | {edge.caller.visit_key}
                queue.append(_ReverseState(path=next_path, visited=next_visited))

        # 确定性排序：优先完整命中入口的链，其次完整根链，再其次截断链；同级按短深度与字典序
        raw_chains.sort(
            key=lambda item: (
                0 if (item[1] is not None and item[2] is None) else (1 if item[2] is None else 2),
                len(item[0]),
                tuple(m.dotted_fqn for m, _ in item[0]),
                tuple(call_line or 0 for _, call_line in item[0]),
            )
        )

        if len(raw_chains) > max_chains:
            raw_chains = raw_chains[:max_chains]
            hit_max_chains = True

        chains: list[models.UpstreamCallChain] = []
        for idx, (path_items, entry, reason) in enumerate(raw_chains, start=1):
            nodes = [
                models.UpstreamChainNode(
                    method_full_name=m.dotted_fqn,
                    line=m.start_line,
                    calls_next_at_line=call_line,
                    file_path=m.file_path,
                )
                for m, call_line in path_items
            ]
            chains.append(
                models.UpstreamCallChain(
                    chain_id=idx,
                    depth=len(nodes),
                    entry_point=entry,
                    path=nodes,
                    truncated_reason=reason,
                )
            )

        max_depth_reached = max((c.depth for c in chains), default=0)
        truncated = hit_max_chains or hit_cycle or hit_max_depth
        top_reason: Literal["cycle", "max_depth", "max_chains"] | None = None
        if hit_max_chains:
            top_reason = "max_chains"
        elif hit_cycle:
            top_reason = "cycle"
        elif hit_max_depth:
            top_reason = "max_depth"

        return models.TraceUpstreamCallChainOutput(
            target_method=target.dotted_fqn,
            total_chains=len(chains),
            max_depth_reached=max_depth_reached,
            chains=chains,
            truncated=truncated,
            truncated_reason=top_reason,
        )

    @staticmethod
    def _matches_stop_entry_kind(entry_kind: str, stop_at_entry_kind: str) -> bool:
        if stop_at_entry_kind == "none":
            return False
        if stop_at_entry_kind == "any":
            return bool(entry_kind)
        if stop_at_entry_kind == "controller":
            return entry_kind == "controller"
        if stop_at_entry_kind == "public_api":
            return entry_kind in ("controller", "public_api")
        return False

    # ── 阶段 1：目标方法定位与重载消歧 ──────────────────────────────────

    def _resolve_target_method(
        self,
        dotted_fqn: str,
        parameter_types: tuple[str, ...] | None,
    ) -> _MethodInfo | None:
        candidates: list[_MethodInfo] = []

        # 1) CodeGraph SQLite
        if self.codegraph_repo is not None:
            rows: list[dict[str, Any]] = []
            for cg_fqn in CodeGraphParamUtil.build_method_fqn_candidates(dotted_fqn):
                rows.extend(
                    self.codegraph_repo.find_upstream_method_nodes(qualified_name=cg_fqn)
                )
            if not rows:
                suffix = CodeGraphParamUtil.build_method_fqn_suffix_regex(dotted_fqn)
                if suffix:
                    rows.extend(
                        self.codegraph_repo.find_upstream_method_nodes(suffix_regex=suffix)
                    )
            for row in rows:
                qname = str(row.get("qualified_name") or "")
                dotted = _to_dotted_fqn(qname)
                owner, mname = _split_owner_and_method(dotted)
                raw_sig = str(row.get("signature") or "")
                fp = str(row.get("file_path") or "")
                candidates.append(
                    _MethodInfo(
                        dotted_fqn=dotted,
                        owner_dotted_fqn=owner,
                        method_name=str(row.get("name") or mname),
                        file_path=fp,
                        start_line=int(row.get("start_line") or 0),
                        end_line=int(row.get("end_line") or row.get("start_line") or 0),
                        parameter_types=_parse_param_types_from_signature(raw_sig),
                        language=self._guess_language_from_path(fp),
                    )
                )

        # 2) CallGraph DuckDB（支持本地定义及外部 sink 节点）
        if self.callgraph_repo is not None:
            cg_rows = self.callgraph_repo.query_function_node_ids(
                self.language,
                function_fqn=dotted_fqn,
                need_definition=False,
            )
            candidates = self._merge_cg_target_candidates(candidates, cg_rows)

        # 3) AST 源码快速扫描（仅扫描含目标方法短名的文件）
        if not candidates:
            candidates.extend(self._find_target_method_in_source(dotted_fqn))

        # 4) 若仍无本地定义，支持作为外部/JDK sink 虚拟节点进行反向调用点检索
        if not candidates:
            if parameter_types is not None:
                return None
            owner, mname = _split_owner_and_method(dotted_fqn)
            if not mname:
                return None
            # 检查是否存在任何调用点引用，若完全不存在则视为未找到
            virtual = _MethodInfo(
                dotted_fqn=dotted_fqn,
                owner_dotted_fqn=owner,
                method_name=mname,
                file_path="",
                start_line=0,
                end_line=0,
                language=self.language.value,
            )
            if self._find_direct_callers(virtual):
                return virtual
            return None

        # 补齐形参类型并做重载消歧
        enriched = [self._enrich_method_from_source(c) for c in candidates]
        if parameter_types is not None:
            matched = [
                c for c in enriched if _param_types_match(parameter_types, c.parameter_types)
            ]
            if not matched:
                return None
            enriched = matched

        enriched.sort(
            key=lambda c: (
                0 if c.dotted_fqn == dotted_fqn else 1,
                0 if c.cg_node_id else 1,
                c.file_path,
                c.start_line,
            )
        )
        return enriched[0]

    def _merge_cg_target_candidates(
        self,
        primary: list[_MethodInfo],
        cg_rows: list[dict[str, Any]],
    ) -> list[_MethodInfo]:
        if not cg_rows:
            return primary
        by_loc: dict[tuple[str, int], int] = {
            (Path(c.file_path).as_posix(), c.start_line): i
            for i, c in enumerate(primary)
            if c.file_path
        }
        merged = list(primary)
        for row in cg_rows:
            full_name = _to_dotted_fqn(str(row.get("full_name") or ""))
            owner, mname = _split_owner_and_method(full_name)
            fp = str(row.get("func_def_sourcefile") or "")
            sline = int(row.get("func_def_start_line") or 0)
            eline = int(row.get("func_def_end_line") or sline)
            node_id = str(row.get("node_id") or "") or None
            loc_key = (Path(fp).as_posix(), sline) if fp else None
            if loc_key and loc_key in by_loc:
                idx = by_loc[loc_key]
                old = merged[idx]
                if node_id and not old.cg_node_id:
                    merged[idx] = _MethodInfo(
                        dotted_fqn=old.dotted_fqn,
                        owner_dotted_fqn=old.owner_dotted_fqn,
                        method_name=old.method_name,
                        file_path=old.file_path,
                        start_line=old.start_line,
                        end_line=old.end_line,
                        parameter_types=old.parameter_types,
                        language=old.language,
                        cg_node_id=node_id,
                    )
            else:
                merged.append(
                    _MethodInfo(
                        dotted_fqn=full_name,
                        owner_dotted_fqn=owner,
                        method_name=str(row.get("func_name") or mname),
                        file_path=fp,
                        start_line=sline,
                        end_line=eline,
                        language=self._guess_language_from_path(fp) if fp else self.language.value,
                        cg_node_id=node_id,
                    )
                )
        return merged

    def _find_target_method_in_source(self, dotted_fqn: str) -> list[_MethodInfo]:
        _, short_name = _split_owner_and_method(dotted_fqn)
        if not short_name:
            return []
        suffix = f".{dotted_fqn}"
        out: list[_MethodInfo] = []
        for abs_path in self._files_containing_token(short_name, include_tests=True):
            rel = abs_path.relative_to(self.project_path).as_posix()
            lang = self._guess_language_from_path(rel)
            sg_root = parse_file(abs_path, self._parser_lang_for_file(abs_path, lang))
            if sg_root is None:
                continue
            root = sg_root.root()
            for mnode in self._iter_method_nodes(root, lang):
                fqn = self._build_method_fqn(mnode, root, abs_path, lang)
                if fqn == dotted_fqn or fqn.endswith(suffix):
                    r = mnode.range()
                    owner, mname = _split_owner_and_method(fqn)
                    ptypes = self._extract_param_types_from_ast(mnode, lang)
                    out.append(
                        _MethodInfo(
                            dotted_fqn=fqn,
                            owner_dotted_fqn=owner,
                            method_name=mname,
                            file_path=rel,
                            start_line=r.start.line + 1,
                            end_line=r.end.line + 1,
                            parameter_types=ptypes,
                            language=lang,
                        )
                    )
        return out

    def _enrich_method_from_source(self, method: _MethodInfo) -> _MethodInfo:
        if not method.file_path or method.parameter_types:
            return method
        abs_path = self._resolve_repo_file(method.file_path)
        if abs_path is None:
            return method
        sg_root = parse_file(abs_path, self._parser_lang_for_file(abs_path, method.language))
        if sg_root is None:
            return method
        mnode = self._find_method_ast_node(sg_root.root(), method)
        if mnode is None:
            return method
        r = mnode.range()
        ptypes = self._extract_param_types_from_ast(mnode, method.language)
        return _MethodInfo(
            dotted_fqn=method.dotted_fqn,
            owner_dotted_fqn=method.owner_dotted_fqn,
            method_name=method.method_name,
            file_path=method.file_path,
            start_line=r.start.line + 1,
            end_line=r.end.line + 1,
            parameter_types=ptypes,
            language=method.language,
            cg_node_id=method.cg_node_id,
        )

    # ── 阶段 2：反向调用者查询（CallGraph DuckDB + AST + 父接口溯源）────

    def _find_direct_callers(self, callee: _MethodInfo) -> list[_CallerEdge]:
        cache_key = callee.visit_key
        if cache_key in self._callers_cache:
            return self._callers_cache[cache_key]

        # 收集目标方法及其所有父接口/父类上的同名声明（覆盖 Spring DI 接口注入调用）
        super_owners = self._collect_ancestor_type_fqns(callee.owner_dotted_fqn)
        target_fqns: list[str] = [callee.dotted_fqn]
        target_owner_fqns: set[str] = set()
        if callee.owner_dotted_fqn:
            target_owner_fqns.add(callee.owner_dotted_fqn)
        for sup in super_owners:
            target_owner_fqns.add(sup)
            sup_method_fqn = f"{sup}.{callee.method_name}"
            if sup_method_fqn not in target_fqns:
                target_fqns.append(sup_method_fqn)

        edges: list[_CallerEdge] = []
        seen: set[tuple[str, int, int]] = set()

        def _add_edge(caller: _MethodInfo, call_line: int) -> None:
            if not self.include_test_code and _is_test_file_path(caller.file_path):
                return
            key = (caller.dotted_fqn, caller.start_line, call_line)
            if key in seen:
                return
            seen.add(key)
            edges.append(_CallerEdge(caller=caller, call_site_line=call_line))

        # 1) CallGraph DuckDB 反向入边查询
        if self.callgraph_repo is not None:
            cg_target_ids: list[str] = []
            if callee.cg_node_id:
                cg_target_ids.append(callee.cg_node_id)
            for fqn in target_fqns:
                rows = self.callgraph_repo.query_function_node_ids(
                    self.language,
                    function_fqn=fqn,
                    need_definition=False,
                )
                for r in rows:
                    nid = str(r.get("node_id") or "")
                    if nid and nid not in cg_target_ids:
                        cg_target_ids.append(nid)

            if cg_target_ids:
                incoming = self.callgraph_repo.get_incoming_edges_for_targets(
                    self.language, cg_target_ids
                )
                src_ids = list({e["source_node_id"] for e in incoming})
                caller_defs = self.callgraph_repo.build_function_defs_from_cg_node_ids(
                    self.language, src_ids
                )
                for erow in incoming:
                    src_id = erow["source_node_id"]
                    cdef = caller_defs.get(src_id)
                    if cdef is None:
                        continue
                    cfqn = _to_dotted_fqn(cdef.function_fqn)
                    cowner, cmname = _split_owner_and_method(cfqn)
                    cfp = (
                        ""
                        if cdef.location == models.Location.default()
                        else cdef.location.file_path.as_posix()
                    )
                    cs_line = int(erow.get("call_site_start_line") or 0)
                    caller_info = _MethodInfo(
                        dotted_fqn=cfqn,
                        owner_dotted_fqn=cowner,
                        method_name=cmname,
                        file_path=cfp,
                        start_line=cdef.location.start_line,
                        end_line=cdef.location.end_line,
                        language=self._guess_language_from_path(cfp) if cfp else self.language.value,
                        cg_node_id=src_id,
                    )
                    _add_edge(caller_info, cs_line)

        # 2) AST 反向调用解析（无 CallGraph DB 或补充 CallGraph 未建边的多态/方法引用调用）
        if self.callgraph_repo is None or not edges:
            ast_edges = self._find_direct_callers_via_ast(
                callee=callee,
                target_owner_fqns=target_owner_fqns,
            )
            for edge in ast_edges:
                _add_edge(edge.caller, edge.call_site_line)

        edges.sort(key=lambda e: (e.caller.dotted_fqn, e.caller.start_line, e.call_site_line))
        self._callers_cache[cache_key] = edges
        return edges

    def _collect_ancestor_type_fqns(self, owner_dotted_fqn: str) -> list[str]:
        """向上 BFS 收集父接口与父类（带环路保护），用于多态调用反向溯源。"""
        if not owner_dotted_fqn:
            return []
        if owner_dotted_fqn in self._supertypes_cache:
            return self._supertypes_cache[owner_dotted_fqn]

        visited: set[str] = {owner_dotted_fqn}
        ancestors: list[str] = []
        queue: deque[str] = deque([owner_dotted_fqn])

        while queue:
            cur_fqn = queue.popleft()
            direct_parents = self._find_direct_supertype_fqns(cur_fqn)
            for parent_fqn in direct_parents:
                if not parent_fqn or parent_fqn in visited:
                    continue
                visited.add(parent_fqn)
                ancestors.append(parent_fqn)
                queue.append(parent_fqn)

        self._supertypes_cache[owner_dotted_fqn] = ancestors
        return ancestors

    def _find_direct_supertype_fqns(self, type_dotted_fqn: str) -> list[str]:
        parents: list[str] = []
        seen: set[str] = set()

        # 1) CodeGraph SQLite
        if self.codegraph_repo is not None:
            for cg_fqn in CodeGraphParamUtil.build_class_fqn_candidates(type_dotted_fqn):
                type_rows = self.codegraph_repo.find_upstream_type_nodes_by_fqn(cg_fqn)
                for trow in type_rows:
                    node_id = str(trow.get("id") or "")
                    if not node_id:
                        continue
                    for sup in self.codegraph_repo.find_direct_supertypes(node_id):
                        sup_dotted = _to_dotted_fqn(str(sup.get("qualified_name") or ""))
                        if sup_dotted and sup_dotted not in seen:
                            seen.add(sup_dotted)
                            parents.append(sup_dotted)

        # 2) AST 源码兜底（从类型声明所在文件读取 extends / implements）
        if not parents:
            short_cls = type_dotted_fqn.rsplit(".", 1)[-1]
            for abs_path in self._files_containing_token(short_cls, include_tests=True):
                if abs_path.suffix.lower() != ".java":
                    continue
                sg_root = parse_file(abs_path, "java")
                if sg_root is None:
                    continue
                root = sg_root.root()
                file_ctx = self._get_java_file_context(abs_path, root)
                for kind_name in ("class_declaration", "interface_declaration"):
                    for cnode in root.find_all(config={"rule": {"kind": kind_name}}):
                        if build_java_fqn(cnode, file_ctx.package_name) != type_dotted_fqn:
                            continue
                        for raw_sup in self._extract_java_super_raw_names(cnode):
                            resolved = self._resolve_java_type(raw_sup, file_ctx)
                            if resolved and resolved not in seen:
                                seen.add(resolved)
                                parents.append(resolved)
        return parents

    def _find_direct_callers_via_ast(
        self,
        *,
        callee: _MethodInfo,
        target_owner_fqns: set[str],
    ) -> list[_CallerEdge]:
        short_name = callee.method_name
        if not short_name:
            return []

        target_owner_shorts = {fqn.rsplit(".", 1)[-1] for fqn in target_owner_fqns if fqn}
        edges: list[_CallerEdge] = []

        # 文本预筛：仅解析源码中实际出现目标方法名的文件，大幅提速
        for abs_path in self._files_containing_token(
            short_name, include_tests=self.include_test_code
        ):
            rel = abs_path.relative_to(self.project_path).as_posix()
            lang = self._guess_language_from_path(rel)
            sg_root = parse_file(abs_path, self._parser_lang_for_file(abs_path, lang))
            if sg_root is None:
                continue
            root = sg_root.root()

            if lang == "java":
                file_ctx = self._get_java_file_context(abs_path, root)
                for mnode in self._iter_method_nodes(root, "java"):
                    caller_fqn = self._build_method_fqn(mnode, root, abs_path, "java")
                    caller_owner, caller_mname = _split_owner_and_method(caller_fqn)
                    var_types = self._build_java_var_types(mnode, file_ctx)

                    call_lines = self._find_java_call_lines_to_target(
                        method_node=mnode,
                        file_ctx=file_ctx,
                        current_class_fqn=caller_owner,
                        var_types=var_types,
                        target_method_name=short_name,
                        target_owner_fqns=target_owner_fqns,
                        target_owner_shorts=target_owner_shorts,
                    )
                    if not call_lines:
                        continue
                    r = mnode.range()
                    caller_info = _MethodInfo(
                        dotted_fqn=caller_fqn,
                        owner_dotted_fqn=caller_owner,
                        method_name=caller_mname,
                        file_path=rel,
                        start_line=r.start.line + 1,
                        end_line=r.end.line + 1,
                        parameter_types=self._extract_param_types_from_ast(mnode, "java"),
                        language="java",
                    )
                    for call_line in call_lines:
                        edges.append(_CallerEdge(caller=caller_info, call_site_line=call_line))
            else:
                for mnode in self._iter_method_nodes(root, lang):
                    call_lines = self._find_script_call_lines_to_target(mnode, short_name, lang)
                    if not call_lines:
                        continue
                    caller_fqn = self._build_method_fqn(mnode, root, abs_path, lang)
                    caller_owner, caller_mname = _split_owner_and_method(caller_fqn)
                    r = mnode.range()
                    caller_info = _MethodInfo(
                        dotted_fqn=caller_fqn,
                        owner_dotted_fqn=caller_owner,
                        method_name=caller_mname,
                        file_path=rel,
                        start_line=r.start.line + 1,
                        end_line=r.end.line + 1,
                        language=lang,
                    )
                    for call_line in call_lines:
                        edges.append(_CallerEdge(caller=caller_info, call_site_line=call_line))
        return edges

    def _find_java_call_lines_to_target(
        self,
        *,
        method_node: Any,
        file_ctx: _JavaFileContext,
        current_class_fqn: str,
        var_types: dict[str, str],
        target_method_name: str,
        target_owner_fqns: set[str],
        target_owner_shorts: set[str],
    ) -> list[int]:
        body = (
            find_child_by_kind(method_node, "block")
            or find_child_by_kind(method_node, "constructor_body")
        )
        if body is None:
            return []

        hit_lines: list[int] = []
        seen_lines: set[int] = set()

        def _owner_matches(resolved_owner: str) -> bool:
            if not target_owner_fqns:
                return True
            if not resolved_owner:
                return False
            if resolved_owner in target_owner_fqns:
                return True
            # 若目标或推断类型其中之一仅含短类名，按短名匹配；双方均有完整包名则必须精确相等
            if "." not in resolved_owner and resolved_owner in target_owner_shorts:
                return True
            return False

        # 1) method_invocation
        for call_node in body.find_all(config={"rule": {"kind": "method_invocation"}}):
            name_node = call_node.field("name")
            if name_node is None or name_node.text() != target_method_name:
                continue
            obj_node = call_node.field("object")
            resolved_owner = ""
            if obj_node is None:
                if target_method_name in file_ctx.static_imports:
                    resolved_owner, _ = _split_owner_and_method(
                        file_ctx.static_imports[target_method_name]
                    )
                else:
                    resolved_owner = current_class_fqn
            else:
                obj_text = node_text(obj_node).strip()
                if obj_text == "this":
                    resolved_owner = current_class_fqn
                elif obj_text.startswith("this.") and obj_text[5:] in var_types:
                    resolved_owner = var_types[obj_text[5:]]
                elif obj_text in var_types:
                    resolved_owner = var_types[obj_text]
                elif obj_text and obj_text[0].isupper():
                    resolved_owner = self._resolve_java_type(obj_text, file_ctx)
                elif obj_node.kind() == "object_creation_expression":
                    t_node = obj_node.field("type")
                    if t_node is not None:
                        resolved_owner = self._resolve_java_type(node_text(t_node), file_ctx)
                else:
                    # 无法静态确定 receiver 类型的链式/复杂表达式时保守放行（仅当无更明确冲突时）
                    resolved_owner = ""
                    if not target_owner_fqns:
                        pass
                    else:
                        # 仅当链式文本里未显式指向不相关类型时允许匹配
                        resolved_owner = next(iter(target_owner_fqns))

            if _owner_matches(resolved_owner):
                line = call_node.range().start.line + 1
                if line not in seen_lines:
                    seen_lines.add(line)
                    hit_lines.append(line)

        # 2) method_reference（例如 dao::executeRawSql / UserDao::search）
        for ref_node in body.find_all(config={"rule": {"kind": "method_reference"}}):
            children = list(ref_node.children())
            if len(children) < 3:
                continue
            member_node = children[-1]
            if member_node.text() != target_method_name:
                continue
            q_text = _strip_generics(node_text(children[0])).strip()
            if q_text == "this":
                resolved_owner = current_class_fqn
            elif q_text in var_types:
                resolved_owner = var_types[q_text]
            elif q_text and q_text[0].isupper():
                resolved_owner = self._resolve_java_type(q_text, file_ctx)
            else:
                resolved_owner = ""
            if _owner_matches(resolved_owner):
                line = ref_node.range().start.line + 1
                if line not in seen_lines:
                    seen_lines.add(line)
                    hit_lines.append(line)

        hit_lines.sort()
        return hit_lines

    @staticmethod
    def _find_script_call_lines_to_target(
        method_node: Any, target_name: str, language: str
    ) -> list[int]:
        call_kind = "call" if language == "python" else "call_expression"
        lines: list[int] = []
        seen: set[int] = set()
        for call_node in method_node.find_all(config={"rule": {"kind": call_kind}}):
            func_node = call_node.field("function")
            if func_node is None:
                continue
            callee_short = node_text(func_node).strip().rsplit(".", 1)[-1]
            if callee_short == target_name:
                ln = call_node.range().start.line + 1
                if ln not in seen:
                    seen.add(ln)
                    lines.append(ln)
        lines.sort()
        return lines

    # ── 阶段 3：入口点识别（Spring / JAX-RS / Servlet / Public API / FastAPI）──

    def _detect_entry_point(
        self, method: _MethodInfo
    ) -> models.UpstreamEntryPoint | None:
        key = (method.dotted_fqn, method.file_path, method.start_line)
        if key in self._entry_cache:
            return self._entry_cache[key]

        entry = self._compute_entry_point(method)
        self._entry_cache[key] = entry
        return entry

    def _compute_entry_point(
        self, method: _MethodInfo
    ) -> models.UpstreamEntryPoint | None:
        if not method.file_path:
            return None
        abs_path = self._resolve_repo_file(method.file_path)
        if abs_path is None:
            return None
        sg_root = parse_file(abs_path, self._parser_lang_for_file(abs_path, method.language))
        if sg_root is None:
            return None

        root = sg_root.root()
        mnode = self._find_method_ast_node(root, method)
        if mnode is None:
            return None

        if method.language == "java":
            return self._detect_java_entry_point(method, mnode)
        if method.language == "python":
            return self._detect_python_entry_point(method, mnode)
        return self._detect_js_entry_point(method, mnode)

    def _detect_java_entry_point(
        self, method: _MethodInfo, mnode: Any
    ) -> models.UpstreamEntryPoint | None:
        method_anns = self._extract_java_annotations(mnode)
        method_mods = self._extract_java_modifiers(mnode)

        cls_node = self._find_enclosing_java_class(mnode)
        class_anns = self._extract_java_annotations(cls_node) if cls_node is not None else []
        class_mods = self._extract_java_modifiers(cls_node) if cls_node is not None else set()
        class_supers = (
            self._extract_java_super_raw_names(cls_node) if cls_node is not None else []
        )

        # 1) Spring MVC / Spring Boot Controller 路由入口
        class_route_prefix = ""
        is_controller_class = False
        is_public_api_class = False
        for ann in class_anns:
            ann_name = _parse_annotation_name(ann)
            if ann_name in _SPRING_CONTROLLER_CLASS_ANNOTATIONS:
                is_controller_class = True
            elif ann_name in ("RequestMapping", "Path"):
                class_route_prefix = _extract_annotation_route_path(ann)
                if ann_name == "Path":
                    is_controller_class = True
            elif ann_name in _PUBLIC_API_CLASS_ANNOTATIONS:
                is_public_api_class = True

        method_verb = ""
        method_route_suffix = ""
        has_http_mapping = False
        is_jaxrs_handler = False
        has_public_api_ann = False

        for ann in method_anns:
            ann_name = _parse_annotation_name(ann)
            if ann_name in _SPRING_METHOD_MAPPING_VERBS:
                has_http_mapping = True
                verb = _SPRING_METHOD_MAPPING_VERBS[ann_name]
                if not verb:
                    verb = _extract_request_mapping_verb(ann)
                if verb:
                    method_verb = verb
                path_val = _extract_annotation_route_path(ann)
                if path_val:
                    method_route_suffix = path_val
            elif ann_name in _JAXRS_VERB_ANNOTATIONS:
                is_jaxrs_handler = True
                method_verb = ann_name
            elif ann_name == "Path":
                is_jaxrs_handler = True
                method_route_suffix = _extract_annotation_route_path(ann)
            elif ann_name in _PUBLIC_API_METHOD_ANNOTATIONS:
                has_public_api_ann = True

        if has_http_mapping or is_jaxrs_handler:
            full_path = _join_http_paths(class_route_prefix, method_route_suffix)
            http_route: str | None = None
            if method_verb and full_path:
                http_route = f"{method_verb} {full_path}"
            elif full_path:
                http_route = full_path
            elif method_verb:
                http_route = method_verb
            return models.UpstreamEntryPoint(
                method_full_name=method.dotted_fqn,
                entry_kind="controller",
                http_route=http_route,
            )

        # Servlet 入口：extends HttpServlet + doGet/doPost/service
        if (
            any(s.rsplit(".", 1)[-1] == "HttpServlet" for s in class_supers)
            and method.method_name in _SERVLET_HANDLER_METHODS
        ):
            verb_map = {
                "doGet": "GET",
                "doPost": "POST",
                "doPut": "PUT",
                "doDelete": "DELETE",
                "doPatch": "PATCH",
                "doHead": "HEAD",
            }
            return models.UpstreamEntryPoint(
                method_full_name=method.dotted_fqn,
                entry_kind="controller",
                http_route=verb_map.get(method.method_name),
            )

        # 2) RPC / MQ / Scheduled / main / 公开服务 API 入口
        is_main = (
            method.method_name == "main"
            and "public" in method_mods
            and "static" in method_mods
        )
        if has_public_api_ann or is_main:
            return models.UpstreamEntryPoint(
                method_full_name=method.dotted_fqn,
                entry_kind="public_api",
                http_route=None,
            )
        if is_public_api_class and "public" in method_mods:
            return models.UpstreamEntryPoint(
                method_full_name=method.dotted_fqn,
                entry_kind="public_api",
                http_route=None,
            )
        # Controller 类中无路由注解的 private 辅助方法不是入口，但非 Controller 的公开类 public 方法可标记为 public_api
        if not is_controller_class and "public" in class_mods and "public" in method_mods:
            return models.UpstreamEntryPoint(
                method_full_name=method.dotted_fqn,
                entry_kind="public_api",
                http_route=None,
            )
        return None

    @staticmethod
    def _detect_python_entry_point(
        method: _MethodInfo, mnode: Any
    ) -> models.UpstreamEntryPoint | None:
        parent = mnode.parent()
        if parent is not None and parent.kind() == "decorated_definition":
            for child in parent.children():
                if child.kind() != "decorator":
                    continue
                text = node_text(child)
                m = re.search(
                    r"@[\w.]+\.(get|post|put|delete|patch|route)\s*\(\s*['\"]([^'\"]+)['\"]",
                    text,
                    re.IGNORECASE,
                )
                if m:
                    verb = m.group(1).upper()
                    path = m.group(2)
                    route = f"{verb} {path}" if verb != "ROUTE" else path
                    return models.UpstreamEntryPoint(
                        method_full_name=method.dotted_fqn,
                        entry_kind="controller",
                        http_route=route,
                    )
        if not method.method_name.startswith("_"):
            return models.UpstreamEntryPoint(
                method_full_name=method.dotted_fqn,
                entry_kind="public_api",
                http_route=None,
            )
        return None

    @staticmethod
    def _detect_js_entry_point(
        method: _MethodInfo, mnode: Any
    ) -> models.UpstreamEntryPoint | None:
        text = node_text(mnode)
        m = re.search(
            r"@(Get|Post|Put|Delete|Patch)\s*\(\s*['\"]([^'\"]*)['\"]",
            text,
        )
        if m:
            verb = m.group(1).upper()
            path = m.group(2)
            full_path = _join_http_paths("", path)
            return models.UpstreamEntryPoint(
                method_full_name=method.dotted_fqn,
                entry_kind="controller",
                http_route=f"{verb} {full_path}" if full_path else verb,
            )
        return None

    # ── Java AST / 文件上下文辅助方法 ───────────────────────────────────

    def _get_java_file_context(self, file_path: Path, root: Any) -> _JavaFileContext:
        cached = self._java_ctx_cache.get(file_path)
        if cached is not None:
            return cached

        package_name = find_java_package(root)
        explicit_imports: dict[str, str] = {}
        wildcard_packages: list[str] = []
        static_imports: dict[str, str] = {}

        for imp in root.find_all(config={"rule": {"kind": "import_declaration"}}):
            text = node_text(imp).strip().rstrip(";").strip()
            m_static = re.match(r"^import\s+static\s+(.+)$", text)
            if m_static:
                target = m_static.group(1).strip()
                if not target.endswith(".*") and "." in target:
                    static_imports[target.rsplit(".", 1)[-1]] = target
                continue
            m_normal = re.match(r"^import\s+(.+)$", text)
            if m_normal:
                target = m_normal.group(1).strip()
                if target.endswith(".*"):
                    wildcard_packages.append(target[:-2].strip())
                elif "." in target:
                    explicit_imports[target.rsplit(".", 1)[-1]] = target

        local_types: dict[str, str] = {}
        for kind_name in ("class_declaration", "interface_declaration", "enum_declaration"):
            for cnode in root.find_all(config={"rule": {"kind": kind_name}}):
                name_node = find_child_by_kind(cnode, "identifier")
                if name_node is not None:
                    local_types[name_node.text()] = build_java_fqn(cnode, package_name)

        ctx = _JavaFileContext(
            package_name=package_name,
            explicit_imports=explicit_imports,
            wildcard_packages=wildcard_packages,
            static_imports=static_imports,
            local_types=local_types,
        )
        self._java_ctx_cache[file_path] = ctx
        return ctx

    def _resolve_java_type(self, raw_type: str, file_ctx: _JavaFileContext) -> str:
        base = _strip_generics(raw_type or "").replace("[]", "").replace("...", "").strip()
        if not base:
            return ""
        if "." in base:
            return base
        if base in file_ctx.explicit_imports:
            return file_ctx.explicit_imports[base]
        if base in file_ctx.local_types:
            return file_ctx.local_types[base]
        if base in _JAVA_LANG_TYPES:
            return _JAVA_LANG_TYPES[base]
        if file_ctx.package_name:
            return f"{file_ctx.package_name}.{base}"
        return base

    def _build_java_var_types(
        self, method_node: Any, file_ctx: _JavaFileContext
    ) -> dict[str, str]:
        var_types: dict[str, str] = {}
        cls_node = self._find_enclosing_java_class(method_node)
        if cls_node is not None:
            cls_body = find_child_by_kind(cls_node, "class_body")
            if cls_body is not None:
                for child in cls_body.children():
                    if child.kind() != "field_declaration":
                        continue
                    t_node = child.field("type")
                    if t_node is None:
                        continue
                    resolved = self._resolve_java_type(node_text(t_node), file_ctx)
                    for vdecl in child.find_all(config={"rule": {"kind": "variable_declarator"}}):
                        n_node = vdecl.field("name") or find_child_by_kind(vdecl, "identifier")
                        if n_node is not None and resolved:
                            var_types[n_node.text()] = resolved

        params = find_child_by_kind(method_node, "formal_parameters")
        if params is not None:
            for p in params.children():
                if p.kind() not in ("formal_parameter", "spread_parameter"):
                    continue
                t_node = p.field("type")
                n_node = p.field("name")
                if t_node is not None and n_node is not None:
                    resolved = self._resolve_java_type(node_text(t_node), file_ctx)
                    if resolved:
                        var_types[n_node.text()] = resolved

        body = (
            find_child_by_kind(method_node, "block")
            or find_child_by_kind(method_node, "constructor_body")
        )
        if body is not None:
            for decl in body.find_all(config={"rule": {"kind": "local_variable_declaration"}}):
                t_node = decl.field("type")
                if t_node is None:
                    continue
                resolved = self._resolve_java_type(node_text(t_node), file_ctx)
                for vdecl in decl.find_all(config={"rule": {"kind": "variable_declarator"}}):
                    n_node = vdecl.field("name") or find_child_by_kind(vdecl, "identifier")
                    if n_node is not None and resolved:
                        var_types[n_node.text()] = resolved
        return var_types

    @staticmethod
    def _extract_java_annotations(node: Any | None) -> list[str]:
        if node is None:
            return []
        anns: list[str] = []
        mods = find_child_by_kind(node, "modifiers")
        if mods is not None:
            for child in mods.children():
                if child.kind() in ("annotation", "marker_annotation"):
                    anns.append(node_text(child).strip())
        return anns

    @staticmethod
    def _extract_java_modifiers(node: Any | None) -> set[str]:
        if node is None:
            return set()
        mods_set: set[str] = set()
        mods = find_child_by_kind(node, "modifiers")
        if mods is not None:
            for child in mods.children():
                if child.kind() not in ("annotation", "marker_annotation"):
                    mods_set.add(child.text().strip())
        return mods_set

    @staticmethod
    def _find_enclosing_java_class(method_node: Any) -> Any | None:
        cur = method_node.parent()
        while cur is not None:
            if cur.kind() in ("class_declaration", "interface_declaration", "enum_declaration"):
                return cur
            cur = cur.parent()
        return None

    @staticmethod
    def _extract_java_super_raw_names(class_node: Any) -> list[str]:
        supers: list[str] = []
        for child in class_node.children():
            k = child.kind()
            if k == "superclass":
                for sub in child.children():
                    if sub.kind() in ("type_identifier", "generic_type", "scoped_type_identifier"):
                        supers.append(_strip_generics(node_text(sub)))
                        break
            elif k in ("super_interfaces", "extends_interfaces"):
                for sub in child.children():
                    if sub.kind() == "type_list":
                        for t in sub.children():
                            if t.kind() in ("type_identifier", "generic_type", "scoped_type_identifier"):
                                supers.append(_strip_generics(node_text(t)))
                    elif sub.kind() in ("type_identifier", "generic_type", "scoped_type_identifier"):
                        supers.append(_strip_generics(node_text(sub)))
        return supers

    # ── 文件遍历与通用 AST 辅助 ─────────────────────────────────────────

    def _iter_all_source_files(self) -> list[Path]:
        if self._all_source_files is not None:
            return self._all_source_files
        exts = _SOURCE_EXTENSIONS.get(self.language.value, (".java",))
        files: list[Path] = []
        for path in self.project_path.rglob("*"):
            rel_parts = path.relative_to(self.project_path).parts
            if any(part in _EXCLUDED_DIR_NAMES for part in rel_parts):
                continue
            if path.is_file() and path.suffix in exts:
                files.append(path)
        files.sort()
        self._all_source_files = files
        return files

    def _files_containing_token(
        self, token: str, *, include_tests: bool
    ) -> list[Path]:
        """快速纯文本子串预筛，避免对无关源码文件执行 AST 解析。"""
        matched: list[Path] = []
        for path in self._iter_all_source_files():
            if not include_tests:
                rel = path.relative_to(self.project_path).as_posix()
                if _is_test_file_path(rel):
                    continue
            text = self._file_text_cache.get(path)
            if text is None:
                try:
                    text = path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    text = ""
                self._file_text_cache[path] = text
            if token in text:
                matched.append(path)
        return matched

    def _resolve_repo_file(self, file_path: str) -> Path | None:
        raw = Path(file_path)
        candidate = raw.resolve() if raw.is_absolute() else (self.project_path / raw).resolve()
        try:
            candidate.relative_to(self.project_path)
        except ValueError:
            return None
        return candidate if candidate.is_file() else None

    @staticmethod
    def _iter_method_nodes(root: Any, language: str) -> list[Any]:
        if language == "java":
            kinds = ("method_declaration", "constructor_declaration")
        elif language == "python":
            kinds = ("function_definition",)
        else:
            kinds = ("function_declaration", "method_definition")
        nodes: list[Any] = []
        for k in kinds:
            nodes.extend(root.find_all(config={"rule": {"kind": k}}))
        return nodes

    def _build_method_fqn(
        self, mnode: Any, root: Any, abs_path: Path, language: str
    ) -> str:
        if language == "java":
            return build_java_fqn(mnode, find_java_package(root))
        if language == "python":
            return build_python_fqn(mnode, str(abs_path), str(self.project_path))
        return build_javascript_fqn(mnode, str(abs_path), str(self.project_path))

    def _find_method_ast_node(self, root: Any, method: _MethodInfo) -> Any | None:
        nodes = self._iter_method_nodes(root, method.language)
        for node in nodes:
            if node.range().start.line + 1 == method.start_line:
                return node
        best = None
        best_dist = 10**9
        for node in nodes:
            name_node = find_child_by_kind(node, "identifier") or find_child_by_kind(
                node, "property_identifier"
            )
            if name_node is None or name_node.text() != method.method_name:
                continue
            r = node.range()
            sline = r.start.line + 1
            eline = r.end.line + 1
            if sline <= method.start_line <= eline:
                dist = abs(sline - method.start_line)
                if dist < best_dist:
                    best = node
                    best_dist = dist
        return best

    @staticmethod
    def _extract_param_types_from_ast(mnode: Any, language: str) -> tuple[str, ...]:
        if language != "java":
            return ()
        params = find_child_by_kind(mnode, "formal_parameters")
        if params is None:
            return ()
        out: list[str] = []
        for p in params.children():
            if p.kind() == "formal_parameter":
                t_node = p.field("type")
                if t_node is not None:
                    out.append(" ".join(node_text(t_node).split()))
            elif p.kind() == "spread_parameter":
                pt = _extract_param_type(node_text(p))
                if pt:
                    out.append(pt)
        return tuple(out)

    @staticmethod
    def _guess_language_from_path(file_path: str) -> str:
        suffix = Path(file_path).suffix.lower()
        if suffix == ".py":
            return "python"
        if suffix in (".js", ".ts", ".jsx", ".tsx"):
            return "javascript"
        return "java"

    @staticmethod
    def _parser_lang_for_file(file_path: Path, language: str) -> str:
        if language == "javascript" and file_path.suffix.lower() == ".ts":
            return "typescript"
        return language


# ── Service 公开入口 ────────────────────────────────────────────────────────


@async_wrap(pool="slow")
@timed(logger, "upstream_call_chain_service", "trace_call_chain_upstream_by_method_name")
def trace_call_chain_upstream_by_method_name(
    context: YasaMcpContext,
    method_full_name: str,
    parameter_types: list[str] | tuple[str, ...] | str | None = None,
    max_depth: int = 5,
    max_chains: int = 50,
    stop_at_entry_kind: str = "controller",
    include_test_code: bool = False,
) -> models.TraceUpstreamCallChainOutput:
    """从目标方法出发反向追溯所有可能到达它的上游调用链。

    :param context: 已加载的项目分析上下文
    :param method_full_name: 目标方法（sink）全限定名
    :param parameter_types: 可选形参类型列表，用于重载消歧
    :param max_depth: 最大链深度限制（默认 5，合法范围 1..10）
    :param max_chains: 返回调用链条数上限（默认 50，必须 >= 1）
    :param stop_at_entry_kind: 停止条件（any / controller / public_api / none，默认 controller）
    :param include_test_code: 是否包含测试代码中的上游调用，默认 False
    """
    cleaned_name = (method_full_name or "").strip()
    if not cleaned_name:
        raise InvalidParameterError("method_full_name 不能为空")
    if max_depth < 1 or max_depth > MAX_ALLOWED_DEPTH:
        raise InvalidParameterError(
            f"max_depth 必须在 1 到 {MAX_ALLOWED_DEPTH} 之间，当前为: {max_depth}"
        )
    if max_chains < 1:
        raise InvalidParameterError(f"max_chains 必须大于等于 1，当前为: {max_chains}")

    stop_kind = (stop_at_entry_kind or "controller").strip().lower()
    if stop_kind not in VALID_STOP_ENTRY_KINDS:
        raise InvalidParameterError(
            f"stop_at_entry_kind 必须为 {sorted(VALID_STOP_ENTRY_KINDS)} 之一，当前为: {stop_at_entry_kind!r}"
        )

    normalized_params = _normalize_parameter_types(parameter_types)

    if context is None or not context.is_cache_ready(CacheStatusMask.REPO):
        log_util.warning(
            "trace_call_chain_upstream_by_method_name: repo 未就绪",
            logger=logger,
        )
        return models.TraceUpstreamCallChainOutput(
            target_method=_to_dotted_fqn(cleaned_name),
            total_chains=0,
            max_depth_reached=0,
            chains=[],
            truncated=False,
            truncated_reason=None,
        )

    started_at = time.perf_counter()
    callgraph_repo = (
        get_callgraph_repository(context)
        if context.is_cache_ready(CacheStatusMask.ALL)
        else None
    )
    codegraph_repo = get_codegraph_repository(context)

    try:
        language = context.get_main_languages()
    except Exception:
        language = Language.JAVA

    tracer = _UpstreamChainTracer(
        project_path=context.project_path,
        language=language,
        callgraph_repo=callgraph_repo,
        codegraph_repo=codegraph_repo,
        include_test_code=include_test_code,
    )
    result = tracer.trace(
        method_full_name=cleaned_name,
        parameter_types=normalized_params,
        max_depth=max_depth,
        max_chains=max_chains,
        stop_at_entry_kind=stop_kind,
    )
    elapsed_ms = (time.perf_counter() - started_at) * 1000
    log_util.info(
        f"trace_call_chain_upstream_by_method_name 完成: target={result.target_method}, "
        f"total_chains={result.total_chains}, max_depth_reached={result.max_depth_reached}, "
        f"truncated={result.truncated}, truncated_reason={result.truncated_reason}, "
        f"duration={elapsed_ms:.1f}ms",
        logger=logger,
    )
    return result
