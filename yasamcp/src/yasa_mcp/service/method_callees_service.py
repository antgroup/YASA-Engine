"""方法下游调用查询服务（find_callees_by_method_name）。

给定方法的全限定名，正向提取该方法体内实际被触发调用的所有下游方法（callee），
支持重载消歧、接口/抽象类多态实现展开、JDK 标准库过滤以及可配置深度遍历。

数据源策略：
1. 优先复用项目缓存（CallGraph DuckDB 的 ``cg_edges`` / ``cg_call_sites`` 与
   CodeGraph SQLite 的类型/方法/继承索引），避免全仓扫描；
2. 结合方法体源码的 tree-sitter（ast-grep）AST 分析，补齐构造器调用、方法引用、
   链式调用与反射调用，并精确过滤未实际触发的 lambda / 方法引用；
3. 当项目尚未构建 CallGraph / CodeGraph 缓存（例如 REPO 态或轻量源码模式）时，
   自动降级为基于源码 AST 的本地解析与继承索引，确保接口可用。
"""

from __future__ import annotations

import logging
import re
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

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

_JDK_PACKAGE_PREFIXES: tuple[str, ...] = (
    "java.",
    "javax.",
    "sun.",
    "com.sun.",
    "jdk.",
    "org.w3c.dom.",
    "org.xml.sax.",
    "org.ietf.jgss.",
    "org.omg.",
)

# 隐式导入的 java.lang 常用类型（无显式 import 也可直接解析为 JDK 类型）
_JAVA_LANG_TYPES: dict[str, str] = {
    "Object": "java.lang.Object",
    "String": "java.lang.String",
    "StringBuilder": "java.lang.StringBuilder",
    "StringBuffer": "java.lang.StringBuffer",
    "CharSequence": "java.lang.CharSequence",
    "Integer": "java.lang.Integer",
    "Long": "java.lang.Long",
    "Double": "java.lang.Double",
    "Float": "java.lang.Float",
    "Short": "java.lang.Short",
    "Byte": "java.lang.Byte",
    "Boolean": "java.lang.Boolean",
    "Character": "java.lang.Character",
    "Number": "java.lang.Number",
    "Math": "java.lang.Math",
    "StrictMath": "java.lang.StrictMath",
    "System": "java.lang.System",
    "Runtime": "java.lang.Runtime",
    "Process": "java.lang.Process",
    "ProcessBuilder": "java.lang.ProcessBuilder",
    "Class": "java.lang.Class",
    "ClassLoader": "java.lang.ClassLoader",
    "Thread": "java.lang.Thread",
    "Runnable": "java.lang.Runnable",
    "Comparable": "java.lang.Comparable",
    "Iterable": "java.lang.Iterable",
    "AutoCloseable": "java.lang.AutoCloseable",
    "Throwable": "java.lang.Throwable",
    "Exception": "java.lang.Exception",
    "RuntimeException": "java.lang.RuntimeException",
    "Error": "java.lang.Error",
    "IllegalArgumentException": "java.lang.IllegalArgumentException",
    "IllegalStateException": "java.lang.IllegalStateException",
    "NullPointerException": "java.lang.NullPointerException",
    "UnsupportedOperationException": "java.lang.UnsupportedOperationException",
    "IndexOutOfBoundsException": "java.lang.IndexOutOfBoundsException",
    "Enum": "java.lang.Enum",
    "Record": "java.lang.Record",
    "Void": "java.lang.Void",
}

# 常见 JDK 链式返回类型表，用于推导无源码 JDK 调用链的中间类型
_JDK_METHOD_RETURN_TYPES: dict[tuple[str, str], str] = {
    ("java.lang.Class", "forName"): "java.lang.Class",
    ("java.lang.Class", "getMethod"): "java.lang.reflect.Method",
    ("java.lang.Class", "getDeclaredMethod"): "java.lang.reflect.Method",
    ("java.lang.Class", "getConstructor"): "java.lang.reflect.Constructor",
    ("java.lang.Class", "getDeclaredConstructor"): "java.lang.reflect.Constructor",
    ("java.lang.Class", "getField"): "java.lang.reflect.Field",
    ("java.lang.Class", "getDeclaredField"): "java.lang.reflect.Field",
    ("java.lang.Runtime", "getRuntime"): "java.lang.Runtime",
    ("java.lang.Runtime", "exec"): "java.lang.Process",
    ("java.lang.String", "trim"): "java.lang.String",
    ("java.lang.String", "strip"): "java.lang.String",
    ("java.lang.String", "toLowerCase"): "java.lang.String",
    ("java.lang.String", "toUpperCase"): "java.lang.String",
    ("java.lang.String", "substring"): "java.lang.String",
    ("java.lang.String", "replace"): "java.lang.String",
    ("java.lang.String", "replaceAll"): "java.lang.String",
    ("java.lang.String", "concat"): "java.lang.String",
    ("java.lang.String", "valueOf"): "java.lang.String",
    ("java.lang.String", "format"): "java.lang.String",
    ("java.lang.StringBuilder", "append"): "java.lang.StringBuilder",
    ("java.lang.StringBuilder", "toString"): "java.lang.String",
    ("java.lang.StringBuffer", "append"): "java.lang.StringBuffer",
    ("java.lang.StringBuffer", "toString"): "java.lang.String",
    ("java.util.List", "stream"): "java.util.stream.Stream",
    ("java.util.Set", "stream"): "java.util.stream.Stream",
    ("java.util.Collection", "stream"): "java.util.stream.Stream",
    ("java.util.Collection", "parallelStream"): "java.util.stream.Stream",
    ("java.util.Arrays", "stream"): "java.util.stream.Stream",
    ("java.util.Arrays", "asList"): "java.util.List",
    ("java.util.stream.Stream", "of"): "java.util.stream.Stream",
    ("java.util.stream.Stream", "map"): "java.util.stream.Stream",
    ("java.util.stream.Stream", "flatMap"): "java.util.stream.Stream",
    ("java.util.stream.Stream", "filter"): "java.util.stream.Stream",
    ("java.util.stream.Stream", "distinct"): "java.util.stream.Stream",
    ("java.util.stream.Stream", "sorted"): "java.util.stream.Stream",
    ("java.util.stream.Stream", "peek"): "java.util.stream.Stream",
    ("java.util.stream.Stream", "limit"): "java.util.stream.Stream",
    ("java.util.stream.Stream", "skip"): "java.util.stream.Stream",
    ("java.util.stream.Stream", "findFirst"): "java.util.Optional",
    ("java.util.stream.Stream", "findAny"): "java.util.Optional",
    ("java.util.stream.Stream", "toList"): "java.util.List",
    ("java.util.Optional", "of"): "java.util.Optional",
    ("java.util.Optional", "ofNullable"): "java.util.Optional",
    ("java.util.Optional", "empty"): "java.util.Optional",
    ("java.util.Optional", "map"): "java.util.Optional",
    ("java.util.Optional", "flatMap"): "java.util.Optional",
    ("java.util.Optional", "filter"): "java.util.Optional",
}

# Java Object 自带方法（避免把未知类型的任意方法误判为 java.lang.Object.*）
_JAVA_OBJECT_METHODS: frozenset[str] = frozenset({
    "toString",
    "equals",
    "hashCode",
    "getClass",
    "wait",
    "notify",
    "notifyAll",
    "clone",
})

# 函数式接口触发方法名（用于判断局部 lambda/方法引用变量是否被实际执行）
_FUNCTIONAL_TRIGGER_METHODS: frozenset[str] = frozenset({
    "run",
    "call",
    "get",
    "apply",
    "accept",
    "test",
    "compare",
    "applyAsInt",
    "applyAsLong",
    "applyAsDouble",
    "getAsBoolean",
    "getAsInt",
    "getAsLong",
    "getAsDouble",
    "acceptInt",
    "acceptLong",
    "acceptDouble",
})

# 集合/流/Optional 接收元素回调的方法（用于推导 lambda 形参类型）
_ELEMENT_CALLBACK_METHODS: frozenset[str] = frozenset({
    "forEach",
    "forEachOrdered",
    "map",
    "flatMap",
    "filter",
    "peek",
    "anyMatch",
    "allMatch",
    "noneMatch",
    "removeIf",
    "ifPresent",
    "ifPresentOrElse",
})

_SOURCE_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "java": (".java",),
    "python": (".py",),
    "javascript": (".js", ".ts"),
}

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


# ── 内部数据结构 ────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _MethodTarget:
    """已定位的方法定义元信息。"""

    dotted_fqn: str
    codegraph_fqn: str
    method_name: str
    owner_dotted_fqn: str
    file_path: str
    start_line: int
    end_line: int
    signature: str = ""
    return_type: str = ""
    parameter_types: tuple[str, ...] = ()
    language: str = "java"
    cg_node_id: str | None = None
    is_abstract: bool = False


@dataclass(frozen=True)
class _TypeInfo:
    """源码或 CodeGraph 索引中的类型节点摘要。"""

    node_id: str
    dotted_fqn: str
    codegraph_fqn: str
    short_name: str
    kind: str  # interface | class | enum | struct | ...
    file_path: str
    start_line: int
    is_abstract: bool = False
    super_types: tuple[str, ...] = ()


@dataclass(frozen=True)
class _RawCalleeCall:
    """单次方法体内提取到的原始调用记录。"""

    callee_fqn: str
    callee_short_name: str
    owner_fqn: str
    callee_signature: str
    call_site_line: int
    call_site_col: int
    call_site_snippet: str
    arg_count: int = -1
    is_constructor: bool = False
    source: str = "ast"  # "callgraph" | "ast"


@dataclass(frozen=True)
class _Span:
    """1-based 行、0-based 列的源码区间，用于过滤未执行 lambda/方法引用内的误报边。"""

    start_line: int
    start_col: int
    end_line: int
    end_col: int

    def contains(self, line: int, col: int = 0) -> bool:
        if line < self.start_line or line > self.end_line:
            return False
        if col <= 0:
            return True
        if line == self.start_line and col < self.start_col:
            return False
        if line == self.end_line and self.end_col > 0 and col > self.end_col + 1:
            return False
        return True


@dataclass
class _JavaFileEnv:
    """单个 Java 文件的包名、导入与顶层类型环境。"""

    file_path: Path
    package_name: str
    explicit_imports: dict[str, str]  # SimpleName -> full.qualified.Name
    wildcard_packages: list[str]
    static_imports: dict[str, str]  # memberName -> full.qualified.Class.member
    static_wildcard_types: list[str]
    local_type_names: dict[str, str]  # SimpleName -> full.qualified.Name


@dataclass
class _AstRepoIndex:
    """无 CodeGraph 缓存时的轻量级项目 AST 索引（按请求惰性构建）。"""

    types_by_fqn: dict[str, _TypeInfo] = field(default_factory=dict)
    types_by_short: dict[str, list[_TypeInfo]] = field(default_factory=dict)
    subtypes_by_parent_fqn: dict[str, list[_TypeInfo]] = field(default_factory=dict)
    methods_by_fqn: dict[str, list[_MethodTarget]] = field(default_factory=dict)
    methods_by_owner_and_name: dict[tuple[str, str], list[_MethodTarget]] = field(
        default_factory=dict
    )


# ── FQN / 签名 / JDK 工具函数 ───────────────────────────────────────────────


def _to_dotted_fqn(raw: str) -> str:
    """将 CodeGraph ``::`` 或路径式 FQN 统一规范为点分格式。"""
    value = (raw or "").strip()
    if not value:
        return ""
    value = value.replace("::", ".").replace("\\", "/").lstrip("/").replace("/", ".")
    while ".." in value:
        value = value.replace("..", ".")
    return value.strip(".")


def _split_owner_and_method(dotted_fqn: str) -> tuple[str, str]:
    """拆分 ``com.foo.Bar.baz`` -> ``('com.foo.Bar', 'baz')``。"""
    cleaned = _to_dotted_fqn(dotted_fqn)
    if "." not in cleaned:
        return "", cleaned
    owner, method = cleaned.rsplit(".", 1)
    return owner, method


def _is_jdk_fqn(fqn: str) -> bool:
    """判断点分 FQN 是否属于 JDK 标准库。"""
    dotted = _to_dotted_fqn(fqn)
    if not dotted:
        return False
    return dotted.startswith(_JDK_PACKAGE_PREFIXES)


def _strip_generics(type_text: str) -> str:
    """剥离泛型尖括号参数，例如 ``List<Map<String, User>>`` -> ``List``。"""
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


def _extract_first_generic_arg(type_text: str) -> str:
    """提取 ``List<User>`` / ``Optional<com.demo.User>`` 的首个泛型实参。"""
    start = type_text.find("<")
    end = type_text.rfind(">")
    if start < 0 or end <= start:
        return ""
    inner = type_text[start + 1 : end].strip()
    if not inner:
        return ""
    # 按顶层逗号切分，取第一个泛型参数
    depth = 0
    buf: list[str] = []
    for ch in inner:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            break
        buf.append(ch)
    arg = "".join(buf).strip()
    # 处理 ? extends User / ? super User
    arg = re.sub(r"^\?\s+(?:extends|super)\s+", "", arg).strip()
    return _strip_generics(arg)


def _split_top_level_commas(text: str) -> list[str]:
    """按顶层逗号拆分参数列表，忽略泛型 ``<>``、括号 ``()`` 与引号内的逗号。"""
    parts: list[str] = []
    buf: list[str] = []
    angle = 0
    paren = 0
    bracket = 0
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


def _strip_leading_annotations_and_modifiers(param: str) -> str:
    """移除 Java 形参前导注解（含括号参数）和 ``final`` 修饰符。"""
    text = param.strip()
    while text.startswith("@"):
        # 跳过 @Annotation 或 @Annotation(...)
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


def _extract_param_type_from_param_decl(param_decl: str) -> str:
    """从单个形参声明中提取类型文本（如 ``@NotNull final List<String> items`` -> ``List<String>``）。"""
    cleaned = _strip_leading_annotations_and_modifiers(param_decl)
    if not cleaned:
        return ""
    # Python 风格: name: Type = default
    if ":" in cleaned and not cleaned.startswith(":"):
        rhs = cleaned.split(":", 1)[1].split("=", 1)[0].strip()
        return rhs
    # Java 风格: 可能仅给了类型（如 "java.lang.Long" / "String[]"），也可能给了 "Type name"
    # 先移除末尾数组名形式 "String args[]" -> 归并到类型
    cleaned = cleaned.split("=", 1)[0].strip()
    # 折叠泛型内空白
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
    # 常见形态: ["String", "name"] 或 ["String...", "args"] 或 ["String", "args[]"]
    last = tokens[-1]
    if last.endswith("[]") and not last.startswith("["):
        brackets = last[last.find("[") :]
        return "".join(tokens[:-1]) + brackets
    return "".join(tokens[:-1])


def _parse_param_types_from_signature(signature: str) -> tuple[str, ...]:
    """从方法签名提取形参类型元组。"""
    if not signature:
        return ()
    open_idx = signature.find("(")
    close_idx = signature.rfind(")")
    if open_idx < 0 or close_idx <= open_idx:
        return ()
    inner = signature[open_idx + 1 : close_idx].strip()
    if not inner:
        return ()
    params = _split_top_level_commas(inner)
    result: list[str] = []
    for p in params:
        ptype = _extract_param_type_from_param_decl(p)
        if ptype:
            result.append(ptype)
    return tuple(result)


def _normalize_type_for_match(type_str: str) -> str:
    """标准化类型名用于重载匹配（去除空白、泛型擦除、可变参转数组）。"""
    text = _strip_generics(type_str or "")
    text = "".join(text.split())
    text = text.replace("::", ".")
    if text.endswith("..."):
        text = text[:-3] + "[]"
    return text


def _simple_type_name(normalized_type: str) -> str:
    """提取类型的简单名，同时保留数组维度后缀 ``[]``。"""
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
    """判断用户传入的 ``parameter_types`` 是否与候选方法形参列表匹配。"""
    if len(requested) != len(candidate):
        return False
    for req, cand in zip(requested, candidate):
        req_norm = _normalize_type_for_match(req)
        cand_norm = _normalize_type_for_match(cand)
        if req_norm == cand_norm:
            continue
        # 支持简名与全限定名互配：Long <-> java.lang.Long
        if _simple_type_name(req_norm) == _simple_type_name(cand_norm):
            # 若双方都带包前缀但包名不同，不应误匹配
            req_base = req_norm.rstrip("[]")
            cand_base = cand_norm.rstrip("[]")
            if "." in req_base and "." in cand_base and req_base != cand_base:
                return False
            continue
        return False
    return True


def _format_callee_signature(
    method_name: str,
    raw_signature: str,
    return_type: str = "",
) -> str:
    """构造可读的方法签名：``name(Type1, Type2): ReturnType``。"""
    sig = " ".join((raw_signature or "").strip().split())
    ret = " ".join((return_type or "").strip().split())
    name = (method_name or "").strip()

    if not sig:
        if not name:
            return ""
        base = f"{name}()"
        return f"{base}: {ret}" if ret else base

    # 如果已经是 "name(...): ReturnType" 形态，直接返回
    if re.match(r"^[A-Za-z_$<][\w$<>]*\([^)]*\)\s*:\s*\S+", sig):
        return sig

    open_idx = sig.find("(")
    close_idx = sig.rfind(")")
    if open_idx >= 0 and close_idx > open_idx:
        prefix = sig[:open_idx].strip()
        params_raw = sig[open_idx + 1 : close_idx].strip()
        suffix = sig[close_idx + 1 :].strip()

        # 从 prefix 提取返回类型（如果未显式给 return_type）
        if not ret and prefix:
            # 去掉修饰符和末尾方法名
            cleaned_prefix = re.sub(
                r"\b(public|private|protected|static|final|abstract|synchronized|native|default)\b",
                "",
                prefix,
            ).strip()
            # 去掉末尾方法名（如 "com.example.User findById" -> "com.example.User"）
            if name and cleaned_prefix.endswith(name):
                candidate_ret = cleaned_prefix[: -len(name)].strip()
                if candidate_ret:
                    ret = candidate_ret
            elif name and cleaned_prefix != name:
                ret = cleaned_prefix

        # 从 suffix 提取 ": ReturnType" 或 "-> ReturnType"
        if not ret and suffix:
            m = re.match(r"^(?::|->)\s*(.+)$", suffix)
            if m:
                ret = m.group(1).strip()

        param_types = _parse_param_types_from_signature(f"({params_raw})")
        effective_name = name or (prefix.split()[-1] if prefix else "")
        base = f"{effective_name}({', '.join(param_types)})"
        return f"{base}: {ret}" if ret else base

    return sig


def _normalize_snippet(text: str, max_len: int = 200) -> str:
    """将调用点源码片段折叠为紧凑单行文本。"""
    collapsed = " ".join((text or "").split())
    if len(collapsed) > max_len:
        return collapsed[: max_len - 3] + "..."
    return collapsed


def _normalize_parameter_types(
    parameter_types: list[str] | tuple[str, ...] | str | None,
) -> tuple[str, ...] | None:
    """将 MCP / CLI 传入的 ``parameter_types`` 规范为 ``tuple[str, ...] | None``。

    注意区分 ``None``（不按形参过滤）与 ``[]``（明确匹配无参重载）。
    """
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


def _is_class_header_abstract(
    project_path: Path,
    file_path: str,
    start_line: int,
) -> bool:
    """检查类声明头部（限定在起始行附近且不跨越上一个语句/类块）是否包含 ``abstract``。"""
    if not file_path or start_line < 1:
        return False
    abs_path = Path(file_path)
    if not abs_path.is_absolute():
        abs_path = (project_path / file_path).resolve()
    try:
        abs_path.relative_to(project_path.resolve())
    except ValueError:
        return False
    if not abs_path.is_file():
        return False
    try:
        lines = abs_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return False
    if start_line > len(lines):
        return False

    # 仅查看类声明起行及其前 1 行到当前首个 '{' 之前的头部文本
    end_idx = min(len(lines), start_line + 3)
    start_idx = max(0, start_line - 2)
    chunk = "\n".join(lines[start_idx:end_idx])
    brace_pos = chunk.find("{")
    header = chunk[:brace_pos] if brace_pos >= 0 else chunk
    # 如果前面跨过了上一个声明的 ';' 或 '}'，只取其后的头部
    last_sep = max(header.rfind(";"), header.rfind("}"))
    if last_sep >= 0:
        header = header[last_sep + 1 :]
    return bool(re.search(r"\babstract\s+class\b", header))


def _is_method_header_abstract(
    project_path: Path,
    file_path: str,
    start_line: int,
) -> bool:
    """检查方法声明头部是否含 ``abstract`` 或仅以 ``;`` 结束（接口/抽象方法）。"""
    if not file_path or start_line < 1:
        return False
    abs_path = Path(file_path)
    if not abs_path.is_absolute():
        abs_path = (project_path / file_path).resolve()
    try:
        abs_path.relative_to(project_path.resolve())
    except ValueError:
        return False
    if not abs_path.is_file():
        return False
    try:
        lines = abs_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return False
    if start_line > len(lines):
        return False
    chunk = "\n".join(lines[start_line - 1 : min(len(lines), start_line + 3)])
    brace_pos = chunk.find("{")
    semi_pos = chunk.find(";")
    if semi_pos >= 0 and (brace_pos < 0 or semi_pos < brace_pos):
        return True
    header = chunk[:brace_pos] if brace_pos >= 0 else chunk
    return bool(re.search(r"\babstract\b", header))


# ── 请求级分析工作区 ────────────────────────────────────────────────────────


class _MethodCalleesAnalyzer:
    """单次 ``find_callees_by_method_name`` 请求的有状态分析器（含请求级缓存）。"""

    def __init__(
        self,
        *,
        project_path: Path,
        language: Language,
        callgraph_repo: CallgraphSqlAccessor | None,
        codegraph_repo: CodeGraphAnalysisRepository | None,
    ) -> None:
        self.project_path = project_path.resolve()
        self.language = language
        self.callgraph_repo = callgraph_repo
        self.codegraph_repo = codegraph_repo

        self._java_env_cache: dict[Path, _JavaFileEnv] = {}
        self._ast_index: _AstRepoIndex | None = None
        self._type_cache: dict[str, list[_TypeInfo]] = {}
        self._subtypes_cache: dict[str, list[_TypeInfo]] = {}
        self._poly_cache: dict[tuple[str, str, int], list[str]] = {}
        self._method_return_type_cache: dict[tuple[str, str], tuple[str, str]] = {}

    # ── 顶层入口 ──────────────────────────────────────────────────────────

    def find_callees(
        self,
        *,
        method_full_name: str,
        parameter_types: tuple[str, ...] | None,
        resolve_polymorphic: bool,
        include_jdk_calls: bool,
        max_depth: int,
    ) -> models.FindCalleesByMethodOutput:
        requested_dotted = _to_dotted_fqn(method_full_name)
        source_target = self._resolve_source_method(
            method_full_name=requested_dotted,
            parameter_types=parameter_types,
        )
        if source_target is None:
            return models.FindCalleesByMethodOutput(
                source_method=requested_dotted,
                total_callees=0,
                callees=[],
            )

        collected: list[models.MethodCalleeItem] = []
        seen_output_keys: set[tuple[str, int, str, int]] = set()
        visited_methods: set[tuple[str, tuple[str, ...]]] = {
            (source_target.dotted_fqn, source_target.parameter_types)
        }

        queue: deque[tuple[_MethodTarget, int]] = deque([(source_target, 1)])

        while queue:
            current_method, depth = queue.popleft()
            raw_calls = self._extract_direct_calls_for_method(current_method)

            for raw in raw_calls:
                is_jdk = _is_jdk_fqn(raw.callee_fqn)
                if is_jdk and not include_jdk_calls:
                    continue

                resolved_impls: list[str] | None = None
                is_poly = False
                if (
                    resolve_polymorphic
                    and not is_jdk
                    and not raw.is_constructor
                    and raw.owner_fqn
                ):
                    impls = self._resolve_polymorphic_implementations(
                        owner_dotted_fqn=raw.owner_fqn,
                        method_name=raw.callee_short_name,
                        arg_count=raw.arg_count,
                    )
                    if impls:
                        is_poly = True
                        resolved_impls = impls

                output_key = (
                    raw.callee_fqn,
                    raw.call_site_line,
                    raw.call_site_snippet,
                    depth,
                )
                if output_key in seen_output_keys:
                    continue
                seen_output_keys.add(output_key)

                collected.append(
                    models.MethodCalleeItem(
                        callee_method_full_name=raw.callee_fqn,
                        callee_signature=raw.callee_signature,
                        call_site_line=raw.call_site_line,
                        call_site_snippet=raw.call_site_snippet,
                        is_polymorphic_resolved=is_poly,
                        resolved_implementations=resolved_impls,
                        is_jdk_call=is_jdk,
                        depth=depth,
                    )
                )

                # 若需要多跳展开，把非 JDK 的已解析下游方法（含多态实现）入队
                if depth < max_depth and not is_jdk:
                    next_fqns = list(resolved_impls) if resolved_impls else [raw.callee_fqn]
                    for next_fqn in next_fqns:
                        next_target = self._resolve_source_method(
                            method_full_name=next_fqn,
                            parameter_types=None,
                        )
                        if next_target is None:
                            continue
                        visit_key = (next_target.dotted_fqn, next_target.parameter_types)
                        if visit_key in visited_methods:
                            continue
                        visited_methods.add(visit_key)
                        queue.append((next_target, depth + 1))

        return models.FindCalleesByMethodOutput(
            source_method=source_target.dotted_fqn,
            total_callees=len(collected),
            callees=collected,
        )

    # ── 阶段 1：源方法定位与重载消歧 ────────────────────────────────────

    def _resolve_source_method(
        self,
        *,
        method_full_name: str,
        parameter_types: tuple[str, ...] | None,
    ) -> _MethodTarget | None:
        dotted = _to_dotted_fqn(method_full_name)
        if not dotted:
            return None

        candidates: list[_MethodTarget] = []

        # 1) CodeGraph SQLite 查询（精准定位方法/构造器源码范围与签名）
        if self.codegraph_repo is not None:
            candidates.extend(self._lookup_method_in_codegraph(dotted))

        # 2) CallGraph DuckDB 补齐（获取 cg_node_id，或当 CodeGraph 未命中时兜底）
        if self.callgraph_repo is not None:
            cg_candidates = self._lookup_method_in_callgraph(dotted)
            candidates = self._merge_method_candidates(candidates, cg_candidates)

        # 3) AST 源码索引兜底（无缓存 DB 或 DB 未覆盖该方法时）
        if not candidates:
            candidates.extend(self._lookup_method_in_ast_index(dotted))

        if not candidates:
            return None

        # 对缺少形参类型的候选，从源码 AST 补齐真实形参列表以支持重载消歧
        enriched = [self._enrich_method_params_from_source(c) for c in candidates]

        if parameter_types is not None:
            matched = [
                c for c in enriched if _param_types_match(parameter_types, c.parameter_types)
            ]
            if not matched:
                return None
            enriched = matched

        # 优先精确 FQN 匹配，其次按文件路径与起始行稳定排序
        enriched.sort(
            key=lambda c: (
                0 if c.dotted_fqn == dotted else 1,
                0 if c.cg_node_id else 1,
                c.file_path,
                c.start_line,
            )
        )
        return enriched[0]

    def _lookup_method_in_codegraph(self, dotted_fqn: str) -> list[_MethodTarget]:
        assert self.codegraph_repo is not None
        rows: list[dict[str, Any]] = []
        cg_candidates = CodeGraphParamUtil.build_method_fqn_candidates(dotted_fqn)
        for cand in cg_candidates:
            rows.extend(self.codegraph_repo.find_method_nodes(qualified_name=cand))
        # 也支持用户直接以 "::" 格式或短类名.方法名查询
        if not rows:
            suffix = CodeGraphParamUtil.build_method_fqn_suffix_regex(dotted_fqn)
            if suffix:
                rows.extend(self.codegraph_repo.find_method_nodes(suffix_regex=suffix))

        out: list[_MethodTarget] = []
        seen: set[tuple[str, int, str]] = set()
        for row in rows:
            qname = str(row.get("qualified_name") or "")
            file_path = str(row.get("file_path") or "")
            start_line = int(row.get("start_line") or 0)
            end_line = int(row.get("end_line") or start_line)
            dedup_key = (file_path, start_line, qname)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            dotted = _to_dotted_fqn(qname)
            owner_dotted, mname = _split_owner_and_method(dotted)
            raw_sig = str(row.get("signature") or "")
            ret = str(row.get("return_type") or "")
            sig = _format_callee_signature(mname, raw_sig, ret)
            param_types = _parse_param_types_from_signature(raw_sig or sig)
            out.append(
                _MethodTarget(
                    dotted_fqn=dotted,
                    codegraph_fqn=qname,
                    method_name=str(row.get("name") or mname),
                    owner_dotted_fqn=owner_dotted,
                    file_path=file_path,
                    start_line=start_line,
                    end_line=end_line,
                    signature=sig,
                    return_type=ret,
                    parameter_types=param_types,
                    language=self._guess_language_from_path(file_path),
                    cg_node_id=None,
                    is_abstract=_is_method_header_abstract(
                        self.project_path, file_path, start_line
                    ),
                )
            )
        return out

    def _lookup_method_in_callgraph(self, dotted_fqn: str) -> list[_MethodTarget]:
        assert self.callgraph_repo is not None
        _, short_name = _split_owner_and_method(dotted_fqn)
        rows = self.callgraph_repo.query_function_node_ids(
            self.language,
            name="",
            function_fqn=dotted_fqn,
            need_definition=True,
        )
        if not rows and short_name:
            rows = self.callgraph_repo.query_function_node_ids(
                self.language,
                name=short_name,
                function_fqn=dotted_fqn,
                need_definition=True,
            )

        out: list[_MethodTarget] = []
        for row in rows:
            full_name = _to_dotted_fqn(str(row.get("full_name") or ""))
            file_path = str(row.get("func_def_sourcefile") or "")
            start_line = int(row.get("func_def_start_line") or 0)
            end_line = int(row.get("func_def_end_line") or start_line)
            owner_dotted, mname = _split_owner_and_method(full_name)
            cg_fqn_cands = CodeGraphParamUtil.build_method_fqn_candidates(full_name)
            out.append(
                _MethodTarget(
                    dotted_fqn=full_name,
                    codegraph_fqn=cg_fqn_cands[0] if cg_fqn_cands else full_name,
                    method_name=str(row.get("func_name") or mname),
                    owner_dotted_fqn=owner_dotted,
                    file_path=file_path,
                    start_line=start_line,
                    end_line=end_line,
                    signature="",
                    return_type="",
                    parameter_types=(),
                    language=self._guess_language_from_path(file_path),
                    cg_node_id=str(row.get("node_id") or "") or None,
                )
            )
        return out

    def _merge_method_candidates(
        self,
        primary: list[_MethodTarget],
        secondary: list[_MethodTarget],
    ) -> list[_MethodTarget]:
        """按 ``(file_path, start_line)`` 合并 CodeGraph 与 CallGraph 候选，补全 ``cg_node_id``。"""
        if not primary:
            return secondary
        if not secondary:
            return primary

        by_loc: dict[tuple[str, int], _MethodTarget] = {
            (Path(c.file_path).as_posix(), c.start_line): c for c in primary
        }
        merged = list(primary)

        for sec in secondary:
            key = (Path(sec.file_path).as_posix(), sec.start_line)
            existing = by_loc.get(key)
            if existing is not None:
                if sec.cg_node_id and not existing.cg_node_id:
                    updated = _MethodTarget(
                        dotted_fqn=existing.dotted_fqn,
                        codegraph_fqn=existing.codegraph_fqn,
                        method_name=existing.method_name,
                        owner_dotted_fqn=existing.owner_dotted_fqn,
                        file_path=existing.file_path,
                        start_line=existing.start_line,
                        end_line=existing.end_line,
                        signature=existing.signature or sec.signature,
                        return_type=existing.return_type or sec.return_type,
                        parameter_types=existing.parameter_types or sec.parameter_types,
                        language=existing.language,
                        cg_node_id=sec.cg_node_id,
                        is_abstract=existing.is_abstract,
                    )
                    idx = merged.index(existing)
                    merged[idx] = updated
                    by_loc[key] = updated
            else:
                merged.append(sec)
                by_loc[key] = sec
        return merged

    def _lookup_method_in_ast_index(self, dotted_fqn: str) -> list[_MethodTarget]:
        index = self._get_or_build_ast_index()
        exact = index.methods_by_fqn.get(dotted_fqn)
        if exact:
            return list(exact)
        # 支持短类名.方法名后缀匹配
        suffix = f".{dotted_fqn}"
        matched: list[_MethodTarget] = []
        for fqn, targets in index.methods_by_fqn.items():
            if fqn.endswith(suffix):
                matched.extend(targets)
        return matched

    def _enrich_method_params_from_source(self, target: _MethodTarget) -> _MethodTarget:
        """若目标方法缺少形参类型或真实起止行，从源码 AST 精确补齐。"""
        if not target.file_path:
            return target
        abs_path = self._resolve_repo_file(target.file_path)
        if abs_path is None:
            return target
        sg_root = parse_file(abs_path, self._parser_lang_for_file(abs_path, target.language))
        if sg_root is None:
            return target

        method_node = self._find_method_ast_node(sg_root.root(), target)
        if method_node is None:
            return target

        node_range = method_node.range()
        start_line = node_range.start.line + 1
        end_line = node_range.end.line + 1
        param_types = self._extract_param_types_from_ast_node(method_node, target.language)
        ret_type = target.return_type or self._extract_return_type_from_ast_node(
            method_node, target.language
        )
        sig = target.signature or _format_callee_signature(
            target.method_name,
            f"{target.method_name}({', '.join(param_types)})",
            ret_type,
        )
        return _MethodTarget(
            dotted_fqn=target.dotted_fqn,
            codegraph_fqn=target.codegraph_fqn,
            method_name=target.method_name,
            owner_dotted_fqn=target.owner_dotted_fqn,
            file_path=target.file_path,
            start_line=start_line,
            end_line=end_line,
            signature=sig,
            return_type=ret_type,
            parameter_types=param_types if param_types or not target.parameter_types else target.parameter_types,
            language=target.language,
            cg_node_id=target.cg_node_id,
            is_abstract=target.is_abstract,
        )

    # ── 阶段 2：混合提取方法体直接调用 ──────────────────────────────────

    def _extract_direct_calls_for_method(
        self, target: _MethodTarget
    ) -> list[_RawCalleeCall]:
        ast_calls, uninvoked_spans = self._extract_ast_calls_from_method(target)
        cg_calls = self._extract_callgraph_calls_for_method(target, uninvoked_spans)

        if not cg_calls:
            return ast_calls
        if not ast_calls:
            return cg_calls

        # 合并 CallGraph 边与 AST 调用：同一调用行、同一方法短名以更高精度解析者为准
        merged: list[_RawCalleeCall] = []
        ast_by_line_name: dict[tuple[int, str], list[_RawCalleeCall]] = {}
        for call in ast_calls:
            ast_by_line_name.setdefault(
                (call.call_site_line, call.callee_short_name), []
            ).append(call)

        consumed_ast_ids: set[int] = set()
        for cg in cg_calls:
            key = (cg.call_site_line, cg.callee_short_name)
            matching_ast = ast_by_line_name.get(key, [])
            best_ast = None
            for cand in matching_ast:
                if id(cand) not in consumed_ast_ids:
                    best_ast = cand
                    break
            if best_ast is not None:
                consumed_ast_ids.add(id(best_ast))
                # CallGraph 给出的目标若是完整 FQN 则优先使用，并复用 AST 的精准 snippet 与实参数量
                use_cg_fqn = "." in cg.callee_fqn and not cg.callee_fqn.startswith("unresolved.")
                chosen_fqn = cg.callee_fqn if use_cg_fqn else best_ast.callee_fqn
                chosen_owner, chosen_name = _split_owner_and_method(chosen_fqn)
                merged.append(
                    _RawCalleeCall(
                        callee_fqn=chosen_fqn,
                        callee_short_name=chosen_name,
                        owner_fqn=chosen_owner,
                        callee_signature=cg.callee_signature or best_ast.callee_signature,
                        call_site_line=cg.call_site_line,
                        call_site_col=best_ast.call_site_col or cg.call_site_col,
                        call_site_snippet=best_ast.call_site_snippet or cg.call_site_snippet,
                        arg_count=best_ast.arg_count,
                        is_constructor=best_ast.is_constructor or chosen_name == "<init>",
                        source="callgraph",
                    )
                )
            else:
                merged.append(cg)

        for call in ast_calls:
            if id(call) not in consumed_ast_ids:
                merged.append(call)

        merged.sort(key=lambda c: (c.call_site_line, c.call_site_col, c.callee_fqn))
        return merged

    def _extract_callgraph_calls_for_method(
        self,
        target: _MethodTarget,
        uninvoked_spans: list[_Span],
    ) -> list[_RawCalleeCall]:
        if self.callgraph_repo is None or not target.cg_node_id:
            return []

        edges = self.callgraph_repo.get_outgoing_edges(self.language, target.cg_node_id)
        if not edges:
            return []

        target_ids = list({e["target_node_id"] for e in edges})
        node_defs = self.callgraph_repo.build_function_defs_from_cg_node_ids(
            self.language, target_ids
        )

        calls: list[_RawCalleeCall] = []
        for edge in edges:
            cs_line = int(edge.get("call_site_start_line") or 0)
            cs_col = int(edge.get("call_site_start_col") or 0)
            # 过滤位于未触发 lambda / 未触发方法引用区间内的 CallGraph 边
            if any(span.contains(cs_line, cs_col) for span in uninvoked_spans):
                continue

            callee_def = node_defs.get(edge["target_node_id"])
            if callee_def is None:
                continue

            callee_fqn = _to_dotted_fqn(callee_def.function_fqn)
            owner_fqn, short_name = _split_owner_and_method(callee_fqn)
            sig = self._lookup_callee_signature(
                owner_fqn, short_name, callee_def.function_signature
            )
            snippet = self._read_source_line(
                str(edge.get("call_site_sourcefile") or target.file_path),
                cs_line,
            )
            calls.append(
                _RawCalleeCall(
                    callee_fqn=callee_fqn,
                    callee_short_name=short_name,
                    owner_fqn=owner_fqn,
                    callee_signature=sig,
                    call_site_line=cs_line,
                    call_site_col=cs_col,
                    call_site_snippet=_normalize_snippet(snippet),
                    arg_count=-1,
                    is_constructor=(short_name == "<init>"),
                    source="callgraph",
                )
            )
        return calls

    # ── AST 方法体解析（支持 Java / Python / JS）────────────────────────

    def _extract_ast_calls_from_method(
        self, target: _MethodTarget
    ) -> tuple[list[_RawCalleeCall], list[_Span]]:
        if not target.file_path:
            return [], []
        abs_path = self._resolve_repo_file(target.file_path)
        if abs_path is None:
            return [], []

        parser_lang = self._parser_lang_for_file(abs_path, target.language)
        sg_root = parse_file(abs_path, parser_lang)
        if sg_root is None:
            return [], []

        root = sg_root.root()
        method_node = self._find_method_ast_node(root, target)
        if method_node is None:
            return [], []

        if target.language == "java":
            return self._extract_java_method_calls(abs_path, root, method_node, target)
        return self._extract_script_method_calls(method_node, target)

    def _extract_java_method_calls(
        self,
        file_path: Path,
        file_root: Any,
        method_node: Any,
        target: _MethodTarget,
    ) -> tuple[list[_RawCalleeCall], list[_Span]]:
        file_env = self._get_java_file_env(file_path, file_root)
        enclosing_class = self._find_enclosing_java_class(method_node)
        current_class_fqn = (
            build_java_fqn(enclosing_class, file_env.package_name)
            if enclosing_class is not None
            else target.owner_dotted_fqn
        )
        superclass_fqn = self._extract_java_superclass_fqn(enclosing_class, file_env)

        # 构建局部类型环境：类字段 + 方法形参 + 局部变量
        var_types: dict[str, str] = {}
        var_generic_args: dict[str, str] = {}

        if enclosing_class is not None:
            self._collect_java_field_types(
                enclosing_class, file_env, var_types, var_generic_args
            )
        self._collect_java_param_types(
            method_node, file_env, var_types, var_generic_args
        )

        body_node = (
            find_child_by_kind(method_node, "block")
            or find_child_by_kind(method_node, "constructor_body")
        )
        if body_node is None:
            return [], []

        self._collect_java_local_var_types(
            body_node, file_env, var_types, var_generic_args
        )

        calls: list[_RawCalleeCall] = []
        uninvoked_spans: list[_Span] = []

        # 收集当前作用域内被实际触发（调用或作为参数传入调用）的变量名
        invoked_vars = self._collect_java_triggered_vars(body_node)
        self._walk_java_node(
            node=body_node,
            file_env=file_env,
            current_class_fqn=current_class_fqn,
            superclass_fqn=superclass_fqn,
            var_types=var_types,
            var_generic_args=var_generic_args,
            triggered_vars=invoked_vars,
            calls=calls,
            uninvoked_spans=uninvoked_spans,
        )
        calls.sort(key=lambda c: (c.call_site_line, c.call_site_col, c.callee_fqn))
        return calls, uninvoked_spans

    def _walk_java_node(
        self,
        *,
        node: Any,
        file_env: _JavaFileEnv,
        current_class_fqn: str,
        superclass_fqn: str,
        var_types: dict[str, str],
        var_generic_args: dict[str, str],
        triggered_vars: set[str],
        calls: list[_RawCalleeCall],
        uninvoked_spans: list[_Span],
        inherited_lambda_param_type: str = "",
    ) -> None:
        kind = node.kind()

        # ── lambda 表达式：仅在被实际触发的路径上递归展开 ──
        if kind == "lambda_expression":
            if not self._is_java_deferred_expr_triggered(node, triggered_vars):
                r = node.range()
                uninvoked_spans.append(
                    _Span(r.start.line + 1, r.start.column, r.end.line + 1, r.end.column)
                )
                return

            # 进入已触发的 lambda 体：建立独立局部变量作用域并推导 lambda 形参类型
            inner_var_types = dict(var_types)
            inner_var_generics = dict(var_generic_args)
            self._bind_java_lambda_params(
                node,
                file_env,
                inherited_lambda_param_type,
                inner_var_types,
                inner_var_generics,
            )
            lambda_body = self._java_lambda_body(node)
            if lambda_body is None:
                return
            self._collect_java_local_var_types(
                lambda_body, file_env, inner_var_types, inner_var_generics
            )
            inner_triggered = triggered_vars | self._collect_java_triggered_vars(lambda_body)
            self._walk_java_node(
                node=lambda_body,
                file_env=file_env,
                current_class_fqn=current_class_fqn,
                superclass_fqn=superclass_fqn,
                var_types=inner_var_types,
                var_generic_args=inner_var_generics,
                triggered_vars=inner_triggered,
                calls=calls,
                uninvoked_spans=uninvoked_spans,
            )
            return

        # ── 方法引用：仅在被实际触发（作为调用参数或绑定到被调用变量）时记录 ──
        if kind == "method_reference":
            if not self._is_java_deferred_expr_triggered(node, triggered_vars):
                r = node.range()
                uninvoked_spans.append(
                    _Span(r.start.line + 1, r.start.column, r.end.line + 1, r.end.column)
                )
                return
            ref_call = self._resolve_java_method_reference(
                node=node,
                file_env=file_env,
                current_class_fqn=current_class_fqn,
                superclass_fqn=superclass_fqn,
                var_types=var_types,
            )
            if ref_call is not None:
                calls.append(ref_call)
            return

        # ── 方法调用（实例、静态、链式）──
        if kind == "method_invocation":
            # 先处理 receiver（支持链式调用 a.b().c() 按从左到右顺序提取）
            obj_node = node.field("object")
            if obj_node is not None:
                self._walk_java_node(
                    node=obj_node,
                    file_env=file_env,
                    current_class_fqn=current_class_fqn,
                    superclass_fqn=superclass_fqn,
                    var_types=var_types,
                    var_generic_args=var_generic_args,
                    triggered_vars=triggered_vars,
                    calls=calls,
                    uninvoked_spans=uninvoked_spans,
                )

            resolved_call, receiver_elem_type = self._resolve_java_method_invocation(
                node=node,
                file_env=file_env,
                current_class_fqn=current_class_fqn,
                superclass_fqn=superclass_fqn,
                var_types=var_types,
                var_generic_args=var_generic_args,
            )
            if resolved_call is not None:
                calls.append(resolved_call)

            # 遍历实参列表（其中直接传入的 lambda / method_reference 视为已触发）
            arg_list = find_child_by_kind(node, "argument_list")
            if arg_list is not None:
                method_name_node = node.field("name")
                mname = method_name_node.text() if method_name_node is not None else ""
                lambda_hint = (
                    receiver_elem_type
                    if mname in _ELEMENT_CALLBACK_METHODS and receiver_elem_type
                    else ""
                )
                for child in arg_list.children():
                    self._walk_java_node(
                        node=child,
                        file_env=file_env,
                        current_class_fqn=current_class_fqn,
                        superclass_fqn=superclass_fqn,
                        var_types=var_types,
                        var_generic_args=var_generic_args,
                        triggered_vars=triggered_vars,
                        calls=calls,
                        uninvoked_spans=uninvoked_spans,
                        inherited_lambda_param_type=lambda_hint,
                    )
            return

        # ── 构造器调用 new Foo(...)（含匿名类）──
        if kind == "object_creation_expression":
            ctor_call = self._resolve_java_constructor_call(node, file_env)
            if ctor_call is not None:
                calls.append(ctor_call)
            arg_list = find_child_by_kind(node, "argument_list")
            if arg_list is not None:
                for child in arg_list.children():
                    self._walk_java_node(
                        node=child,
                        file_env=file_env,
                        current_class_fqn=current_class_fqn,
                        superclass_fqn=superclass_fqn,
                        var_types=var_types,
                        var_generic_args=var_generic_args,
                        triggered_vars=triggered_vars,
                        calls=calls,
                        uninvoked_spans=uninvoked_spans,
                    )
            # 匿名类体：与 lambda 同理，仅在被触发时展开
            anon_body = find_child_by_kind(node, "class_body")
            if anon_body is not None:
                if self._is_java_deferred_expr_triggered(node, triggered_vars):
                    inner_triggered = triggered_vars | self._collect_java_triggered_vars(
                        anon_body
                    )
                    for child in anon_body.children():
                        self._walk_java_node(
                            node=child,
                            file_env=file_env,
                            current_class_fqn=current_class_fqn,
                            superclass_fqn=superclass_fqn,
                            var_types=var_types,
                            var_generic_args=var_generic_args,
                            triggered_vars=inner_triggered,
                            calls=calls,
                            uninvoked_spans=uninvoked_spans,
                        )
                else:
                    r = anon_body.range()
                    uninvoked_spans.append(
                        _Span(r.start.line + 1, r.start.column, r.end.line + 1, r.end.column)
                    )
            return

        # ── 显式构造器调用 this(...) / super(...) ──
        if kind == "explicit_constructor_invocation":
            explicit_call = self._resolve_java_explicit_ctor(
                node, current_class_fqn, superclass_fqn
            )
            if explicit_call is not None:
                calls.append(explicit_call)
            arg_list = find_child_by_kind(node, "argument_list")
            if arg_list is not None:
                for child in arg_list.children():
                    self._walk_java_node(
                        node=child,
                        file_env=file_env,
                        current_class_fqn=current_class_fqn,
                        superclass_fqn=superclass_fqn,
                        var_types=var_types,
                        var_generic_args=var_generic_args,
                        triggered_vars=triggered_vars,
                        calls=calls,
                        uninvoked_spans=uninvoked_spans,
                    )
            return

        # ── 跳过嵌套局部类定义（不把局部类的声明体当作当前方法的直接调用）──
        if kind in ("class_declaration", "interface_declaration", "enum_declaration"):
            return

        # ── 默认递归遍历子节点 ──
        for child in node.children():
            self._walk_java_node(
                node=child,
                file_env=file_env,
                current_class_fqn=current_class_fqn,
                superclass_fqn=superclass_fqn,
                var_types=var_types,
                var_generic_args=var_generic_args,
                triggered_vars=triggered_vars,
                calls=calls,
                uninvoked_spans=uninvoked_spans,
                inherited_lambda_param_type=inherited_lambda_param_type,
            )

    # ── Java Lambda / 方法引用触发判定 ──────────────────────────────────

    def _collect_java_triggered_vars(self, scope_node: Any) -> set[str]:
        """收集作用域内被实际触发（直接执行函数式方法或传入活跃调用实参）的变量名。"""
        triggered: set[str] = set()

        def visit(n: Any) -> None:
            k = n.kind()
            # 不跨入嵌套 lambda/匿名类（避免未执行 lambda 内部引用污染外层）
            if k in ("lambda_expression", "class_declaration", "interface_declaration"):
                return
            if k == "method_invocation":
                obj = n.field("object")
                name_node = n.field("name")
                if (
                    obj is not None
                    and obj.kind() == "identifier"
                    and name_node is not None
                    and name_node.text() in _FUNCTIONAL_TRIGGER_METHODS
                ):
                    triggered.add(obj.text())
                arg_list = find_child_by_kind(n, "argument_list")
                if arg_list is not None:
                    for arg in arg_list.children():
                        if arg.kind() == "identifier":
                            triggered.add(arg.text())
            elif k == "object_creation_expression":
                arg_list = find_child_by_kind(n, "argument_list")
                if arg_list is not None:
                    for arg in arg_list.children():
                        if arg.kind() == "identifier":
                            triggered.add(arg.text())
            for child in n.children():
                visit(child)

        visit(scope_node)
        return triggered

    @staticmethod
    def _is_java_deferred_expr_triggered(node: Any, triggered_vars: set[str]) -> bool:
        """判断 lambda / method_reference / 匿名类是否在当前方法内被实际触发。

        触发条件（满足其一即认为被实际触发）：
        1. 直接作为某次调用的实参传入（例如 ``list.forEach(User::save)``、``opt.orElseThrow(...)``）；
        2. 作为调用表达式的 receiver 被立即执行（例如 ``((Runnable) () -> foo()).run()``）；
        3. 赋值给局部变量或已声明变量，且该变量在同一作用域内被执行或传入活跃调用。
        """
        cur = node
        parent = cur.parent()
        while parent is not None and parent.kind() in (
            "parenthesized_expression",
            "cast_expression",
        ):
            cur = parent
            parent = cur.parent()

        if parent is None:
            return False

        pkind = parent.kind()
        if pkind == "argument_list":
            return True

        if pkind == "method_invocation":
            obj = parent.field("object")
            if obj is not None:
                obj_r = obj.range()
                cur_r = cur.range()
                if (
                    obj_r.start.line,
                    obj_r.start.column,
                    obj_r.end.line,
                    obj_r.end.column,
                ) == (
                    cur_r.start.line,
                    cur_r.start.column,
                    cur_r.end.line,
                    cur_r.end.column,
                ):
                    return True

        if pkind == "variable_declarator":
            name_node = parent.field("name") or find_child_by_kind(parent, "identifier")
            if name_node is not None and name_node.text() in triggered_vars:
                return True

        if pkind == "assignment_expression":
            left = parent.field("left")
            if left is not None and left.kind() == "identifier" and left.text() in triggered_vars:
                return True

        return False

    @staticmethod
    def _java_lambda_body(lambda_node: Any) -> Any | None:
        children = list(lambda_node.children())
        for idx, child in enumerate(children):
            if child.kind() == "->" and idx + 1 < len(children):
                return children[idx + 1]
        return children[-1] if children else None

    def _bind_java_lambda_params(
        self,
        lambda_node: Any,
        file_env: _JavaFileEnv,
        hinted_type: str,
        var_types: dict[str, str],
        var_generic_args: dict[str, str],
    ) -> None:
        children = list(lambda_node.children())
        if not children:
            return
        param_part = children[0]
        if param_part.kind() == "identifier":
            if hinted_type:
                var_types[param_part.text()] = hinted_type
            return
        if param_part.kind() == "inferred_parameters":
            idents = [c.text() for c in param_part.children() if c.kind() == "identifier"]
            if len(idents) == 1 and hinted_type:
                var_types[idents[0]] = hinted_type
            return
        if param_part.kind() == "formal_parameters":
            self._collect_java_param_types(
                lambda_node, file_env, var_types, var_generic_args
            )

    # ── Java 各类调用的精确解析 ─────────────────────────────────────────

    def _resolve_java_method_invocation(
        self,
        *,
        node: Any,
        file_env: _JavaFileEnv,
        current_class_fqn: str,
        superclass_fqn: str,
        var_types: dict[str, str],
        var_generic_args: dict[str, str],
    ) -> tuple[_RawCalleeCall | None, str]:
        name_node = node.field("name")
        if name_node is None:
            return None, ""
        method_name = name_node.text()
        obj_node = node.field("object")
        arg_count = self._count_java_args(node)

        owner_fqn = ""
        receiver_elem_type = ""

        if obj_node is None:
            # 无 receiver：优先静态导入，否则当前类或父类
            if method_name in file_env.static_imports:
                static_fqn = file_env.static_imports[method_name]
                owner_fqn, method_name = _split_owner_and_method(static_fqn)
            else:
                owner_fqn = self._resolve_unqualified_java_owner(
                    method_name, current_class_fqn, superclass_fqn, file_env
                )
        else:
            owner_fqn, receiver_elem_type = self._infer_java_expr_type(
                expr_node=obj_node,
                file_env=file_env,
                current_class_fqn=current_class_fqn,
                superclass_fqn=superclass_fqn,
                var_types=var_types,
                var_generic_args=var_generic_args,
            )

        # 避免把未知/动态反射调用强行归类到 java.lang.Object（Object 仅包含内置基础方法）
        if owner_fqn == "java.lang.Object" and method_name not in _JAVA_OBJECT_METHODS:
            owner_fqn = ""

        if owner_fqn:
            callee_fqn = f"{owner_fqn}.{method_name}"
        else:
            raw_obj = obj_node.text().strip() if obj_node is not None else ""
            callee_fqn = f"{raw_obj}.{method_name}" if raw_obj and len(raw_obj) <= 64 else method_name

        r = node.range()
        line = r.start.line + 1
        col = r.start.column
        snippet = _normalize_snippet(node_text(node))
        sig = self._lookup_callee_signature(owner_fqn, method_name, "")

        return (
            _RawCalleeCall(
                callee_fqn=callee_fqn,
                callee_short_name=method_name,
                owner_fqn=owner_fqn,
                callee_signature=sig,
                call_site_line=line,
                call_site_col=col,
                call_site_snippet=snippet,
                arg_count=arg_count,
                is_constructor=False,
                source="ast",
            ),
            receiver_elem_type,
        )

    def _resolve_java_constructor_call(
        self, node: Any, file_env: _JavaFileEnv
    ) -> _RawCalleeCall | None:
        type_node = node.field("type")
        if type_node is None:
            for child in node.children():
                if child.kind() in (
                    "type_identifier",
                    "generic_type",
                    "scoped_type_identifier",
                ):
                    type_node = child
                    break
        if type_node is None:
            return None

        raw_type = _strip_generics(node_text(type_node))
        owner_fqn = self._resolve_java_type_name(raw_type, file_env)
        if not owner_fqn:
            owner_fqn = raw_type
        short_cls = owner_fqn.rsplit(".", 1)[-1]
        callee_fqn = f"{owner_fqn}.<init>"

        arg_count = self._count_java_args(node)
        sig = self._lookup_constructor_signature(owner_fqn, short_cls, arg_count)

        r = node.range()
        snippet_text = node_text(node)
        # 匿名类构造器只截取头部到 '{' 之前作为清晰 snippet
        brace_idx = snippet_text.find("{")
        if brace_idx > 0:
            snippet_text = snippet_text[:brace_idx].strip()

        return _RawCalleeCall(
            callee_fqn=callee_fqn,
            callee_short_name="<init>",
            owner_fqn=owner_fqn,
            callee_signature=sig,
            call_site_line=r.start.line + 1,
            call_site_col=r.start.column,
            call_site_snippet=_normalize_snippet(snippet_text),
            arg_count=arg_count,
            is_constructor=True,
            source="ast",
        )

    def _resolve_java_explicit_ctor(
        self,
        node: Any,
        current_class_fqn: str,
        superclass_fqn: str,
    ) -> _RawCalleeCall | None:
        text = node_text(node).strip()
        is_super = text.startswith("super")
        owner_fqn = superclass_fqn if is_super else current_class_fqn
        if not owner_fqn:
            owner_fqn = "java.lang.Object" if is_super else ""
        if not owner_fqn:
            return None
        short_cls = owner_fqn.rsplit(".", 1)[-1]
        arg_count = self._count_java_args(node)
        r = node.range()
        return _RawCalleeCall(
            callee_fqn=f"{owner_fqn}.<init>",
            callee_short_name="<init>",
            owner_fqn=owner_fqn,
            callee_signature=self._lookup_constructor_signature(
                owner_fqn, short_cls, arg_count
            ),
            call_site_line=r.start.line + 1,
            call_site_col=r.start.column,
            call_site_snippet=_normalize_snippet(text.rstrip(";")),
            arg_count=arg_count,
            is_constructor=True,
            source="ast",
        )

    def _resolve_java_method_reference(
        self,
        *,
        node: Any,
        file_env: _JavaFileEnv,
        current_class_fqn: str,
        superclass_fqn: str,
        var_types: dict[str, str],
    ) -> _RawCalleeCall | None:
        children = list(node.children())
        sep_idx = next((i for i, c in enumerate(children) if c.kind() == "::"), -1)
        if sep_idx <= 0 or sep_idx >= len(children) - 1:
            return None

        qualifier_node = children[0]
        member_node = children[-1]
        is_ctor = member_node.kind() == "new" or member_node.text() == "new"
        member_name = "<init>" if is_ctor else member_node.text()

        q_text = _strip_generics(node_text(qualifier_node)).strip()
        owner_fqn = ""
        if q_text == "this":
            owner_fqn = current_class_fqn
        elif q_text == "super":
            owner_fqn = superclass_fqn or "java.lang.Object"
        elif q_text == "System.out" or q_text == "System.err":
            owner_fqn = "java.io.PrintStream"
        elif q_text in var_types:
            owner_fqn = var_types[q_text]
        elif q_text and (q_text[0].isupper() or "." in q_text):
            owner_fqn = self._resolve_java_type_name(q_text, file_env)
        else:
            # 可能是表达式 qualifier（例如 getValidator()::validate）
            inferred, _ = self._infer_java_expr_type(
                expr_node=qualifier_node,
                file_env=file_env,
                current_class_fqn=current_class_fqn,
                superclass_fqn=superclass_fqn,
                var_types=var_types,
                var_generic_args={},
            )
            owner_fqn = inferred

        callee_fqn = f"{owner_fqn}.{member_name}" if owner_fqn else f"{q_text}.{member_name}"
        if is_ctor:
            short_cls = (owner_fqn or q_text).rsplit(".", 1)[-1]
            sig = self._lookup_constructor_signature(owner_fqn, short_cls, -1)
        else:
            sig = self._lookup_callee_signature(owner_fqn, member_name, "")

        r = node.range()
        return _RawCalleeCall(
            callee_fqn=callee_fqn,
            callee_short_name=member_name,
            owner_fqn=owner_fqn,
            callee_signature=sig,
            call_site_line=r.start.line + 1,
            call_site_col=r.start.column,
            call_site_snippet=_normalize_snippet(node_text(node)),
            arg_count=-1,
            is_constructor=is_ctor,
            source="ast",
        )

    # ── Java 表达式类型推导（支持链式调用 / 字段 / 变量 / 静态类）────────

    def _infer_java_expr_type(
        self,
        *,
        expr_node: Any,
        file_env: _JavaFileEnv,
        current_class_fqn: str,
        superclass_fqn: str,
        var_types: dict[str, str],
        var_generic_args: dict[str, str],
    ) -> tuple[str, str]:
        """推导 Java receiver 表达式的类型，返回 ``(owner_fqn, element_generic_fqn)``。"""
        kind = expr_node.kind()
        text = node_text(expr_node).strip()

        if kind == "parenthesized_expression":
            for child in expr_node.children():
                if child.kind() not in ("(", ")"):
                    return self._infer_java_expr_type(
                        expr_node=child,
                        file_env=file_env,
                        current_class_fqn=current_class_fqn,
                        superclass_fqn=superclass_fqn,
                        var_types=var_types,
                        var_generic_args=var_generic_args,
                    )
            return "", ""

        if kind == "cast_expression":
            type_node = expr_node.field("type")
            if type_node is not None:
                raw = node_text(type_node)
                return (
                    self._resolve_java_type_name(_strip_generics(raw), file_env),
                    self._resolve_java_type_name(_extract_first_generic_arg(raw), file_env),
                )
            return "", ""

        if kind == "this" or text == "this":
            return current_class_fqn, ""
        if kind == "super" or text == "super":
            return superclass_fqn or "java.lang.Object", ""

        if kind == "identifier":
            if text in var_types:
                return var_types[text], var_generic_args.get(text, "")
            # 静态类调用：首字母大写的类名
            if text and text[0].isupper():
                return self._resolve_java_type_name(text, file_env), ""
            return "", ""

        if kind == "field_access":
            if text in ("System.out", "System.err", "java.lang.System.out", "java.lang.System.err"):
                return "java.io.PrintStream", ""
            if text in ("System.in", "java.lang.System.in"):
                return "java.io.InputStream", ""
            obj = expr_node.field("object")
            fld = expr_node.field("field")
            if obj is not None and obj.text() == "this" and fld is not None:
                fname = fld.text()
                return var_types.get(fname, ""), var_generic_args.get(fname, "")
            # 可能是全限定类名如 java.util.Collections
            if "." in text and text.rsplit(".", 1)[-1][:1].isupper():
                return text, ""
            return "", ""

        if kind == "object_creation_expression":
            type_node = expr_node.field("type")
            if type_node is not None:
                raw = node_text(type_node)
                return (
                    self._resolve_java_type_name(_strip_generics(raw), file_env),
                    self._resolve_java_type_name(_extract_first_generic_arg(raw), file_env),
                )
            return "", ""

        if kind == "method_invocation":
            # 链式调用推导：先推内层 receiver 类型，再查内层方法的返回类型
            inner_obj = expr_node.field("object")
            inner_name_node = expr_node.field("name")
            if inner_name_node is None:
                return "", ""
            inner_method = inner_name_node.text()
            if inner_obj is None:
                inner_owner = current_class_fqn
                inner_elem = ""
            else:
                inner_owner, inner_elem = self._infer_java_expr_type(
                    expr_node=inner_obj,
                    file_env=file_env,
                    current_class_fqn=current_class_fqn,
                    superclass_fqn=superclass_fqn,
                    var_types=var_types,
                    var_generic_args=var_generic_args,
                )
            if not inner_owner:
                return "", ""

            # 1) 已知 JDK 流/Optional/反射返回类型
            jdk_ret = _JDK_METHOD_RETURN_TYPES.get((inner_owner, inner_method))
            if jdk_ret:
                # 透传集合元素泛型（例如 users.stream().filter(...) 保持元素类型 User）
                propagated_elem = inner_elem if inner_method in (
                    "stream",
                    "parallelStream",
                    "filter",
                    "distinct",
                    "sorted",
                    "peek",
                    "limit",
                    "skip",
                ) else ""
                return jdk_ret, propagated_elem

            # 2) 从 CodeGraph / AST 查返回类型（在声明所在文件的导入上下文中解析）
            base_ret, elem_ret = self._lookup_method_return_type(
                inner_owner, inner_method, fallback_env=file_env
            )
            if base_ret:
                return base_ret, elem_ret
            return "", ""

        if kind == "string_literal":
            return "java.lang.String", ""

        return "", ""

    def _resolve_unqualified_java_owner(
        self,
        method_name: str,
        current_class_fqn: str,
        superclass_fqn: str,
        file_env: _JavaFileEnv,
    ) -> str:
        """解析无 receiver 的直接调用所属类型（当前类 / 父类 / 静态通配导入）。"""
        if current_class_fqn and self._owner_has_method(current_class_fqn, method_name):
            return current_class_fqn
        if superclass_fqn and self._owner_has_method(superclass_fqn, method_name):
            return superclass_fqn
        for static_owner in file_env.static_wildcard_types:
            if self._owner_has_method(static_owner, method_name):
                return static_owner
        return current_class_fqn

    def _owner_has_method(self, owner_fqn: str, method_name: str) -> bool:
        if self.codegraph_repo is not None:
            for cg_owner in CodeGraphParamUtil.build_class_fqn_candidates(owner_fqn):
                if self.codegraph_repo.find_methods_by_owner_and_name(cg_owner, method_name):
                    return True
        if self._ast_index is not None:
            if (owner_fqn, method_name) in self._ast_index.methods_by_owner_and_name:
                return True
        return False

    # ── Java 文件环境与变量声明收集 ─────────────────────────────────────

    def _get_java_file_env(self, file_path: Path, root: Any) -> _JavaFileEnv:
        cached = self._java_env_cache.get(file_path)
        if cached is not None:
            return cached

        package_name = find_java_package(root)
        explicit_imports: dict[str, str] = {}
        wildcard_packages: list[str] = []
        static_imports: dict[str, str] = {}
        static_wildcard_types: list[str] = []

        for imp in root.find_all(config={"rule": {"kind": "import_declaration"}}):
            text = node_text(imp).strip().rstrip(";").strip()
            m_static = re.match(r"^import\s+static\s+(.+)$", text)
            if m_static:
                target = m_static.group(1).strip()
                if target.endswith(".*"):
                    static_wildcard_types.append(target[:-2].strip())
                elif "." in target:
                    member = target.rsplit(".", 1)[-1]
                    static_imports[member] = target
                continue

            m_normal = re.match(r"^import\s+(.+)$", text)
            if m_normal:
                target = m_normal.group(1).strip()
                if target.endswith(".*"):
                    wildcard_packages.append(target[:-2].strip())
                elif "." in target:
                    simple = target.rsplit(".", 1)[-1]
                    explicit_imports[simple] = target

        local_type_names: dict[str, str] = {}
        for kind in ("class_declaration", "interface_declaration", "enum_declaration"):
            for cls_node in root.find_all(config={"rule": {"kind": kind}}):
                name_node = find_child_by_kind(cls_node, "identifier")
                if name_node is not None:
                    local_type_names[name_node.text()] = build_java_fqn(
                        cls_node, package_name
                    )

        env = _JavaFileEnv(
            file_path=file_path,
            package_name=package_name,
            explicit_imports=explicit_imports,
            wildcard_packages=wildcard_packages,
            static_imports=static_imports,
            static_wildcard_types=static_wildcard_types,
            local_type_names=local_type_names,
        )
        self._java_env_cache[file_path] = env
        return env

    def _resolve_java_type_name(self, raw_type: str, file_env: _JavaFileEnv) -> str:
        """将 Java 类型短名或限定名解析为完整点分 FQN。"""
        base = _strip_generics(raw_type or "").replace("[]", "").replace("...", "").strip()
        if not base:
            return ""
        if base in ("void", "int", "long", "double", "float", "boolean", "byte", "short", "char", "var"):
            return ""
        if "." in base:
            first, rest = base.split(".", 1)
            if first in file_env.explicit_imports:
                return f"{file_env.explicit_imports[first]}.{rest}"
            if first in file_env.local_type_names:
                return f"{file_env.local_type_names[first]}.{rest}"
            return base

        # 1) 显式 import
        if base in file_env.explicit_imports:
            return file_env.explicit_imports[base]

        # 2) 当前文件内定义的类型
        if base in file_env.local_type_names:
            return file_env.local_type_names[base]

        # 3) java.lang.* 隐式类型
        if base in _JAVA_LANG_TYPES:
            return _JAVA_LANG_TYPES[base]

        # 4) 通配 import 中的标准 JDK 包优先检查（避免误拼到当前包）
        for pkg in file_env.wildcard_packages:
            candidate = f"{pkg}.{base}"
            if self._type_exists_in_repo(candidate):
                return candidate
        for pkg in file_env.wildcard_packages:
            if pkg.startswith(("java.", "javax.")):
                return f"{pkg}.{base}"

        # 5) 同包类型检查（仓库内存在则优先同包）
        if file_env.package_name:
            same_pkg = f"{file_env.package_name}.{base}"
            if self._type_exists_in_repo(same_pkg):
                return same_pkg

        # 6) 仓库唯一短名回收
        repo_matches = self._find_types_by_short_name(base)
        if len(repo_matches) == 1:
            return repo_matches[0].dotted_fqn

        # 7) 默认归属同包（若存在 package 声明），否则保留短名
        if file_env.package_name:
            return f"{file_env.package_name}.{base}"
        return base

    def _collect_java_field_types(
        self,
        class_node: Any,
        file_env: _JavaFileEnv,
        var_types: dict[str, str],
        var_generic_args: dict[str, str],
    ) -> None:
        class_body = find_child_by_kind(class_node, "class_body")
        if class_body is None:
            return
        for child in class_body.children():
            if child.kind() != "field_declaration":
                continue
            type_node = child.field("type")
            if type_node is None:
                continue
            raw_type = node_text(type_node)
            resolved_type = self._resolve_java_type_name(raw_type, file_env)
            elem_type = self._resolve_java_type_name(
                _extract_first_generic_arg(raw_type), file_env
            )
            for decl in child.find_all(config={"rule": {"kind": "variable_declarator"}}):
                name_node = decl.field("name") or find_child_by_kind(decl, "identifier")
                if name_node is not None and resolved_type:
                    var_types[name_node.text()] = resolved_type
                    if elem_type:
                        var_generic_args[name_node.text()] = elem_type

    def _collect_java_param_types(
        self,
        func_node: Any,
        file_env: _JavaFileEnv,
        var_types: dict[str, str],
        var_generic_args: dict[str, str],
    ) -> None:
        params_node = find_child_by_kind(func_node, "formal_parameters")
        if params_node is None:
            return
        for param in params_node.children():
            if param.kind() not in ("formal_parameter", "spread_parameter"):
                continue
            type_node = param.field("type")
            name_node = param.field("name")
            if type_node is None:
                for ch in param.children():
                    if ch.kind() in (
                        "type_identifier",
                        "generic_type",
                        "scoped_type_identifier",
                        "array_type",
                    ):
                        type_node = ch
                        break
            if name_node is None:
                idents = [c for c in param.children() if c.kind() == "identifier"]
                if idents:
                    name_node = idents[-1]
            if type_node is not None and name_node is not None:
                raw_type = node_text(type_node)
                resolved = self._resolve_java_type_name(raw_type, file_env)
                elem = self._resolve_java_type_name(
                    _extract_first_generic_arg(raw_type), file_env
                )
                if resolved:
                    var_types[name_node.text()] = resolved
                if elem:
                    var_generic_args[name_node.text()] = elem

    def _collect_java_local_var_types(
        self,
        scope_node: Any,
        file_env: _JavaFileEnv,
        var_types: dict[str, str],
        var_generic_args: dict[str, str],
    ) -> None:
        # 局部变量声明
        for decl in scope_node.find_all(
            config={"rule": {"kind": "local_variable_declaration"}}
        ):
            type_node = decl.field("type")
            if type_node is None:
                continue
            raw_type = node_text(type_node).strip()
            for vdecl in decl.find_all(config={"rule": {"kind": "variable_declarator"}}):
                name_node = vdecl.field("name") or find_child_by_kind(vdecl, "identifier")
                if name_node is None:
                    continue
                vname = name_node.text()
                if raw_type == "var":
                    value_node = vdecl.field("value")
                    if value_node is not None:
                        inferred, elem = self._infer_java_expr_type(
                            expr_node=value_node,
                            file_env=file_env,
                            current_class_fqn="",
                            superclass_fqn="",
                            var_types=var_types,
                            var_generic_args=var_generic_args,
                        )
                        if inferred:
                            var_types[vname] = inferred
                        if elem:
                            var_generic_args[vname] = elem
                else:
                    resolved = self._resolve_java_type_name(raw_type, file_env)
                    elem = self._resolve_java_type_name(
                        _extract_first_generic_arg(raw_type), file_env
                    )
                    if resolved:
                        var_types[vname] = resolved
                    if elem:
                        var_generic_args[vname] = elem

        # enhanced_for_statement: for (User u : users)
        for for_node in scope_node.find_all(
            config={"rule": {"kind": "enhanced_for_statement"}}
        ):
            type_node = for_node.field("type")
            name_node = for_node.field("name")
            if type_node is not None and name_node is not None:
                resolved = self._resolve_java_type_name(node_text(type_node), file_env)
                if resolved:
                    var_types[name_node.text()] = resolved

    @staticmethod
    def _find_enclosing_java_class(method_node: Any) -> Any | None:
        cur = method_node.parent()
        while cur is not None:
            if cur.kind() in ("class_declaration", "interface_declaration", "enum_declaration"):
                return cur
            cur = cur.parent()
        return None

    def _extract_java_superclass_fqn(
        self, class_node: Any | None, file_env: _JavaFileEnv
    ) -> str:
        if class_node is None:
            return ""
        superclass = find_child_by_kind(class_node, "superclass")
        if superclass is None:
            return ""
        for child in superclass.children():
            if child.kind() in ("type_identifier", "generic_type", "scoped_type_identifier"):
                return self._resolve_java_type_name(node_text(child), file_env)
        return ""

    @staticmethod
    def _count_java_args(call_node: Any) -> int:
        arg_list = find_child_by_kind(call_node, "argument_list")
        if arg_list is None:
            return -1
        return sum(
            1
            for c in arg_list.children()
            if c.kind() not in ("(", ")", ",", "line_comment", "block_comment")
        )

    # ── 非 Java（Python / JS/TS）轻量 AST 调用提取 ──────────────────────

    def _extract_script_method_calls(
        self, method_node: Any, target: _MethodTarget
    ) -> tuple[list[_RawCalleeCall], list[_Span]]:
        calls: list[_RawCalleeCall] = []
        uninvoked_spans: list[_Span] = []

        def visit(n: Any) -> None:
            k = n.kind()
            if k in ("lambda", "arrow_function", "function_expression"):
                parent = n.parent()
                if parent is None or parent.kind() not in ("argument_list", "arguments"):
                    r = n.range()
                    uninvoked_spans.append(
                        _Span(r.start.line + 1, r.start.column, r.end.line + 1, r.end.column)
                    )
                    return
            if k in ("call", "call_expression", "new_expression"):
                func_node = n.field("function") or n.field("constructor")
                if func_node is not None:
                    raw = node_text(func_node).strip()
                    short_name = raw.rsplit(".", 1)[-1]
                    owner = raw.rsplit(".", 1)[0] if "." in raw else target.owner_dotted_fqn
                    fqn = f"{owner}.{short_name}" if owner else short_name
                    r = n.range()
                    calls.append(
                        _RawCalleeCall(
                            callee_fqn=fqn,
                            callee_short_name=short_name,
                            owner_fqn=owner,
                            callee_signature="",
                            call_site_line=r.start.line + 1,
                            call_site_col=r.start.column,
                            call_site_snippet=_normalize_snippet(node_text(n)),
                            arg_count=-1,
                            is_constructor=(k == "new_expression"),
                            source="ast",
                        )
                    )
            for child in n.children():
                visit(child)

        visit(method_node)
        calls.sort(key=lambda c: (c.call_site_line, c.call_site_col, c.callee_fqn))
        return calls, uninvoked_spans

    # ── 阶段 3：多态实现展开（接口 & 抽象类）────────────────────────────

    def _resolve_polymorphic_implementations(
        self,
        *,
        owner_dotted_fqn: str,
        method_name: str,
        arg_count: int,
    ) -> list[str]:
        cache_key = (owner_dotted_fqn, method_name, arg_count)
        if cache_key in self._poly_cache:
            return self._poly_cache[cache_key]

        owner_types = self._find_types_by_fqn(owner_dotted_fqn)
        if not owner_types:
            short = owner_dotted_fqn.rsplit(".", 1)[-1]
            owner_types = self._find_types_by_short_name(short)

        # 仅对接口或抽象类做多态实现展开
        poly_roots = [
            t for t in owner_types if t.kind in ("interface", "trait", "protocol") or t.is_abstract
        ]
        if not poly_roots:
            self._poly_cache[cache_key] = []
            return []

        visited_type_fqns: set[str] = {t.dotted_fqn for t in poly_roots}
        queue: deque[tuple[_TypeInfo, list[_TypeInfo]]] = deque(
            [(root, [root]) for root in poly_roots]
        )
        implementations: set[str] = set()

        while queue:
            current_type, chain = queue.popleft()
            direct_subtypes = self._find_direct_subtypes(current_type)

            for sub in direct_subtypes:
                if sub.dotted_fqn in visited_type_fqns:
                    continue
                visited_type_fqns.add(sub.dotted_fqn)
                next_chain = [*chain, sub]
                queue.append((sub, next_chain))

                if sub.kind in ("interface", "trait", "protocol") or sub.is_abstract:
                    continue

                # 具体类：优先找本类显式实现的方法
                matched = self._find_concrete_method_on_type(sub, method_name, arg_count)
                if matched:
                    implementations.update(matched)
                    continue

                # 若本类未覆写，沿中间抽象父类向上找首个具体实现方法
                for ancestor in reversed(chain[1:]):
                    anc_matched = self._find_concrete_method_on_type(
                        ancestor, method_name, arg_count
                    )
                    if anc_matched:
                        implementations.update(anc_matched)
                        break

        sorted_impls = sorted(implementations)
        self._poly_cache[cache_key] = sorted_impls
        return sorted_impls

    def _find_concrete_method_on_type(
        self,
        type_info: _TypeInfo,
        method_name: str,
        arg_count: int,
    ) -> list[str]:
        candidates: list[_MethodTarget] = []
        if self.codegraph_repo is not None:
            rows = self.codegraph_repo.find_methods_by_owner_and_name(
                type_info.codegraph_fqn, method_name
            )
            for row in rows:
                file_path = str(row.get("file_path") or "")
                start_line = int(row.get("start_line") or 0)
                if _is_method_header_abstract(self.project_path, file_path, start_line):
                    continue
                raw_sig = str(row.get("signature") or "")
                candidates.append(
                    _MethodTarget(
                        dotted_fqn=f"{type_info.dotted_fqn}.{method_name}",
                        codegraph_fqn=str(row.get("qualified_name") or ""),
                        method_name=method_name,
                        owner_dotted_fqn=type_info.dotted_fqn,
                        file_path=file_path,
                        start_line=start_line,
                        end_line=int(row.get("end_line") or start_line),
                        signature=raw_sig,
                        parameter_types=_parse_param_types_from_signature(raw_sig),
                    )
                )

        if not candidates:
            ast_index = self._get_or_build_ast_index()
            for target in ast_index.methods_by_owner_and_name.get(
                (type_info.dotted_fqn, method_name), []
            ):
                if not target.is_abstract:
                    candidates.append(target)

        if not candidates:
            return []

        if arg_count >= 0 and len(candidates) > 1:
            arity_matched = [c for c in candidates if len(c.parameter_types) == arg_count]
            if arity_matched:
                candidates = arity_matched

        return [c.dotted_fqn for c in candidates]

    # ── 类型 / 签名 / 返回类型查询（CodeGraph + AST 统一门面）───────────

    def _type_exists_in_repo(self, dotted_fqn: str) -> bool:
        return bool(self._find_types_by_fqn(dotted_fqn))

    def _find_types_by_fqn(self, dotted_fqn: str) -> list[_TypeInfo]:
        key = f"fqn:{dotted_fqn}"
        if key in self._type_cache:
            return self._type_cache[key]

        results: list[_TypeInfo] = []
        if self.codegraph_repo is not None:
            for cg_fqn in CodeGraphParamUtil.build_class_fqn_candidates(dotted_fqn):
                for row in self.codegraph_repo.find_type_nodes(cg_fqn, by_fqn=True):
                    results.append(self._row_to_type_info(row))

        if not results and self.codegraph_repo is None:
            ast_index = self._get_or_build_ast_index()
            t = ast_index.types_by_fqn.get(dotted_fqn)
            if t is not None:
                results.append(t)

        self._type_cache[key] = results
        return results

    def _find_types_by_short_name(self, short_name: str) -> list[_TypeInfo]:
        key = f"short:{short_name}"
        if key in self._type_cache:
            return self._type_cache[key]

        results: list[_TypeInfo] = []
        if self.codegraph_repo is not None:
            for row in self.codegraph_repo.find_type_nodes(short_name, by_fqn=False):
                results.append(self._row_to_type_info(row))
        else:
            ast_index = self._get_or_build_ast_index()
            results.extend(ast_index.types_by_short.get(short_name, []))

        self._type_cache[key] = results
        return results

    def _find_direct_subtypes(self, parent: _TypeInfo) -> list[_TypeInfo]:
        if parent.dotted_fqn in self._subtypes_cache:
            return self._subtypes_cache[parent.dotted_fqn]

        subtypes: list[_TypeInfo] = []
        seen: set[str] = set()

        if self.codegraph_repo is not None and parent.node_id:
            for row in self.codegraph_repo.find_direct_subtypes(parent.node_id):
                info = self._row_to_type_info(row)
                if info.dotted_fqn not in seen:
                    seen.add(info.dotted_fqn)
                    subtypes.append(info)

        # 若 CodeGraph 无边或缺失 DB，回退到 AST 继承索引
        if not subtypes:
            ast_index = self._get_or_build_ast_index()
            for info in ast_index.subtypes_by_parent_fqn.get(parent.dotted_fqn, []):
                if info.dotted_fqn not in seen:
                    seen.add(info.dotted_fqn)
                    subtypes.append(info)

        self._subtypes_cache[parent.dotted_fqn] = subtypes
        return subtypes

    def _row_to_type_info(self, row: dict[str, Any]) -> _TypeInfo:
        qname = str(row.get("qualified_name") or "")
        dotted = _to_dotted_fqn(qname)
        kind = str(row.get("kind") or "class")
        file_path = str(row.get("file_path") or "")
        start_line = int(row.get("start_line") or 0)
        is_abstract = (
            bool(row.get("is_abstract"))
            if "is_abstract" in row and row.get("is_abstract") is not None
            else (
                kind == "class"
                and _is_class_header_abstract(self.project_path, file_path, start_line)
            )
        )
        return _TypeInfo(
            node_id=str(row.get("id") or ""),
            dotted_fqn=dotted,
            codegraph_fqn=qname,
            short_name=str(row.get("name") or dotted.rsplit(".", 1)[-1]),
            kind=kind,
            file_path=file_path,
            start_line=start_line,
            is_abstract=is_abstract,
        )

    def _lookup_callee_signature(
        self, owner_fqn: str, method_name: str, fallback_sig: str
    ) -> str:
        if fallback_sig:
            return _format_callee_signature(method_name, fallback_sig)
        if not owner_fqn or not method_name or _is_jdk_fqn(owner_fqn):
            return ""
        if self.codegraph_repo is not None:
            for cg_owner in CodeGraphParamUtil.build_class_fqn_candidates(owner_fqn):
                rows = self.codegraph_repo.find_methods_by_owner_and_name(
                    cg_owner, method_name
                )
                if rows:
                    row = rows[0]
                    return _format_callee_signature(
                        method_name,
                        str(row.get("signature") or ""),
                        str(row.get("return_type") or ""),
                    )
        if self._ast_index is not None:
            targets = self._ast_index.methods_by_owner_and_name.get(
                (owner_fqn, method_name), []
            )
            if targets:
                return targets[0].signature
        return ""

    def _lookup_constructor_signature(
        self, owner_fqn: str, short_cls: str, arg_count: int
    ) -> str:
        if not owner_fqn or _is_jdk_fqn(owner_fqn):
            return ""
        if self.codegraph_repo is not None:
            for cg_owner in CodeGraphParamUtil.build_class_fqn_candidates(owner_fqn):
                for ctor_name in (short_cls, "<init>"):
                    rows = self.codegraph_repo.find_methods_by_owner_and_name(
                        cg_owner, ctor_name
                    )
                    if rows:
                        row = rows[0]
                        return _format_callee_signature(
                            short_cls, str(row.get("signature") or ""), ""
                        )
        if self._ast_index is not None:
            targets = self._ast_index.methods_by_owner_and_name.get(
                (owner_fqn, short_cls), []
            )
            if targets:
                if arg_count >= 0:
                    matched = [t for t in targets if len(t.parameter_types) == arg_count]
                    if matched:
                        return matched[0].signature
                return targets[0].signature
        return ""

    def _lookup_method_return_type(
        self,
        owner_fqn: str,
        method_name: str,
        *,
        fallback_env: _JavaFileEnv | None = None,
    ) -> tuple[str, str]:
        """查找目标方法的返回类型，在声明文件的 import 作用域内解析为 ``(base_fqn, elem_fqn)``。"""
        key = (owner_fqn, method_name)
        if key in self._method_return_type_cache:
            return self._method_return_type_cache[key]

        raw_ret = ""
        decl_file_path = ""
        if self.codegraph_repo is not None:
            for cg_owner in CodeGraphParamUtil.build_class_fqn_candidates(owner_fqn):
                rows = self.codegraph_repo.find_methods_by_owner_and_name(
                    cg_owner, method_name
                )
                if rows and rows[0].get("return_type"):
                    raw_ret = str(rows[0]["return_type"])
                    decl_file_path = str(rows[0].get("file_path") or "")
                    break
        if not raw_ret:
            ast_index = self._get_or_build_ast_index()
            targets = ast_index.methods_by_owner_and_name.get(
                (owner_fqn, method_name), []
            )
            if targets and targets[0].return_type:
                raw_ret = targets[0].return_type
                decl_file_path = targets[0].file_path

        if not raw_ret:
            self._method_return_type_cache[key] = ("", "")
            return "", ""

        decl_env = self._load_java_file_env(decl_file_path) or fallback_env
        if decl_env is not None:
            base_ret = self._resolve_java_type_name(_strip_generics(raw_ret), decl_env)
            elem_ret = self._resolve_java_type_name(
                _extract_first_generic_arg(raw_ret), decl_env
            )
        else:
            base_ret = _strip_generics(raw_ret)
            elem_ret = _extract_first_generic_arg(raw_ret)

        result = (base_ret, elem_ret)
        self._method_return_type_cache[key] = result
        return result

    def _load_java_file_env(self, file_path: str) -> _JavaFileEnv | None:
        if not file_path:
            return None
        abs_path = self._resolve_repo_file(file_path)
        if abs_path is None:
            return None
        cached = self._java_env_cache.get(abs_path)
        if cached is not None:
            return cached
        sg_root = parse_file(abs_path, "java")
        if sg_root is None:
            return None
        return self._get_java_file_env(abs_path, sg_root.root())

    # ── 惰性构建轻量级 AST 项目索引（仅在无 DB 兜底时调用）──────────────

    def _get_or_build_ast_index(self) -> _AstRepoIndex:
        if self._ast_index is not None:
            return self._ast_index

        index = _AstRepoIndex()
        lang_key = self.language.value
        exts = _SOURCE_EXTENSIONS.get(lang_key, (".java",))

        pending_super_links: list[tuple[_TypeInfo, _JavaFileEnv, list[str]]] = []

        for file_path in self._iter_source_files(exts):
            rel_path = file_path.relative_to(self.project_path).as_posix()
            parser_lang = self._parser_lang_for_file(file_path, lang_key)
            sg_root = parse_file(file_path, parser_lang)
            if sg_root is None:
                continue
            root = sg_root.root()

            if lang_key == "java":
                file_env = self._get_java_file_env(file_path, root)
                for kind_name in ("class_declaration", "interface_declaration", "enum_declaration"):
                    for cls_node in root.find_all(config={"rule": {"kind": kind_name}}):
                        name_node = find_child_by_kind(cls_node, "identifier")
                        if name_node is None:
                            continue
                        dotted = build_java_fqn(cls_node, file_env.package_name)
                        cg_cands = CodeGraphParamUtil.build_class_fqn_candidates(dotted)
                        is_interface = kind_name == "interface_declaration"
                        is_abstract = self._java_node_has_abstract_modifier(cls_node)
                        raw_supers = self._extract_java_super_raw_names(cls_node)
                        r = cls_node.range()
                        tinfo = _TypeInfo(
                            node_id=f"ast:{dotted}",
                            dotted_fqn=dotted,
                            codegraph_fqn=cg_cands[0] if cg_cands else dotted,
                            short_name=name_node.text(),
                            kind="interface" if is_interface else ("enum" if kind_name == "enum_declaration" else "class"),
                            file_path=rel_path,
                            start_line=r.start.line + 1,
                            is_abstract=is_abstract,
                            super_types=tuple(raw_supers),
                        )
                        index.types_by_fqn[dotted] = tinfo
                        index.types_by_short.setdefault(tinfo.short_name, []).append(tinfo)
                        pending_super_links.append((tinfo, file_env, raw_supers))

                for mkind in ("method_declaration", "constructor_declaration"):
                    for mnode in root.find_all(config={"rule": {"kind": mkind}}):
                        name_node = find_child_by_kind(mnode, "identifier")
                        if name_node is None:
                            continue
                        mname = name_node.text()
                        dotted = build_java_fqn(mnode, file_env.package_name)
                        owner_dotted, _ = _split_owner_and_method(dotted)
                        r = mnode.range()
                        ptypes = self._extract_param_types_from_ast_node(mnode, "java")
                        ret = self._extract_return_type_from_ast_node(mnode, "java")
                        sig = _format_callee_signature(
                            mname, f"{mname}({', '.join(ptypes)})", ret
                        )
                        has_body = (
                            find_child_by_kind(mnode, "block") is not None
                            or find_child_by_kind(mnode, "constructor_body") is not None
                        )
                        is_abs = (not has_body) or self._java_node_has_abstract_modifier(mnode)
                        cg_cands = CodeGraphParamUtil.build_method_fqn_candidates(dotted)
                        mtarget = _MethodTarget(
                            dotted_fqn=dotted,
                            codegraph_fqn=cg_cands[0] if cg_cands else dotted,
                            method_name=mname,
                            owner_dotted_fqn=owner_dotted,
                            file_path=rel_path,
                            start_line=r.start.line + 1,
                            end_line=r.end.line + 1,
                            signature=sig,
                            return_type=ret,
                            parameter_types=ptypes,
                            language="java",
                            is_abstract=is_abs,
                        )
                        index.methods_by_fqn.setdefault(dotted, []).append(mtarget)
                        index.methods_by_owner_and_name.setdefault(
                            (owner_dotted, mname), []
                        ).append(mtarget)
                        # 构造器额外支持 Class.<init> 索引键
                        if mkind == "constructor_declaration":
                            init_fqn = f"{owner_dotted}.<init>"
                            index.methods_by_fqn.setdefault(init_fqn, []).append(mtarget)
            else:
                func_kinds = (
                    ("function_definition",)
                    if lang_key == "python"
                    else ("function_declaration", "method_definition")
                )
                for fkind in func_kinds:
                    for fnode in root.find_all(config={"rule": {"kind": fkind}}):
                        dotted = (
                            build_python_fqn(fnode, str(file_path), str(self.project_path))
                            if lang_key == "python"
                            else build_javascript_fqn(
                                fnode, str(file_path), str(self.project_path)
                            )
                        )
                        owner_dotted, mname = _split_owner_and_method(dotted)
                        r = fnode.range()
                        mtarget = _MethodTarget(
                            dotted_fqn=dotted,
                            codegraph_fqn=dotted,
                            method_name=mname,
                            owner_dotted_fqn=owner_dotted,
                            file_path=rel_path,
                            start_line=r.start.line + 1,
                            end_line=r.end.line + 1,
                            language=lang_key,
                        )
                        index.methods_by_fqn.setdefault(dotted, []).append(mtarget)
                        index.methods_by_owner_and_name.setdefault(
                            (owner_dotted, mname), []
                        ).append(mtarget)

        # 建立 AST 继承反转边（parent_fqn -> [subtypes]）
        self._ast_index = index
        for sub_info, file_env, raw_supers in pending_super_links:
            for raw_sup in raw_supers:
                sup_fqn = self._resolve_super_name_in_ast_index(raw_sup, file_env, index)
                if sup_fqn and sup_fqn != sub_info.dotted_fqn:
                    index.subtypes_by_parent_fqn.setdefault(sup_fqn, []).append(sub_info)

        return index

    @staticmethod
    def _resolve_super_name_in_ast_index(
        raw_super: str, file_env: _JavaFileEnv, index: _AstRepoIndex
    ) -> str:
        base = _strip_generics(raw_super).strip()
        if not base:
            return ""
        if base in index.types_by_fqn:
            return base
        if base in file_env.explicit_imports:
            return file_env.explicit_imports[base]
        if base in file_env.local_type_names:
            return file_env.local_type_names[base]
        if file_env.package_name:
            same_pkg = f"{file_env.package_name}.{base}"
            if same_pkg in index.types_by_fqn:
                return same_pkg
        for pkg in file_env.wildcard_packages:
            cand = f"{pkg}.{base}"
            if cand in index.types_by_fqn:
                return cand
        matches = index.types_by_short.get(base, [])
        if len(matches) == 1:
            return matches[0].dotted_fqn
        return base

    @staticmethod
    def _java_node_has_abstract_modifier(node: Any) -> bool:
        mods = find_child_by_kind(node, "modifiers")
        if mods is None:
            return False
        return any(c.text() == "abstract" for c in mods.children())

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

    # ── 通用源码与 AST 辅助方法 ─────────────────────────────────────────

    def _iter_source_files(self, extensions: tuple[str, ...]) -> list[Path]:
        files: list[Path] = []
        for path in self.project_path.rglob("*"):
            if any(part in _EXCLUDED_DIR_NAMES for part in path.relative_to(self.project_path).parts):
                continue
            if path.is_file() and path.suffix in extensions:
                files.append(path)
        files.sort()
        return files

    def _resolve_repo_file(self, file_path: str) -> Path | None:
        raw = Path(file_path)
        candidate = raw.resolve() if raw.is_absolute() else (self.project_path / raw).resolve()
        try:
            candidate.relative_to(self.project_path)
        except ValueError:
            return None
        return candidate if candidate.is_file() else None

    def _read_source_line(self, file_path: str, line: int) -> str:
        if not file_path or line < 1:
            return ""
        abs_path = self._resolve_repo_file(file_path)
        if abs_path is None:
            return ""
        try:
            lines = abs_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            if 1 <= line <= len(lines):
                return lines[line - 1].strip()
        except OSError:
            pass
        return ""

    def _find_method_ast_node(self, root: Any, target: _MethodTarget) -> Any | None:
        if target.language == "java":
            kinds = ("method_declaration", "constructor_declaration")
        elif target.language == "python":
            kinds = ("function_definition",)
        else:
            kinds = ("function_declaration", "method_definition")

        candidates: list[Any] = []
        for k in kinds:
            candidates.extend(root.find_all(config={"rule": {"kind": k}}))

        # 优先精确匹配起始行
        for node in candidates:
            r = node.range()
            if r.start.line + 1 == target.start_line:
                return node

        # 其次行号落入声明区间（含注解行偏移场景）
        best = None
        best_dist = 10**9
        for node in candidates:
            name_node = find_child_by_kind(node, "identifier") or find_child_by_kind(
                node, "property_identifier"
            )
            if name_node is None:
                continue
            if name_node.text() != target.method_name and target.method_name != "<init>":
                continue
            r = node.range()
            sline = r.start.line + 1
            eline = r.end.line + 1
            if sline <= target.start_line <= eline:
                dist = abs(sline - target.start_line)
                if dist < best_dist:
                    best = node
                    best_dist = dist
        return best

    @staticmethod
    def _extract_param_types_from_ast_node(method_node: Any, language: str) -> tuple[str, ...]:
        if language == "java":
            params = find_child_by_kind(method_node, "formal_parameters")
            if params is None:
                return ()
            out: list[str] = []
            for p in params.children():
                if p.kind() == "formal_parameter":
                    type_node = p.field("type")
                    if type_node is not None:
                        out.append(" ".join(node_text(type_node).split()))
                elif p.kind() == "spread_parameter":
                    raw = node_text(p)
                    # e.g. "String... args" -> "String..."
                    type_part = _extract_param_type_from_param_decl(raw)
                    if type_part:
                        out.append(type_part)
            return tuple(out)
        return ()

    @staticmethod
    def _extract_return_type_from_ast_node(method_node: Any, language: str) -> str:
        if language != "java" or method_node.kind() != "method_declaration":
            return ""
        ret_node = method_node.field("type")
        if ret_node is not None:
            return " ".join(node_text(ret_node).split())
        return ""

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
@timed(logger, "method_callees_service", "find_callees_by_method_name")
def find_callees_by_method_name(
    context: YasaMcpContext,
    method_full_name: str,
    parameter_types: list[str] | tuple[str, ...] | str | None = None,
    resolve_polymorphic: bool = True,
    include_jdk_calls: bool = False,
    max_depth: int = 1,
) -> models.FindCalleesByMethodOutput:
    """正向查询方法体内直接（或按 ``max_depth`` 展开）调用到的所有下游方法。

    :param context: 已加载的项目分析上下文
    :param method_full_name: 调用方法的全限定名（支持 ``.`` 或 ``::`` 分隔）
    :param parameter_types: 可选形参类型列表，用于重载消歧
    :param resolve_polymorphic: 为 True 时把接口/抽象类调用展开为所有具体实现方法
    :param include_jdk_calls: 为 True 时保留 ``java.*`` / ``javax.*`` 等 JDK 标准库调用
    :param max_depth: 最大正向展开深度，默认 1（仅直接被调）
    """
    cleaned_name = (method_full_name or "").strip()
    if not cleaned_name:
        raise InvalidParameterError("method_full_name 不能为空")
    if max_depth < 1:
        raise InvalidParameterError(f"max_depth 必须大于等于 1，当前为: {max_depth}")

    normalized_params = _normalize_parameter_types(parameter_types)

    if context is None or not context.is_cache_ready(CacheStatusMask.REPO):
        log_util.warning(
            "find_callees_by_method_name: repo 未就绪",
            logger=logger,
        )
        return models.FindCalleesByMethodOutput(
            source_method=_to_dotted_fqn(cleaned_name),
            total_callees=0,
            callees=[],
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

    analyzer = _MethodCalleesAnalyzer(
        project_path=context.project_path,
        language=language,
        callgraph_repo=callgraph_repo,
        codegraph_repo=codegraph_repo,
    )
    result = analyzer.find_callees(
        method_full_name=cleaned_name,
        parameter_types=normalized_params,
        resolve_polymorphic=resolve_polymorphic,
        include_jdk_calls=include_jdk_calls,
        max_depth=max_depth,
    )
    elapsed_ms = (time.perf_counter() - started_at) * 1000
    log_util.info(
        f"find_callees_by_method_name 完成: source={result.source_method}, "
        f"total_callees={result.total_callees}, resolve_polymorphic={resolve_polymorphic}, "
        f"include_jdk_calls={include_jdk_calls}, max_depth={max_depth}, "
        f"duration={elapsed_ms:.1f}ms",
        logger=logger,
    )
    return result
