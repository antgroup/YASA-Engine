"""Class/interface type hierarchy queries for yasamcp."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from yasa_mcp.core import exceptions
from yasa_mcp.core.cache_status import CacheStatusMask
from yasa_mcp.core.context import YasaMcpContext
from yasa_mcp.repository.codegraph_repo import CodeGraphAnalysisRepository
from yasa_mcp.service import models
from yasa_mcp.service.repository_service import get_codegraph_repository
from yasa_mcp.util import log_util
from yasa_mcp.util.async_util import async_wrap
from yasa_mcp.util.codegraph_param_util import CodeGraphParamUtil
from yasa_mcp.util.timer_util import timed

logger = logging.getLogger(__name__)

_TYPE_KINDS = frozenset({"class", "interface", "enum", "struct", "trait", "protocol"})
_VALID_DIRECTIONS = ("up", "down", "both")
_JDK_PREFIXES = ("java.", "javax.", "jakarta.", "jdk.", "sun.", "com.sun.")
_DECLARATION_WINDOW = 8


def _normalize_direction(direction: str) -> str:
    value = (direction or "both").strip().lower()
    if value not in _VALID_DIRECTIONS:
        raise exceptions.InvalidParameterError(
            f"direction 必须是 up、down 或 both，收到: {direction!r}"
        )
    return value


def _validate_max_depth(max_depth: int) -> int:
    try:
        value = int(max_depth)
    except (TypeError, ValueError) as exc:
        raise exceptions.InvalidParameterError(
            f"max_depth 必须是整数，收到: {max_depth!r}"
        ) from exc
    if value < -1:
        raise exceptions.InvalidParameterError("max_depth 必须 >= -1（-1 表示不限深度）")
    return value


def _dotted_name(qualified_name: str | None) -> str:
    """把 CodeGraph 的 ``pkg::Type`` 存储格式转为 Java 风格点分全限定名。"""
    return str(qualified_name or "").replace("::", ".")


def _is_jdk_type(qualified_name: str | None) -> bool:
    name = _dotted_name(qualified_name).lower()
    return name.startswith(_JDK_PREFIXES)


def _source_lines(
    project_path: Path | None,
    file_path: str,
    cache: dict[str, list[str]],
) -> list[str]:
    cached = cache.get(file_path)
    if cached is not None:
        return cached

    path = Path(file_path)
    if not path.is_absolute() and project_path is not None:
        path = project_path / path
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    cache[file_path] = lines
    return lines


def _is_abstract_class(
    node: dict[str, Any],
    project_path: Path | None,
    file_cache: dict[str, list[str]],
) -> bool:
    """判断节点是否为 Java/类语言抽象类。

    CodeGraph 的 ``is_abstract`` 字段在不同语言 extractor 中不总是被填充，
    因此在字段为 0 时回退到类声明文本检查。检查窗口只覆盖声明附近，并把注释
    去掉，避免把类体内其他方法的 ``abstract`` 误判为类修饰符。
    """
    if int(node.get("is_abstract") or 0) == 1:
        return True
    if str(node.get("kind") or "") != "class":
        return False

    file_path = str(node.get("file_path") or "")
    start_line = int(node.get("start_line") or 0)
    if not file_path or start_line <= 0:
        return False

    lines = _source_lines(project_path, file_path, file_cache)
    if not lines:
        return False
    start = max(0, start_line - 1 - 3)
    end = min(len(lines), start_line - 1 + _DECLARATION_WINDOW)
    window = "\n".join(lines[start:end])
    window = re.sub(r"/\*.*?\*/", " ", window, flags=re.S)
    window = re.sub(r"//[^\n]*", " ", window)
    name = re.escape(str(node.get("name") or ""))
    if not name:
        return False

    declaration = re.search(rf"\bclass\s+{name}\b", window)
    if not declaration:
        return False
    # 只看当前 class 声明头部，不能跨越上一个声明块。否则抽象外部类的
    # ``abstract`` 会被误算到紧邻的非抽象内部类上。
    boundary = max(
        window.rfind(";", 0, declaration.start()),
        window.rfind("{", 0, declaration.start()),
        window.rfind("}", 0, declaration.start()),
    )
    header = window[boundary + 1:declaration.start()]
    return bool(re.search(r"\babstract\b", header))


def _resolved_kind(
    node: dict[str, Any],
    project_path: Path | None,
    file_cache: dict[str, list[str]],
) -> tuple[str, bool]:
    raw_kind = str(node.get("kind") or "").lower()
    if raw_kind == "interface":
        return "interface", False
    if raw_kind == "class":
        is_abstract = _is_abstract_class(node, project_path, file_cache)
        return ("abstract_class" if is_abstract else "class"), is_abstract
    return raw_kind, False


def _edge_relation(row: dict[str, Any]) -> str | None:
    relation = str(row.get("relation") or row.get("reference_kind") or "").lower()
    return relation if relation in {"extends", "implements"} else None


def _sort_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        rows,
        key=lambda row: (
            _dotted_name(row.get("qualified_name")),
            str(row.get("id") or ""),
            str(row.get("relation") or ""),
        ),
    )


def _strip_generic_arguments(value: str) -> str:
    result: list[str] = []
    depth = 0
    for char in value:
        if char == "<":
            depth += 1
        elif char == ">":
            depth = max(depth - 1, 0)
        elif depth == 0:
            result.append(char)
    return "".join(result).strip()


def _clean_reference_name(raw: str | None) -> str:
    value = _strip_generic_arguments(str(raw or "").strip())
    value = re.sub(r"@[A-Za-z_][\w.]*(?:\([^)]*\))?", " ", value)
    value = value.replace("[]", "").replace("...", "").strip()
    return re.sub(r"\s+", " ", value)


def _source_package(qualified_name: str | None) -> str:
    name = str(qualified_name or "")
    if "::" in name:
        return name.split("::", 1)[0]
    return ""


def _reference_simple_name(raw: str | None) -> str:
    clean = _clean_reference_name(raw)
    if not clean:
        return ""
    if "::" in clean:
        return clean.rsplit("::", 1)[-1]
    return clean.rsplit(".", 1)[-1]


def _unique_type_row(
    rows: list[dict[str, Any]], package_prefix: str = ""
) -> dict[str, Any] | None:
    unique: dict[str, dict[str, Any]] = {}
    prefix = f"{package_prefix}." if package_prefix else ""
    for row in rows:
        if str(row.get("kind") or "").lower() not in _TYPE_KINDS:
            continue
        qualified_name = _dotted_name(row.get("qualified_name"))
        if not qualified_name or (prefix and not qualified_name.startswith(prefix)):
            continue
        unique[qualified_name] = row
    if len(unique) == 1:
        return next(iter(unique.values()))
    return None


class _UnresolvedHierarchyResolver:
    """保守地从 unresolved_refs 回收 CodeGraph 漏建的本地继承/实现边。

    仅接受以下可证明的唯一目标：全限定名精确命中、源文件 import 命中、
    同包命中、同包唯一嵌套类型或全仓库唯一短名。外部 JDK/第三方类型、歧义
    名称和自引用一律跳过，不做猜测。
    """

    def __init__(self, repository: CodeGraphAnalysisRepository):
        self.repository = repository
        self._imports_cache: dict[str, dict[str, list[str]]] = {}
        self._resolve_cache: dict[tuple[str, str], dict[str, Any] | None] = {}

    def _imports_for_file(self, file_path: str) -> dict[str, list[str]]:
        if file_path not in self._imports_cache:
            mapping: dict[str, list[str]] = {}
            if file_path:
                raw = self.repository.get_import_names_by_files([file_path])
                for import_name in raw.get(file_path, []):
                    simple = import_name.rsplit(".", 1)[-1]
                    mapping.setdefault(simple, []).append(import_name)
            self._imports_cache[file_path] = mapping
        return self._imports_cache[file_path]

    def _resolve_candidate(
        self, value: str, package: str = ""
    ) -> dict[str, Any] | None:
        value = value.strip()
        if not value:
            return None
        parts = [part for part in value.split(".") if part]
        if "::" in value:
            candidates = [value]
        elif len(parts) > 1 and parts[0][:1].isupper() and package:
            # 相对嵌套类型，如 Outer.Inner：按源文件所在包补全。
            candidates = [f"{package}::" + "::".join(parts)]
        else:
            candidates = CodeGraphParamUtil.build_class_fqn_candidates(value)
        rows: list[dict[str, Any]] = []
        for candidate in candidates:
            rows.extend(self.repository.find_type_nodes(candidate))
        return _unique_type_row(rows)

    def resolve(
        self, reference_name: str, source_row: dict[str, Any]
    ) -> dict[str, Any] | None:
        source_id = str(source_row.get("source_id") or "")
        cache_key = (source_id, str(reference_name or ""))
        if cache_key in self._resolve_cache:
            return self._resolve_cache[cache_key]

        clean = _clean_reference_name(reference_name)
        source_qname = str(
            source_row.get("source_qualified_name")
            or source_row.get("qualified_name")
            or ""
        )
        source_file = str(
            source_row.get("source_file_path")
            or source_row.get("file_path")
            or ""
        )
        package = _source_package(source_qname)
        target: dict[str, Any] | None = None

        if clean:
            first_segment = clean.split(".", 1)[0]
            if "." in clean or "::" in clean:
                target = self._resolve_candidate(clean, package)

            if target is None:
                for import_name in self._imports_for_file(source_file).get(
                    first_segment, []
                ):
                    candidate = import_name + clean[len(first_segment):]
                    target = self._resolve_candidate(candidate)
                    if target is not None:
                        break

            if target is None and "." not in clean and "::" not in clean:
                if package:
                    target = self._resolve_candidate(f"{package}::{clean}")
                if target is None and package:
                    target = _unique_type_row(
                        self.repository.find_type_nodes(clean), package
                    )
                if target is None:
                    target = self._resolve_candidate(clean)

        if target is not None and str(target.get("id") or "") == source_id:
            target = None
        self._resolve_cache[cache_key] = target
        return target


def _parent_row_from_target(
    target: dict[str, Any], relation: str, origin_id: str
) -> dict[str, Any]:
    return {
        "id": target.get("id"),
        "kind": target.get("kind"),
        "name": target.get("name"),
        "qualified_name": target.get("qualified_name"),
        "file_path": target.get("file_path"),
        "start_line": target.get("start_line"),
        "end_line": target.get("end_line"),
        "is_abstract": target.get("is_abstract"),
        "language": target.get("language"),
        "relation": relation,
        "origin_id": origin_id,
    }


def _child_row_from_unresolved(
    unresolved_row: dict[str, Any], origin_id: str
) -> dict[str, Any]:
    return {
        "id": unresolved_row.get("source_id"),
        "kind": unresolved_row.get("source_kind"),
        "name": unresolved_row.get("source_name"),
        "qualified_name": unresolved_row.get("source_qualified_name"),
        "file_path": unresolved_row.get("source_file_path"),
        "start_line": unresolved_row.get("source_start_line"),
        "end_line": unresolved_row.get("source_end_line"),
        "is_abstract": unresolved_row.get("source_is_abstract"),
        "language": unresolved_row.get("source_language"),
        "relation": unresolved_row.get("reference_kind"),
        "origin_id": origin_id,
    }


def _append_cycle(
    cycles: list[list[str]],
    seen_cycles: set[tuple[str, ...]],
    path: tuple[tuple[str, str], ...],
    closing_name: str,
) -> None:
    cycle = tuple([name for _, name in path] + [closing_name])
    if cycle not in seen_cycles:
        seen_cycles.add(cycle)
        cycles.append(list(cycle))


def _traverse_ancestors(
    root: dict[str, Any],
    repository: CodeGraphAnalysisRepository,
    project_path: Path | None,
    max_depth: int,
    include_jdk_types: bool,
    file_cache: dict[str, list[str]],
    resolver: _UnresolvedHierarchyResolver,
) -> tuple[list[models.TypeHierarchyAncestor], list[list[str]]]:
    root_id = str(root.get("id") or "")
    root_name = _dotted_name(root.get("qualified_name"))
    visited: set[str] = {root_id}
    frontier: list[tuple[str, tuple[tuple[str, str], ...], int]] = [
        (root_id, ((root_id, root_name),), 0)
    ]
    results: list[models.TypeHierarchyAncestor] = []
    cycles: list[list[str]] = []
    seen_cycles: set[tuple[str, ...]] = set()

    while frontier:
        ids = list(dict.fromkeys(node_id for node_id, _, _ in frontier))
        rows = repository.get_type_parents(ids)
        existing_pairs = {
            (str(row.get("origin_id") or ""), str(row.get("id") or ""))
            for row in rows
        }
        for unresolved_row in repository.get_unresolved_hierarchy_refs(ids):
            source_id = str(unresolved_row.get("source_id") or "")
            relation = _edge_relation(unresolved_row)
            target = resolver.resolve(
                str(unresolved_row.get("reference_name") or ""), unresolved_row
            )
            if target is None or relation is None:
                continue
            target_id = str(target.get("id") or "")
            pair = (source_id, target_id)
            if not source_id or not target_id or pair in existing_pairs:
                continue
            existing_pairs.add(pair)
            rows.append(_parent_row_from_target(target, relation, source_id))
        by_origin: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            by_origin.setdefault(str(row.get("origin_id") or ""), []).append(row)

        next_frontier: list[tuple[str, tuple[tuple[str, str], ...], int]] = []
        for node_id, path, depth in frontier:
            if max_depth != -1 and depth >= max_depth:
                continue
            path_ids = {path_id for path_id, _ in path}
            for row in _sort_rows(by_origin.get(node_id, [])):
                parent_id = str(row.get("id") or "")
                parent_name = _dotted_name(row.get("qualified_name"))
                raw_kind = str(row.get("kind") or "").lower()
                relation = _edge_relation(row)
                if not parent_id or raw_kind not in _TYPE_KINDS or relation is None:
                    continue
                if parent_id in path_ids:
                    _append_cycle(cycles, seen_cycles, path, parent_name)
                    continue
                if not include_jdk_types and _is_jdk_type(parent_name):
                    continue
                if parent_id in visited:
                    continue

                visited.add(parent_id)
                kind, _ = _resolved_kind(row, project_path, file_cache)
                child_depth = depth + 1
                results.append(
                    models.TypeHierarchyAncestor(
                        full_name=parent_name,
                        kind=kind,
                        depth=child_depth,
                        relation=relation,
                    )
                )
                if max_depth == -1 or child_depth < max_depth:
                    next_frontier.append(
                        (parent_id, path + ((parent_id, parent_name),), child_depth)
                    )
        frontier = next_frontier

    results.sort(key=lambda item: (item.depth, item.full_name))
    return results, cycles


def _traverse_descendants(
    root: dict[str, Any],
    repository: CodeGraphAnalysisRepository,
    project_path: Path | None,
    max_depth: int,
    file_cache: dict[str, list[str]],
    resolver: _UnresolvedHierarchyResolver,
) -> tuple[list[models.TypeHierarchyDescendant], list[list[str]]]:
    root_id = str(root.get("id") or "")
    root_name = _dotted_name(root.get("qualified_name"))
    visited: set[str] = {root_id}
    frontier: list[tuple[str, tuple[tuple[str, str], ...], int]] = [
        (root_id, ((root_id, root_name),), 0)
    ]
    results: list[models.TypeHierarchyDescendant] = []
    cycles: list[list[str]] = []
    seen_cycles: set[tuple[str, ...]] = set()
    unresolved_by_simple: dict[str, list[dict[str, Any]]] = {}
    for unresolved_row in repository.get_all_unresolved_hierarchy_refs():
        simple = _reference_simple_name(unresolved_row.get("reference_name"))
        if simple:
            unresolved_by_simple.setdefault(simple.lower(), []).append(unresolved_row)

    while frontier:
        ids = list(dict.fromkeys(node_id for node_id, _, _ in frontier))
        rows = repository.get_type_children(ids)
        existing_pairs = {
            (str(row.get("origin_id") or ""), str(row.get("id") or ""))
            for row in rows
        }
        frontier_by_simple: dict[str, set[str]] = {}
        for node_id, path, depth in frontier:
            if max_depth != -1 and depth >= max_depth:
                continue
            simple = path[-1][1].rsplit(".", 1)[-1].lower()
            frontier_by_simple.setdefault(simple, set()).add(node_id)
        for simple, parent_ids in frontier_by_simple.items():
            for unresolved_row in unresolved_by_simple.get(simple, []):
                target = resolver.resolve(
                    str(unresolved_row.get("reference_name") or ""), unresolved_row
                )
                if target is None:
                    continue
                parent_id = str(target.get("id") or "")
                if parent_id not in parent_ids:
                    continue
                source_id = str(unresolved_row.get("source_id") or "")
                relation = _edge_relation(unresolved_row)
                if not source_id or source_id == parent_id or relation is None:
                    continue
                pair = (parent_id, source_id)
                if pair in existing_pairs:
                    continue
                existing_pairs.add(pair)
                rows.append(_child_row_from_unresolved(unresolved_row, parent_id))
        by_origin: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            by_origin.setdefault(str(row.get("origin_id") or ""), []).append(row)

        next_frontier: list[tuple[str, tuple[tuple[str, str], ...], int]] = []
        for node_id, path, depth in frontier:
            if max_depth != -1 and depth >= max_depth:
                continue
            path_ids = {path_id for path_id, _ in path}
            for row in _sort_rows(by_origin.get(node_id, [])):
                child_id = str(row.get("id") or "")
                child_name = _dotted_name(row.get("qualified_name"))
                raw_kind = str(row.get("kind") or "").lower()
                relation = _edge_relation(row)
                if not child_id or raw_kind not in _TYPE_KINDS or relation is None:
                    continue
                if child_id in path_ids:
                    _append_cycle(cycles, seen_cycles, path, child_name)
                    continue
                if child_id in visited:
                    continue

                visited.add(child_id)
                kind, is_abstract = _resolved_kind(row, project_path, file_cache)
                child_depth = depth + 1
                parent_in_chain = _dotted_name(path[-1][1]) if depth > 0 else None
                results.append(
                    models.TypeHierarchyDescendant(
                        full_name=child_name,
                        kind=kind,
                        depth=child_depth,
                        relation=relation,
                        is_abstract=is_abstract,
                        parent_in_chain=parent_in_chain,
                    )
                )
                if max_depth == -1 or child_depth < max_depth:
                    next_frontier.append(
                        (child_id, path + ((child_id, child_name),), child_depth)
                    )
        frontier = next_frontier

    results.sort(key=lambda item: (item.depth, item.full_name))
    return results, cycles


@async_wrap
@timed(logger, "type_hierarchy_service", "get_type_hierarchy_by_class_name")
def get_type_hierarchy_by_class_name(
    context: YasaMcpContext,
    class_full_name: str,
    direction: str = "both",
    max_depth: int = -1,
    include_jdk_types: bool = False,
) -> models.TypeHierarchyOutput:
    """Return the ancestor and descendant hierarchy of a class or interface."""
    requested = (class_full_name or "").strip()
    if not requested:
        raise exceptions.InvalidParameterError("class_full_name 不能为空")
    direction = _normalize_direction(direction)
    max_depth = _validate_max_depth(max_depth)

    if context is None or not context.is_cache_ready(CacheStatusMask.REPO):
        raise exceptions.InvalidParameterError(
            "项目分析缓存尚未就绪，请先执行 yasamcp init"
        )
    repository = get_codegraph_repository(context)
    if repository is None:
        raise exceptions.ToolError(
            "CodeGraph 索引不可用，请确认项目已完成 yasamcp init"
        )

    candidates = repository.find_type_nodes(requested)
    if not candidates:
        raise exceptions.InvalidParameterError(f"未找到类或接口: {requested}")
    unique_names = sorted(
        {_dotted_name(row.get("qualified_name")) for row in candidates}
    )
    if len(unique_names) > 1:
        raise exceptions.InvalidParameterError(
            f"类型输入匹配到多个候选，请使用全限定名: {', '.join(unique_names)}"
        )

    root = candidates[0]
    project_path = context.project_path
    file_cache: dict[str, list[str]] = {}
    resolver = _UnresolvedHierarchyResolver(repository)
    root_kind, _ = _resolved_kind(root, project_path, file_cache)
    root_name = _dotted_name(root.get("qualified_name"))

    ancestors: list[models.TypeHierarchyAncestor] = []
    descendants: list[models.TypeHierarchyDescendant] = []
    cycles: list[list[str]] = []
    if direction in ("up", "both") and max_depth != 0:
        ancestors, up_cycles = _traverse_ancestors(
            root,
            repository,
            project_path,
            max_depth,
            include_jdk_types,
            file_cache,
            resolver,
        )
        cycles.extend(up_cycles)
    if direction in ("down", "both") and max_depth != 0:
        descendants, down_cycles = _traverse_descendants(
            root,
            repository,
            project_path,
            max_depth,
            file_cache,
            resolver,
        )
        cycles.extend(down_cycles)

    # 同一循环可能从 up/down 两个方向各发现一次，按完整路径去重。
    unique_cycles: list[list[str]] = []
    seen_cycles: set[tuple[str, ...]] = set()
    for cycle in cycles:
        key = tuple(cycle)
        if key not in seen_cycles:
            seen_cycles.add(key)
            unique_cycles.append(cycle)

    log_util.info(
        f"get_type_hierarchy_by_class_name: root={root_name}, kind={root_kind}, "
        f"direction={direction}, ancestors={len(ancestors)}, "
        f"descendants={len(descendants)}, cycles={len(unique_cycles)}",
        logger=logger,
    )
    return models.TypeHierarchyOutput(
        root=root_name,
        kind=root_kind,
        direction=direction,
        ancestors=ancestors,
        descendants=descendants,
        total_ancestors=len(ancestors),
        total_descendants=len(descendants),
        has_cycle=bool(unique_cycles),
        cycles=unique_cycles,
    )
