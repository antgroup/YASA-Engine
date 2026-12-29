"""Go source navigation for package declarations and receiver methods."""

from pathlib import Path

from ast_grep_py import SgNode

from yasa_mcp.tools.ast_grep.ast.ast_grep_module import ClassInfo, FuncInfo, MethodSummary
from yasa_mcp.tools.ast_grep.ast.ast_parser import (
    find_child_by_kind,
    find_children_by_kind,
    node_location,
    parse_file,
)
from yasa_mcp.tools.ast_grep.search.base import SearchBase


def _receiver_name(node: SgNode) -> str:
    """Reduce both (b *Box[T]) and (Box[T]) to the declared type Box."""
    receiver = node.field("receiver")
    if receiver is None:
        return ""
    param = find_child_by_kind(receiver, "parameter_declaration")
    receiver_type = param.field("type") if param else None
    base = receiver_type.find(kind="type_identifier") if receiver_type else None
    return base.text() if base else ""


class GoSearch(SearchBase):
    """Expose Go functions and named types through the existing navigation models."""

    @property
    def language(self) -> str:
        return "go"

    def extract_function_defs(
        self, file_path: Path, project_path: Path | None = None
    ) -> list[FuncInfo]:
        tree = parse_file(file_path, self.language)
        if tree is None:
            return []

        rule = self.rule_engine.get_rule("function_definition")
        results = []
        for node in tree.root().find_all(config=rule):
            name = node.field("name")
            if not name or name.text() == "_":
                continue
            results.append(FuncInfo(
                name=name.text(),
                fqn=self.build_fqn(node, file_path, project_path),
                signature=self.build_signature(node),
                location=node_location(node, file_path),
                content=node.text(),
            ))
        return results

    def find_functions_by_name(
        self, file_path: Path, func_name: str, project_path: Path | None = None
    ) -> list[FuncInfo]:
        return [
            func for func in self.extract_function_defs(file_path, project_path)
            if func.name == func_name
        ]

    def extract_class_info(
        self, file_path: Path, class_name: str, project_path: Path | None = None
    ) -> ClassInfo | None:
        tree = parse_file(file_path, self.language)
        if tree is None or class_name == "_":
            return None

        root = tree.root()
        # A grouped declaration has one spec per type. Only inspect package scope.
        for decl in find_children_by_kind(root, "type_declaration"):
            for spec in decl.children():
                if spec.kind() not in {"type_spec", "type_alias"}:
                    continue
                name = spec.field("name")
                typ = spec.field("type")
                if not name or not typ or name.text() != class_name:
                    continue

                is_interface = typ.kind() == "interface_type"
                if is_interface:
                    methods = find_children_by_kind(typ, "method_elem")
                else:
                    methods = [
                        m for m in find_children_by_kind(root, "method_declaration")
                        if _receiver_name(m) == class_name
                    ]
                # Preserve the leading type keyword outside a declaration group.
                source = spec if find_child_by_kind(decl, "(") else decl
                return ClassInfo(
                    name=class_name,
                    fqn=self.build_fqn(spec, file_path, project_path),
                    location=node_location(source, file_path),
                    content=source.text(),
                    is_interface=is_interface,
                    methods=[
                        MethodSummary(
                            name=method.field("name").text(),
                            signature=self.build_signature(method),
                            line=method.range().start.line + 1,
                        )
                        for method in methods
                        if method.field("name") and method.field("name").text() != "_"
                    ],
                )
        return None

    def build_fqn(self, node: SgNode, file_path: Path, project_path: Path | None = None) -> str:
        package = node.get_root().root().find(kind="package_identifier")
        parts = (package.text() if package else "", _receiver_name(node), node.field("name").text())
        return ".".join(part for part in parts if part)

    def build_signature(self, node: SgNode) -> str:
        # Anonymous struct/interface types can contain braces before the body.
        body = node.field("body")
        if body is None:
            return node.text()
        return node.text()[:body.range().start.index - node.range().start.index].rstrip()
