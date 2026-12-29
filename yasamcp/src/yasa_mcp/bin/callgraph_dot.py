"""Graphviz DOT output for the callgraph CLI."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from yasa_mcp.service.models import GetCallGraphOutput, YasaMcpResults


def _quote(value: str) -> str:
    # Escape Graphviz substitutions such as \N before inserting our own line breaks.
    value = value.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + "\\n".join(value.replace("\x00", "").splitlines()) + '"'


def render_callgraph_dot(result: YasaMcpResults[GetCallGraphOutput]) -> str:
    """Combine matching roots into one graph, keeping distinct call sites."""
    lines = [
        "digraph callgraph {",
        "  rankdir=LR;",
        '  node [shape=box, style="rounded,filled", color="#9AB6CA", fillcolor="#F1F7FB", '
        'fontname="Helvetica", fontsize=11, margin="0.16,0.10"];',
        '  edge [color="#54748C", fontname="Helvetica", fontsize=9, fontcolor="#395569"];',
    ]
    if result.truncated:
        lines.append('  graph [label="Results truncated", labelloc=t];')

    nodes: dict[tuple[str, str, str, int], str] = {}
    edges: dict[tuple[str, str, str, int], bool] = {}

    def node(fqn: str, signature: str, path: str, line: int) -> str:
        key = (fqn, signature, path, line)
        if key not in nodes:
            name = f"n{len(nodes)}"
            nodes[key] = name
            label = fqn or signature or "(unknown)"
            if signature and signature != label:
                label += "\n" + signature
            if path and line > 0:
                label += f"\n{path}:{line}"
            lines.append(f"  {name} [label={_quote(label)}];")
        return nodes[key]

    roots = set()
    for graph in result.results:
        caller = graph.caller
        root = node(caller.function_fqn, caller.function_signature, caller.file_path, caller.line)
        if root not in roots:
            roots.add(root)
            lines.append(f'  {root} [fillcolor="#18557A", fontcolor="white"];')

        stack = [(root, graph.callees)]
        while stack:
            source, callees = stack.pop()
            for callee in callees:
                loc = callee.location
                target = node(callee.function_fqn, callee.function_signature, loc.file_path.as_posix(), loc.start_line)
                site = callee.call_site
                key = (source, target, site.file_path, site.line)
                # A shared subtree can occur on both cyclic and acyclic paths.
                edges[key] = edges.get(key, False) or callee.has_cycle
                if callee.callees and not callee.has_cycle:
                    stack.append((target, callee.callees))

    for (source, target, path, line), cycle in edges.items():
        label = f"{path}:{line}" if path and line > 0 else ""
        style = ', style=dashed, color="#B64435", constraint=false' if cycle else ""
        lines.append(f"  {source} -> {target} [label={_quote(label)}{style}];")
    lines.append("}")
    return "\n".join(lines)
