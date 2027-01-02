from pathlib import Path
from typing import Dict, List

import pytest

from yasa_mcp.callgraph.traversor import CallGraphTraversor
from yasa_mcp.core.enums import Language
from yasa_mcp.service import models


class _FakeLocation:
    def __init__(self, file_path: str, line: int) -> None:
        self.file_path = Path(file_path)
        self.start_line = line
        self.start_column = 0
        self.end_line = line
        self.end_column = 10


class _FakeAccessor:
    def __init__(
        self,
        graph: Dict[str, List[str]],
        fqns: Dict[str, str],
        recursive_rows: list[dict] | None = None,
    ) -> None:
        self._graph = graph
        self._fqns = fqns
        self._recursive_rows = recursive_rows
        self.outgoing_calls = 0

    def _make_edge(self, src: str, dst: str, idx: int) -> dict:
        return {
            "edge_id": f"{src}->{dst}#{idx}",
            "source_node_id": src,
            "target_node_id": dst,
            "call_site_id": f"src/App.java#{10 + idx}:4",
            "call_site_sourcefile": "src/App.java",
            "call_site_start_line": 10 + idx,
            "call_site_start_col": 4,
        }

    def get_outgoing_edges(self, language: Language, source_node_id: str) -> list[dict]:
        self.outgoing_calls += 1
        return [
            self._make_edge(source_node_id, dst, i)
            for i, dst in enumerate(self._graph.get(source_node_id, []))
        ]

    def get_outgoing_edges_for_sources(
        self, language: Language, source_node_ids: list[str]
    ) -> list[dict]:
        rows: list[dict] = []
        seen: set[str] = set()
        for src in source_node_ids:
            if src in seen:
                continue
            seen.add(src)
            rows.extend(
                self._make_edge(src, dst, i)
                for i, dst in enumerate(self._graph.get(src, []))
            )
        return rows

    def recursive_outgoing_call_tree_edges(
        self, language: Language, root_node_id: str, max_depth: int
    ) -> list[dict]:
        if self._recursive_rows is not None:
            return list(self._recursive_rows)
        # Simulate recursive SQL UNION ALL with per-path cycle pruning
        rows: list[dict] = []

        def dfs(node_id: str, path: frozenset[str], depth: int) -> None:
            if max_depth > 0 and depth >= max_depth:
                return
            for i, dst in enumerate(self._graph.get(node_id, [])):
                rows.append(self._make_edge(node_id, dst, i))
                if dst not in path:
                    dfs(dst, path | {dst}, depth + 1)

        dfs(root_node_id, frozenset({root_node_id}), 0)
        return rows

    def build_function_defs_from_cg_node_ids(
        self, language: Language, node_ids: list[str]
    ) -> dict[str, models.FunctionDef]:
        result: dict[str, models.FunctionDef] = {}
        for nid in node_ids:
            fqn = self._fqns[nid]
            result[nid] = models.FunctionDef(
                node_id=nid,
                function_fqn=fqn,
                function_signature=f"void {fqn.rsplit('.', 1)[-1]}()",
                location=models.Location(
                    file_path="src/App.java",
                    start_line=1,
                    start_column=0,
                    end_line=5,
                    end_column=1,
                ),
            )
        return result

    def callsite_row_to_location(self, edge: dict) -> _FakeLocation:
        return _FakeLocation(
            edge["call_site_sourcefile"], int(edge["call_site_start_line"])
        )


def _snapshot(callees: list[models.Callee]) -> list[tuple]:
    return [
        (c.function_fqn, c.has_cycle, _snapshot(c.callees))
        for c in callees
    ]


def _make_cycle_traversor(tmp_path: Path, max_depth: int = 4) -> CallGraphTraversor:
    graph = {
        "root": ["A", "C", "X", "E"],
        "A": ["B", "Leaf"],
        "B": ["A"],
        "C": ["B"],
        "X": ["D"],
        "D": ["E"],
        "E": ["Leaf", "D"],
        "Leaf": [],
    }
    fqns = {
        "root": "App.root",
        "A": "App.funcA",
        "B": "App.funcB",
        "C": "App.funcC",
        "D": "App.funcD",
        "E": "App.funcE",
        "X": "App.funcX",
        "Leaf": "App.leaf",
    }
    accessor = _FakeAccessor(graph, fqns)
    return CallGraphTraversor(
        accessor=accessor,  # type: ignore[arg-type]
        language=Language.JAVA,
        project_path=tmp_path,
        detail_level="summary",
        max_depth=max_depth,
        max_callees_per_node=0,
        exclude_undefined_function_call=False,
    )


def test_python_dfs_matches_bfs_without_false_positive_or_false_negative_cycles(
    tmp_path: Path,
) -> None:
    traversor = _make_cycle_traversor(tmp_path, max_depth=4)

    bfs_tree = traversor.build("root", mode="bfs")
    dfs_tree = traversor.build("root", mode="python_dfs")

    # Root -> C -> B -> A must NOT be a false-positive cycle; A must expand to [B(cycle), Leaf]
    node_c_b_a = dfs_tree[1].callees[0].callees[0]
    assert node_c_b_a.function_fqn == "App.funcA"
    assert node_c_b_a.has_cycle is False
    assert [(c.function_fqn, c.has_cycle) for c in node_c_b_a.callees] == [
        ("App.funcB", True),
        ("App.leaf", False),
    ]

    # Root -> E -> D -> E MUST be a cycle (no false-negative expansion past E)
    node_e_d_e = dfs_tree[3].callees[1].callees[0]
    assert node_e_d_e.function_fqn == "App.funcE"
    assert node_e_d_e.has_cycle is True
    assert node_e_d_e.callees == []

    assert _snapshot(dfs_tree) == _snapshot(bfs_tree)


def test_sql_recursive_handles_mutual_cycles_without_recursion_error(
    tmp_path: Path,
) -> None:
    traversor = _make_cycle_traversor(tmp_path, max_depth=4)

    bfs_tree = traversor.build("root", mode="bfs")
    sql_tree = traversor.build("root", mode="sql_recursive")

    assert _snapshot(sql_tree) == _snapshot(bfs_tree)


def test_sql_recursive_deduplicates_diamond_edges(tmp_path: Path) -> None:
    graph = {
        "root": ["A", "B"],
        "A": ["C"],
        "B": ["C"],
        "C": ["Leaf"],
        "Leaf": [],
    }
    fqns = {
        "root": "App.root",
        "A": "App.funcA",
        "B": "App.funcB",
        "C": "App.funcC",
        "Leaf": "App.leaf",
    }
    accessor = _FakeAccessor(graph, fqns)
    traversor = CallGraphTraversor(
        accessor=accessor,  # type: ignore[arg-type]
        language=Language.JAVA,
        project_path=tmp_path,
        detail_level="summary",
        max_depth=4,
        max_callees_per_node=0,
        exclude_undefined_function_call=False,
    )

    bfs_tree = traversor.build("root", mode="bfs")
    sql_tree = traversor.build("root", mode="sql_recursive")

    # Under both A -> C and B -> C, C should only have 1 Leaf child (not duplicated)
    assert len(sql_tree[0].callees[0].callees) == 1
    assert len(sql_tree[1].callees[0].callees) == 1
    assert _snapshot(sql_tree) == _snapshot(bfs_tree)


def test_python_dfs_reuses_cache_for_acyclic_diamond_subtrees(tmp_path: Path) -> None:
    graph = {
        "root": ["A", "B"],
        "A": ["Shared"],
        "B": ["Shared"],
        "Shared": ["Leaf"],
        "Leaf": [],
    }
    fqns = {
        "root": "App.root",
        "A": "App.funcA",
        "B": "App.funcB",
        "Shared": "App.shared",
        "Leaf": "App.leaf",
    }
    accessor = _FakeAccessor(graph, fqns)
    traversor = CallGraphTraversor(
        accessor=accessor,  # type: ignore[arg-type]
        language=Language.JAVA,
        project_path=tmp_path,
        detail_level="summary",
        max_depth=4,
        max_callees_per_node=0,
        exclude_undefined_function_call=False,
    )

    dfs_tree = traversor.build("root", mode="python_dfs")
    bfs_tree = traversor.build("root", mode="bfs")

    assert _snapshot(dfs_tree) == _snapshot(bfs_tree)
    # root, A, Shared, Leaf, B = 5 unique outgoing edge lookups (Shared reused from cache on B)
    assert accessor.outgoing_calls == 5
