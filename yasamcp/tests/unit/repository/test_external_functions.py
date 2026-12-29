from contextlib import closing

import duckdb
import pytest

from yasa_mcp.core.enums import Language
from yasa_mcp.repository.callgraph_db import CallgraphDB, _CREATE_CG_NODES
from yasa_mcp.repository.callgraph_query import CallgraphSqlAccessor


@pytest.mark.parametrize(
    ("query", "fuzzy", "expected"),
    [
        ("read_file", True, ["external"]),
        ("io . read_file", True, ["external"]),
        ("_file", True, ["external", "writer"]),
        ("missing_file", True, []),
        ("read_file", False, []),
        ("io.read_file", False, ["external"]),
    ],
)
def test_find_external_functions(tmp_path, query, fuzzy, expected):
    path = str(tmp_path / "graph.db")
    with duckdb.connect(path) as conn:
        conn.execute(_CREATE_CG_NODES)
        conn.execute("""
            INSERT INTO cg_nodes (language, node_id, full_name, is_external) VALUES
                ('python', 'external', 'io.read_file', true),
                ('python', 'writer', 'io.write_file', true),
                ('python', 'internal', 'local.read_file', false),
                ('python', 'similar', 'io.readXfile', true),
                ('python', 'longer', 'io.read_files', true),
                ('java', 'other', 'io.read_file', true)
        """)

    with closing(CallgraphDB(path)) as db:
        accessor = CallgraphSqlAccessor(db, tmp_path)
        matches = accessor.find_external_functions(Language.PYTHON, query, fuzzy)

    assert sorted(match.node_id for match in matches) == expected
