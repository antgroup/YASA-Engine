import asyncio
from contextlib import closing

import duckdb
import pytest

from yasa_mcp.core.cache_status import CacheStatusMask
from yasa_mcp.core.context import YasaMcpContext
from yasa_mcp.core.enums import Language
from yasa_mcp.repository.callgraph_db import (
    CallgraphDB,
    _CREATE_CG_CALL_SITES,
    _CREATE_CG_EDGES,
    _CREATE_CG_NODES,
)
from yasa_mcp.repository.callgraph_query import CallgraphSqlAccessor
from yasa_mcp.service import callgraph_service


@pytest.fixture
def context(tmp_path, monkeypatch):
    path = str(tmp_path / "calls.db")
    for filename in ("app.py", "receipt.py"):
        (tmp_path / filename).write_text("def run():\n    subtotal()\n    subtotal()\n")
    with duckdb.connect(path) as conn:
        for ddl in (_CREATE_CG_NODES, _CREATE_CG_CALL_SITES, _CREATE_CG_EDGES):
            conn.execute(ddl)
        conn.execute("""
            INSERT INTO cg_nodes (language, node_id, full_name, func_name) VALUES
                ('python', 'target', 'pricing.subtotal', 'subtotal'),
                ('python', 'app', 'app.run', 'run'),
                ('python', 'receipt', 'receipt.run', 'run')
        """)
        conn.execute("""
            INSERT INTO cg_call_sites VALUES
                ('a', 'python', 'app.py', 2, 4, 2, 14),
                ('b', 'python', 'receipt.py', 2, 4, 2, 14),
                ('c', 'python', 'receipt.py', 3, 4, 3, 14)
        """)
        conn.execute("""
            INSERT INTO cg_edges (id, language, source_node_id, target_node_id, call_site_id) VALUES
                (1, 'python', 'app', 'target', 'a'),
                (2, 'python', 'receipt', 'target', 'b'),
                (3, 'python', 'receipt', 'target', 'c')
        """)
    with closing(CallgraphDB(path)) as db:
        accessor = CallgraphSqlAccessor(db, tmp_path)
        monkeypatch.setattr(callgraph_service, "get_callgraph_repository", lambda _: accessor)
        yield YasaMcpContext(
            project_path=tmp_path, languages=[Language.PYTHON], cache_status=CacheStatusMask.ALL
        )


@pytest.mark.parametrize(
    "filters, expected",
    [
        ({}, [("app.py", 2), ("receipt.py", 2), ("receipt.py", 3)]),
        ({"line": 2}, [("app.py", 2), ("receipt.py", 2)]),
        ({"file_path": "./receipt.py", "line": 2}, [("receipt.py", 2)]),
        ({"file_path": "receipt.py", "max_results": 1, "offset": 1}, [("receipt.py", 3)]),
        ({"file_path": "missing.py"}, []),
        ({"file_path": "app.py", "line": 3}, []),
    ],
)
def test_filter_call_sites_before_pagination(context, filters, expected):
    response = asyncio.run(callgraph_service.get_reference_by_function(context, "subtotal", **filters))
    assert [(r.call_site.file_path, r.call_site.line) for r in response.results] == expected
