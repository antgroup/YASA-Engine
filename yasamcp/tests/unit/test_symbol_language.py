"""Search language scope must apply before the FTS candidate page."""

import asyncio
import json
import sqlite3
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from yasa_mcp.bin import tools_service, yasa_client
from yasa_mcp.core.cache_status import CacheStatusMask
from yasa_mcp.core.context import YasaMcpContext
from yasa_mcp.repository.codegraph_repo import CodeGraphAnalysisRepository
from yasa_mcp.repository.query.codegraph.query_models import PreparedNodeQueryBuilder
from yasa_mcp.service import code_search_service as service


@pytest.fixture
def context(tmp_path, monkeypatch):
    db = tmp_path / "codegraph.db"
    conn = sqlite3.connect(db)
    with conn:
        conn.executescript("""
            CREATE TABLE nodes (
                id TEXT PRIMARY KEY, kind, name, qualified_name, file_path, language,
                start_line, start_column, end_line, end_column, signature
            );
            CREATE VIRTUAL TABLE nodes_fts USING fts5(
                id UNINDEXED, name, qualified_name, signature, file_path
            );
        """)
        rows = [(f"java/{i:03}.java", "java") for i in range(110)]
        rows.extend([("a.py", "python"), ("b.py", "Python"), ("lib.ts", "typescript")])
        for path, language in rows:
            conn.execute("INSERT INTO nodes VALUES (?, 'function', 'handle', 'handle', ?, ?, 1, 0, 2, 0, '')",
                         (path, path, language))
            conn.execute("INSERT INTO nodes_fts VALUES (?, 'handle', 'handle', '', 'source')", (path,))
    conn.close()
    monkeypatch.setattr(service, "get_codegraph_repository", lambda ctx: CodeGraphAnalysisRepository(db))
    return YasaMcpContext(project_path=tmp_path, cache_status=CacheStatusMask.ALL)


def search(context, **kwargs):
    result = asyncio.run(service.search_symbol(context, "handle", **kwargs))
    return [item.location.file_path.as_posix() for item in result.results]


def test_language_is_bound_separately_from_match():
    query = PreparedNodeQueryBuilder.build_search_symbol("handle", language="O'Test")
    assert query.condition_params == ("handle", "o'test")
    assert query.conditions_sql.count("?") == 2
    assert "o'test" not in query.conditions_sql


def test_filter_precedes_fts_candidate_limit(context):
    # An unfiltered limit of one recalls only the first 100 Java nodes.
    assert search(context, language="typescript", max_results=1) == ["lib.ts"]


def test_offset_is_relative_to_matching_language(context):
    assert search(context, language=" PYTHON ", offset=1, max_results=1) == ["a.py"]


@pytest.mark.parametrize("language", ["", "   "])
def test_unspecified_language_keeps_all_results(context, language):
    assert len(search(context, language=language)) == 113


def test_unknown_language_is_not_a_wildcard(context):
    assert search(context, language="p%") == []


def test_kind_and_language_both_apply(context):
    assert search(context, language="python", kind="class") == []
    assert sorted(search(context, language="python", kind="function")) == ["a.py", "b.py"]


def test_cli_passes_language_for_multiple_search_terms(context, monkeypatch):
    monkeypatch.setattr(yasa_client, "_setup_global_config", lambda: None)
    monkeypatch.setattr(yasa_client, "load_project", Mock())
    monkeypatch.setattr(tools_service, "get_project_context", lambda path: context)
    result = CliRunner().invoke(yasa_client.cli, [
        "search", "handle", "missing", "--language", "TypeScript", "-p", ".", "-j",
    ])
    assert result.exit_code == 0, result.exception
    item, = json.loads(result.output)["results"]
    assert item["language"] == "typescript"


def test_mcp_language_option(context, monkeypatch):
    from yasa_mcp import server

    monkeypatch.setattr(server, "get_project_context", lambda path: context)
    tool = server.search_symbol
    result = asyncio.run(getattr(tool, "fn", tool)(
        ctx=None, project_path=".", search="handle", language="typescript",
    ))
    item, = result.results
    assert item.location.file_path.name == "lib.ts"
