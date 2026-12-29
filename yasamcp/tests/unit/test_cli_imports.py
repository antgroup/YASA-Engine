"""Exercise the imports CLI against the CodeGraph import queries."""

import json
import sqlite3
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from yasa_mcp.bin import tools_service, yasa_client
from yasa_mcp.repository.codegraph_repo import CodeGraphAnalysisRepository
from yasa_mcp.service import code_search_service


@pytest.fixture
def invoke(tmp_path, monkeypatch):
    db = tmp_path / "codegraph.db"
    conn = sqlite3.connect(db)
    with conn:
        conn.execute("CREATE TABLE nodes(id, kind, name, qualified_name, file_path, start_line)")
        conn.executemany("INSERT INTO nodes VALUES(?, ?, ?, ?, ?, ?)", [
            ("a", "import", "decimal", "", "src/order_api.py", 7),
            ("b", "import", "", "shop.cart", "src/order_api.py", 2),
            ("c", "function", "run", "", "src/order_api.py", 9),
            ("d", "import", "logging", "", "tests/order_api.py", 1),
            ("e", "import", "other", "", "tests/orderXapi.py", 2),
            ("f", "import", "local", "", '["page"]', 0),
        ])
    conn.close()
    ctx = Mock(project_path=tmp_path)
    ctx.is_cache_ready.return_value = True
    monkeypatch.setattr(yasa_client, "_setup_global_config", lambda: None)
    monkeypatch.setattr(yasa_client, "load_project", Mock())
    monkeypatch.setattr(tools_service, "get_project_context", lambda path: ctx)
    monkeypatch.setattr(code_search_service, "get_codegraph_repository",
                        lambda context: CodeGraphAnalysisRepository(db))
    monkeypatch.setenv("YASA_MCP_PROJECT", str(tmp_path))

    def run(*args, status=0):
        result = CliRunner().invoke(yasa_client.cli, ["imports", *args])
        assert result.exit_code == status, (result.output, result.exception)
        return result.output

    return run


def test_exact_path_shows_modules_in_source_order(invoke):
    text = invoke("src/order_api.py")
    assert text.index("shop.cart") < text.index("decimal")
    assert "line 2" in text and "line 7" in text
    assert "logging" not in text and "run" not in text


def test_suffix_is_opt_in(invoke):
    assert "No results found" in invoke("order_api.py")
    output = json.loads(invoke("order_api.py", "--fuzzy", "-j"))
    assert [row["module"] for row in output["results"]] == ["shop.cart", "decimal", "logging"]


def test_json_limit_and_unresolved_target(invoke):
    output = json.loads(invoke("src/order_api.py", "--max-results", "1", "--json"))
    assert output["results"] == [
        {"module": "shop.cart", "names": [], "line": 2, "resolved_file_path": ""},
    ]


def test_bracketed_file_path_is_not_a_selector_list(invoke):
    text = invoke('["page"]')
    assert "local" in text and "line 0" not in text


def test_missing_path_and_invalid_limit_do_not_load_project(invoke):
    invoke(status=2)
    invoke("src/order_api.py", "--max-results", "-1", status=2)
    yasa_client.load_project.assert_not_called()
