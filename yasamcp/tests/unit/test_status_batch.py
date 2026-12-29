"""Cache checks against temporary project directories."""

import json
import sqlite3

import duckdb
import pytest
from click.testing import CliRunner

from yasa_mcp import __binary_version__
from yasa_mcp.bin import yasa_client
from yasa_mcp.core.project_cache_manager import CacheState, ProjectCacheManager


@pytest.fixture(autouse=True)
def no_native_runtime(monkeypatch):
    monkeypatch.setattr(yasa_client, "_setup_global_config", lambda: None)
    monkeypatch.delenv("YASA_MCP_PROJECT", raising=False)


def cached(root, version=__binary_version__):
    root.mkdir()
    pcm = ProjectCacheManager(root)
    cfg = pcm._project_config_path()
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps({"version": version}), encoding="utf8")
    for db in (pcm._codegraph_db(), pcm._yasa_db()):
        db.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(pcm._codegraph_db()) as graph:
        graph.execute("CREATE TABLE nodes(id TEXT)")
    graph.close()
    with duckdb.connect(str(pcm._yasa_db())) as cache:
        cache.execute("CREATE TABLE functions(id INTEGER)")
    return root


def invoke(*options, status=0):
    result = CliRunner().invoke(yasa_client.cli, ["status", *map(str, options)])
    assert result.exit_code == status, (result.output, result.exception)
    return json.loads(result.output)


def test_single_valid_project_keeps_legacy_shape(tmp_path, monkeypatch):
    project = cached(tmp_path / "app")
    monkeypatch.setenv("YASA_MCP_PROJECT", str(project))
    assert invoke() == {"state": CacheState.COMPLETE.value, "valid": True}
    assert invoke("-p", project, "--check") == invoke()


def test_check_fails_after_printing_single_invalid_result(tmp_path):
    original = invoke("-p", tmp_path)
    assert original["valid"] is False and original["advice"]
    assert "projects" not in original and "project_path" not in original
    assert invoke("-p", tmp_path, "--check", status=1) == original


def test_batch_preserves_order_and_processes_paths_after_a_miss(tmp_path):
    good = cached(tmp_path / "project with spaces")
    absent = tmp_path / "absent"
    old = cached(tmp_path / "legacy", version="old")
    data = invoke("-p", absent, "-p", old, "-p", good, status=1)
    assert not data["valid"] and not absent.exists()
    assert [p["project_path"] for p in data["projects"]] == [
        str(path.resolve()) for path in (absent, old, good)
    ]
    assert [p["state"] for p in data["projects"]] == [
        CacheState.NONE.value, CacheState.OUTDATED.value, CacheState.COMPLETE.value,
    ]
    assert data["projects"][1]["advice"]
    assert "advice" not in data["projects"][2]


def test_all_valid_batch(tmp_path):
    a = cached(tmp_path / "one")
    b = cached(tmp_path / "two")
    data = invoke("--check", "--project", a, "--project", b)
    assert data["valid"] and all(p["valid"] for p in data["projects"])


def test_missing_database_affects_aggregate_and_check_status(tmp_path):
    good = cached(tmp_path / "good")
    partial = cached(tmp_path / "partial")
    ProjectCacheManager(partial)._yasa_db().unlink()
    report = invoke("-p", good, "-p", partial)
    assert report["valid"] is False
    assert report["projects"][1]["state"] == CacheState.INCOMPLETE.value
    assert invoke("-p", good, "-p", partial, "--check", status=1) == report
