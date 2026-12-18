import os

from yasa_mcp.tools.ast_grep.ast.ast_parser import parse_file
from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


def test_same_size_edit_changes_function_lookup(tmp_path):
    path = tmp_path / "sample.py"
    path.write_text("def old(): pass")
    client = AstSearchClient()
    assert client.extract_function_defs("python", path)[0].name == "old"
    stamp = path.stat().st_mtime_ns + 2_000_000_000
    path.write_text("def new(): pass")
    os.utime(path, ns=(stamp, stamp))
    assert client.extract_function_defs("python", path)[0].name == "new"


def test_missing_then_created_source(tmp_path):
    path = tmp_path / "sample.py"
    assert parse_file(path, "python") is None
    path.write_text("def ready(): pass")
    assert parse_file(path, "python") is not None


def test_deleted_source_is_no_longer_returned(tmp_path):
    path = tmp_path / "sample.py"
    path.write_text("def old(): pass")
    assert parse_file(path, "python") is not None
    path.unlink()
    assert parse_file(path, "python") is None


def test_unchanged_source_reuses_tree(tmp_path):
    path = tmp_path / "sample.py"
    path.write_text("def ok(): pass")
    assert parse_file(path, "python") is parse_file(path, "python")
