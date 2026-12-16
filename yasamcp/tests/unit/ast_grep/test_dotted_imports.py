import pytest

from yasa_mcp.service.realtime.realtime_callgraph_service import (
    _extract_javascript_imports,
    _resolve_javascript_module_path,
)


@pytest.mark.parametrize(("statement", "target"), [
    ("import { load } from './user.service'", "user.service.ts"),
    ("const load = require('./user.service')", "user.service.js"),
    ("import load from './user.service.ts'", "user.service.ts"),
    ("import load from './user.service'", "user.service/index.ts"),
])
def test_dotted_module_does_not_resolve_to_sibling(tmp_path, statement, target):
    caller = tmp_path / "main.ts"
    caller.write_text(statement)
    (tmp_path / "user.js").touch()
    expected = tmp_path / target
    expected.parent.mkdir(exist_ok=True)
    expected.touch()

    assert _extract_javascript_imports(caller) == {"load": expected.resolve()}


def test_directory_is_not_a_module_file(tmp_path):
    (tmp_path / "user.js").mkdir()
    expected = tmp_path / "user.ts"
    expected.touch()
    assert _resolve_javascript_module_path(tmp_path / "main.ts", "./user") == expected.resolve()


def test_missing_dotted_module_does_not_fall_back_to_shorter_name(tmp_path):
    (tmp_path / "user.js").touch()
    assert _resolve_javascript_module_path(tmp_path / "main.ts", "./user.service") is None
