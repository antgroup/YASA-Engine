"""Exit codes and JSON output of the status subcommand."""

import json

import pytest
from click.testing import CliRunner

from yasa_mcp import __binary_version__
from yasa_mcp.bin.yasa_client import status
from yasa_mcp.core.project_cache_manager import CacheState
from yasa_mcp.layout.cache_layout import CacheLayout


@pytest.mark.parametrize(("state", "expected"), [
    ("missing_project", CacheState.NONE),
    ("no_cache", CacheState.NONE),
    ("incomplete", CacheState.INCOMPLETE),
    ("outdated", CacheState.OUTDATED),
    ("valid", CacheState.COMPLETE),
])
def test_status_check_keeps_json_and_signals_validity(tmp_path, state, expected):
    project = tmp_path / "project"
    if state != "missing_project":
        project.mkdir()
    if state in ("incomplete", "outdated", "valid"):
        layout = CacheLayout(root_path=project / ".yasa")
        config = layout.get_project_config_json()
        config.parent.mkdir(parents=True)
        version = "old" if state == "outdated" else __binary_version__
        config.write_text(json.dumps({"version": version}), encoding="utf-8")
        if state != "incomplete":
            # status checks file presence and version without opening the databases.
            db = layout.codegraph_cache.get_db_path()
            db.parent.mkdir()
            db.write_bytes(b"fixture")
            layout.get_shared_analysis_duckdb_path().write_bytes(b"fixture")

    runner = CliRunner()
    args = ["-p", str(project)]
    default = runner.invoke(status, args)
    checked = runner.invoke(status, ["--check", *args])

    assert default.exit_code == (1 if state == "missing_project" else 0)
    assert checked.stdout == default.stdout
    assert checked.stderr == ""
    payload = json.loads(checked.stdout)
    assert payload["state"] == expected.value
    valid = expected is CacheState.COMPLETE
    assert payload["valid"] is valid
    assert checked.exit_code == (0 if valid else 1)
