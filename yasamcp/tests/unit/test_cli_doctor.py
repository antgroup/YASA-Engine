"""The doctor command must work before native runtime initialization."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from yasa_mcp.bin import yasa_client
from yasa_mcp.core.binary_manager import BinaryManager
from yasa_mcp.util.platform_util import detect_platform


@pytest.fixture
def install(tmp_path, monkeypatch):
    root = tmp_path / "candidate tools"
    platform = root / detect_platform()
    for name in ("yasa/yasa", "codegraph/bin/codegraph", "ripgrep/rg", "scc/scc"):
        path = platform / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(mode=0o755)
    monkeypatch.setattr(BinaryManager, "PERSIST_FILE", tmp_path / "config.json")
    monkeypatch.setattr(BinaryManager, "DEFAULT_BINARY_ROOT", tmp_path / "empty")
    monkeypatch.setattr(BinaryManager, "load_from_persisted", Mock(side_effect=AssertionError))
    return root


def invoke(*args, status=0):
    result = CliRunner().invoke(yasa_client.cli, ["doctor", *map(str, args)])
    assert result.exit_code == status, (result.output, result.exception)
    BinaryManager.load_from_persisted.assert_not_called()
    return result.output


def test_help_without_runtime(install):
    assert "--bin" in invoke("--help")


def test_no_install_reports_layout_error_without_creating_directories(install):
    report = json.loads(invoke("-j", status=1))
    assert not report["ok"] and "layout" in report["errors"]
    assert not BinaryManager.DEFAULT_BINARY_ROOT.exists()
    assert not BinaryManager.PERSIST_FILE.exists()


def test_query_root_uses_saved_path_even_with_init_env(install, monkeypatch):
    BinaryManager.PERSIST_FILE.write_text(json.dumps({"binary_path": str(install)}), encoding="utf8")
    monkeypatch.setenv(BinaryManager.ENV_OVERRIDE, str(install / "other"))
    report = json.loads(invoke("--json"))
    assert report["ok"] and Path(report["root"]) == install
    assert set(report["tools"]) == {"yasa", "codegraph", "ripgrep", "scc"}
    assert report["errors"] == {}


def test_override_is_read_only_and_reports_all_missing_files(install):
    BinaryManager.PERSIST_FILE.write_text("{}", encoding="utf8")
    platform = install / detect_platform()
    (platform / "ripgrep/rg").unlink()
    (platform / "scc/scc").unlink()
    report = json.loads(invoke("--bin", install, "-j", status=1))
    assert set(report["errors"]) == {"ripgrep", "scc"}
    assert set(report["tools"]) == {"yasa", "codegraph"}
    assert BinaryManager.PERSIST_FILE.read_text(encoding="utf8") == "{}"


def test_directory_in_place_of_binary(install):
    path = install / detect_platform() / "codegraph/bin/codegraph"
    path.unlink()
    path.mkdir()
    text = invoke("-b", install, status=1)
    assert "[FAIL] codegraph" in text and "[OK] ripgrep" in text


def test_denied_execute_access_does_not_trigger_permission_repair(install, monkeypatch):
    from yasa_mcp.bin import doctor

    mode = (install / detect_platform() / "scc/scc").stat().st_mode
    monkeypatch.setattr(doctor.os, "access", lambda path, flags: Path(path).name != "scc")
    report = json.loads(invoke("-b", install, "-j", status=1))
    assert list(report["errors"]) == ["scc"]
    assert (install / detect_platform() / "scc/scc").stat().st_mode == mode
