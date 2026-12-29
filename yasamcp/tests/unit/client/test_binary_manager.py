import os

import pytest

from yasa_mcp.core import exceptions
from yasa_mcp.core.binary_manager import BinaryManager
from yasa_mcp.util.platform_util import detect_platform


@pytest.fixture
def tools(tmp_path):
    platform = tmp_path / detect_platform()
    for name in ("yasa/yasa", "codegraph/bin/codegraph", "ripgrep/rg", "scc/scc"):
        binary = platform / name
        binary.parent.mkdir(parents=True)
        binary.touch()
    return platform


def test_complete_install_passes_validation(tools):
    BinaryManager.validate(tools.parent)
    assert BinaryManager.missing_binaries(tools.parent) == []


@pytest.mark.skipif(os.name != "posix", reason="requires unprivileged symlink creation")
def test_symlink_is_valid_only_while_its_target_exists(tools):
    binary = tools / "ripgrep/rg"
    target = binary.rename(binary.with_name("rg-v1"))
    binary.symlink_to(target.name)
    BinaryManager.validate(tools.parent)

    target.unlink()
    assert BinaryManager.missing_binaries(tools.parent) == ["ripgrep"]
    with pytest.raises(exceptions.FileNotFoundError, match="ripgrep"):
        BinaryManager.validate(tools.parent)


def test_partial_install_reports_all_missing_files(tools):
    (tools / "codegraph/bin/codegraph").unlink()
    (tools / "ripgrep/rg").unlink()

    assert set(BinaryManager.missing_binaries(tools.parent)) == {"codegraph", "ripgrep"}
    with pytest.raises(exceptions.FileNotFoundError, match="codegraph"):
        BinaryManager.validate(tools.parent)


def test_directory_cannot_stand_in_for_a_binary(tools):
    binary = tools / "scc/scc"
    binary.unlink()
    binary.mkdir()

    with pytest.raises(exceptions.FileNotFoundError, match="scc"):
        BinaryManager.validate(tools.parent)


def test_configure_keeps_previous_install_on_validation_failure(tools, monkeypatch):
    config = tools.parent / "config.json"
    previous = '{"binary_path": "/opt/previous"}'
    config.write_text(previous, encoding="utf-8")
    monkeypatch.setattr(BinaryManager, "PERSIST_ROOT", tools.parent)
    monkeypatch.setattr(BinaryManager, "PERSIST_FILE", config)
    (tools / "yasa/yasa").unlink()

    with pytest.raises(exceptions.FileNotFoundError, match="yasa"):
        BinaryManager.configure(tools.parent)
    assert config.read_text(encoding="utf-8") == previous
