import os
import stat
from unittest.mock import patch

import pytest

from yasa_mcp.util import command_util


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX file permissions")
def test_running_private_tool_keeps_owner_only_permissions(tmp_path):
    binary = tmp_path / "tool"
    binary.write_text('#!/bin/sh\necho "$1"\n', encoding="utf-8")
    binary.chmod(0o700)
    if not os.access(binary, os.X_OK):
        pytest.skip("temporary directory does not allow execution")

    assert command_util.check_binary_available(binary)
    assert stat.S_IMODE(binary.stat().st_mode) == 0o700

    result = command_util.run_binary(binary, ["status"], timeout=10)
    assert result.stdout.strip() == "status"
    assert stat.S_IMODE(binary.stat().st_mode) == 0o700


def test_version_check_accepts_read_only_executable(tmp_path):
    binary = tmp_path / "tool"
    binary.touch(mode=0o755)

    with patch("os.chmod", side_effect=PermissionError), patch("subprocess.run") as run:
        run.return_value.returncode = 0
        run.return_value.stdout = "1.0"
        assert command_util.check_binary_available(binary)
        assert run.call_args.args[0] == [binary, "--version"]


def test_run_preserves_existing_execute_permissions(tmp_path):
    binary = tmp_path / "tool"
    binary.touch(mode=0o700)

    with patch("os.chmod", side_effect=PermissionError), patch("subprocess.Popen") as popen:
        popen.return_value.communicate.return_value = ("ok", "")
        popen.return_value.returncode = 0
        result = command_util.run_binary(binary, ["status"], timeout=10)
        assert result.stdout == "ok"
        assert popen.call_args.args[0] == [str(binary), "status"]


def test_missing_execute_permission_is_restored(tmp_path):
    binary = tmp_path / "tool"
    binary.touch()

    with patch("os.access", return_value=False), patch("os.chmod") as chmod, patch("subprocess.run") as run:
        run.return_value.returncode = 0
        run.return_value.stdout = "1.0"
        assert command_util.check_binary_available(binary)
        chmod.assert_called_once_with(binary, 0o755)
