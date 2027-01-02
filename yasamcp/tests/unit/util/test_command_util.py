"""Subprocess cleanup regression tests using only test-owned processes."""

import ctypes
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from unittest.mock import Mock

import pytest

from yasa_mcp.core import exceptions
from yasa_mcp.util import command_util


@pytest.mark.parametrize("process", [None, Mock(returncode=0)])
def test_cleanup_skips_missing_or_completed_process(monkeypatch, process):
    run = Mock()
    monkeypatch.setattr(command_util.subprocess, "run", run)
    command_util._kill_process_tree(process)
    run.assert_not_called()


def test_windows_cleanup_uses_taskkill_tree_flags(monkeypatch):
    process = Mock(returncode=None, pid=12345)
    run = Mock(return_value=subprocess.CompletedProcess([], 0))
    monkeypatch.setattr(command_util.sys, "platform", "win32")
    monkeypatch.setattr(command_util.subprocess, "run", run)
    monkeypatch.setenv("SystemRoot", str(Path("test-windows").absolute()))
    command_util._kill_process_tree(process, timeout=2)
    args, kwargs = run.call_args
    assert Path(args[0][0]) == Path(os.environ["SystemRoot"]) / "System32" / "taskkill.exe"
    assert args[0][1:] == ["/PID", "12345", "/T", "/F"]
    assert kwargs["timeout"] == 2
    assert kwargs.get("shell", False) is False
    process.wait.assert_called_once_with(timeout=2)
    process.kill.assert_not_called()


@pytest.mark.parametrize("error", [
    FileNotFoundError("taskkill unavailable"),
    subprocess.TimeoutExpired("taskkill", 2),
])
def test_windows_cleanup_falls_back_when_taskkill_fails(monkeypatch, error):
    process = Mock(returncode=None, pid=12345)
    monkeypatch.setattr(command_util.sys, "platform", "win32")
    monkeypatch.setattr(command_util.subprocess, "run", Mock(side_effect=error))
    command_util._kill_process_tree(process, timeout=2)
    process.kill.assert_called_once_with()
    process.wait.assert_called_once_with(timeout=3)


def test_windows_cleanup_falls_back_if_target_does_not_exit(monkeypatch):
    process = Mock(returncode=None, pid=12345)
    process.wait.side_effect = [subprocess.TimeoutExpired("child", 2), None]
    monkeypatch.setattr(command_util.sys, "platform", "win32")
    monkeypatch.setattr(command_util.subprocess, "run",
                        Mock(return_value=subprocess.CompletedProcess([], 1)))
    command_util._kill_process_tree(process, timeout=2)
    process.kill.assert_called_once_with()
    assert process.wait.call_count == 2


def test_windows_cleanup_tolerates_exit_race(monkeypatch):
    process = Mock(returncode=None, pid=12345)
    process.kill.side_effect = ProcessLookupError()
    monkeypatch.setattr(command_util.sys, "platform", "win32")
    monkeypatch.setattr(command_util.subprocess, "run", Mock(side_effect=OSError()))
    command_util._kill_process_tree(process)
    process.wait.assert_called_once_with(timeout=3)


def test_posix_cleanup_sends_sigterm_to_group(monkeypatch):
    process = Mock(returncode=None, pid=12345)
    killpg = Mock()
    monkeypatch.setattr(command_util.sys, "platform", "linux")
    monkeypatch.setattr(command_util.os, "getpgid", Mock(return_value=12345), raising=False)
    monkeypatch.setattr(command_util.os, "killpg", killpg, raising=False)
    command_util._kill_process_tree(process, timeout=2)
    killpg.assert_called_once_with(12345, signal.SIGTERM)
    process.wait.assert_called_once_with(timeout=2)


def test_posix_cleanup_escalates_to_sigkill(monkeypatch):
    process = Mock(returncode=None, pid=12345)
    process.wait.side_effect = [subprocess.TimeoutExpired("child", 2), None]
    killpg = Mock()
    monkeypatch.setattr(command_util.sys, "platform", "linux")
    monkeypatch.setattr(command_util.os, "getpgid", Mock(return_value=12345), raising=False)
    monkeypatch.setattr(command_util.os, "killpg", killpg, raising=False)
    monkeypatch.setattr(command_util.signal, "SIGKILL", 9, raising=False)
    command_util._kill_process_tree(process, timeout=2)
    assert [call.args for call in killpg.call_args_list] == [(12345, signal.SIGTERM), (12345, 9)]


@pytest.mark.parametrize("exit_code", [0, 7])
def test_run_binary_keeps_output_and_exit_status(exit_code):
    result = command_util.run_binary(
        Path(sys.executable),
        ["-c", f"import sys; print('stdout-ok'); print('stderr-ok', file=sys.stderr); sys.exit({exit_code})"],
        timeout=5,
        log_stdout=False,
    )
    assert result.returncode == exit_code
    assert result.stdout.strip() == "stdout-ok"
    assert result.stderr.strip() == "stderr-ok"


def test_run_binary_timeout_preserves_error_and_reaps_child(monkeypatch):
    original_popen = subprocess.Popen
    children = []

    def track_child(*args, **kwargs):
        process = original_popen(*args, **kwargs)
        if str(args[0][0]) == str(sys.executable):
            children.append(process)
        return process

    monkeypatch.setattr(command_util.subprocess, "Popen", track_child)
    try:
        with pytest.raises(exceptions.ToolTimeoutError):
            command_util.run_binary(
                Path(sys.executable), ["-c", "import time; time.sleep(30)"],
                timeout=0.2, log_stdout=False,
            )
        assert len(children) == 1
        assert children[0].poll() is not None
    finally:
        for process in children:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=5)


def test_run_binary_preserves_wrapped_error_during_windows_cleanup(monkeypatch):
    process = Mock(returncode=None, pid=12345)
    process.communicate.side_effect = UnicodeError("invalid child output")
    monkeypatch.setattr(command_util.sys, "platform", "win32")
    monkeypatch.setattr(command_util.subprocess, "Popen", Mock(return_value=process))
    monkeypatch.setattr(command_util.subprocess, "run", Mock(side_effect=OSError()))
    with pytest.raises(exceptions.InvalidToolError, match="UnicodeError"):
        command_util.run_binary(Path(sys.executable), [], timeout=1, log_stdout=False)
    process.kill.assert_called_once_with()
    process.wait.assert_called_once_with(timeout=3)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows process handles")
def test_windows_cleanup_terminates_parent_and_grandchild(tmp_path):
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    pid_path = tmp_path / "grandchild.pid"
    parent_code = (
        "import subprocess, sys, time; from pathlib import Path; "
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"ready = Path({str(pid_path)!r}); "
        "staging = ready.with_suffix('.tmp'); staging.write_text(str(child.pid)); "
        "staging.replace(ready); "
        "time.sleep(30)"
    )
    parent = subprocess.Popen([sys.executable, "-c", parent_code])
    handle = None
    try:
        deadline = time.monotonic() + 10
        while not pid_path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert pid_path.exists(), "test grandchild did not start"
        grandchild_pid = int(pid_path.read_text())
        # SYNCHRONIZE and PROCESS_TERMINATE, held before cleanup to avoid PID reuse.
        handle = kernel32.OpenProcess(0x00100001, False, grandchild_pid)
        assert handle, ctypes.get_last_error()
        assert kernel32.WaitForSingleObject(handle, 0) == 258
        command_util._kill_process_tree(parent)
        assert parent.poll() is not None
        assert kernel32.WaitForSingleObject(handle, 5000) == 0
    finally:
        if handle:
            if kernel32.WaitForSingleObject(handle, 0) == 258:
                kernel32.TerminateProcess(handle, 1)
                kernel32.WaitForSingleObject(handle, 5000)
            kernel32.CloseHandle(handle)
        if parent.poll() is None:
            # Best effort tree cleanup only for the parent created by this test.
            subprocess.run(["taskkill", "/PID", str(parent.pid), "/T", "/F"],
                           capture_output=True, timeout=5, check=False)
            if parent.poll() is None:
                parent.kill()
        parent.wait(timeout=5)
