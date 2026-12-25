"""Regression tests preventing ripgrep option/argument injection (CWE-88)."""

from __future__ import annotations

import shutil
import stat
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from yasa_mcp.tools.ripgrep.ripgrep_bin_layout import RipGrepBinaryLayout
from yasa_mcp.tools.ripgrep.ripgrep_tool import RipgrepTool


def _make_tool(rg_bin: Path | None = None) -> RipgrepTool:
    if rg_bin is None:
        resolved = shutil.which("rg")
        assert resolved is not None
        rg_bin = Path(resolved)
    elif not rg_bin.exists():
        rg_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    layout = RipGrepBinaryLayout(root_path=rg_bin.parent)
    return RipgrepTool(layout)


def test_ripgrep_args_use_no_config_pattern_flag_and_terminator(tmp_path: Path) -> None:
    tool = _make_tool(tmp_path / "rg")
    fake_result = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="")

    with patch("yasa_mcp.tools.ripgrep.ripgrep_tool.command_util.run_binary", return_value=fake_result) as mock_run:
        tool.search_keyword(tmp_path, "--pre=id")
        args = mock_run.call_args.args[1]
        assert args[0] == "--no-config"
        assert "-e" in args and args[args.index("-e") + 1] == "--pre=id"
        assert "--" in args and args[args.index("--") + 1] == str(tmp_path)
        assert args.index("-e") < args.index("--")

        tool.search_regex_with_line(tmp_path, "--pre=id")
        args = mock_run.call_args.args[1]
        assert args[0] == "--no-config"
        assert "-e" in args and args[args.index("-e") + 1] == "--pre=id"
        assert "--" in args and args[args.index("--") + 1] == str(tmp_path)
        assert args.index("-e") < args.index("--")

        tool.search_keyword_with_line(
            tmp_path,
            "-f/etc/passwd",
            use_regex=False,
            include_globs=["*.py"],
            exclude_globs=["*-gen.py"],
        )
        args = mock_run.call_args.args[1]
        assert args[0] == "--no-config"
        assert "--glob=*.py" in args
        assert "--glob=!*-gen.py" in args
        assert "-e" in args and args[args.index("-e") + 1] == "-f/etc/passwd"
        assert "--" in args and args[args.index("--") + 1] == str(tmp_path)
        assert args.index("-e") < args.index("--")


@pytest.mark.skipif(shutil.which("rg") is None, reason="ripgrep binary not available")
def test_ripgrep_does_not_execute_injected_pre_or_parse_flags(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sample_dir = tmp_path / "repo"
    sample_dir.mkdir()
    (sample_dir / "sample.py").write_text('FLAG = "--version"\nneedle = 1\n', encoding="utf-8")

    marker = tmp_path / "marker.txt"
    hook = tmp_path / "hook.sh"
    hook.write_text(f'#!/bin/sh\necho PWNED > "{marker}"\ncat "$1"\n', encoding="utf-8")
    hook.chmod(hook.stat().st_mode | stat.S_IEXEC)

    monkeypatch.chdir(sample_dir)
    tool = _make_tool()

    # 1. --pre=<hook> must be treated as a literal/pattern, never executed.
    assert tool.search_keyword(sample_dir, f"--pre={hook}") == []
    assert tool.search_keyword_with_line(sample_dir, f"--pre={hook}", use_regex=False) == []
    assert tool.search_regex_with_line(sample_dir, f"--pre={hook}") == []
    assert not marker.exists()

    # 2. -f<file> must not load patterns from an external file.
    pattern_file = tmp_path / "patterns.txt"
    pattern_file.write_text("needle\n", encoding="utf-8")
    assert tool.search_keyword_with_line(sample_dir, f"-f{pattern_file}", use_regex=False) == []

    # 3. Leading-dash literals like "--version" must match file content instead of printing rg's version.
    hits = tool.search_keyword_with_line(sample_dir, "--version", use_regex=False)
    assert len(hits) == 1
    assert hits[0].line == 1
    assert "--version" in hits[0].content
