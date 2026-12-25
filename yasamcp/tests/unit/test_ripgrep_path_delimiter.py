import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from yasa_mcp.tools.ripgrep.ripgrep_tool import RipgrepTool
from yasa_mcp.util import command_util


@pytest.mark.parametrize("method", ["search_keyword_with_line", "search_regex_with_line"])
@pytest.mark.parametrize("path", [r"C:\repo\main.py", "src/part:12:file.py", "src/main.py"])
def test_filename_delimiter_and_content(tmp_path, monkeypatch, method, path):
    def run(binary, args, timeout, **kwargs):
        separator = "\0" if "--null" in args else ":"
        output = f"{path}{separator}3:result: value\n{path}{separator}4:next: line\n"
        return subprocess.CompletedProcess(args, 0, output, "")

    monkeypatch.setattr(command_util, "run_binary", run)
    tool = RipgrepTool(SimpleNamespace(rg_bin=tmp_path / "rg"))
    hits = getattr(tool, method)(tmp_path, "result")
    assert [(hit.file_path, hit.line, hit.content) for hit in hits] == [
        (Path(path), 3, "result: value"), (Path(path), 4, "next: line")
    ]


@pytest.mark.skipif(not shutil.which("rg"), reason="ripgrep not installed")
def test_single_file_reports_its_path(tmp_path, monkeypatch):
    source = tmp_path / "sample.py"
    source.write_text("first\nneedle: detail\n")

    def run(binary, args, timeout, **kwargs):
        return subprocess.run([binary, *args], capture_output=True, text=True, timeout=timeout, **kwargs)

    monkeypatch.setattr(command_util, "run_binary", run)
    tool = RipgrepTool(SimpleNamespace(rg_bin=Path(shutil.which("rg"))))
    hit, = tool.search_keyword_with_line(source, "needle")
    assert (hit.file_path, hit.line, hit.content) == (source, 2, "needle: detail")
