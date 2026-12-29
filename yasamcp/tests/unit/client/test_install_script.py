import os
import platform
import shutil
import subprocess
from pathlib import Path
from zipfile import ZipFile

import pytest

from yasa_mcp.util.platform_util import detect_platform

INSTALLER = Path(__file__).resolve().parents[3] / "script" / "install.sh"
TOOLS = ("yasa/yasa", "codegraph/bin/codegraph", "ripgrep/rg", "scc/scc")


@pytest.fixture
def install(tmp_path, monkeypatch):
    if platform.system() != "Darwin" and (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        pytest.skip("requires a supported installer platform")
    if not shutil.which("unzip") or not shutil.which("bash"):
        pytest.skip("requires bash and unzip")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    home = tmp_path / "install"
    monkeypatch.setenv("YASAMCP_HOME", str(home))
    # 模拟 curl -o，重装测试直接使用本地工具包。
    curl = tmp_path / "curl"
    curl.write_text(
        '#!/bin/sh\n'
        'while [ "$1" != "-o" ]; do shift || exit 1; done\n'
        'cp "$HOME/tools.zip" "$2"\n'
    )
    curl.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    cli = tmp_path / "cli.zip"
    with ZipFile(cli, "w") as archive:
        archive.writestr("yasamcp", '#!/bin/sh\ntest "$1" = "--version"\n')

    def run(*args):
        return subprocess.run(
            ["bash", str(INSTALLER), "--skip-path", "--yasamcp", str(cli), *args],
            capture_output=True,
            text=True,
            timeout=15,
        )

    return home, run


@pytest.mark.parametrize("nested", [False, True], ids=["flat", "platform-dir"])
def test_incomplete_update_keeps_installed_tools(tmp_path, install, nested):
    home, run = install
    target = detect_platform()
    prefix = f"{target}/" if nested else ""
    tools = tmp_path / "tools.zip"
    with ZipFile(tools, "w") as archive:
        for name in TOOLS:
            archive.writestr(prefix + name, "original")
    result = run("--tools", str(tools))
    assert result.returncode == 0, result.stderr

    with ZipFile(tools, "w") as archive:
        for name in TOOLS:
            if name != "ripgrep/rg":
                archive.writestr(prefix + name, "replacement")
        archive.writestr(prefix + "ripgrep/", "")
    result = run("--tools", str(tools))

    assert result.returncode != 0
    assert "ripgrep/rg" in result.stderr
    for name in TOOLS:
        assert (home / "tools" / target / name).read_text() == "original"


def test_reinstall_repairs_missing_tool(tmp_path, install):
    home, run = install
    root = home / "tools" / detect_platform()
    for name in TOOLS:
        path = root / name
        path.parent.mkdir(parents=True)
        if name != "ripgrep/rg":
            path.write_text("original")
    with ZipFile(tmp_path / "tools.zip", "w") as archive:
        for name in TOOLS:
            archive.writestr(name, "restored")

    result = run()

    assert result.returncode == 0, result.stderr
    assert (root / "ripgrep/rg").read_text() == "restored"

    # 工具齐全后再次安装不应发起下载。
    (tmp_path / "tools.zip").unlink()
    result = run()
    assert result.returncode == 0, result.stderr
