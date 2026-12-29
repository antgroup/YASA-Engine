"""Read-only inspection of the native tool layout, independent of project caches."""

import json
import os
from pathlib import Path

import click

from yasa_mcp.core import exceptions
from yasa_mcp.layout.binary_layout import BinaryLayout


def inspect_tools(root: Path) -> dict:
    """Check all primary executables without launching or modifying them."""
    errors = {}
    tools = {}
    try:
        layout = BinaryLayout.from_root(root)
    except (exceptions.YasaMcpError, OSError, ValueError) as exc:
        return {"ok": False, "root": str(root), "tools": {}, "errors": {"layout": str(exc)}}

    for name, tool, attr in (
        ("yasa", layout.yasa, "yasa_bin"),
        ("codegraph", layout.codegraph, "codegraph_bin"),
        ("ripgrep", layout.ripgrep, "rg_bin"),
        ("scc", layout.scc, "scc_bin"),
    ):
        try:
            path = getattr(tool, attr)
            tools[name] = str(path)
            if not path.is_file():
                errors[name] = f"Not a regular file: {path}"
            elif not os.access(path, os.X_OK):
                errors[name] = f"Not executable: {path}"
        except (exceptions.YasaMcpError, OSError, ValueError) as exc:
            errors[name] = str(exc)
    return {"ok": not errors, "root": str(root), "tools": tools, "errors": errors}


@click.command()
@click.option("-b", "--bin", "bin_dir", type=click.Path(path_type=Path),
              help="仅检查指定的引擎根目录，不保存路径")
@click.option("-j", "--json", "json_output", is_flag=True, help="以 JSON 格式输出诊断结果")
def doctor(bin_dir: Path | None, json_output: bool) -> None:
    """检查查询使用的原生工具文件及执行权限，不启动引擎或修改配置。"""
    from yasa_mcp.core.binary_manager import BinaryManager

    root = BinaryManager.resolve_override(bin_dir) if bin_dir else BinaryManager.read_persisted_path()
    report = inspect_tools(root)
    if json_output:
        click.echo(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        click.echo(f"Binary root: {report['root']}")
        for name, path in report["tools"].items():
            if name not in report["errors"]:
                click.echo(f"[OK] {name}  {path}")
        for name, error in report["errors"].items():
            click.echo(f"[FAIL] {name}  {error}")
    if not report["ok"]:
        raise click.exceptions.Exit(1)
