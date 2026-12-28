"""Security hardening regression tests for yasamcp.

Covers:
1. Unsafe pickle deserialization removal in YasaTool.parse_callgraph_report (CWE-502).
2. Project-root path traversal / symlink boundary checks in file_util (CWE-22).
3. Safe loopback default bind host (127.0.0.1) for HTTP/SSE transports (CWE-668).
"""

from __future__ import annotations

import json
import os
import pickle
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

from yasa_mcp.bin.yasa_client import cli as yasa_cli
from yasa_mcp.server import main as server_main
from yasa_mcp.tools.yasa.yasa_bin_layout import YasaBinaryLayout
from yasa_mcp.tools.yasa.yasa_tool import YasaTool
from yasa_mcp.util import file_util


@dataclass(frozen=True)
class _DummyLocation:
    file_path: Path
    start_line: int = 1
    start_column: int = 1
    end_line: int = 1
    end_column: int = 10


class _ExploitPayload:
    """Pickle gadget that creates a marker file if unpickled."""

    def __init__(self, marker: Path):
        self.marker = str(marker)

    def __reduce__(self):
        return (Path.write_text, (Path(self.marker), "pwned"))


def _sample_callgraph_payload(project_root: Path) -> dict:
    source_file = str(project_root / "src" / "App.java")
    return {
        "nodes": {
            "n1": {
                "id": "n1",
                "fullName": "com.example.App.main",
                "funcDef": {
                    "name": "main",
                    "loc": {
                        "sourcefile": source_file,
                        "start": {"line": 3, "column": 1},
                        "end": {"line": 10, "column": 1},
                    },
                },
            }
        },
        "edges": {
            "e1": {
                "id": "e1",
                "sourceNodeId": "n1",
                "targetNodeId": "n1",
                "callSite": {"loc": {}},
            }
        },
    }


def _make_yasa_tool(tmp_path: Path) -> YasaTool:
    fake_bin = tmp_path / "yasa"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    layout = YasaBinaryLayout(root_path=tmp_path)
    return YasaTool(layout)


class TestCallgraphDeserializationSafety:
    def test_malicious_pickle_cache_is_never_loaded(self, tmp_path: Path):
        project_root = tmp_path / "demo-app"
        project_root.mkdir()
        report_dir = tmp_path / "report"
        report_dir.mkdir()

        callgraph_path = report_dir / "callgraph.json"
        callgraph_path.write_text(
            json.dumps(_sample_callgraph_payload(project_root)),
            encoding="utf-8",
        )

        marker = tmp_path / "rce_triggered.txt"
        pkl_path = callgraph_path.with_suffix(".json.pkl")
        with open(pkl_path, "wb") as f:
            pickle.dump(_ExploitPayload(marker), f)

        tool = _make_yasa_tool(tmp_path)
        graph = tool.parse_callgraph_report(callgraph_path, project_root)

        assert not marker.exists(), "Malicious .json.pkl must never be unpickled"
        assert "n1" in graph.nodes
        assert graph.nodes["n1"].funcDef.loc.sourcefile == "src/App.java"
        assert graph.edges["e1"].callSite.loc is None

    def test_json_cache_roundtrip_and_invalidation(self, tmp_path: Path):
        project_root = tmp_path / "demo-app"
        project_root.mkdir()
        report_dir = tmp_path / "report"
        report_dir.mkdir()

        callgraph_path = report_dir / "callgraph.json"
        payload = _sample_callgraph_payload(project_root)
        callgraph_path.write_text(json.dumps(payload), encoding="utf-8")

        tool = _make_yasa_tool(tmp_path)
        first = tool.parse_callgraph_report(callgraph_path, project_root)
        cache_path = callgraph_path.with_suffix(".cache.json")
        assert cache_path.is_file()
        assert not callgraph_path.with_suffix(".json.pkl").exists()

        # Reloading should hit the JSON cache cleanly
        second = tool.parse_callgraph_report(callgraph_path, project_root)
        assert second.model_dump() == first.model_dump()

        # Updating callgraph.json must invalidate the JSON cache
        payload["nodes"]["n2"] = {
            "id": "n2",
            "fullName": "com.example.App.helper",
            "funcDef": "helper",
        }
        callgraph_path.write_text(json.dumps(payload), encoding="utf-8")
        stat = callgraph_path.stat()
        os.utime(callgraph_path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000))

        third = tool.parse_callgraph_report(callgraph_path, project_root)
        assert set(third.nodes.keys()) == {"n1", "n2"}

    def test_json_cache_isolated_across_project_paths(self, tmp_path: Path):
        project_root = tmp_path / "demo-app"
        project_root.mkdir()
        callgraph_path = tmp_path / "callgraph.json"
        callgraph_path.write_text(
            json.dumps(_sample_callgraph_payload(project_root)),
            encoding="utf-8",
        )

        tool = _make_yasa_tool(tmp_path)
        graph_without_root = tool.parse_callgraph_report(callgraph_path, None)
        assert Path(graph_without_root.nodes["n1"].funcDef.loc.sourcefile).is_absolute()

        graph_with_root = tool.parse_callgraph_report(callgraph_path, project_root)
        assert graph_with_root.nodes["n1"].funcDef.loc.sourcefile == "src/App.java"

    def test_corrupted_json_cache_falls_back_safely(self, tmp_path: Path):
        project_root = tmp_path / "demo-app"
        project_root.mkdir()
        callgraph_path = tmp_path / "callgraph.json"
        callgraph_path.write_text(
            json.dumps(_sample_callgraph_payload(project_root)),
            encoding="utf-8",
        )
        cache_path = callgraph_path.with_suffix(".cache.json")
        cache_path.write_text("{not valid json", encoding="utf-8")

        tool = _make_yasa_tool(tmp_path)
        graph = tool.parse_callgraph_report(callgraph_path, project_root)
        assert "n1" in graph.nodes


class TestProjectPathBoundaries:
    @pytest.fixture
    def workspace(self, tmp_path: Path):
        project = tmp_path / "project"
        project.mkdir()
        inside = project / "src" / "hello.py"
        inside.parent.mkdir(parents=True)
        inside.write_text("line1\nline2\nline3\n", encoding="utf-8")

        outside = tmp_path / "secret.txt"
        outside.write_text("TOP_SECRET_LINE1\nTOP_SECRET_LINE2\n", encoding="utf-8")

        escape_link = project / "src" / "escape.py"
        escape_link.symlink_to(outside)

        return project, inside, outside, escape_link

    def test_allows_files_inside_project(self, workspace):
        project, inside, _, _ = workspace
        loc = _DummyLocation(file_path=Path("src/hello.py"), start_line=1, end_line=2)

        assert "line1" in file_util.get_file_content_by_lines(project, loc, total_line=2)
        assert "line2" in file_util.get_file_content_by_location(project, loc)
        assert file_util.get_file_content_by_line_range(project, "src/hello.py", 1, 2) == "line1\nline2"
        assert "line3" in file_util.get_project_file_content(project, "src/hello.py")

    def test_blocks_parent_traversal(self, workspace):
        project, _, _, _ = workspace
        loc = _DummyLocation(file_path=Path("../secret.txt"), start_line=1, end_line=2)

        assert file_util.get_file_content_by_lines(project, loc, total_line=2) == ""
        assert file_util.get_file_content_by_location(project, loc) == ""
        assert file_util.get_file_content_by_line_range(project, "../secret.txt", 1, 2) == ""
        assert file_util.get_project_file_content(project, "../secret.txt") == ""

    def test_blocks_absolute_path_outside_project(self, workspace):
        project, _, outside, _ = workspace
        loc = _DummyLocation(file_path=outside, start_line=1, end_line=2)

        assert file_util.get_file_content_by_lines(project, loc, total_line=2) == ""
        assert file_util.get_file_content_by_location(project, loc) == ""
        assert file_util.get_file_content_by_line_range(project, outside, 1, 2) == ""
        assert file_util.get_project_file_content(project, outside) == ""

    def test_blocks_symlink_escaping_project(self, workspace):
        project, _, _, _ = workspace
        loc = _DummyLocation(file_path=Path("src/escape.py"), start_line=1, end_line=2)

        assert file_util.get_file_content_by_lines(project, loc, total_line=2) == ""
        assert file_util.get_file_content_by_location(project, loc) == ""
        assert file_util.get_file_content_by_line_range(project, "src/escape.py", 1, 2) == ""
        assert file_util.get_project_file_content(project, "src/escape.py") == ""

    def test_default_virtual_location_returns_empty(self, workspace):
        project, _, _, _ = workspace
        loc = _DummyLocation(file_path=Path("default"), start_line=1, end_line=1)
        assert file_util.get_file_content_by_location(project, loc) == ""


class TestDefaultHttpBindHost:
    def test_server_main_defaults_host_to_loopback(self):
        host_param = next(p for p in server_main.params if p.name == "host")
        assert host_param.default == "127.0.0.1"

    def test_cli_server_subcommand_defaults_host_to_loopback(self):
        server_cmd = yasa_cli.commands["server"]
        host_param = next(p for p in server_cmd.params if p.name == "host")
        assert host_param.default == "127.0.0.1"

    def test_cli_server_allows_explicit_host_override(self, monkeypatch):
        fake_mcp = MagicMock()
        monkeypatch.setattr("yasa_mcp.server.mcp", fake_mcp)
        monkeypatch.setattr("yasa_mcp.core.binary_manager.BinaryManager.load_from_persisted", lambda: None)

        runner = CliRunner()
        res_default = runner.invoke(yasa_cli, ["server", "-t", "sse"], env={"YASA_MCP_HOST": ""})
        assert res_default.exit_code == 0
        fake_mcp.run.assert_called_with(transport="sse", host="127.0.0.1", port=8000)

        fake_mcp.reset_mock()
        res_override = runner.invoke(yasa_cli, ["server", "-t", "sse", "--host", "0.0.0.0"])
        assert res_override.exit_code == 0
        fake_mcp.run.assert_called_with(transport="sse", host="0.0.0.0", port=8000)

        fake_mcp.reset_mock()
        res_env = runner.invoke(
            yasa_cli,
            ["server", "-t", "streamable-http"],
            env={"YASA_MCP_HOST": "0.0.0.0"},
        )
        assert res_env.exit_code == 0
        fake_mcp.run.assert_called_with(transport="streamable-http", host="0.0.0.0", port=8000)
