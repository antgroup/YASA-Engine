"""Exercise realtime function search against real ASTs before the cache is ready."""

import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from yasa_mcp.core.cache_status import CacheStatusMask
from yasa_mcp.service import code_search_service
from yasa_mcp.service.realtime import realtime_code_search_service as search
from yasa_mcp.tools.ripgrep import ripgrep_tool


@pytest.fixture
def project(tmp_path, monkeypatch):
    for filename, source in {
        "a.py": "def fetch(): pass\ndef load12(): pass\n",
        "b.py": "def save(): pass\n",
        "c.py": "def fetch(): pass\n",
        "d.py": "def save_extra(): pass\n",
    }.items():
        (tmp_path / filename).write_text(source, encoding="utf-8")

    # Apply the candidate pattern to source text, then parse real ASTs.
    def candidates(root, pattern, *args, **kwargs):
        return [
            p for p in sorted(root.iterdir())
            if re.search(pattern, p.read_text(encoding="utf-8"))
        ]

    tool = SimpleNamespace(search_regex_files=candidates)
    monkeypatch.setattr(search, "get_ripgrep_tool", lambda: tool)
    monkeypatch.setattr(search, "ripgrep_search_files", candidates)
    return tmp_path


def _query(project, name="", **options):
    rows = search.realtime_get_function_by_name(project, "python", name, **options)
    return [row.function_fqn for row in rows]


@pytest.mark.anyio
async def test_repo_only_service_accepts_name_list(project):
    context = MagicMock()
    context.project_path = project
    context.is_cache_ready.side_effect = lambda mask: mask == CacheStatusMask.REPO
    context.get_project_main_language.return_value = "python"
    result = await code_search_service.get_function_by_name(context, name=["save", "fetch"])
    assert [row.function_fqn for row in result.results] == ["a.fetch", "b.save", "c.fetch"]


def test_qualified_names_only(project):
    assert _query(project, function_fqn=["a.fetch", "b::save"]) == ["a.fetch", "b.save"]


def test_mixed_selectors_are_unioned_before_pagination(project):
    options = dict(function_fqn=["c.fetch", "b.save"], offset=1, max_results=2)
    assert _query(project, ["fetch", " fetch ", ""], **options) == ["b.save", "c.fetch"]


def test_empty_selectors_do_not_match_everything(project):
    assert _query(project, [" ", ""]) == []


@pytest.mark.parametrize(
    ("patterns", "expected"),
    [
        (["^fetch$", "^save$"], ["a.fetch", "b.save", "c.fetch"]),
        (["^save", "^save$"], ["b.save", "d.save_extra"]),
        ("^(fetch|save)$", ["a.fetch", "b.save", "c.fetch"]),
        (r"^load\d+$", ["a.load12"]),
        ("^save(_extra)?$", ["b.save", "d.save_extra"]),
        (r"^.*oad.*$", ["a.load12"]),
        (["(?P<part>fetch)", "(?P<part>load)"], ["a.fetch", "a.load12", "c.fetch"]),
        ("(?i)^FETCH$", ["a.fetch", "c.fetch"]),
    ],
)
def test_regex_selectors(project, patterns, expected):
    assert _query(project, patterns, use_regex=True) == expected


def test_fqn_regex_is_matched_against_the_full_name(project):
    assert _query(project, function_fqn=[r"^c\.fetch$"], use_regex=True) == ["c.fetch"]


def test_overloads_remain_distinct(project):
    path = project / "Example.java"
    path.write_text("class Example { void run() {} void run(int n) {} }", encoding="utf-8")
    rows = search.realtime_get_function_by_name(project, "java", ["run", "run"])
    assert [row.function_signature for row in rows] == ["void run()", "void run(int n)"]


def test_single_name_with_owner_still_narrows_results(project):
    assert _query(project, "fetch", function_fqn="a.fetch") == ["a.fetch"]


def test_ripgrep_keeps_both_javascript_extensions(tmp_path, monkeypatch):
    binary = shutil.which("rg")
    if not binary:
        pytest.skip("requires ripgrep")
    (tmp_path / "one.js").write_text("function fetch() {}", encoding="utf-8")
    (tmp_path / "two.ts").write_text("function save(): void {}", encoding="utf-8")
    (tmp_path / "other.txt").write_text("function save() {}", encoding="utf-8")

    def run(executable, args, timeout, **kwargs):
        return subprocess.run([executable, *args], capture_output=True, text=True, timeout=timeout)

    tool = ripgrep_tool.RipgrepTool(SimpleNamespace(rg_bin=Path(binary)))
    monkeypatch.setattr(ripgrep_tool.command_util, "run_binary", run)
    monkeypatch.setattr(search, "get_ripgrep_tool", lambda: tool)
    rows = search.realtime_get_function_by_name(tmp_path, "javascript", ["save", "fetch"])
    assert [row.function_fqn for row in rows] == ["one.fetch", "two.save"]
