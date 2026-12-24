from __future__ import annotations

from pathlib import Path
import re
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from click.testing import CliRunner

from yasa_mcp.core.exceptions import InvalidToolError
from yasa_mcp.service import code_search_service
from yasa_mcp.tools.ripgrep.ripgrep_module import FileLineResult
from yasa_mcp.tools.ripgrep.ripgrep_tool import RipgrepTool
from yasa_mcp.util import command_util


@pytest.fixture
def backend(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    run = MagicMock(return_value=subprocess.CompletedProcess([], 1, "", ""))
    monkeypatch.setattr(command_util, "run_binary", run)
    return RipgrepTool(SimpleNamespace(rg_bin=tmp_path / "rg")), run


def patterns(run: MagicMock) -> list[str]:
    args = run.call_args.args[1]
    return [args[index + 1] for index, arg in enumerate(args) if arg == "-e"]


@pytest.mark.parametrize("keywords", [["foo"], ["foo", "bar|baz"], ("foo", "bar|baz")])
@pytest.mark.parametrize("use_regex", [False, True])
def test_batch_keywords_build_scoped_alternations(backend, tmp_path, keywords, use_regex):
    tool, run = backend
    assert tool.search_keywords_with_line(tmp_path, keywords, use_regex=use_regex) == []
    branches = [f"(?:{value})" if use_regex else re.escape(value) for value in keywords]
    assert patterns(run) == ["(?:" + "|".join(branches) + ")"]
    expected_calls = len(keywords) + 1 if use_regex else 1
    assert run.call_count == expected_calls
    if use_regex:
        assert [call.args[1][2] for call in run.call_args_list[:-1]] == list(keywords)


def test_regex_flags_and_alternation_stay_in_their_own_branch(backend, tmp_path):
    tool, run = backend
    tool.search_keywords_with_line(tmp_path, ["(?i)foo|bar", "^BAZ$"], use_regex=True)
    assert patterns(run) == ["(?:(?:(?i)foo|bar)|(?:^BAZ$))"]


def test_literals_escape_regex_metacharacters(backend, tmp_path):
    tool, run = backend
    tool.search_keywords_with_line(tmp_path, ["a.b", "(", "x|y"])
    assert patterns(run) == [r"(?:a\.b|\(|x\|y)"]


def test_empty_batch_does_not_invoke_ripgrep(backend, tmp_path):
    tool, run = backend
    assert tool.search_keywords_with_line(tmp_path, [""]) == []
    run.assert_not_called()


def test_validation_files_are_removed_after_success(backend, tmp_path):
    tool, run = backend
    tool.search_keywords_with_line(tmp_path, ["foo", "bar"], use_regex=True)
    validation_paths = [Path(call.args[1][-1]) for call in run.call_args_list[:-1]]
    assert validation_paths
    assert all(not path.exists() for path in validation_paths)


def test_validation_files_are_removed_after_failure(backend, tmp_path):
    tool, run = backend
    run.return_value = subprocess.CompletedProcess([], 2, "", "regex parse error: unclosed group")
    with pytest.raises(InvalidToolError, match="selector"):
        tool.search_keywords_with_line(tmp_path, ["("], use_regex=True)
    assert not Path(run.call_args.args[1][-1]).exists()


def test_options_and_dash_prefixed_patterns_are_passed_safely(backend, tmp_path):
    tool, run = backend
    tool.search_keyword_with_line(tmp_path, "--version", include_globs=["*.py"], exclude_globs=["vendor/**"])
    args = run.call_args.args[1]
    assert patterns(run) == ["--version"]
    assert args[-2:] == ["--", str(tmp_path)]
    assert args[args.index("--glob") + 1] == "*.py"
    assert "!vendor/**" in args
    assert "-F" in args


@pytest.fixture
def context(backend, tmp_path):
    tool, _ = backend
    value = MagicMock()
    value.project_path = tmp_path
    value.is_cache_ready.return_value = True
    value.get_tool.return_value = tool
    return value


@pytest.mark.anyio
@pytest.mark.parametrize("keyword", [r"\p{L}+", [r"\p{L}+"], [r"\p{L}+", r"\d+"]])
async def test_rust_unicode_regex_reaches_ripgrep(context, backend, keyword):
    _, run = backend
    result = await code_search_service.get_file_by_keyword(context, keyword, use_regex=True)
    assert result.results == []
    expected = [keyword] if isinstance(keyword, str) else ["(?:" + "|".join(f"(?:{value})" for value in keyword) + ")"]
    assert patterns(run) == expected


@pytest.mark.anyio
@pytest.mark.parametrize("keyword", ["(", ["("], ["foo", "("], ["(", ")"], "(?=foo)"])
async def test_ripgrep_syntax_errors_are_explicit(context, backend, keyword):
    _, run = backend
    def reject_invalid(binary, args, timeout, **kwargs):
        selected = args[args.index("--regexp") + 1] if "--regexp" in args else args[args.index("-e") + 1]
        if selected in {"(", ")", "(?=foo)"}:
            return subprocess.CompletedProcess([], 2, "", "regex parse error: invalid expression")
        return subprocess.CompletedProcess([], 1, "", "")

    run.side_effect = reject_invalid
    with pytest.raises(InvalidToolError, match="regex parse error: invalid expression"):
        await code_search_service.get_file_by_keyword(context, keyword, use_regex=True)
    assert run.called


@pytest.mark.anyio
@pytest.mark.parametrize("keyword", ["foo", ["foo"], ["foo", "bar"]])
@pytest.mark.parametrize("use_regex", [False, True])
async def test_service_preserves_successful_keyword_results(context, backend, monkeypatch, keyword, use_regex):
    tool, _ = backend
    source = context.project_path / "example.py"
    source.write_text("foo = 1\n", encoding="utf-8")
    hits = [FileLineResult(file_path=source, line=1, content="foo = 1")]
    search = MagicMock(return_value=hits)
    monkeypatch.setattr(tool, "search_keyword_with_line", search)
    result = await code_search_service.get_file_by_keyword(context, keyword, use_regex=use_regex)
    assert result.results[0].file_path == "example.py"
    assert result.results[0].matches[0].line == 1
    assert "foo = 1" in result.results[0].matches[0].content
    search.assert_called_once()


def test_cli_surfaces_invalid_tool_errors(monkeypatch, tmp_path):
    from yasa_mcp.bin import yasa_client

    monkeypatch.setattr(yasa_client, "_setup_global_config", lambda: None)
    monkeypatch.setattr(yasa_client, "load_project", lambda *args: None)
    monkeypatch.setattr(yasa_client, "_call_tool", AsyncMock(side_effect=InvalidToolError("regex parse error: unclosed group")))
    result = CliRunner().invoke(yasa_client.cli, [
        "keywords", "--project", str(tmp_path), "(", "--use-regex",
    ])
    assert result.exit_code == 1
    assert "Error: regex parse error: unclosed group" in result.output
