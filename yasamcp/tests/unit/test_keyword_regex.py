from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

from yasa_mcp.bin import tools_service, yasa_client
from yasa_mcp.core.exceptions import InvalidParameterError, InvalidToolError
from yasa_mcp.service.code_search_service import get_file_by_keyword
from yasa_mcp.tools.ripgrep.ripgrep_bin_layout import RipGrepBinaryLayout
from yasa_mcp.tools.ripgrep.ripgrep_tool import RipgrepTool
from yasa_mcp.util import command_util


@pytest.fixture
def search_context(tmp_path, monkeypatch):
    (tmp_path / "rg").touch()
    tool = RipgrepTool(RipGrepBinaryLayout(root_path=tmp_path))
    context = MagicMock(project_path=Path("project"))
    context.is_cache_ready.return_value = True
    context.get_tool.return_value = tool
    run = MagicMock()
    monkeypatch.setattr(command_util, "run_binary", run)
    return context, run


@pytest.mark.anyio
@pytest.mark.parametrize("keyword", ["(", ["foo", "("], "(?=foo)"])
async def test_invalid_regex_reports_ripgrep_error(search_context, keyword):
    context, run = search_context
    run.return_value = CompletedProcess([], 2, "", "regex parse error: invalid pattern")
    with pytest.raises(InvalidParameterError, match="regex parse error"):
        await get_file_by_keyword(context, keyword=keyword, use_regex=True)


@pytest.mark.anyio
async def test_ripgrep_unicode_class_reaches_search(search_context):
    context, run = search_context
    run.return_value = CompletedProcess([], 1, "", "")
    result = await get_file_by_keyword(context, keyword=r"\p{L}+", use_regex=True)
    assert result.results == []
    assert r"\p{L}+" in run.call_args.args[1]


@pytest.mark.anyio
@pytest.mark.parametrize("use_regex", [True, False])
async def test_batch_passes_each_selector_to_ripgrep(search_context, use_regex):
    context, run = search_context
    run.return_value = CompletedProcess([], 1, "", "")
    patterns = ["(?i)foo", "-bar", "a.b"]
    await get_file_by_keyword(context, keyword=patterns, use_regex=use_regex)
    run.assert_called_once()
    args = run.call_args.args[1]
    assert ("-F" in args) == (not use_regex)
    assert [args[i + 1] for i, arg in enumerate(args) if arg == "-e"] == patterns


@pytest.mark.anyio
async def test_unrelated_ripgrep_failure_remains_a_tool_error(search_context):
    context, run = search_context
    run.return_value = CompletedProcess([], 2, "", "permission denied")
    with pytest.raises(InvalidToolError, match="permission denied"):
        await get_file_by_keyword(context, keyword="foo", use_regex=True)


def test_keywords_cli_reports_invalid_regex(search_context, monkeypatch):
    context, run = search_context
    run.return_value = CompletedProcess([], 2, "", "regex parse error: unclosed group")
    monkeypatch.setattr(yasa_client, "load_project", lambda ctx, path: None)
    monkeypatch.setattr(tools_service, "get_project_context", lambda project_path: context)
    result = CliRunner().invoke(yasa_client.keywords, ["-p", ".", "--use-regex", "-j", "("])
    assert result.exit_code == 2
    assert "regex parse error: unclosed group" in result.output
