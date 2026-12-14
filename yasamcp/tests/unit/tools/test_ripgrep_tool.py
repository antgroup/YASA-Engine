"""Unit tests for keyword-list searches."""

import re
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from yasa_mcp.tools.ripgrep import ripgrep_tool as ripgrep_module
from yasa_mcp.tools.ripgrep.ripgrep_bin_layout import RipGrepBinaryLayout
from yasa_mcp.tools.ripgrep.ripgrep_tool import RipgrepTool


@pytest.fixture
def tool(tmp_path, request):
    binary_dir = tmp_path / "ripgrep"
    binary_dir.mkdir()
    (binary_dir / "rg").touch()
    request.node.user_properties.append(("ripgrep_module", ripgrep_module.__file__))
    return RipgrepTool(RipGrepBinaryLayout(root_path=binary_dir))


@pytest.mark.parametrize(
    "keywords,use_regex,matching,nonmatching",
    [
        (["^foo$"], True, ["foo"], ["foobar", "bar"]),
        (["^foo$", "^bar$"], True, ["foo", "bar"], ["foobar", "baz"]),
        (("^foo$", "^bar$"), True, ["foo", "bar"], ["foobar", "baz"]),
        (["foo.bar", "baz+"], False, ["foo.bar", "baz+"], ["fooXbar", "baz"]),
    ],
    ids=["single-regex-list", "multiple-regex-list", "regex-tuple", "literal-selectors"],
)
def test_keyword_list_search(tool, monkeypatch, keywords, use_regex, matching, nonmatching):
    stdout = "".join(
        f"project/example.py:{line}:{content}\n"
        for line, content in enumerate(matching, 1)
    )
    run_binary = Mock(
        return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")
    )
    monkeypatch.setattr(ripgrep_module.command_util, "run_binary", run_binary)

    result = tool.search_keywords_with_line(Path("project"), keywords, use_regex=use_regex)

    assert [(item.file_path, item.line, item.content) for item in result] == [
        (Path("project/example.py"), line, content)
        for line, content in enumerate(matching, 1)
    ]
    run_binary.assert_called_once()
    binary, arguments, timeout = run_binary.call_args.args
    assert binary == tool.ripgrep_layout.rg_bin
    assert timeout == 30
    assert arguments[:2] == ["-n", "--no-heading"]
    assert arguments[3:] == ["project", "-U"]
    pattern = arguments[2]
    assert all(re.fullmatch(pattern, content) for content in matching)
    assert all(re.fullmatch(pattern, content) is None for content in nonmatching)


@pytest.mark.parametrize("keywords", [[], ()], ids=["empty-list", "empty-tuple"])
def test_empty_keyword_list_does_not_run_ripgrep(tool, monkeypatch, keywords):
    run_binary = Mock()
    monkeypatch.setattr(ripgrep_module.command_util, "run_binary", run_binary)

    assert tool.search_keywords_with_line(Path("project"), keywords, use_regex=True) == []

    run_binary.assert_not_called()
