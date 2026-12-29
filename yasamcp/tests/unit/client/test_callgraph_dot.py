"""Call graph export through the public CLI and typed service results."""

import json
from unittest.mock import AsyncMock, Mock

import pytest
from click.testing import CliRunner

from yasa_mcp.bin import yasa_client
from yasa_mcp.service.models import (
    Callee, Caller, CallSite, GetCallGraphOutput, Location, YasaMcpResults,
)


def callee(name="work", line=10, site=2, children=(), cycle=False):
    return Callee(
        function_fqn=name, function_signature=f"{name}()",
        location=Location(file_path="app.py", start_line=line, start_column=1,
                          end_line=line + 1, end_column=1),
        call_site=CallSite(file_path="app.py", line=site, content="private_call()"),
        content="private_body", has_cycle=cycle, callees=list(children),
    )


def graph(*children, name="run", line=1):
    caller = Caller(function_fqn=name, function_signature=f"{name}()", file_path="app.py", line=line)
    return GetCallGraphOutput(caller=caller, callees=list(children))


def render(*graphs, truncated=False):
    from yasa_mcp.bin.callgraph_dot import render_callgraph_dot

    return render_callgraph_dot(YasaMcpResults(results=list(graphs), truncated=truncated))


def test_empty_result_is_still_a_graph():
    dot = render()
    assert dot.startswith("digraph callgraph {") and dot.endswith("}")
    assert " -> " not in dot and "truncated" not in dot


def test_isolated_root_and_truncation():
    dot = render(graph(), truncated=True)
    assert r"run\nrun()\napp.py:1" in dot
    assert "Results truncated" in dot and " -> " not in dot


def test_definition_and_call_site_are_distinct():
    dot = render(graph(callee()))
    assert r"work\nwork()\napp.py:10" in dot
    assert 'n0 -> n1 [label="app.py:2"]' in dot
    assert "private" not in dot


def test_shared_subtree_deduplicates_edges_but_keeps_distinct_sites():
    shared = callee(children=[callee("leaf", line=30, site=11)])
    other = callee("other", line=20, site=3, children=[shared])
    dot = render(graph(shared, other, callee(site=4)))
    assert dot.count(r"work\n") == 1
    assert dot.count(" -> ") == 5
    assert dot.count("n0 -> n1") == 2
    assert dot.count('label="app.py:11"') == 1


def test_overloads_and_multiple_roots():
    overload = callee()
    overload.function_signature = "work(int)"
    dot = render(graph(callee(), overload, callee(line=33)), graph(name="work", line=10))
    assert dot.count(r"work\n") == 3
    assert dot.count('fontcolor="white"') == 2
    assert "work(int)" in dot


def test_recursive_edge_reuses_root_and_stops_expansion():
    back = callee("run", line=1, site=11, cycle=True, children=[callee("ignored")])
    dot = render(graph(callee(children=[back])))
    assert 'n1 -> n0 [label="app.py:11", style=dashed' in dot
    assert "ignored" not in dot and dot.count(" -> ") == 2


def test_cycle_marker_survives_repeated_edge():
    dot = render(graph(callee(cycle=True)), graph(callee()))
    assert dot.count(" -> ") == 1 and "style=dashed" in dot


def test_unknown_definition_omits_placeholder_location():
    external = callee("external")
    external.location = Location.default()
    dot = render(graph(external))
    assert "external" in dot and "default:0" not in dot


def test_quoted_labels_preserve_unicode_and_escape_graphviz_substitutions():
    item = callee()
    item.function_signature = 'f("值")\r\nnext\x00'
    item.call_site.file_path = r"C:\N\app.py"
    dot = render(graph(item))
    assert r'f(\"值\")\nnext' in dot
    assert r'C:\\N\\app.py:2' in dot
    assert "\x00" not in dot and "\r" not in dot


@pytest.fixture
def query(monkeypatch):
    monkeypatch.setattr(yasa_client, "_setup_global_config", lambda: None)
    monkeypatch.setattr(yasa_client, "load_project", Mock())
    call = AsyncMock(return_value=YasaMcpResults(results=[graph(callee())], total_count=1))
    monkeypatch.setattr(yasa_client, "_call_tool", call)
    return call


def invoke(*options):
    return CliRunner().invoke(yasa_client.cli, ["callgraph", "run", "-p", ".", *options])


def test_dot_is_output_only(query):
    result = invoke("--dot", "--depth", "4", "--no-exclude", "--maxcallees", "6")
    assert result.exit_code == 0, result.output
    assert result.output.strip() == render(graph(callee()))
    tool, args = query.await_args.args
    assert tool == "get_call_graph" and args["name"] == "run"
    assert args["depth"] == 4 and args["max_callees_per_node"] == 6
    assert not args["exclude_undefined_function_call"]
    assert "dot_output" not in args and "dot" not in args


@pytest.mark.parametrize("flag", ["-j", "--json"])
def test_conflicting_formats_fail_before_query(query, flag):
    result = invoke("--dot", flag)
    assert result.exit_code == 2 and "--dot and --json" in result.output
    yasa_client.load_project.assert_not_called()
    query.assert_not_awaited()


def test_existing_text_and_json_formats(query):
    text = invoke()
    assert text.exit_code == 0 and "work" in text.output and "digraph" not in text.output
    result = invoke("-j")
    assert result.exit_code == 0
    assert json.loads(result.output)["results"][0]["caller"]["function_fqn"] == "run"
