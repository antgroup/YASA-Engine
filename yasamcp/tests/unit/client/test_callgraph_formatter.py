"""Call graph text should distinguish where a function is called and defined."""

import json

from yasa_mcp.bin.formatter import format_result
from yasa_mcp.service.models import Callee, Caller, CallSite, GetCallGraphOutput, Location, YasaMcpResults


def _graph(*callees):
    caller = Caller(function_fqn="run", function_signature="", file_path="app.py", line=1)
    return YasaMcpResults(results=[GetCallGraphOutput(caller=caller, callees=list(callees))], total_count=1)


def _call(line):
    return Callee(
        call_site=CallSite(file_path="app.py", line=line, content="save()"),
        function_fqn="save",
        function_signature="save()",
        location=Location(file_path="store.py", start_line=10, start_column=1, end_line=12, end_column=2),
        content="",
        has_cycle=False,
        callees=[],
    )


def test_repeated_calls_show_distinct_sites_and_the_same_definition():
    graph = _graph(_call(3), _call(8))
    text = format_result(graph)
    assert text.index("called at app.py:3") < text.index("called at app.py:8")
    assert text.count("defined at store.py:10:1-12:2") == 2
    assert json.loads(format_result(graph, json_output=True)) == graph.model_dump(mode="json")


def test_nested_external_call_keeps_call_site_without_placeholder_definition():
    parent = _call(3)
    external = _call(11)
    external.function_fqn = "flush"
    external.function_signature = ""
    external.call_site = CallSite(file_path="store.py", line=11, content="flush()")
    external.location = Location.default()
    parent.callees.append(external)
    text = format_result(_graph(parent))
    assert "      called at store.py:11" in text
    assert "default:0" not in text


def test_unknown_call_site_keeps_definition():
    call = _call(0)
    text = format_result(_graph(call))
    assert "called at" not in text
    assert "defined at store.py:10:1-12:2" in text
