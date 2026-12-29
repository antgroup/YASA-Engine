"""Filtering expanded call trees by destination."""

import asyncio
import json
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from yasa_mcp.bin import tools_service, yasa_client
from yasa_mcp.core.cache_status import CacheStatusMask
from yasa_mcp.core.enums import Language
from yasa_mcp.service import callgraph_service as service, models


def call(name, *children, line=5, cycle=False):
    return models.Callee(
        function_fqn=name, function_signature=name + "()",
        call_site=models.CallSite(file_path="app.py", line=line, content="call()"),
        location=models.Location.default(), content="body", has_cycle=cycle,
        callees=list(children),
    )


def graph(*calls):
    caller = models.Caller(function_fqn="app.start", function_signature="start()",
                           file_path="app.py", line=1)
    return models.GetCallGraphOutput(caller=caller, callees=list(calls))


def test_keep_all_routes_in_order_without_changing_input():
    shared = call("pkg::send", call("later"))
    original = graph(call("unused"), call("left", shared, call("skip")),
                     call("right", shared), call("pkg.send", line=8))
    result, = service._paths_to_target([original], "send")
    assert [c.function_fqn for c in result.callees] == ["left", "right", "pkg.send"]
    assert [c.function_fqn for c in result.callees[0].callees] == ["pkg::send"]
    assert result.callees[1].callees[0].callees == []
    assert result.callees[2].call_site.line == 8
    assert len(original.callees[1].callees) == 2
    assert shared.callees[0].function_fqn == "later"


@pytest.mark.parametrize("target", ["app.start", "sendMore", "SEND", "s.*", "elsewhere.send"])
def test_root_and_partial_matches_are_not_destinations(target):
    assert service._paths_to_target([graph(call("app.send"))], target) == []


def test_exact_fqn_and_repeated_sites():
    first = graph(call("send"), call("other.send"))
    second = graph(call("svc::send"), call("svc::send", line=10))
    result, = service._paths_to_target([first, second], "svc::send")
    assert [c.call_site.line for c in result.callees] == [5, 10]


def test_recursive_call_can_be_a_destination_but_is_never_expanded():
    tree = graph(call("app.start", call("ignored"), cycle=True))
    result, = service._paths_to_target([tree], "start")
    assert result.callees[0].has_cycle and not result.callees[0].callees
    assert not service._paths_to_target([tree], "ignored")


def test_empty_filter_preserves_results():
    trees = [graph(), graph(call("a"))]
    assert service._paths_to_target(trees, "") is trees


@pytest.fixture
def realtime(monkeypatch, tmp_path):
    context = Mock(project_path=tmp_path)
    context.is_cache_ready.side_effect = lambda mask: mask == CacheStatusMask.REPO
    context.get_project_main_language.return_value = "python"
    monkeypatch.setattr(tools_service, "get_project_context", lambda path: context)
    monkeypatch.setattr(service, "realtime_get_call_graph",
                        Mock(return_value=[graph(call("run", call("send")), call("skip"))]))
    return context


def test_cli_filters_realtime_graph_before_serialization(realtime, monkeypatch):
    monkeypatch.setattr(yasa_client, "_setup_global_config", lambda: None)
    monkeypatch.setattr(yasa_client, "load_project", Mock())
    result = CliRunner().invoke(yasa_client.cli, [
        "callgraph", "start", "-p", ".", "--to", "send", "--depth", "4", "-j",
    ])
    assert result.exit_code == 0, result.exception
    branches = json.loads(result.output)["results"][0]["callees"]
    assert len(branches) == 1 and branches[0]["callees"][0]["function_fqn"] == "send"
    assert service.realtime_get_call_graph.call_args.kwargs["depth"] == 4


def test_mcp_drops_unmatched_root(realtime, monkeypatch):
    from yasa_mcp import server

    monkeypatch.setattr(server, "get_project_context", lambda path: realtime)
    tool = server.get_call_graph
    result = asyncio.run(getattr(tool, "fn", tool)(
        ctx=None, project_path=".", name="start", target="absent",
    ))
    assert result.results == [] and result.total_count == 0


def test_cached_graph_uses_same_filter(monkeypatch, tmp_path):
    context = Mock(project_path=tmp_path)
    context.get_main_languages.return_value = Language.PYTHON
    accessor = Mock()
    root = Mock(function_fqn="app.start", function_signature="start()")
    root.location = models.Location(file_path="app.py", start_line=1, start_column=1,
                                    end_line=2, end_column=1)
    accessor.query_function_node_ids.return_value = [{"node_id": "root"}]
    accessor.build_function_defs_from_cg_node_ids.return_value = {"root": root}
    monkeypatch.setattr(service, "get_callgraph_repository", lambda ctx: accessor)
    traversor = Mock()
    traversor.return_value.build.return_value = [call("send"), call("skip")]
    monkeypatch.setattr(service, "CallGraphTraversor", traversor)
    result = asyncio.run(service.get_call_graph(context, "start", target="send"))
    assert [c.function_fqn for c in result.results[0].callees] == ["send"]
