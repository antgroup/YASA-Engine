import pytest

from yasa_mcp.service.realtime.realtime_callgraph_service import _parse_callee_name


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ("service.<String>read(key)", "read"),
        ("repo.<java.util.List<User>>load(id)", "load"),
        ("Collections.<String, Integer>emptyMap()", "emptyMap"),
        ("obj.\n  <T> run()", "run"),
        ("api.fetch<Map<Key, Value>>(id)", "fetch"),
        ("new pkg.Box<String>()", "Box"),
        ("await api.fetch()", "fetch"),
        ("read", "read"),
    ],
)
def test_callee_with_type_arguments(call, expected):
    assert _parse_callee_name(call) == expected
