import pytest

from yasa_mcp.service.realtime.realtime_callgraph_service import _is_definition_line


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("    async def load(key):", True),
        ("def load():", True),
        ("class load:", True),
        ("def wrapper(value=load()):", False),
        ("class Child(load()):", False),
        ("def preload():", False),
        ("return await load()", False),
    ],
)
def test_python_definition_line(line, expected):
    assert _is_definition_line(line, "load", "python") is expected
