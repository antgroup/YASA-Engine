from pathlib import Path

import pytest

from yasa_mcp.service.models import Location, QuerySymbolResult
from yasa_mcp.tools.yasa.yasa_module import Location as EngineLocation


def locations():
    engine = EngineLocation.model_validate({
        "sourcefile": "example.py", "start": {"line": 2}, "end": {"line": 3},
    })
    return engine, Location.from_protocol(engine)


def test_equivalent_locations_share_a_dictionary_entry():
    engine, service = locations()
    assert engine == service
    assert {engine: "definition"}[service] == "definition"


def test_distinct_locations_remain_distinct():
    _, loc = locations()
    other = loc.model_copy(update={"file_path": Path("different.py")})
    assert len({loc, other}) == 2


@pytest.mark.parametrize("other", [None, "example.py", 0])
def test_unrelated_values_are_not_locations(other):
    for loc in locations():
        assert loc != other


def test_frozen_symbol_with_location_is_hashable():
    _, loc = locations()
    symbol = QuerySymbolResult(
        kind="function", name="run", qualified_name="module.run", language="python", location=loc
    )
    assert symbol in {symbol}
