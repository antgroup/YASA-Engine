from pathlib import Path

import pytest

from yasa_mcp.core.exceptions import InvalidParameterError
from yasa_mcp.service.models import Location


@pytest.mark.parametrize("name", [r"C:\src\App.java", "src/name:part:2.py", "src/demo.js"])
def test_location_string_round_trip(name):
    loc = Location(file_path=Path(name), start_line=2, start_column=3, end_line=10, end_column=8)
    parsed = Location.from_string(loc.to_string())
    assert parsed.file_path == loc.file_path
    assert (parsed.start_line, parsed.start_column, parsed.end_line, parsed.end_column) == (2, 3, 10, 8)


@pytest.mark.parametrize("value", ["demo.py:1:2:3", "C:/src/App.java:1:2:bad:4"])
def test_invalid_coordinates_still_raise(value):
    with pytest.raises(InvalidParameterError):
        Location.from_string(value)
