import json

import pytest

from yasa_mcp.bin.param_utils import normalize_multivalue
from yasa_mcp.util.selector_util import normalize_selector


@pytest.mark.parametrize("value", ["[123]", "[true]", "[null]", '["foo", 1]', "[[0]]", "[abc]"])
def test_bracketed_text_remains_a_single_selector(value):
    assert normalize_selector(normalize_multivalue(value)) == (value,)


@pytest.mark.parametrize("items", [[], ["one", "two"], ["a[0]", "中文"]])
def test_string_list_and_serialized_list_are_equivalent(items):
    assert normalize_multivalue(json.dumps(items)) == items
    assert normalize_multivalue(items) == items
