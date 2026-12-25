import pytest

from yasa_mcp.util.function_signature_util import normalize_signature
from yasa_mcp.util.params_validator_util import ParamsValidator


@pytest.mark.parametrize(("declaration", "expected"), [
    ("private void updateUser(User<Profile > user, int id)", "updateUser(User<Profile>, int)"),
    ("save(Map<String, List<Integer>> data, int count)", "save(Map<String,List<Integer>>, int)"),
    ("save(\n Map<String,\n List<Integer>> data,\n int count\n)", "save(Map<String,List<Integer>>, int)"),
    ("load(List<? extends Number> values)", "load(List<?extendsNumber>)"),
    ("read(Map<String, Integer>)", "read(Map<String,Integer>)"),
    ("process(int[] array, String... args)", "process(int[], String...)"),
    ("reset()", "reset()"),
])
def test_normalize_parameter_types(declaration, expected):
    assert normalize_signature(declaration) == expected


def test_exact_match_ignores_spacing_but_distinguishes_type_arguments():
    query = "save(Map<String, Integer>)"
    same = "void save(Map<String,Integer> values)"
    different = "void save(Map<String, Long> values)"
    assert ParamsValidator.validate(False, signature=(query, same))
    assert not ParamsValidator.validate(False, signature=(query, different))
