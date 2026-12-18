import pytest

from yasa_mcp.service.realtime.realtime_code_search_service import realtime_get_function_by_file


@pytest.mark.parametrize(("selector", "offset", "limit", "expected"), [
    (["b.py", "a.py", "b.py"], 0, 0, ["a", "b"]),
    (["b.py", "a.py"], 1, 1, ["b"]),
    (["missing.py", "a.py"], 0, 0, ["a"]),
    ([], 0, 0, []),
    ("a.py", 0, 0, ["a"]),
])
def test_realtime_file_selection(tmp_path, selector, offset, limit, expected):
    for name in ("a", "b"):
        (tmp_path / f"{name}.py").write_text(f"def {name}(): pass\n")
    result = realtime_get_function_by_file(
        tmp_path, "python", selector, offset=offset, max_results=limit
    )
    assert [fn.function_signature.split("(")[0].split()[-1] for fn in result] == expected


def test_overlapping_path_patterns_do_not_duplicate_functions(tmp_path):
    (tmp_path / "a.py").write_text("def run(): pass\n")
    result = realtime_get_function_by_file(
        tmp_path, "python", [r"\.py$", "^a"], use_regex=True
    )
    assert [fn.function_fqn for fn in result] == ["a.run"]
