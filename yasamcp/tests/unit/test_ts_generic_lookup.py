import re

import pytest

from yasa_mcp.service.realtime import realtime_code_search_service as search


@pytest.mark.parametrize(
    "source",
    [
        "function load<T>(arg: T) { return arg; }",
        "class Api { load<T extends Map<string, number>>(arg: T) { return arg; } }",
        "export async function load <T>(arg: T) { return arg; }",
        "function load(arg: string) { return arg; }",
    ],
)
def test_function_lookup_keeps_generic_candidates(tmp_path, monkeypatch, source):
    path = tmp_path / "api.ts"
    path.write_text(source, encoding="utf-8")

    def candidates(project_path, pattern, language, exclude_tests):
        return [path] if re.search(pattern, source) else []

    monkeypatch.setattr(search, "ripgrep_search_files", candidates)
    fn, = search.realtime_get_function_by_name(tmp_path, "javascript", "load")
    assert fn.function_fqn.split(".")[-1] == "load"


def test_generic_prefix_does_not_match_longer_names():
    pattern = search._function_pattern("load", "javascript")
    assert not re.search(pattern, "function loader<T>(arg: T) {}")
