from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


def test_named_python_lookup_preserves_decorators(tmp_path):
    path = tmp_path / "api.py"
    path.write_text("@trace\n@route('/home')\ndef home(): pass\n", encoding="utf-8")
    fn, = AstSearchClient().find_functions_by_name("python", path, "home", tmp_path)
    assert fn.annotations == ["@trace", "@route('/home')"]


def test_named_python_lookup_preserves_parameter_types(tmp_path):
    path = tmp_path / "api.py"
    path.write_text("def read(key: str): pass\n", encoding="utf-8")
    fn, = AstSearchClient().find_functions_by_name("python", path, "read", tmp_path)
    assert fn.parameter_annotations == [{"parameter_name": "key", "annotation": "str"}]


def test_named_java_lookup_matches_full_extraction(tmp_path):
    path = tmp_path / "Api.java"
    path.write_text("class Api { @Deprecated void read() {} }", encoding="utf-8")
    client = AstSearchClient()
    fn, = client.find_functions_by_name("java", path, "read", tmp_path)
    full, = client.extract_function_defs("java", path, tmp_path)
    assert fn.annotations == full.annotations == ["@Deprecated"]
    assert fn.parameter_annotations == []


def test_unannotated_function(tmp_path):
    path = tmp_path / "api.py"
    path.write_text("def ping(): pass\n", encoding="utf-8")
    fn, = AstSearchClient().find_functions_by_name("python", path, "ping", tmp_path)
    assert fn.annotations == fn.parameter_annotations == []
