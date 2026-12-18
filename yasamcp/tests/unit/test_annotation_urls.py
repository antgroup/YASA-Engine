import pytest

from yasa_mcp.util.extract_annotation_util import extract_function_annotations, extract_parameter_annotations


@pytest.mark.parametrize("annotation", [
    '@Route("https://example.test/a")',
    "@route('//example.test/path')",
    r'@Label("say \"hello\" // example")',
    "@Override",
])
def test_strip_only_the_trailing_comment(tmp_path, annotation):
    file = tmp_path / "Handler.java"
    file.write_text(annotation + " // explanation\nvoid run() {}\n")
    assert extract_function_annotations(tmp_path, file, 2) == [annotation]


def test_url_in_parameter_annotation_does_not_hide_parameter_name():
    declaration = 'void load(@Source("https://example.test") String key) {}'
    result = extract_parameter_annotations(declaration)
    assert [(a.annotation, a.parameter_name) for a in result] == [("@Source", "key")]
