import pytest

from yasa_mcp.util.extract_annotation_util import extract_parameter_annotations


@pytest.mark.parametrize(
    "prefix",
    [
        '@GetMapping("/users/{id}")',
        '@Audit("save") @Override',
        '@org.example.Audit(value = @Action(")"))',
        '@RequestMapping(path = {"/one", "/two"})',
        '@Override',
    ],
)
def test_parameter_annotations_after_method_annotations(prefix):
    source = prefix + "\npublic void save(@Valid User user, @Key String id) {}"
    result = extract_parameter_annotations(source)
    assert [(a.annotation, a.parameter_name) for a in result] == [
        ("@Valid", "user"),
        ("@Key", "id"),
    ]


def test_nested_annotation_on_method_is_not_a_parameter():
    assert extract_parameter_annotations("@Audit(@Action) void run() {}") == []


def test_ignore_calls_in_body():
    assert extract_parameter_annotations("void run() { consume(@Marker value); }") == []


def test_unclosed_annotation():
    assert extract_parameter_annotations("@Audit(value = run()") == []
