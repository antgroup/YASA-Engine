import pytest

from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


@pytest.mark.parametrize(
    ("suffix", "heritage", "expected", "interfaces"),
    [
        (".js", "extends Base", "Base", []),
        (".js", "extends lib.Base", "lib.Base", []),
        (".js", "", None, []),
        (".js", "extends mixin(Base)", None, []),
        (".ts", "extends Base implements Printable", "Base", ["Printable"]),
    ],
)
def test_class_heritage(tmp_path, suffix, heritage, expected, interfaces):
    path = tmp_path / ("sample" + suffix)
    path.write_text(f"class Child {heritage} {{}}", encoding="utf-8")
    cls, = AstSearchClient().find_all_classes_by_name("javascript", path, "Child", tmp_path)
    assert cls.superclass_name == expected
    assert cls.interface_names == interfaces
