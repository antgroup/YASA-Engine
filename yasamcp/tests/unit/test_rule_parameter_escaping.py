import pytest

from yasa_mcp.tools.ast_grep.search.client import AstSearchClient
from yasa_mcp.tools.ast_grep.search.rule_engine import RuleEngine


@pytest.mark.parametrize("value", [r"Task\d+", r"foo\b", 'a"b', "plain", "订单"])
def test_parameter_survives_rule_decoding(tmp_path, value):
    (tmp_path / "name.yml").write_text("name: name\nrule:\n  regex: '^{value}$'\n")
    engine = RuleEngine(tmp_path)
    assert engine.get_rule("name", value=value)["rule"]["regex"] == f"^{value}$"


def test_python_class_query_with_digit_pattern(tmp_path):
    source = tmp_path / "tasks.py"
    source.write_text("class Task42: pass\nclass TaskOther: pass\n")
    classes = AstSearchClient().find_all_classes_by_name("python", source, r"Task\d+", tmp_path)
    assert [cls.fqn for cls in classes] == ["tasks.Task42"]
