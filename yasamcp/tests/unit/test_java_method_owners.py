from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


def _methods(tmp_path, source, name):
    path = tmp_path / "Example.java"
    path.write_text(source, encoding="utf-8")
    classes = AstSearchClient().find_all_classes_by_name("java", path, name, tmp_path)
    return [[method.name for method in cls.methods] for cls in classes]


def test_skip_nested_and_anonymous_class_methods(tmp_path):
    source = """
        class Outer {
            Outer() {}
            void run() {}
            class Inner { Inner() {} void hidden() {} }
            Runnable task = new Runnable() { public void run() {} };
            void run(int n) {}
        }
    """
    assert _methods(tmp_path, source, "Outer") == [["Outer", "run", "run"]]


def test_same_name_in_different_scopes(tmp_path):
    source = """
        class A { class Handler { void left() {} } }
        class B { class Handler { void right() {} } }
    """
    assert _methods(tmp_path, source, "Handler") == [["left"], ["right"]]


def test_keep_enum_members_outside_constant_bodies(tmp_path):
    source = "enum Mode { FAST { void extra() {} }; Mode() {} void apply() {} }"
    assert _methods(tmp_path, source, "Mode") == [["Mode", "apply"]]


def test_interface_excludes_nested_types(tmp_path):
    source = "interface Api { void call(); interface Helper { void other(); } }"
    assert _methods(tmp_path, source, "Api") == [["call"]]
