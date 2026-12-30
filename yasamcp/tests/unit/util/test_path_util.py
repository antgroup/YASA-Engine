from pathlib import Path

from yasa_mcp.util.path_util import get_relative_path_by_appname


def test_relative_path_with_same_named_parent_directory():
    project = "/home/app/work/app"
    target = "/home/app/work/app/src/main.py"

    assert get_relative_path_by_appname(target, project) == Path("src/main.py")


def test_external_target_keeps_appname_fallback():
    project = "/workspace/my-app"
    target = "/other/path/my-app/src/test.java"

    assert get_relative_path_by_appname(target, project) == Path("src/test.java")
