from pathlib import Path

from yasa_mcp.tools.yasa.yasa_module import Location
from yasa_mcp.util.path_util import get_relative_path_by_appname


def test_source_location_under_repeated_project_name(tmp_path):
    project = tmp_path / "app" / "work" / "app"
    relative = Path("src/app/Main.java")
    source = project / relative
    source.parent.mkdir(parents=True)
    source.write_text("class Main {}")

    location = Location.model_validate(
        {"sourcefile": str(source), "start": {"line": 1}, "end": {"line": 1}},
        context={"project_path": project},
    )

    assert location.file_path == relative
    assert (project / location.file_path).is_file()


def test_project_name_in_subdirectory_is_preserved(tmp_path):
    project = tmp_path / "app"
    relative = Path("src/app/Main.java")
    assert get_relative_path_by_appname(project / relative, project) == relative


def test_source_from_another_checkout_uses_appname(tmp_path):
    source = tmp_path / "original" / "app" / "src" / "Main.java"
    project = tmp_path / "current" / "app"
    assert get_relative_path_by_appname(source, project) == Path("src/Main.java")


def test_unrelated_path_is_unchanged(tmp_path):
    source = tmp_path / "lib" / "Other.java"
    assert get_relative_path_by_appname(source, tmp_path / "app") == source
