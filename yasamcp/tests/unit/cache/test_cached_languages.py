import json

import pytest

from yasa_mcp.core.cache_status import CacheStatus
from yasa_mcp.core.enums import Language
from yasa_mcp.core.exceptions import LanguageNotSupportedError
from yasa_mcp.core.project_config import ProjectConfig
from yasa_mcp.layout.cache_layout import CacheLayout
from yasa_mcp.service.project_service import check_cache_update_required


def write_config(layout, languages):
    path = layout.get_project_config_json()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "project_path": str(layout.root_path.parent),
        "project_hash": "fixture",
        "version": "old",
        "languages": languages,
        "codegraph": {"fixture": True},
    }), encoding="utf-8")
    return path


@pytest.mark.parametrize("languages", [["unknown"], ["python", "unknown"], [" "], [1]])
def test_invalid_cached_languages_invalidate_entire_config(tmp_path, languages):
    path = write_config(CacheLayout(root_path=tmp_path / "cache"), languages)
    assert ProjectConfig.read_project_config_json(path) is None


def test_known_cached_languages_keep_aliases_and_order(tmp_path):
    path = write_config(CacheLayout(root_path=tmp_path / "cache"), ["JS", "go", "Python"])
    config = ProjectConfig.read_project_config_json(path)
    assert config.languages == [Language.JAVASCRIPT, Language.GO, Language.PYTHON]


def test_unknown_cached_language_requests_full_update(tmp_path, monkeypatch):
    layout = CacheLayout(root_path=tmp_path / "cache")
    write_config(layout, ["unknown"])
    monkeypatch.setattr(CacheLayout, "is_full_cache_exists", lambda self: True)
    assert check_cache_update_required(tmp_path, tmp_path / "bin", layout.root_path) == (
        CacheStatus.CACHE_L1_OK, CacheStatus.FULL_UPDATE,
    )


def test_explicit_unknown_language_still_raises():
    with pytest.raises(LanguageNotSupportedError):
        Language.from_string("unknown")
