import json
from pathlib import Path
from unittest.mock import patch

import pytest

from yasa_mcp import __binary_version__
from yasa_mcp.core.cache_status import CacheStatus
from yasa_mcp.core.context_builder import ContextBuildMode
from yasa_mcp.core.enums import Language
from yasa_mcp.core.exceptions import InvalidCacheError
from yasa_mcp.core.project_cache_manager import CacheState, ProjectCacheManager
from yasa_mcp.core.project_config import ProjectConfig
from yasa_mcp.layout.cache_layout import CacheLayout
from yasa_mcp.service import project_service
from yasa_mcp.util.fingerprint_util import FolderFingerprint


def _write_cache(
    project: Path, languages: object, version: str = __binary_version__
) -> CacheLayout:
    """构造通过文件存在性检查的缓存，测试不需要运行原生分析器。"""
    layout = CacheLayout(root_path=project / ".yasa")
    layout.get_shared_analysis_duckdb_path().touch()
    db = layout.codegraph_cache.get_db_path()
    db.parent.mkdir(parents=True)
    db.write_bytes(b"codegraph")
    config = {
        "project_path": str(project),
        "project_hash": FolderFingerprint.calculate(project),
        "version": version,
        "languages": languages,
        "codegraph": {"version": "1.2.0"},
    }
    layout.get_project_config_json().write_text(json.dumps(config), encoding="utf-8")
    return layout


@pytest.mark.parametrize(
    "languages",
    [["unknown"], ["java", "unknown"], [" "], [42], ""],
    ids=["unknown", "mixed", "blank", "non-string", "non-list"],
)
def test_invalid_cached_languages_require_full_rebuild(tmp_path, languages):
    layout = _write_cache(tmp_path, languages)

    assert project_service.check_cache_update_required(
        tmp_path, tmp_path / "bin", layout.root_path
    ) == (CacheStatus.CACHE_L1_OK, CacheStatus.FULL_UPDATE)
    assert ProjectConfig.read_project_config_json(layout.get_project_config_json()) is None
    assert not layout.get_fingerprint_cache_json().exists()


@pytest.mark.parametrize(
    ("languages", "expected"),
    [
        ([" Java ", "GO", "js"], [Language.JAVA, Language.GO, Language.JAVASCRIPT]),
        ([], []),
        (None, []),
    ],
)
def test_compatible_cached_languages_remain_loadable(tmp_path, languages, expected):
    layout = _write_cache(tmp_path, languages)

    config = ProjectConfig.read_project_config_json(layout.get_project_config_json())
    assert config is not None
    assert config.languages == expected
    assert ProjectCacheManager(tmp_path).validate_cache().is_valid


def test_status_rejects_unknown_language_before_fastload(tmp_path):
    _write_cache(tmp_path, ["java", "unknown"])
    manager = ProjectCacheManager(tmp_path)

    assert manager.validate_cache().state is CacheState.INCOMPLETE
    with pytest.raises(InvalidCacheError, match="yasamcp init"):
        manager.validate_or_abort()


def test_outdated_version_takes_precedence_over_unknown_language(tmp_path):
    _write_cache(tmp_path, ["unknown"], version="old-version")

    assert ProjectCacheManager(tmp_path).validate_cache().state is CacheState.OUTDATED


@pytest.mark.parametrize(
    ("languages", "changed", "expected_mode"),
    [
        (["java", "unknown"], False, ContextBuildMode.FULL),
        (["java"], True, ContextBuildMode.INCREMENTAL),
        (["java"], False, ContextBuildMode.LOAD),
    ],
)
def test_omitted_status_selects_build_mode_from_disk(
    tmp_path, languages, changed, expected_mode
):
    layout = _write_cache(tmp_path, languages)
    if changed:
        (tmp_path / "Main.java").write_text("class Main {}", encoding="utf-8")

    with patch.object(
        project_service.DEFAULT_CONTEXT_BUILDER_FACADE, "execute", autospec=True
    ) as execute:
        result = project_service.generate_project_cache_with_incremental(
            tmp_path, tmp_path / "bin", layout.root_path, language="java"
        )

    assert result is execute.return_value
    execute.assert_called_once_with(
        expected_mode, tmp_path, layout.root_path, "java", on_done=None
    )


def test_explicit_status_skips_cache_check(tmp_path):
    layout = _write_cache(tmp_path, ["java"])

    with patch.object(
        project_service.DEFAULT_CONTEXT_BUILDER_FACADE, "execute", autospec=True
    ) as execute:
        project_service.generate_project_cache_with_incremental(
            tmp_path, tmp_path / "bin", layout.root_path, cache_status=CacheStatus.FULL_UPDATE
        )

    execute.assert_called_once_with(
        ContextBuildMode.FULL, tmp_path, layout.root_path, None, on_done=None
    )
    assert not layout.get_fingerprint_cache_json().exists()
