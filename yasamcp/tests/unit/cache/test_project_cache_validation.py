import json
from unittest.mock import patch

import pytest

from yasa_mcp import __binary_version__
from yasa_mcp.core.exceptions import InvalidCacheError
from yasa_mcp.core.project_cache_manager import CacheState, ProjectCacheManager


@pytest.fixture
def cache(tmp_path):
    manager = ProjectCacheManager(tmp_path)
    layout = manager.cache_layout
    config = layout.get_project_config_json()
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps({"version": __binary_version__}), encoding="utf-8")
    databases = [layout.codegraph_cache.get_db_path(), layout.get_shared_analysis_duckdb_path()]
    for path in databases:
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"nonempty")
    return manager, databases


@pytest.mark.parametrize("index", [0, 1], ids=["codegraph", "yasa"])
@pytest.mark.parametrize("kind", ["empty", "directory", "missing"])
def test_unusable_database_prevents_cache_load(cache, index, kind):
    manager, databases = cache
    path = databases[index]
    path.unlink()
    if kind == "directory":
        path.mkdir()
    elif kind == "empty":
        path.touch()

    result = manager.validate_cache()
    assert result.state is CacheState.INCOMPLETE
    assert path.name in result.detail
    assert not manager.cache_layout.is_full_cache_exists()
    with pytest.raises(InvalidCacheError):
        manager.validate_or_abort()
    with patch("yasa_mcp.core.context_manager.get_context_manager") as get_manager:
        manager.load_context()
        get_manager.assert_not_called()


def test_nonempty_files_still_require_a_matching_version(cache):
    manager, _ = cache
    assert manager.validate_cache().state is CacheState.COMPLETE
    assert manager.cache_layout.is_full_cache_exists()
    config = manager.cache_layout.get_project_config_json()
    config.write_text(json.dumps({"version": "other-version"}), encoding="utf-8")
    assert manager.validate_cache().state is CacheState.OUTDATED
