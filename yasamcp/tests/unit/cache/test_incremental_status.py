from unittest.mock import patch, sentinel

import pytest

from yasa_mcp.core.cache_status import CacheStatus
from yasa_mcp.core.context_builder import ContextBuildMode
from yasa_mcp.service import project_service


def test_default_status_checks_empty_cache_and_builds(tmp_path):
    binary, cache = tmp_path / "bin", tmp_path / "cache"
    with patch.object(project_service, "check_cache_update_required",
                      wraps=project_service.check_cache_update_required) as check, \
            patch.object(project_service.DEFAULT_CONTEXT_BUILDER_FACADE, "execute") as execute:
        result = project_service.generate_project_cache_with_incremental(tmp_path, binary, cache)
    check.assert_called_once_with(tmp_path, binary, cache)
    execute.assert_called_once_with(ContextBuildMode.FULL, tmp_path, cache, None, on_done=None)
    assert result is execute.return_value


@pytest.mark.parametrize("status, mode", [
    (CacheStatus.NO_UPDATE, ContextBuildMode.LOAD),
    (CacheStatus.INCREMENTAL_UPDATE, ContextBuildMode.INCREMENTAL),
    (CacheStatus.FULL_UPDATE, ContextBuildMode.FULL),
])
def test_explicit_status_skips_check(tmp_path, status, mode):
    cache = tmp_path / "cache"
    with patch.object(project_service, "check_cache_update_required") as check, \
            patch.object(project_service.DEFAULT_CONTEXT_BUILDER_FACADE, "execute") as execute:
        result = project_service.generate_project_cache_with_incremental(
            tmp_path, tmp_path / "bin", cache, status, "python", on_done=sentinel.callback,
        )
    check.assert_not_called()
    execute.assert_called_once_with(mode, tmp_path, cache, "python", on_done=sentinel.callback)
    assert result is execute.return_value
