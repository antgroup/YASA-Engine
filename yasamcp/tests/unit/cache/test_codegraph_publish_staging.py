import sqlite3
from pathlib import Path

import pytest

from yasa_mcp.core.exceptions import InvalidCacheError
from yasa_mcp.layout.cache_layout import CacheLayout
from yasa_mcp.tools.codegraph.codegraph_context import CodeGraphContext


def _create_codegraph_db(path: Path, include_all_tables: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE nodes(id INTEGER PRIMARY KEY)")
        if include_all_tables:
            conn.execute("CREATE TABLE edges(id INTEGER PRIMARY KEY)")
            conn.execute("CREATE TABLE files(id INTEGER PRIMARY KEY)")
            conn.execute("CREATE TABLE project_metadata(key TEXT, value TEXT)")
        conn.commit()
    finally:
        conn.close()


def test_publish_staging_preserves_live_cache_when_backup_rename_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache_layout = CacheLayout(root_path=tmp_path / "cache")
    final_dir = cache_layout.codegraph_cache.get_dir_path()
    staging_dir = cache_layout.codegraph_cache.get_staging_dir_path()

    _create_codegraph_db(final_dir / "codegraph.db")
    (final_dir / "marker.txt").write_text("live-valid-cache", encoding="utf-8")
    _create_codegraph_db(staging_dir / "codegraph.db")
    (staging_dir / "marker.txt").write_text("new-staging", encoding="utf-8")

    orig_rename = Path.rename

    def fail_final_rename(self: Path, target: Path):
        if self == final_dir:
            raise PermissionError("file locked by reader")
        return orig_rename(self, target)

    monkeypatch.setattr(Path, "rename", fail_final_rename)
    ctx = CodeGraphContext(None, cache_layout)

    with pytest.raises(InvalidCacheError):
        ctx._publish_staging(staging_dir)

    assert (final_dir / "marker.txt").read_text(encoding="utf-8") == "live-valid-cache"
    assert (final_dir / "codegraph.db").exists()
    assert not staging_dir.exists()


def test_publish_staging_restores_backup_when_staging_rename_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache_layout = CacheLayout(root_path=tmp_path / "cache")
    final_dir = cache_layout.codegraph_cache.get_dir_path()
    staging_dir = cache_layout.codegraph_cache.get_staging_dir_path()

    _create_codegraph_db(final_dir / "codegraph.db")
    (final_dir / "marker.txt").write_text("live-valid-cache", encoding="utf-8")
    _create_codegraph_db(staging_dir / "codegraph.db")
    (staging_dir / "marker.txt").write_text("new-staging", encoding="utf-8")

    orig_rename = Path.rename

    def fail_staging_rename(self: Path, target: Path):
        if self == staging_dir:
            raise OSError("rename staging failed")
        return orig_rename(self, target)

    monkeypatch.setattr(Path, "rename", fail_staging_rename)
    ctx = CodeGraphContext(None, cache_layout)

    with pytest.raises(InvalidCacheError):
        ctx._publish_staging(staging_dir)

    assert (final_dir / "marker.txt").read_text(encoding="utf-8") == "live-valid-cache"
    assert not staging_dir.exists()


def test_publish_staging_restores_backup_when_consumer_validation_fails(
    tmp_path: Path,
) -> None:
    cache_layout = CacheLayout(root_path=tmp_path / "cache")
    final_dir = cache_layout.codegraph_cache.get_dir_path()
    staging_dir = cache_layout.codegraph_cache.get_staging_dir_path()

    _create_codegraph_db(final_dir / "codegraph.db", include_all_tables=True)
    (final_dir / "marker.txt").write_text("live-valid-cache", encoding="utf-8")
    # Missing required tables triggers _validate_consumer_db failure
    _create_codegraph_db(staging_dir / "codegraph.db", include_all_tables=False)
    (staging_dir / "marker.txt").write_text("corrupt-staging", encoding="utf-8")

    ctx = CodeGraphContext(None, cache_layout)

    with pytest.raises(InvalidCacheError):
        ctx._publish_staging(staging_dir)

    assert (final_dir / "marker.txt").read_text(encoding="utf-8") == "live-valid-cache"
    assert not staging_dir.exists()
