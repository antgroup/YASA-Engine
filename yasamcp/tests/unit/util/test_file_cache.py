import os
from pathlib import Path
from unittest.mock import patch

from yasa_mcp.util.file_util import get_file_content, get_file_lines, get_file_content_by_line_range


def test_edits_refresh_text_and_line_ranges(tmp_path):
    path = tmp_path / "demo.txt"
    path.write_text("old\nline\n", encoding="utf-8")
    assert get_file_content_by_line_range(tmp_path, path.name, 1, 1) == "old"
    before = path.stat()
    path.write_text("new\nline\n", encoding="utf-8")
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 2_000_000_000))
    assert get_file_content(path) == "new\nline\n"
    assert get_file_content_by_line_range(tmp_path, path.name, 1, 1) == "new"


def test_missing_file_can_appear_and_disappear(tmp_path):
    path = tmp_path / "generated.txt"
    assert get_file_lines(path) == ()
    path.write_text("created", encoding="utf-8")
    assert get_file_lines(path) == ("created",)
    path.unlink()
    assert get_file_content(path) == ""
    assert get_file_lines(path) == ()


def test_size_change_with_same_timestamp(tmp_path):
    path = tmp_path / "demo.txt"
    path.write_text("first", encoding="utf-8")
    before = path.stat()
    assert get_file_lines(path) == ("first",)
    path.write_text("longer text", encoding="utf-8")
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert get_file_lines(path) == ("longer text",)


def test_unchanged_file_reuses_cached_lines(tmp_path):
    path = tmp_path / "demo.txt"
    path.write_text("same\n", encoding="utf-8")
    lines = get_file_lines(path)
    with patch.object(Path, "read_text", side_effect=AssertionError("unexpected read")):
        assert get_file_content(path) == "same\n"
        assert get_file_lines(path) is lines
