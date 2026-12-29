import os
import stat

import pytest

from yasa_mcp.core.enums import CallgraphAlgorithm, Language, Mode
from yasa_mcp.tools.yasa.yasa_bin_layout import YasaBinaryLayout
from yasa_mcp.tools.yasa.yasa_tool import YasaTool


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX file permissions")
@pytest.mark.parametrize(
    ("language", "helper", "mode"),
    [
        (Language.PYTHON, "uast4py", 0o644),
        (Language.GO, "uast4go", 0o600),
        (Language.PYTHON, "uast4py", 0o750),
    ],
)
def test_dump_callgraph_can_launch_selected_uast(tmp_path, language, helper, mode):
    engine = tmp_path / "yasa"
    engine.write_text(
        '#!/bin/sh\n'
        'while [ "$#" -gt 0 ]; do\n'
        '  if [ "$1" = "--uastSDKPath" ]; then exec "$2"; fi\n'
        '  shift\n'
        'done\n'
        'exit 1\n'
    )
    engine.chmod(0o700)
    if not os.access(engine, os.X_OK):
        pytest.skip("temporary directory does not allow execution")

    deps = tmp_path / "deps"
    deps.mkdir()
    for name in ("uast4py", "uast4go"):
        binary = deps / name
        binary.write_text('#!/bin/sh\nbasename "$0" > invoked\n')
        binary.chmod(mode)

    tool = YasaTool(YasaBinaryLayout(root_path=tmp_path))
    tool.dump_callgraph(
        tmp_path, language, tmp_path, CallgraphAlgorithm.DEFAULT, Mode.FULL, return_graph=False,
    )

    assert (tmp_path / "invoked").read_text().strip() == helper
    for binary in deps.iterdir():
        expected = mode | stat.S_IXUSR if binary.name == helper else mode
        assert stat.S_IMODE(binary.stat().st_mode) == expected
