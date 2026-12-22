from unittest.mock import patch

import pytest
from click.testing import CliRunner

from yasa_mcp.bin.yasa_client import init
from yasa_mcp.core.binary_manager import BinaryManager
from yasa_mcp.core.enums import Tool
from yasa_mcp.service import init_service


@pytest.mark.parametrize("quiet", [True, False])
def test_init_progress_preserves_final_message(tmp_path, quiet):
    def build(*, on_stage, on_done, **kwargs):
        on_stage("building_analysis")
        on_done(Tool.CODEGRAPH, True, 100)
        on_stage("done")
        return "project ready"

    args = [str(tmp_path)]
    if quiet:
        args.append("--no-progress")
    with (
        patch.object(BinaryManager, "configure"),
        patch.object(init_service, "init_project", build),
        patch("yasa_mcp.bin.progress.Status") as spinner,
    ):
        result = CliRunner().invoke(init, args)

    assert result.exit_code == 0, result.output
    if quiet:
        assert result.output.strip() == "project ready"
        spinner.assert_not_called()
    else:
        assert "Building analysis" in result.output
        assert "codegraph" in result.output
        assert result.output.strip().endswith("project ready")
        spinner.return_value.stop.assert_called()


def test_init_stops_spinner_on_configuration_error(tmp_path):
    with (
        patch.object(BinaryManager, "configure", side_effect=ValueError("invalid binary")),
        patch("yasa_mcp.bin.progress.Status") as spinner,
    ):
        result = CliRunner().invoke(init, [str(tmp_path)])

    assert result.exit_code != 0
    assert "invalid binary" in result.output
    assert spinner.return_value.start.call_count == spinner.return_value.stop.call_count
