from typing import get_type_hints
from unittest.mock import Mock, patch

import pytest

from yasa_mcp.core.context_builder import (
    CodeGraphContextBuilder,
    ContextBuildMode,
    ContextBuildResult,
    YasaContextBuilder,
)
from yasa_mcp.core.context_builder_facade import ContextBuilderFacade
from yasa_mcp.core.context_builder_factory import ContextBuilderFactory, ContextBuildError
from yasa_mcp.core.enums import Tool


def _broken_progress(tool, ok, elapsed):
    raise RuntimeError("progress output failed")


def test_progress_error_is_logged_without_losing_build_result(caplog):
    factory = ContextBuilderFactory()
    factory.register(CodeGraphContextBuilder)
    result = ContextBuildResult(tool=Tool.CODEGRAPH, context=Mock())

    with patch.object(CodeGraphContextBuilder, "build", return_value=result):
        results = factory.execute(ContextBuildMode.FULL, Mock(), Mock(), on_done=_broken_progress)

    assert results == [result]
    assert "progress output failed" in caplog.text


def test_progress_error_does_not_mask_builder_failure():
    factory = ContextBuilderFactory()
    factory.register(CodeGraphContextBuilder)
    cause = OSError("build failed")

    with patch.object(CodeGraphContextBuilder, "build", side_effect=cause):
        with pytest.raises(ContextBuildError) as exc:
            factory.execute(ContextBuildMode.FULL, Mock(), Mock(), on_done=_broken_progress)

    assert exc.value.tool == Tool.CODEGRAPH
    assert exc.value.__cause__ is cause


def test_progress_error_does_not_interrupt_other_load_callbacks():
    factory = ContextBuilderFactory()
    factory.register(CodeGraphContextBuilder)
    factory.register(YasaContextBuilder)
    graph = ContextBuildResult(tool=Tool.CODEGRAPH, context=Mock())
    yasa = ContextBuildResult(tool=Tool.YASA, context=Mock())
    on_done = Mock(side_effect=_broken_progress)

    with (
        patch.object(CodeGraphContextBuilder, "load", return_value=graph),
        patch.object(YasaContextBuilder, "load", return_value=yasa),
    ):
        results = factory.execute(ContextBuildMode.LOAD, Mock(), Mock(), on_done=on_done)

    assert results == [graph, yasa]
    assert {call.args[0] for call in on_done.call_args_list} == {Tool.CODEGRAPH, Tool.YASA}


def test_facade_and_factory_expose_the_same_callback_type():
    assert get_type_hints(ContextBuilderFacade.execute)["on_done"] == get_type_hints(
        ContextBuilderFactory.execute
    )["on_done"]
