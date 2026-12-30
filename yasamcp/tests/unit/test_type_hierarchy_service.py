from __future__ import annotations

import inspect
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest

from yasa_mcp.core import exceptions
from yasa_mcp.repository.codegraph_repo import CodeGraphAnalysisRepository
from yasa_mcp.service import type_hierarchy_service as service


def _node(node_id, kind, name, qname, file_path="src/Test.java", line=1, is_abstract=0):
    return (
        node_id,
        kind,
        name,
        qname,
        file_path,
        "java",
        line,
        line + 1,
        0,
        0,
        is_abstract,
    )


@pytest.fixture
def repository(tmp_path: Path):
    db_path = tmp_path / "codegraph.db"
    connection = sqlite3.connect(db_path)
    connection.executescript(
        """
        CREATE TABLE nodes (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            qualified_name TEXT NOT NULL,
            file_path TEXT NOT NULL,
            language TEXT NOT NULL,
            start_line INTEGER NOT NULL,
            end_line INTEGER NOT NULL,
            start_column INTEGER NOT NULL,
            end_column INTEGER NOT NULL,
            is_abstract INTEGER DEFAULT 0
        );
        CREATE TABLE edges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            target TEXT NOT NULL,
            kind TEXT NOT NULL
        );
        CREATE TABLE unresolved_refs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            from_node_id TEXT NOT NULL,
            reference_name TEXT NOT NULL,
            reference_kind TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            file_path TEXT,
            line INTEGER
        );
        CREATE INDEX idx_nodes_qualified_name ON nodes(qualified_name);
        CREATE INDEX idx_edges_source_kind ON edges(source, kind);
        CREATE INDEX idx_edges_target_kind ON edges(target, kind);
        """
    )
    nodes = [
        _node("iface-validator", "interface", "Validator", "com.example.api::Validator"),
        _node("iface-auditable", "interface", "Auditable", "com.example.api::Auditable"),
        _node(
            "iface-request",
            "interface",
            "RequestValidator",
            "com.example.api::RequestValidator",
        ),
        _node(
            "class-abstract",
            "class",
            "AbstractValidator",
            "com.example.impl::AbstractValidator",
            "src/com/example/impl/AbstractValidator.java",
            3,
        ),
        _node(
            "class-json",
            "class",
            "JsonValidator",
            "com.example.impl::JsonValidator",
        ),
        _node(
            "class-special",
            "class",
            "SpecialJsonValidator",
            "com.example.impl::SpecialJsonValidator",
        ),
        _node(
            "class-xml",
            "class",
            "XmlValidator",
            "com.example.impl::XmlValidator",
        ),
        _node(
            "class-outer",
            "class",
            "Outer",
            "com.example.impl::Outer",
            "src/com/example/impl/Outer.java",
            2,
        ),
        _node(
            "class-inner",
            "class",
            "InnerValidator",
            "com.example.impl::Outer::InnerValidator",
            "src/com/example/impl/Outer.java",
            3,
        ),
        # Deep inheritance chain
        *[
            _node(
                f"deep-{index}",
                "class",
                f"Deep{index}",
                f"com.example.deep::Deep{index}",
            )
            for index in range(1, 8)
        ],
        # JDK ancestry
        _node("jdk-object", "class", "Object", "java.lang::Object"),
        _node(
            "class-base",
            "class",
            "Base",
            "com.example.base::Base",
            is_abstract=1,
        ),
        _node("class-leaf", "class", "Leaf", "com.example.jdk::Leaf"),
        # Cycle
        _node("cycle-a", "class", "A", "com.example.cycle::A"),
        _node("cycle-b", "class", "B", "com.example.cycle::B"),
        # Diamond
        _node("diamond-d", "interface", "D", "com.example.diamond::D"),
        _node("diamond-b", "interface", "B", "com.example.diamond::B"),
        _node("diamond-c", "interface", "C", "com.example.diamond::C"),
        _node("diamond-a", "interface", "A", "com.example.diamond::A"),
        # Ambiguous short name
        _node("dup-one", "class", "Dup", "com.one::Dup"),
        _node("dup-two", "class", "Dup", "com.two::Dup"),
        # CodeGraph unresolved_refs fallback
        _node(
            "class-gen-numberrange",
            "class",
            "NumberRange",
            "com.example.gen::NumberRange",
        ),
        _node(
            "class-gen-doublerange",
            "class",
            "DoubleRange",
            "com.example.gen::DoubleRange",
            "src/com/example/gen/DoubleRange.java",
            2,
        ),
        _node(
            "class-imported-base",
            "class",
            "AbstractBase",
            "com.example.base::AbstractBase",
        ),
        _node(
            "class-imported-child",
            "class",
            "ImportedChild",
            "com.example.consumer::ImportedChild",
            "src/com/example/consumer/ImportedChild.java",
            2,
        ),
        _node(
            "class-shadow-base",
            "class",
            "AbstractBase",
            "com.example.consumer::AbstractBase",
        ),
        _node(
            "import-abstract-base",
            "import",
            "com.example.base.AbstractBase",
            "com.example.consumer::com.example.base.AbstractBase",
            "src/com/example/consumer/ImportedChild.java",
            1,
        ),
    ]
    connection.executemany(
        "INSERT INTO nodes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", nodes
    )
    edges = [
        ("iface-request", "iface-validator", "extends"),
        ("iface-request", "iface-auditable", "extends"),
        ("class-abstract", "iface-request", "implements"),
        ("class-json", "class-abstract", "extends"),
        ("class-special", "class-json", "extends"),
        ("class-xml", "class-abstract", "extends"),
        ("class-inner", "iface-validator", "implements"),
        ("class-base", "jdk-object", "extends"),
        ("class-leaf", "class-base", "extends"),
        ("cycle-a", "cycle-b", "extends"),
        ("cycle-b", "cycle-a", "extends"),
        ("diamond-b", "diamond-d", "extends"),
        ("diamond-c", "diamond-d", "extends"),
        ("diamond-a", "diamond-b", "extends"),
        ("diamond-a", "diamond-c", "extends"),
        *[(f"deep-{index}", f"deep-{index - 1}", "extends") for index in range(2, 8)],
    ]
    connection.executemany(
        "INSERT INTO edges(source, target, kind) VALUES (?, ?, ?)", edges
    )
    connection.executemany(
        "INSERT INTO unresolved_refs"
        "(id, from_node_id, reference_name, reference_kind, status, file_path, line) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            (
                1,
                "class-gen-doublerange",
                "NumberRange<Double>",
                "extends",
                "failed",
                "src/com/example/gen/DoubleRange.java",
                2,
            ),
            (
                2,
                "class-gen-doublerange",
                "Serializable",
                "implements",
                "failed",
                "src/com/example/gen/DoubleRange.java",
                2,
            ),
            (
                3,
                "class-imported-child",
                "AbstractBase",
                "extends",
                "failed",
                "src/com/example/consumer/ImportedChild.java",
                2,
            ),
        ],
    )
    connection.commit()
    connection.close()

    abstract_file = tmp_path / "src/com/example/impl/AbstractValidator.java"
    abstract_file.parent.mkdir(parents=True)
    abstract_file.write_text(
        "package com.example.impl;\n"
        "public abstract class AbstractValidator {\n"
        "    public abstract boolean validate(String value);\n"
        "}\n",
        encoding="utf-8",
    )
    outer_file = tmp_path / "src/com/example/impl/Outer.java"
    outer_file.write_text(
        "package com.example.impl;\n"
        "public abstract class Outer {\n"
        "    public static class InnerValidator implements com.example.api.Validator {\n"
        "        public boolean validate(String value) { return true; }\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    repo = CodeGraphAnalysisRepository(db_path)
    yield repo
    repo.close()


def _context(tmp_path: Path) -> Mock:
    context = Mock()
    context.project_path = tmp_path
    context.is_cache_ready.return_value = True
    return context


def _call(tmp_path: Path, repository, class_full_name: str, **kwargs):
    function = service.get_type_hierarchy_by_class_name
    while hasattr(function, "__wrapped__"):
        function = function.__wrapped__
    with patch.object(service, "get_codegraph_repository", return_value=repository):
        return function(_context(tmp_path), class_full_name, **kwargs)


def test_request_validator_both_directions(tmp_path, repository):
    result = _call(tmp_path, repository, "com.example.api.RequestValidator")

    assert result.root == "com.example.api.RequestValidator"
    assert result.kind == "interface"
    assert result.direction == "both"
    assert [(item.full_name, item.depth, item.relation) for item in result.ancestors] == [
        ("com.example.api.Auditable", 1, "extends"),
        ("com.example.api.Validator", 1, "extends"),
    ]
    assert result.total_ancestors == 2
    assert [
        (item.full_name, item.kind, item.depth, item.relation, item.is_abstract)
        for item in result.descendants
    ] == [
        (
            "com.example.impl.AbstractValidator",
            "abstract_class",
            1,
            "implements",
            True,
        ),
        ("com.example.impl.JsonValidator", "class", 2, "extends", False),
        ("com.example.impl.XmlValidator", "class", 2, "extends", False),
        ("com.example.impl.SpecialJsonValidator", "class", 3, "extends", False),
    ]
    assert result.descendants[0].parent_in_chain is None
    assert result.descendants[1].parent_in_chain == "com.example.impl.AbstractValidator"
    assert result.descendants[3].parent_in_chain == "com.example.impl.JsonValidator"
    assert result.total_descendants == 4
    assert result.has_cycle is False


def test_stored_fqn_and_short_name_resolution(tmp_path, repository):
    stored = _call(tmp_path, repository, "com.example.api::RequestValidator")
    short = _call(tmp_path, repository, "RequestValidator")
    assert stored.root == short.root == "com.example.api.RequestValidator"
    assert stored.total_ancestors == short.total_ancestors == 2


def test_descendants_include_interface_inheritance_and_inner_class(tmp_path, repository):
    result = _call(tmp_path, repository, "com.example.api.Validator", direction="down")

    assert result.ancestors == []
    by_name = {item.full_name: item for item in result.descendants}
    assert by_name["com.example.api.RequestValidator"].relation == "extends"
    assert by_name["com.example.api.RequestValidator"].kind == "interface"
    assert by_name["com.example.impl.Outer.InnerValidator"].relation == "implements"
    assert by_name["com.example.impl.Outer.InnerValidator"].depth == 1
    assert by_name["com.example.impl.AbstractValidator"].depth == 2
    assert by_name["com.example.impl.SpecialJsonValidator"].depth == 4


def test_deep_chain_and_max_depth(tmp_path, repository):
    full = _call(tmp_path, repository, "com.example.deep.Deep1", direction="down")
    assert full.total_descendants == 6
    assert full.descendants[-1].full_name == "com.example.deep.Deep7"
    assert full.descendants[-1].depth == 6

    limited = _call(
        tmp_path,
        repository,
        "com.example.deep.Deep1",
        direction="down",
        max_depth=3,
    )
    assert [item.full_name for item in limited.descendants] == [
        "com.example.deep.Deep2",
        "com.example.deep.Deep3",
        "com.example.deep.Deep4",
    ]
    assert all(item.depth <= 3 for item in limited.descendants)

    zero = _call(
        tmp_path,
        repository,
        "com.example.deep.Deep1",
        direction="both",
        max_depth=0,
    )
    assert zero.ancestors == [] and zero.descendants == []


def test_jdk_filter_and_db_abstract_flag(tmp_path, repository):
    without_jdk = _call(
        tmp_path, repository, "com.example.jdk.Leaf", direction="up"
    )
    assert [(item.full_name, item.kind, item.depth) for item in without_jdk.ancestors] == [
        ("com.example.base.Base", "abstract_class", 1)
    ]

    with_jdk = _call(
        tmp_path,
        repository,
        "com.example.jdk.Leaf",
        direction="up",
        include_jdk_types=True,
    )
    assert [item.full_name for item in with_jdk.ancestors] == [
        "com.example.base.Base",
        "java.lang.Object",
    ]
    assert with_jdk.ancestors[1].depth == 2


def test_cycle_detection(tmp_path, repository):
    result = _call(tmp_path, repository, "com.example.cycle.A", direction="up")
    assert [item.full_name for item in result.ancestors] == ["com.example.cycle.B"]
    assert result.has_cycle is True
    assert result.cycles == [
        ["com.example.cycle.A", "com.example.cycle.B", "com.example.cycle.A"]
    ]


@pytest.mark.parametrize(("direction", "root"), [("up", "A"), ("down", "D")])
def test_cycle_between_siblings(tmp_path, repository, direction, root):
    # Both siblings are already in the BFS queue before either edge is read.
    with closing(sqlite3.connect(tmp_path / "codegraph.db")) as connection:
        connection.executemany(
            "INSERT INTO edges(source, target, kind) VALUES (?, ?, 'extends')",
            [("diamond-b", "diamond-c"), ("diamond-c", "diamond-b")],
        )
        connection.commit()
    name = "com.example.diamond." + root
    limited = _call(tmp_path, repository, name, direction=direction, max_depth=1)
    assert not limited.has_cycle
    result = _call(tmp_path, repository, name, direction=direction)
    assert result.has_cycle
    assert result.cycles == [
        ["com.example.diamond.B", "com.example.diamond.C", "com.example.diamond.B"]
    ]
    nodes = result.ancestors if direction == "up" else result.descendants
    assert [item.depth for item in nodes] == [1, 1, 2]


def test_diamond_descendants_are_deduplicated(tmp_path, repository):
    result = _call(tmp_path, repository, "com.example.diamond.D", direction="down")
    assert not result.has_cycle
    names = [item.full_name for item in result.descendants]
    assert names.count("com.example.diamond.A") == 1
    assert sorted(names) == [
        "com.example.diamond.A",
        "com.example.diamond.B",
        "com.example.diamond.C",
    ]
    assert result.total_descendants == 3


def test_ambiguous_and_missing_inputs(tmp_path, repository):
    with pytest.raises(exceptions.InvalidParameterError, match="多个候选"):
        _call(tmp_path, repository, "Dup")
    with pytest.raises(exceptions.InvalidParameterError, match="未找到"):
        _call(tmp_path, repository, "com.example.missing.Unknown")
    with pytest.raises(exceptions.InvalidParameterError, match="class_full_name"):
        _call(tmp_path, repository, "   ")
    with pytest.raises(exceptions.InvalidParameterError, match="direction"):
        _call(tmp_path, repository, "com.example.api.Validator", direction="sideways")
    with pytest.raises(exceptions.InvalidParameterError, match="max_depth"):
        _call(tmp_path, repository, "com.example.api.Validator", max_depth=-2)


def test_exact_fqn_resolves_ambiguous_short_name(tmp_path, repository):
    result = _call(tmp_path, repository, "com.one.Dup")
    assert result.root == "com.one.Dup"
    assert result.ancestors == []
    assert result.descendants == []


def test_abstract_outer_does_not_mark_inner_class_abstract(tmp_path, repository):
    outer = _call(tmp_path, repository, "com.example.impl.Outer")
    inner = _call(tmp_path, repository, "com.example.impl.Outer.InnerValidator")

    assert outer.kind == "abstract_class"
    assert inner.root == "com.example.impl.Outer.InnerValidator"
    assert inner.kind == "class"
    assert [item.full_name for item in inner.ancestors] == [
        "com.example.api.Validator"
    ]


def test_unresolved_generic_extends_is_recovered(tmp_path, repository):
    child = _call(tmp_path, repository, "com.example.gen.DoubleRange", direction="up")
    assert [(item.full_name, item.relation) for item in child.ancestors] == [
        ("com.example.gen.NumberRange", "extends")
    ]
    assert child.total_ancestors == 1

    parent = _call(
        tmp_path, repository, "com.example.gen.NumberRange", direction="down"
    )
    assert [(item.full_name, item.relation) for item in parent.descendants] == [
        ("com.example.gen.DoubleRange", "extends")
    ]


def test_unresolved_import_resolution_prefers_import_over_same_package(
    tmp_path, repository
):
    child = _call(
        tmp_path, repository, "com.example.consumer.ImportedChild", direction="up"
    )
    assert [item.full_name for item in child.ancestors] == [
        "com.example.base.AbstractBase"
    ]


@pytest.mark.anyio
async def test_mcp_server_route_forwards_all_arguments(monkeypatch):
    from yasa_mcp import server

    context = MagicMock()
    service_mock = AsyncMock(return_value="sentinel")
    monkeypatch.setattr(
        server, "get_project_context", lambda repository_path=None: context
    )
    monkeypatch.setattr(
        server.type_hierarchy_service,
        "get_type_hierarchy_by_class_name",
        service_mock,
    )
    route = server.get_type_hierarchy_by_class_name
    if not callable(route):
        route = route.fn

    result = route(
        ctx=MagicMock(),
        repository_path="/tmp/project",
        class_full_name="com.example.api.RequestValidator",
        direction="down",
        max_depth=2,
        include_jdk_types=True,
    )
    if inspect.isawaitable(result):
        result = await result

    assert result == "sentinel"
    context.set_default_task.assert_called_once_with()
    service_mock.assert_awaited_once_with(
        context=context,
        class_full_name="com.example.api.RequestValidator",
        direction="down",
        max_depth=2,
        include_jdk_types=True,
    )
