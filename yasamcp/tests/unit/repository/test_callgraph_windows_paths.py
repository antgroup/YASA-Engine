from pathlib import Path

from yasa_mcp.core.enums import Language
from yasa_mcp.repository.callgraph_db import (
    CallgraphDB,
    _relative_path,
    build_callgraph_db,
)
from yasa_mcp.repository.callgraph_query import CallgraphSqlAccessor
from yasa_mcp.tools.yasa import yasa_module


def test_location_make_path_relative_uses_posix_separators(tmp_path: Path) -> None:
    project = tmp_path / "myproj"
    (project / "src" / "main").mkdir(parents=True)
    raw_file = str(project / "src" / "main" / "App.java")

    loc = yasa_module.Location.model_validate(
        {
            "sourcefile": raw_file,
            "start": {"line": 10, "column": 4},
            "end": {"line": 20, "column": 5},
        },
        context={"project_path": project},
    )
    assert loc.sourcefile == "src/main/App.java"

    # Explicit Windows-style relative path is also normalized even on POSIX hosts
    rel_loc = yasa_module.Location.model_validate(
        {
            "sourcefile": r"src\main\App.java",
            "start": {"line": 1, "column": 0},
            "end": {"line": 2, "column": 0},
        },
        context={"project_path": project},
    )
    assert rel_loc.sourcefile == "src/main/App.java"


def test_relative_path_normalizes_windows_backslashes(tmp_path: Path) -> None:
    project = tmp_path / "myproj"
    project.mkdir()

    assert _relative_path(r"src\main\App.java", project) == "src/main/App.java"
    assert (
        _relative_path(str(project / "src" / "main" / "App.java"), project)
        == "src/main/App.java"
    )


def test_build_callgraph_db_supports_file_scoped_queries_with_windows_paths(
    tmp_path: Path,
) -> None:
    project = tmp_path / "myproj"
    (project / "src" / "main").mkdir(parents=True)
    raw_file = str(project / "src" / "main" / "App.java")

    cg = yasa_module.CallGraph.model_validate(
        {
            "nodes": {
                "n1": {
                    "id": "n1",
                    "fullName": "App.main",
                    "funcDef": {
                        "name": "main",
                        "loc": {
                            "sourcefile": raw_file,
                            "start": {"line": 10, "column": 4},
                            "end": {"line": 20, "column": 5},
                        },
                    },
                },
                "n2": {
                    "id": "n2",
                    "fullName": "App.helper",
                    "funcDef": {
                        "name": "helper",
                        "loc": {
                            "sourcefile": raw_file,
                            "start": {"line": 22, "column": 4},
                            "end": {"line": 30, "column": 5},
                        },
                    },
                },
            },
            "edges": {
                "e1": {
                    "id": "e1",
                    "sourceNodeId": "n1",
                    "targetNodeId": "n2",
                    "callSite": {
                        "loc": {
                            "sourcefile": raw_file,
                            "start": {"line": 15, "column": 8},
                            "end": {"line": 15, "column": 16},
                        }
                    },
                }
            },
        },
        context={"project_path": project},
    )

    db_path = tmp_path / "analysis.db"
    build_callgraph_db(project, {Language.JAVA: cg}, db_path, build_indexes=False)

    db = CallgraphDB(str(db_path))
    try:
        nodes = db.query(
            "SELECT node_id, func_def_sourcefile FROM cg_nodes ORDER BY node_id"
        )
        assert [row["func_def_sourcefile"] for row in nodes] == [
            "src/main/App.java",
            "src/main/App.java",
        ]

        callsites = db.query(
            "SELECT call_site_id, call_site_sourcefile FROM cg_call_sites"
        )
        assert callsites == [
            {
                "call_site_id": "src/main/App.java#15:8",
                "call_site_sourcefile": "src/main/App.java",
            }
        ]

        accessor = CallgraphSqlAccessor(db, project)
        node_rows = accessor.query_function_node_ids(
            Language.JAVA,
            file_path="src/main/App.java",
            line=15,
            need_definition=True,
        )
        assert [row["node_id"] for row in node_rows] == ["n1"]

        edges = accessor.batch_get_edges_by_callsite_ranges(
            Language.JAVA, [("src/main/App.java", 15, 15)]
        )
        assert len(edges) == 1
        assert edges[0]["source_node_id"] == "n1"
        assert edges[0]["target_node_id"] == "n2"
    finally:
        db.close()
