"""search_symbol FTS recall, semantic routing and interface expansion tests."""

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from yasa_mcp.core.cache_status import CacheStatusMask
from yasa_mcp.core.context import YasaMcpContext
from yasa_mcp.repository.codegraph_repo import CodeGraphAnalysisRepository
from yasa_mcp.service import code_search_service
from yasa_mcp.util.codegraph_param_util import CodeGraphParamUtil


def _context(tmp_path: Path) -> YasaMcpContext:
    return YasaMcpContext(project_path=tmp_path, cache_status=CacheStatusMask.ALL)


def _node(
    node_id: str,
    kind: str,
    name: str,
    qualified_name: str,
    file_path: str,
    start_line: int = 1,
    score: float = -10.0,
) -> dict:
    return {
        "id": node_id,
        "kind": kind,
        "name": name,
        "qualified_name": qualified_name,
        "file_path": file_path,
        "language": "python",
        "start_line": start_line,
        "start_column": 0,
        "end_line": start_line + 1,
        "end_column": 0,
        "signature": "",
        "score": score,
    }


class _SymbolRepository:
    """模拟 repository，FTS 召回返回 rows，接口实现查询返回固定记录。"""

    # _IMPL_RECORD 模拟 InterfaceImplementationProcessor 返回的一条接口实现记录。
    # 接口类 IFoo 的实现类 FooImpl，实现方法 run。
    _IMPL_RECORD = {
        "interface_id": "iface",
        "interface_name": "IFoo",
        "interface_fqn": "pkg::IFoo",
        "implementation_class_id": "impl-class",
        "implementation_class_name": "FooImpl",
        "implementation_class_fqn": "pkg::FooImpl",
        "implementation_method_id": "impl-method",
        "function_fqn": "pkg::FooImpl::run",
        "short_name": "run",
        "function_signature": "run()",
        "return_type": "void",
        "language": "python",
        "file_path": "foo_impl.py",
        "start_line": 5,
        "start_column": 0,
        "end_line": 7,
        "end_column": 0,
        "implements_metadata": "",
        "implements_provenance": "",
        "implementation_class_file_path": "foo_impl.py",
        "implementation_class_start_line": 1,
        "implementation_class_start_column": 0,
        "implementation_class_end_line": 10,
        "implementation_class_end_column": 0,
        "implementation_class_language": "python",
    }

    def __init__(self, rows: list[dict]):
        self.rows = rows
        self.matches: list[str] = []
        self.call_options: list[tuple[int, int]] = []

    def search_symbol_nodes(self, match_query: str, *, limit: int = 0, offset: int = 0) -> list[dict]:
        self.matches.append(match_query)
        self.call_options.append((limit, offset))
        return self.rows[offset:offset + limit] if limit else self.rows[offset:]

    def find_interface_implementations(self, **_kwargs):
        return [self._IMPL_RECORD]


@pytest.mark.anyio
async def test_search_symbol_filters_all_node_recall_by_semantic_kind(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "foo.py").write_text("class Foo:\n    pass\n", encoding="utf-8")
    repository = _SymbolRepository(
        [
            _node("class", "class", "Foo", "pkg::Foo", "foo.py"),
            _node("method", "method", "run", "pkg::Foo::run", "foo.py", 4),
            _node("file", "file", "foo.py", "foo.py", "foo.py"),
            _node("field", "field", "run", "pkg::Foo::run_field", "foo.py", 8),
        ]
    )
    monkeypatch.setattr(code_search_service, "get_codegraph_repository", lambda _ctx: repository)

    class_results = await code_search_service.search_symbol(_context(tmp_path), "Foo", "class")
    function_results = await code_search_service.search_symbol(_context(tmp_path), "run", "function")
    file_results = await code_search_service.search_symbol(_context(tmp_path), "foo.py", "file")

    assert [item.name for item in class_results.results] == ["Foo"]
    assert [item.name for item in function_results.results] == ["run"]
    assert [item.name for item in file_results.results] == ["foo.py"]
    assert all("kind" not in query.lower() for query in repository.matches)


@pytest.mark.anyio
async def test_search_symbol_interface_class_expand_to_implementation_classes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """搜索命中接口类时，返回接口声明和实现类。"""
    (tmp_path / "foo.py").write_text("interface IFoo:\n    pass\n", encoding="utf-8")
    (tmp_path / "foo_impl.py").write_text("class FooImpl:\n    pass\n", encoding="utf-8")
    repository = _SymbolRepository(
        [_node("iface", "interface", "IFoo", "pkg::IFoo", "foo.py")]
    )
    monkeypatch.setattr(code_search_service, "get_codegraph_repository", lambda _ctx: repository)

    result = await code_search_service.search_symbol(_context(tmp_path), "IFoo")

    names = {item.qualified_name for item in result.results}
    assert "pkg::IFoo" in names
    assert "pkg::FooImpl" in names


@pytest.mark.anyio
async def test_search_symbol_interface_method_expand_to_implementation_methods(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """搜索命中接口方法时，返回声明和实现方法。"""
    (tmp_path / "foo.py").write_text("interface IFoo:\n    def run(self): pass\n", encoding="utf-8")
    (tmp_path / "foo_impl.py").write_text("class FooImpl:\n    def run(self): pass\n", encoding="utf-8")
    method_row = _node("iface-method", "method", "run", "pkg::IFoo::run", "foo.py", 2)
    interface_row = _node("iface", "interface", "IFoo", "pkg::IFoo", "foo.py")
    # FTS 应同时召回接口类和接口方法，这样接口方法才能被识别为接口函数
    repository = _SymbolRepository([interface_row, method_row])
    monkeypatch.setattr(code_search_service, "get_codegraph_repository", lambda _ctx: repository)

    result = await code_search_service.search_symbol(_context(tmp_path), "IFoo.run")

    names = {item.qualified_name for item in result.results}
    assert "pkg::IFoo::run" in names
    assert "pkg::FooImpl::run" in names


@pytest.mark.anyio
async def test_search_symbol_non_interface_method_no_expansion(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """非接口方法不触发实现展开。"""
    (tmp_path / "foo.py").write_text("class Foo:\n    def run(self): pass\n", encoding="utf-8")
    repository = _SymbolRepository(
        [_node("m1", "method", "run", "pkg::Foo::run", "foo.py", 2)]
    )
    monkeypatch.setattr(code_search_service, "get_codegraph_repository", lambda _ctx: repository)

    result = await code_search_service.search_symbol(_context(tmp_path), "run")

    names = {item.qualified_name for item in result.results}
    assert names == {"pkg::Foo::run"}


def test_search_symbol_match_normalizes_fqn_separators_and_fts_operators() -> None:
    assert CodeGraphParamUtil.build_search_symbol_match("pkg.Foo::run") == (
        '"pkg.Foo"* OR "run"*'
    )
    assert CodeGraphParamUtil.build_search_symbol_match("run AND *") == '"run"*'


@pytest.mark.anyio
async def test_search_symbol_pages_follow_final_ranking(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # BM25 ranks the prefix first, but the exact name wins in the final ranking.
    repository = _SymbolRepository([
        _node("cost", "function", "totalCost", "totalCost", "items.js", score=-10),
        _node("sum", "function", "total", "total", "items.js", score=-9),
    ])
    monkeypatch.setattr(code_search_service, "get_codegraph_repository", lambda _ctx: repository)

    pages = []
    for offset in range(3):
        result = await code_search_service.search_symbol(
            _context(tmp_path), "total", offset=offset, max_results=1
        )
        pages.append([item.name for item in result.results])

    assert pages == [["total"], ["totalCost"], []]
    assert repository.call_options == [(100, 0), (101, 0), (102, 0)]


@pytest.mark.anyio
async def test_search_symbol_offset_counts_unique_matches_after_kind_filter(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repository = _SymbolRepository([
        _node("file", "file", "run.py", "run.py", "run.py"),
        _node("run", "function", "run", "run", "run.py", score=-10),
        _node("run", "function", "run", "run", "run.py", score=-9),
        _node("runner", "function", "runner", "runner", "run.py"),
    ])
    monkeypatch.setattr(code_search_service, "get_codegraph_repository", lambda _ctx: repository)

    result = await code_search_service.search_symbol(
        _context(tmp_path), "run", "function", offset=1, max_results=1
    )

    assert [item.name for item in result.results] == ["runner"]
    assert repository.call_options == [(101, 0)]


@pytest.mark.anyio
@pytest.mark.parametrize(
    "offset, limit, expected_call",
    [
        (1, 2, (101, 0)),
        (10, 10, (110, 0)),
        (99, 2, (199, 0)),
        (100, 2, (100, 100)),
        (901, 2, (100, 901)),
        (149, 30, (299, 0)),
        (150, 30, (150, 150)),
    ],
)
async def test_search_symbol_bounds_recall_on_deep_pages(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, offset: int, limit: int, expected_call: tuple[int, int]
) -> None:
    rows = [_node(str(i), "file", f"foo{i:04}.py", f"foo{i:04}.py", f"foo{i:04}.py") for i in range(1100)]
    repo = _SymbolRepository(rows)
    monkeypatch.setattr(code_search_service, "get_codegraph_repository", lambda _ctx: repo)
    result = await code_search_service.search_symbol(
        _context(tmp_path), "foo", "file", offset=offset, max_results=limit
    )
    assert [item.name for item in result.results] == [row["name"] for row in rows[offset:offset + limit]]
    assert repo.call_options == [expected_call]


@pytest.mark.anyio
async def test_search_symbol_overlapping_terms_keep_best_score_and_fill_page(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class OverlappingRepository(_SymbolRepository):
        def search_symbol_nodes(self, match_query: str, **kwargs) -> list[dict]:
            if "price" in match_query:
                return [_node("sum", "function", "sum", "sum", "items.js", score=-12)]
            return [
                _node("sum", "function", "sum", "sum", "items.js", score=-10),
                _node("tax", "function", "tax", "tax", "items.js", score=-11),
                _node("fee", "function", "fee", "fee", "items.js", score=-9),
            ]

    repo = OverlappingRepository([])
    monkeypatch.setattr(code_search_service, "get_codegraph_repository", lambda _ctx: repo)
    ctx = _context(tmp_path)
    terms = ["cost", "price"]
    page = await code_search_service.search_symbol(ctx, terms, max_results=3)
    assert [item.name for item in page.results] == ["sum", "tax", "fee"]
    tail = await code_search_service.search_symbol(ctx, terms, offset=1, max_results=2)
    assert [item.name for item in tail.results] == ["tax", "fee"]


@pytest.mark.anyio
@pytest.mark.parametrize("count, limit", [(11, 10), (99, 10), (100, 10), (101, 21), (150, 30)])
async def test_search_symbol_pages_match_final_order_within_fts_budget(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, count: int, limit: int
) -> None:
    # The last raw hit ranks first. Every page must use the same candidate set.
    rows = [_node(str(i), "function", f"total{i:03}", f"total{i:03}", "a.js") for i in range(count - 1)]
    rows.append(_node("exact", "function", "total", "total", "z.js", score=-9))
    repo = _SymbolRepository(rows)
    monkeypatch.setattr(code_search_service, "get_codegraph_repository", lambda _ctx: repo)
    ctx = _context(tmp_path)
    full = await code_search_service.search_symbol(ctx, "total")
    assert full.results[0].name == "total"
    pages = []
    for offset in range(0, count + limit, limit):
        page = await code_search_service.search_symbol(ctx, "total", offset=offset, max_results=limit)
        assert page.results == full.results[offset:offset + limit]
        pages.extend(page.results)
    assert pages == full.results


@pytest.mark.anyio
async def test_search_symbol_reranks_sqlite_hits_before_reading_source(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = tmp_path / "symbols.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.executescript('''
            CREATE TABLE nodes (
                id TEXT PRIMARY KEY, kind TEXT, name TEXT, qualified_name TEXT, file_path TEXT,
                language TEXT, start_line INT, start_column INT, end_line INT, end_column INT, signature TEXT
            );
            CREATE VIRTUAL TABLE nodes_fts USING fts5(id UNINDEXED, name, qualified_name, file_path, signature);
        ''')
        names = [f"total{i:03}" for i in range(99)] + ["total"]
        conn.executemany(
            "INSERT INTO nodes VALUES (?, 'function', ?, ?, ?, 'javascript', 1, 0, 1, 20, ?)",
            [(name, name, name, name + ".js", "items quantity rate tax shipping" if name == "total" else "")
             for name in names],
        )
        conn.execute("INSERT INTO nodes_fts SELECT id, name, qualified_name, file_path, signature FROM nodes")
        conn.commit()

    reads = []

    def read_source(_project, location):
        reads.append(location.file_path)
        return "source"

    with closing(CodeGraphAnalysisRepository(db)) as repo:
        monkeypatch.setattr(code_search_service, "get_codegraph_repository", lambda _ctx: repo)
        monkeypatch.setattr(code_search_service.file_util, "get_file_content_by_location", read_source)
        match = CodeGraphParamUtil.build_search_symbol_match("total")
        assert [row.name for row in repo.search_symbol_nodes(match, limit=1, offset=99)] == ["total"]
        result = await code_search_service.search_symbol(
            _context(tmp_path), "total", detail_level="full", offset=1, max_results=1
        )
        assert [item.name for item in result.results] == ["total000"]
        assert reads == [Path("total000.js")]


@pytest.mark.anyio
async def test_search_symbol_pages_include_implementations_from_another_term(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class InterfaceRepository(_SymbolRepository):
        def search_symbol_nodes(self, match_query: str, **kwargs) -> list[dict]:
            if "run" in match_query:
                return [_node("m", "method", "run", "pkg::IFoo::run", "foo.py", 2)]
            return [_node("iface", "interface", "IFoo", "pkg::IFoo", "foo.py")]

    repo = InterfaceRepository([])
    monkeypatch.setattr(code_search_service, "get_codegraph_repository", lambda _ctx: repo)
    pages = []
    for offset in (0, 1, 2):
        results = await code_search_service.search_symbol(
            _context(tmp_path), ["run", "IFoo"], "function", offset=offset, max_results=1
        )
        pages.extend(item.qualified_name for item in results.results)
    assert pages == ["pkg::IFoo::run", "pkg::FooImpl::run"]


@pytest.mark.anyio
@pytest.mark.parametrize("terms", [["large", "small"], ["small", "large"]])
async def test_search_symbol_applies_overflow_to_all_terms(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, terms: list[str]
) -> None:
    class MixedRepository(_SymbolRepository):
        def search_symbol_nodes(self, match_query: str, *, limit: int = 0, offset: int = 0) -> list[dict]:
            if "small" in match_query:
                return [_node("one", "function", "small", "small", "b.py")][offset:]
            return super().search_symbol_nodes(match_query, limit=limit, offset=offset)

    rows = [_node(str(i), "function", f"f{i:03}", f"f{i:03}", "a.py") for i in range(101)]
    repo = MixedRepository(rows)
    monkeypatch.setattr(code_search_service, "get_codegraph_repository", lambda _ctx: repo)
    result = await code_search_service.search_symbol(_context(tmp_path), terms, offset=1, max_results=2)
    assert [item.name for item in result.results] == ["f001", "f002"]


@pytest.mark.anyio
@pytest.mark.parametrize("limit, offset, expected", [(0, 1, (0, 1)), (5, -1, (100, 0)), (30, 0, (150, 0))])
async def test_search_symbol_keeps_existing_recall_for_unpaged_and_first_page_queries(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, limit: int, offset: int, expected: tuple[int, int]
) -> None:
    repo = _SymbolRepository([])
    monkeypatch.setattr(code_search_service, "get_codegraph_repository", lambda _ctx: repo)
    await code_search_service.search_symbol(_context(tmp_path), "total", offset=offset, max_results=limit)
    assert repo.call_options == [expected]
