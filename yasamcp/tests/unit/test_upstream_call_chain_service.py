"""trace_call_chain_upstream_by_method_name 单元测试。

覆盖 Issue #141 验收标准：
- 反向遍历调用图直到 Spring Controller 等入口或达到 max_depth
- 多链分支（菱形汇聚/共享中间服务）按不同 path 独立返回，去重不丢分支
- 识别 Spring @Controller / @RestController / @RequestMapping / @GetMapping / @PostMapping 等入口及 HTTP 路由
- 接口/父类多态向上溯源（Spring DI 注入场景：Controller -> Service接口 -> ServiceImpl -> Dao）
- 检测循环调用并标记 truncated_reason="cycle"，且不阻断同层非环分支
- 超出 max_depth 与 max_chains 截断、未找到上游返回空链
- stop_at_entry_kind 四种模式与 include_test_code 开关
- parameter_types 重载消歧与参数校验
- DuckDB CallGraph + SQLite CodeGraph 混合模式、FastMCP 端到端协议验证与中型仓库性能（< 20s）
"""

from __future__ import annotations

import asyncio
import sqlite3
import time
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import duckdb
import pytest

from yasa_mcp import server
from yasa_mcp.bin import tools_service
from yasa_mcp.core.cache_status import CacheStatusMask
from yasa_mcp.core.enums import Language
from yasa_mcp.core.exceptions import InvalidParameterError
from yasa_mcp.repository.callgraph_db import CallgraphDB
from yasa_mcp.repository.callgraph_query import CallgraphSqlAccessor
from yasa_mcp.repository.codegraph_repo import CodeGraphAnalysisRepository
from yasa_mcp.service import upstream_call_chain_service as service
from yasa_mcp.service.models import TraceUpstreamCallChainOutput


def _unwrap_service():
    fn = service.trace_call_chain_upstream_by_method_name
    for _ in range(2):
        fn = fn.__wrapped__
    return fn


def _make_context(
    project_path: Path,
    *,
    language: Language = Language.JAVA,
    all_ready: bool = True,
) -> Mock:
    ctx = Mock()
    ctx.project_path = project_path
    ctx.get_main_languages.return_value = language

    def _is_ready(mask: CacheStatusMask) -> bool:
        if mask == CacheStatusMask.REPO:
            return True
        if mask == CacheStatusMask.ALL:
            return all_ready
        return True

    ctx.is_cache_ready.side_effect = _is_ready
    return ctx


def _write_file(root: Path, rel_path: str, content: str) -> Path:
    full = root / rel_path
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_text(content.lstrip("\n"), encoding="utf-8")
    return full


def _create_codegraph_db(
    db_path: Path,
    nodes: list[tuple],
    edges: list[tuple],
) -> CodeGraphAnalysisRepository:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE nodes (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            qualified_name TEXT NOT NULL,
            signature TEXT,
            return_type TEXT,
            file_path TEXT NOT NULL,
            start_line INTEGER NOT NULL,
            start_column INTEGER NOT NULL,
            end_line INTEGER NOT NULL,
            end_column INTEGER NOT NULL
        );
        CREATE TABLE edges (
            id TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            target TEXT NOT NULL,
            kind TEXT NOT NULL,
            metadata TEXT,
            provenance TEXT
        );
        CREATE INDEX idx_nodes_qualified_name ON nodes(qualified_name);
        CREATE INDEX idx_edges_source_kind ON edges(source, kind);
        """
    )
    conn.executemany("INSERT INTO nodes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", nodes)
    conn.executemany("INSERT INTO edges VALUES (?, ?, ?, ?, ?, ?)", edges)
    conn.commit()
    conn.close()
    return CodeGraphAnalysisRepository(db_path)


def _create_callgraph_accessor(
    project_path: Path,
    db_path: Path,
    nodes: list[tuple],
    call_sites: list[tuple],
    edges: list[tuple],
) -> CallgraphSqlAccessor:
    conn = duckdb.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE cg_nodes (
            language VARCHAR(32) NOT NULL,
            node_id TEXT NOT NULL,
            full_name TEXT NOT NULL,
            func_name VARCHAR(256),
            func_def_sourcefile TEXT,
            func_def_start_line INTEGER,
            func_def_start_col INTEGER,
            func_def_end_line INTEGER,
            func_def_end_col INTEGER,
            is_external BOOLEAN NOT NULL DEFAULT FALSE,
            full_name_lower TEXT
        );
        CREATE TABLE cg_call_sites (
            call_site_id TEXT NOT NULL,
            language VARCHAR(32) NOT NULL,
            call_site_sourcefile TEXT NOT NULL,
            call_site_start_line INTEGER NOT NULL,
            call_site_start_col INTEGER,
            call_site_end_line INTEGER,
            call_site_end_col INTEGER
        );
        CREATE TABLE cg_edges (
            id BIGINT NOT NULL,
            language VARCHAR(32) NOT NULL,
            raw_edge_id TEXT,
            source_node_id TEXT NOT NULL,
            target_node_id TEXT NOT NULL,
            call_site_id TEXT
        );
        """
    )
    if nodes:
        conn.executemany(
            "INSERT INTO cg_nodes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", nodes
        )
    if call_sites:
        conn.executemany(
            "INSERT INTO cg_call_sites VALUES (?, ?, ?, ?, ?, ?, ?)", call_sites
        )
    if edges:
        conn.executemany("INSERT INTO cg_edges VALUES (?, ?, ?, ?, ?, ?)", edges)
    conn.close()
    return CallgraphSqlAccessor(CallgraphDB(str(db_path)), project_path)


def _build_spring_audit_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "spring-audit-app"
    repo.mkdir()

    _write_file(
        repo,
        "src/main/java/com/example/dao/UserDao.java",
        """
        package com.example.dao;

        public class UserDao {
            public String search(String keyword) {
                return executeRawSql("SELECT * FROM users WHERE name = '" + keyword + "'");
            }

            public String executeRawSql(String sql) {
                return sql;
            }

            public String query(Long id) {
                return "id=" + id;
            }

            public String query(String sql, int limit) {
                return sql + ":" + limit;
            }

            public void isolatedHelper() {}
        }
        """,
    )
    _write_file(
        repo,
        "src/main/java/com/example/service/SearchService.java",
        """
        package com.example.service;

        public interface SearchService {
            String run(String keyword);
        }
        """,
    )
    _write_file(
        repo,
        "src/main/java/com/example/service/SearchServiceImpl.java",
        """
        package com.example.service;

        import com.example.dao.UserDao;

        public class SearchServiceImpl implements SearchService {
            private final UserDao userDao;

            public SearchServiceImpl(UserDao userDao) {
                this.userDao = userDao;
            }

            @Override
            public String run(String keyword) {
                return userDao.search(keyword);
            }
        }
        """,
    )
    _write_file(
        repo,
        "src/main/java/com/example/service/ReportService.java",
        """
        package com.example.service;

        import com.example.dao.UserDao;

        public class ReportService {
            private final UserDao userDao;

            public ReportService(UserDao userDao) {
                this.userDao = userDao;
            }

            public String generate(String filter) {
                return userDao.executeRawSql(filter);
            }
        }
        """,
    )
    _write_file(
        repo,
        "src/main/java/com/example/controller/SearchController.java",
        """
        package com.example.controller;

        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.RequestMapping;
        import org.springframework.web.bind.annotation.RestController;
        import com.example.service.SearchService;

        @RestController
        @RequestMapping("/api")
        public class SearchController {
            private final SearchService searchService;

            public SearchController(SearchService searchService) {
                this.searchService = searchService;
            }

            @GetMapping("/search")
            public String search(String q) {
                return delegateSearch(q);
            }

            private String delegateSearch(String q) {
                return searchService.run(q);
            }
        }
        """,
    )
    _write_file(
        repo,
        "src/main/java/com/example/controller/AdminController.java",
        """
        package com.example.controller;

        import org.springframework.stereotype.Controller;
        import org.springframework.web.bind.annotation.PostMapping;
        import org.springframework.web.bind.annotation.RequestMapping;
        import org.springframework.web.bind.annotation.RequestMethod;
        import com.example.dao.UserDao;
        import com.example.service.ReportService;
        import com.example.service.SearchService;

        @Controller
        @RequestMapping("/admin")
        public class AdminController {
            private final SearchService searchService;
            private final ReportService reportService;
            private final UserDao userDao;

            public AdminController(SearchService searchService, ReportService reportService, UserDao userDao) {
                this.searchService = searchService;
                this.reportService = reportService;
                this.userDao = userDao;
            }

            @PostMapping("/export")
            public String export(String q) {
                return searchService.run(q);
            }

            @RequestMapping(value = "/report", method = RequestMethod.PUT)
            public String report(String filter) {
                return reportService.generate(filter);
            }

            @GetMapping("/by-id")
            public String byId(Long id) {
                return userDao.query(id);
            }

            @PostMapping("/by-sql")
            public String bySql(String sql) {
                return userDao.query(sql, 10);
            }
        }
        """,
    )
    _write_file(
        repo,
        "src/main/java/com/example/job/CronRunner.java",
        """
        package com.example.job;

        import org.springframework.scheduling.annotation.Scheduled;
        import com.example.controller.SearchController;

        public class CronRunner {
            private final SearchController controller;

            public CronRunner(SearchController controller) {
                this.controller = controller;
            }

            @Scheduled(fixedDelay = 60000)
            public void tick() {
                controller.search("auto");
            }
        }
        """,
    )
    _write_file(
        repo,
        "src/test/java/com/example/dao/UserDaoTest.java",
        """
        package com.example.dao;

        public class UserDaoTest {
            private UserDao userDao;

            public void testExecuteRawSql() {
                userDao.executeRawSql("SELECT 1");
            }
        }
        """,
    )
    return repo


# ── 测试 1：多链分支 + Spring Controller 路由 + DI 接口向上溯源 ──────────


def test_spring_multi_branch_and_interface_polymorphic_upstream(tmp_path: Path) -> None:
    repo = _build_spring_audit_repo(tmp_path)
    ctx = _make_context(repo, all_ready=False)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        result = _unwrap_service()(
            ctx,
            method_full_name="com.example.dao.UserDao.executeRawSql",
            max_depth=6,
            max_chains=50,
            stop_at_entry_kind="controller",
            include_test_code=False,
        )

    assert result.target_method == "com.example.dao.UserDao.executeRawSql"
    assert result.truncated is False
    assert result.truncated_reason is None
    # 3 条业务入口链（测试类 UserDaoTest 被默认排除）
    assert result.total_chains == 3
    assert result.max_depth_reached == 5

    by_entry = {
        chain.entry_point.method_full_name: chain
        for chain in result.chains
        if chain.entry_point is not None
    }
    assert set(by_entry) == {
        "com.example.controller.SearchController.search",
        "com.example.controller.AdminController.export",
        "com.example.controller.AdminController.report",
    }

    # 1) SearchController.search -> delegateSearch (private helper 不提前停) -> SearchServiceImpl.run -> UserDao.search -> executeRawSql
    search_chain = by_entry["com.example.controller.SearchController.search"]
    assert search_chain.entry_point is not None
    assert search_chain.entry_point.entry_kind == "controller"
    assert search_chain.entry_point.http_route == "GET /api/search"
    assert [n.method_full_name for n in search_chain.path] == [
        "com.example.controller.SearchController.search",
        "com.example.controller.SearchController.delegateSearch",
        "com.example.service.SearchServiceImpl.run",
        "com.example.dao.UserDao.search",
        "com.example.dao.UserDao.executeRawSql",
    ]
    assert search_chain.depth == 5
    assert all(n.calls_next_at_line is not None and n.calls_next_at_line > 0 for n in search_chain.path[:-1])
    assert search_chain.path[-1].calls_next_at_line is None

    # 2) AdminController.export -> SearchServiceImpl.run -> UserDao.search -> executeRawSql（共享中间方法不丢分支）
    export_chain = by_entry["com.example.controller.AdminController.export"]
    assert export_chain.entry_point is not None
    assert export_chain.entry_point.http_route == "POST /admin/export"
    assert [n.method_full_name for n in export_chain.path] == [
        "com.example.controller.AdminController.export",
        "com.example.service.SearchServiceImpl.run",
        "com.example.dao.UserDao.search",
        "com.example.dao.UserDao.executeRawSql",
    ]

    # 3) AdminController.report -> ReportService.generate -> executeRawSql
    report_chain = by_entry["com.example.controller.AdminController.report"]
    assert report_chain.entry_point is not None
    assert report_chain.entry_point.http_route == "PUT /admin/report"
    assert [n.method_full_name for n in report_chain.path] == [
        "com.example.controller.AdminController.report",
        "com.example.service.ReportService.generate",
        "com.example.dao.UserDao.executeRawSql",
    ]


# ── 测试 2：循环调用检测（truncated_reason="cycle"）并保留同层非环分支 ────


def test_cycle_detection_marks_cycle_and_preserves_acyclic_branch(tmp_path: Path) -> None:
    repo = tmp_path / "cycle-upstream"
    _write_file(
        repo,
        "src/com/cycle/Sink.java",
        """
        package com.cycle;

        public class Sink {
            public void danger() {}
        }
        """,
    )
    _write_file(
        repo,
        "src/com/cycle/LoopWorker.java",
        """
        package com.cycle;

        public class LoopWorker {
            private final Sink sink;

            public LoopWorker(Sink sink) {
                this.sink = sink;
            }

            public void stepA() {
                stepB();
            }

            public void stepB() {
                stepA();
                sink.danger();
            }

            public void selfLoop() {
                selfLoop();
            }
        }
        """,
    )
    _write_file(
        repo,
        "src/com/cycle/ApiController.java",
        """
        package com.cycle;

        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.RestController;

        @RestController
        public class ApiController {
            private final LoopWorker worker;

            public ApiController(LoopWorker worker) {
                this.worker = worker;
            }

            @GetMapping("/trigger")
            public void trigger() {
                worker.stepB();
            }
        }
        """,
    )
    ctx = _make_context(repo, all_ready=False)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        res = _unwrap_service()(
            ctx,
            method_full_name="com.cycle.Sink.danger",
            max_depth=6,
            stop_at_entry_kind="controller",
        )
        self_rec = _unwrap_service()(
            ctx,
            method_full_name="com.cycle.LoopWorker.selfLoop",
            max_depth=5,
        )

    assert res.truncated is True
    assert res.truncated_reason == "cycle"

    acyclic = [c for c in res.chains if c.truncated_reason is None]
    cyclic = [c for c in res.chains if c.truncated_reason == "cycle"]
    assert len(acyclic) == 1
    assert [n.method_full_name for n in acyclic[0].path] == [
        "com.cycle.ApiController.trigger",
        "com.cycle.LoopWorker.stepB",
        "com.cycle.Sink.danger",
    ]
    assert acyclic[0].entry_point is not None
    assert acyclic[0].entry_point.http_route == "GET /trigger"

    assert len(cyclic) == 1
    assert [n.method_full_name for n in cyclic[0].path] == [
        "com.cycle.LoopWorker.stepA",
        "com.cycle.LoopWorker.stepB",
        "com.cycle.Sink.danger",
    ]

    # 直接自递归：终止并标记 cycle
    assert self_rec.truncated is True
    assert self_rec.truncated_reason == "cycle"
    assert self_rec.total_chains == 1
    assert self_rec.chains[0].truncated_reason == "cycle"


# ── 测试 3：超出 max_depth 与 max_chains 截断 ────────────────────────────


def test_max_depth_and_max_chains_truncation(tmp_path: Path) -> None:
    repo = _build_spring_audit_repo(tmp_path)
    ctx = _make_context(repo, all_ready=False)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        shallow = _unwrap_service()(
            ctx,
            method_full_name="com.example.dao.UserDao.executeRawSql",
            max_depth=2,
            max_chains=50,
            stop_at_entry_kind="controller",
        )
        capped = _unwrap_service()(
            ctx,
            method_full_name="com.example.dao.UserDao.executeRawSql",
            max_depth=6,
            max_chains=2,
            stop_at_entry_kind="controller",
        )

    assert shallow.truncated is True
    assert shallow.truncated_reason == "max_depth"
    assert shallow.max_depth_reached == 2
    assert all(c.depth <= 2 for c in shallow.chains)
    assert any(c.truncated_reason == "max_depth" for c in shallow.chains)

    assert capped.truncated is True
    assert capped.truncated_reason == "max_chains"
    assert capped.total_chains == 2
    assert len(capped.chains) == 2


# ── 测试 4：未找到上游 & 缺失目标方法 ────────────────────────────────────


def test_no_upstream_callers_and_missing_target(tmp_path: Path) -> None:
    repo = _build_spring_audit_repo(tmp_path)
    ctx = _make_context(repo, all_ready=False)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        isolated = _unwrap_service()(
            ctx,
            method_full_name="com.example.dao.UserDao.isolatedHelper",
        )
        missing = _unwrap_service()(
            ctx,
            method_full_name="com.example.dao.NoSuchDao.nope",
        )

    for out in (isolated, missing):
        assert out.total_chains == 0
        assert out.max_depth_reached == 0
        assert out.chains == []
        assert out.truncated is False
        assert out.truncated_reason is None


# ── 测试 5：stop_at_entry_kind 策略与 include_test_code 开关 ─────────────


def test_stop_at_entry_kind_modes_and_include_test_code(tmp_path: Path) -> None:
    repo = _build_spring_audit_repo(tmp_path)
    ctx = _make_context(repo, all_ready=False)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        stop_none = _unwrap_service()(
            ctx,
            method_full_name="com.example.dao.UserDao.executeRawSql",
            max_depth=7,
            stop_at_entry_kind="none",
            include_test_code=False,
        )
        stop_public = _unwrap_service()(
            ctx,
            method_full_name="com.example.dao.UserDao.executeRawSql",
            max_depth=6,
            stop_at_entry_kind="public_api",
            include_test_code=False,
        )
        with_tests = _unwrap_service()(
            ctx,
            method_full_name="com.example.dao.UserDao.executeRawSql",
            max_depth=6,
            stop_at_entry_kind="controller",
            include_test_code=True,
        )

    # stop_at_entry_kind="none" 会穿过 SearchController.search 继续向上追踪到 CronRunner.tick
    none_tops = {c.path[0].method_full_name for c in stop_none.chains}
    assert "com.example.job.CronRunner.tick" in none_tops

    # stop_at_entry_kind="public_api" 在直接 public 上游方法 UserDao.search / ReportService.generate 处即停止
    public_tops = {c.path[0].method_full_name for c in stop_public.chains}
    assert public_tops == {
        "com.example.dao.UserDao.search",
        "com.example.service.ReportService.generate",
    }
    assert all(
        c.entry_point is not None and c.entry_point.entry_kind == "public_api"
        for c in stop_public.chains
    )

    # include_test_code=True 纳入测试类调用链
    test_tops = {c.path[0].method_full_name for c in with_tests.chains}
    assert "com.example.dao.UserDaoTest.testExecuteRawSql" in test_tops


# ── 测试 6：parameter_types 重载消歧 ─────────────────────────────────────


def test_overload_disambiguation_with_parameter_types(tmp_path: Path) -> None:
    repo = _build_spring_audit_repo(tmp_path)
    ctx = _make_context(repo, all_ready=False)

    # 用 DuckDB 构造两套精确指向不同重载节点的调用边，验证重载消歧严格生效
    dao_file = "src/main/java/com/example/dao/UserDao.java"
    ctrl_file = "src/main/java/com/example/controller/AdminController.java"
    dao_lines = (repo / dao_file).read_text(encoding="utf-8").splitlines()
    ctrl_lines = (repo / ctrl_file).read_text(encoding="utf-8").splitlines()

    q_long_line = next(i + 1 for i, ln in enumerate(dao_lines) if "query(Long id)" in ln)
    q_sql_line = next(i + 1 for i, ln in enumerate(dao_lines) if "query(String sql, int limit)" in ln)
    by_id_line = next(i + 1 for i, ln in enumerate(ctrl_lines) if "byId(Long id)" in ln)
    by_id_call = next(i + 1 for i, ln in enumerate(ctrl_lines) if "userDao.query(id)" in ln)
    by_sql_line = next(i + 1 for i, ln in enumerate(ctrl_lines) if "bySql(String sql)" in ln)
    by_sql_call = next(i + 1 for i, ln in enumerate(ctrl_lines) if "userDao.query(sql, 10)" in ln)

    cg_duck = _create_callgraph_accessor(
        repo,
        tmp_path / "overload.db",
        nodes=[
            ("java", "n-q-long", "com.example.dao.UserDao.query", "query", dao_file, q_long_line, 4, q_long_line + 2, 5, False, "com.example.dao.userdao.query"),
            ("java", "n-q-sql", "com.example.dao.UserDao.query", "query", dao_file, q_sql_line, 4, q_sql_line + 2, 5, False, "com.example.dao.userdao.query"),
            ("java", "n-by-id", "com.example.controller.AdminController.byId", "byId", ctrl_file, by_id_line, 4, by_id_line + 2, 5, False, "com.example.controller.admincontroller.byid"),
            ("java", "n-by-sql", "com.example.controller.AdminController.bySql", "bySql", ctrl_file, by_sql_line, 4, by_sql_line + 2, 5, False, "com.example.controller.admincontroller.bysql"),
        ],
        call_sites=[
            (f"{ctrl_file}#{by_id_call}:16", "java", ctrl_file, by_id_call, 16, by_id_call, 33),
            (f"{ctrl_file}#{by_sql_call}:16", "java", ctrl_file, by_sql_call, 16, by_sql_call, 38),
        ],
        edges=[
            (1, "java", "e1", "n-by-id", "n-q-long", f"{ctrl_file}#{by_id_call}:16"),
            (2, "java", "e2", "n-by-sql", "n-q-sql", f"{ctrl_file}#{by_sql_call}:16"),
        ],
    )
    cg_sqlite = _create_codegraph_db(
        tmp_path / "overload_cg.db",
        nodes=[
            ("m1", "method", "query", "com.example.dao::UserDao::query", "(Long id)", "String", dao_file, q_long_line, 4, q_long_line + 2, 5),
            ("m2", "method", "query", "com.example.dao::UserDao::query", "(String sql, int limit)", "String", dao_file, q_sql_line, 4, q_sql_line + 2, 5),
        ],
        edges=[],
    )
    ctx_ready = _make_context(repo, all_ready=True)
    try:
        with (
            patch.object(service, "get_callgraph_repository", return_value=cg_duck),
            patch.object(service, "get_codegraph_repository", return_value=cg_sqlite),
        ):
            res_long = _unwrap_service()(
                ctx_ready,
                method_full_name="com.example.dao.UserDao.query",
                parameter_types=["java.lang.Long"],
            )
            res_unmatched = _unwrap_service()(
                ctx_ready,
                method_full_name="com.example.dao.UserDao.query",
                parameter_types=["Double"],
            )
    finally:
        cg_sqlite.close()

    assert res_long.total_chains >= 1
    assert any(
        c.path[0].method_full_name == "com.example.controller.AdminController.byId"
        for c in res_long.chains
    )
    assert res_unmatched.total_chains == 0


# ── 测试 7：DuckDB CallGraph + SQLite CodeGraph 父接口桥接 ───────────────


def test_hybrid_duckdb_callgraph_and_codegraph_supertype_bridging(tmp_path: Path) -> None:
    repo = _build_spring_audit_repo(tmp_path)
    dao_file = "src/main/java/com/example/dao/UserDao.java"
    svc_impl_file = "src/main/java/com/example/service/SearchServiceImpl.java"
    svc_iface_file = "src/main/java/com/example/service/SearchService.java"
    admin_file = "src/main/java/com/example/controller/AdminController.java"

    dao_lines = (repo / dao_file).read_text(encoding="utf-8").splitlines()
    impl_lines = (repo / svc_impl_file).read_text(encoding="utf-8").splitlines()
    admin_lines = (repo / admin_file).read_text(encoding="utf-8").splitlines()

    exec_line = next(i + 1 for i, ln in enumerate(dao_lines) if "executeRawSql(String sql)" in ln)
    dao_search_line = next(i + 1 for i, ln in enumerate(dao_lines) if "search(String keyword)" in ln)
    dao_call_exec = next(i + 1 for i, ln in enumerate(dao_lines) if "executeRawSql(" in ln and "return" in ln)
    impl_run_line = next(i + 1 for i, ln in enumerate(impl_lines) if "public String run(" in ln)
    impl_call_dao = next(i + 1 for i, ln in enumerate(impl_lines) if "userDao.search(" in ln)
    export_line = next(i + 1 for i, ln in enumerate(admin_lines) if "public String export(" in ln)
    export_call_iface = next(i + 1 for i, ln in enumerate(admin_lines) if "searchService.run(" in ln)

    # CallGraph 边仅连到接口 SearchService.run，未直接连到 SearchServiceImpl.run；
    # 依赖 CodeGraph 的 implements 边完成桥接！
    cg_duck = _create_callgraph_accessor(
        repo,
        tmp_path / "hybrid_cg.duckdb",
        nodes=[
            ("java", "n-exec", "com.example.dao.UserDao.executeRawSql", "executeRawSql", dao_file, exec_line, 4, exec_line + 2, 5, False, "com.example.dao.userdao.executerawsql"),
            ("java", "n-dao-search", "com.example.dao.UserDao.search", "search", dao_file, dao_search_line, 4, dao_search_line + 2, 5, False, "com.example.dao.userdao.search"),
            ("java", "n-impl-run", "com.example.service.SearchServiceImpl.run", "run", svc_impl_file, impl_run_line, 4, impl_run_line + 2, 5, False, "com.example.service.searchserviceimpl.run"),
            ("java", "n-iface-run", "com.example.service.SearchService.run", "run", svc_iface_file, 4, 4, 4, 30, False, "com.example.service.searchservice.run"),
            ("java", "n-export", "com.example.controller.AdminController.export", "export", admin_file, export_line, 4, export_line + 2, 5, False, "com.example.controller.admincontroller.export"),
        ],
        call_sites=[
            (f"{dao_file}#{dao_call_exec}:16", "java", dao_file, dao_call_exec, 16, dao_call_exec, 40),
            (f"{svc_impl_file}#{impl_call_dao}:16", "java", svc_impl_file, impl_call_dao, 16, impl_call_dao, 35),
            (f"{admin_file}#{export_call_iface}:16", "java", admin_file, export_call_iface, 16, export_call_iface, 36),
        ],
        edges=[
            (1, "java", "e1", "n-dao-search", "n-exec", f"{dao_file}#{dao_call_exec}:16"),
            (2, "java", "e2", "n-impl-run", "n-dao-search", f"{svc_impl_file}#{impl_call_dao}:16"),
            (3, "java", "e3", "n-export", "n-iface-run", f"{admin_file}#{export_call_iface}:16"),
        ],
    )
    cg_sqlite = _create_codegraph_db(
        tmp_path / "hybrid_codegraph.db",
        nodes=[
            ("cls-impl", "class", "SearchServiceImpl", "com.example.service::SearchServiceImpl", None, None, svc_impl_file, 5, 0, 18, 1),
            ("iface-svc", "interface", "SearchService", "com.example.service::SearchService", None, None, svc_iface_file, 3, 0, 5, 1),
            ("m-exec", "method", "executeRawSql", "com.example.dao::UserDao::executeRawSql", "(String sql)", "String", dao_file, exec_line, 4, exec_line + 2, 5),
        ],
        edges=[
            ("e-impl", "cls-impl", "iface-svc", "implements", "{}", "extractor"),
        ],
    )
    ctx = _make_context(repo, all_ready=True)
    try:
        with (
            patch.object(service, "get_callgraph_repository", return_value=cg_duck),
            patch.object(service, "get_codegraph_repository", return_value=cg_sqlite),
        ):
            res = _unwrap_service()(
                ctx,
                method_full_name="com.example.dao::UserDao::executeRawSql",
                max_depth=5,
                stop_at_entry_kind="controller",
            )
    finally:
        cg_sqlite.close()

    assert res.total_chains == 1
    chain = res.chains[0]
    assert chain.entry_point is not None
    assert chain.entry_point.method_full_name == "com.example.controller.AdminController.export"
    assert chain.entry_point.http_route == "POST /admin/export"
    assert [n.method_full_name for n in chain.path] == [
        "com.example.controller.AdminController.export",
        "com.example.service.SearchServiceImpl.run",
        "com.example.dao.UserDao.search",
        "com.example.dao.UserDao.executeRawSql",
    ]


# ── 测试 8：参数校验 ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "kwargs",
    [
        {"method_full_name": "   "},
        {"method_full_name": "com.example.Foo.bar", "max_depth": 0},
        {"method_full_name": "com.example.Foo.bar", "max_depth": 11},
        {"method_full_name": "com.example.Foo.bar", "max_chains": 0},
        {"method_full_name": "com.example.Foo.bar", "stop_at_entry_kind": "unknown"},
    ],
)
def test_parameter_validation_errors(tmp_path: Path, kwargs: dict) -> None:
    ctx = _make_context(tmp_path, all_ready=False)
    with pytest.raises(InvalidParameterError):
        _unwrap_service()(ctx, **kwargs)


# ── 测试 9：MCP wrapper / tools_service 分发 / FastMCP 端到端协议 ────────


def test_mcp_wrapper_tools_service_and_fastmcp_end_to_end(tmp_path: Path) -> None:
    from fastmcp import Client

    expected = TraceUpstreamCallChainOutput(
        target_method="com.example.dao.UserDao.executeRawSql",
        total_chains=0,
        max_depth_reached=0,
        chains=[],
        truncated=False,
        truncated_reason=None,
    )
    fake_ctx = Mock()
    fake_service = AsyncMock(return_value=expected)

    with (
        patch.object(tools_service, "get_project_context", return_value=fake_ctx),
        patch.object(
            tools_service.upstream_call_chain_service,
            "trace_call_chain_upstream_by_method_name",
            fake_service,
        ),
    ):
        cli_out = asyncio.run(
            tools_service.dispatch(
                "trace_call_chain_upstream_by_method_name",
                {
                    "project_path": "/repo",
                    "method_full_name": "com.example.dao.UserDao.executeRawSql",
                    "parameter_types": ["String"],
                    "max_depth": 6,
                    "max_chains": 20,
                    "stop_at_entry_kind": "any",
                    "include_test_code": True,
                },
            )
        )
    assert cli_out == expected
    fake_service.assert_awaited_once_with(
        context=fake_ctx,
        method_full_name="com.example.dao.UserDao.executeRawSql",
        parameter_types=["String"],
        max_depth=6,
        max_chains=20,
        stop_at_entry_kind="any",
        include_test_code=True,
    )

    # FastMCP 内存客户端端到端调用验证
    repo = _build_spring_audit_repo(tmp_path)
    real_ctx = _make_context(repo, all_ready=False)

    async def _invoke():
        async with Client(server.mcp) as client:
            tools = await client.list_tools()
            assert any(t.name == "trace_call_chain_upstream_by_method_name" for t in tools)
            return await client.call_tool(
                "trace_call_chain_upstream_by_method_name",
                {
                    "repository_path": str(repo),
                    "method_full_name": "com.example.dao.UserDao.executeRawSql",
                    "max_depth": 6,
                    "max_chains": 10,
                    "stop_at_entry_kind": "controller",
                    "include_test_code": False,
                },
            )

    with (
        patch.object(server, "get_project_context", return_value=real_ctx),
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        tool_result = asyncio.run(_invoke())

    assert tool_result.is_error is False
    data = tool_result.structured_content
    assert data is not None
    assert data["target_method"] == "com.example.dao.UserDao.executeRawSql"
    assert data["total_chains"] == 3
    assert data["truncated"] is False


# ── 测试 10：中型仓库响应性能验收（要求 < 20s）────────────────────────────


def test_medium_repo_latency_well_under_20s(tmp_path: Path) -> None:
    repo = tmp_path / "medium-upstream-repo"
    nodes: list[tuple] = []
    call_sites: list[tuple] = []
    edges: list[tuple] = []

    sink_rel = "src/com/bench/SqlSink.java"
    _write_file(
        repo,
        sink_rel,
        """
        package com.bench;

        public class SqlSink {
            public void exec(String sql) {}
        }
        """,
    )
    nodes.append(
        ("java", "n-sink", "com.bench.SqlSink.exec", "exec", sink_rel, 4, 4, 4, 35, False, "com.bench.sqlsink.exec")
    )

    edge_id = 1
    # 100 个无关类 + 20 条 3 跳 Controller -> Service -> Sink 链路
    for i in range(100):
        _write_file(
            repo,
            f"src/com/bench/Noise{i}.java",
            f"package com.bench;\npublic class Noise{i} {{ public void noop() {{}} }}\n",
        )

    for i in range(20):
        svc_rel = f"src/com/bench/Service{i}.java"
        ctrl_rel = f"src/com/bench/Ctrl{i}.java"
        _write_file(
            repo,
            svc_rel,
            f"""
            package com.bench;

            public class Service{i} {{
                private SqlSink sink;
                public void handle(String q) {{
                    sink.exec(q);
                }}
            }}
            """,
        )
        _write_file(
            repo,
            ctrl_rel,
            f"""
            package com.bench;

            import org.springframework.web.bind.annotation.GetMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            public class Ctrl{i} {{
                private Service{i} svc;
                @GetMapping("/ep/{i}")
                public void ep(String q) {{
                    svc.handle(q);
                }}
            }}
            """,
        )
        nodes.append(
            ("java", f"n-svc-{i}", f"com.bench.Service{i}.handle", "handle", svc_rel, 5, 4, 7, 5, False, f"com.bench.service{i}.handle")
        )
        nodes.append(
            ("java", f"n-ctrl-{i}", f"com.bench.Ctrl{i}.ep", "ep", ctrl_rel, 9, 4, 11, 5, False, f"com.bench.ctrl{i}.ep")
        )
        cs_svc = f"{svc_rel}#6:8"
        cs_ctrl = f"{ctrl_rel}#10:8"
        call_sites.append((cs_svc, "java", svc_rel, 6, 8, 6, 20))
        call_sites.append((cs_ctrl, "java", ctrl_rel, 10, 8, 10, 21))
        edges.append((edge_id, "java", f"e-{edge_id}", f"n-svc-{i}", "n-sink", cs_svc))
        edge_id += 1
        edges.append((edge_id, "java", f"e-{edge_id}", f"n-ctrl-{i}", f"n-svc-{i}", cs_ctrl))
        edge_id += 1

    cg_duck = _create_callgraph_accessor(
        repo, tmp_path / "bench_upstream.duckdb", nodes, call_sites, edges
    )
    ctx = _make_context(repo, all_ready=True)

    t0 = time.perf_counter()
    with (
        patch.object(service, "get_callgraph_repository", return_value=cg_duck),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        res = _unwrap_service()(
            ctx,
            method_full_name="com.bench.SqlSink.exec",
            max_depth=5,
            max_chains=50,
            stop_at_entry_kind="controller",
        )
    elapsed = time.perf_counter() - t0

    assert res.total_chains == 20
    assert res.max_depth_reached == 3
    assert res.truncated is False
    assert all(
        c.entry_point is not None and c.entry_point.entry_kind == "controller"
        for c in res.chains
    )
    assert elapsed < 20.0


# ── 测试 11：外部/JDK Sink（如 Statement.execute）反向追溯至 Controller ──


def test_external_jdk_sink_statement_execute_traces_to_controller(tmp_path: Path) -> None:
    repo = tmp_path / "jdk-sink-repo"
    _write_file(
        repo,
        "src/com/example/dao/SqlDao.java",
        """
        package com.example.dao;

        import java.sql.Statement;

        public class SqlDao {
            private Statement stmt;

            public void runQuery(String keyword) throws Exception {
                stmt.execute("SELECT * FROM users WHERE name = '" + keyword + "'");
            }
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/web/QueryController.java",
        """
        package com.example.web;

        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.RestController;
        import com.example.dao.SqlDao;

        @RestController
        public class QueryController {
            private SqlDao sqlDao;

            @GetMapping("/query")
            public void query(String q) throws Exception {
                sqlDao.runQuery(q);
            }
        }
        """,
    )
    ctx = _make_context(repo, all_ready=False)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        res = _unwrap_service()(
            ctx,
            method_full_name="java.sql.Statement.execute",
            max_depth=5,
            stop_at_entry_kind="controller",
        )

    assert res.target_method == "java.sql.Statement.execute"
    assert res.total_chains == 1
    assert res.truncated is False
    chain = res.chains[0]
    assert chain.entry_point is not None
    assert chain.entry_point.entry_kind == "controller"
    assert chain.entry_point.http_route == "GET /query"
    assert [n.method_full_name for n in chain.path] == [
        "com.example.web.QueryController.query",
        "com.example.dao.SqlDao.runQuery",
        "java.sql.Statement.execute",
    ]
    assert chain.path[-1].calls_next_at_line is None
