"""find_callees_by_method_name 单元测试。

覆盖 Issue #140 验收标准：
- 实例调用、静态调用、构造器调用（含 this/super）、方法引用、链式调用
- resolve_polymorphic=true/false 下的接口与抽象类多态实现展开（含多层继承与循环继承保护）
- 跳过未实际触发的 lambda / 方法引用，保留已触发路径上的调用与方法引用
- 默认排除 JDK 标准库，支持 include_jdk_calls 打开
- parameter_types 重载消歧（简名、FQN、无参、JSON 字符串数组、无匹配）
- 未解析的反射调用安全降级（不崩溃、不捏造目标）
- CallGraph DuckDB + CodeGraph SQLite 混合模式及未执行 lambda 边过滤
- max_depth 多跳展开与调用环路终止
- MCP server wrapper、tools_service 分发与中型仓库响应性能（< 10s）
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
from yasa_mcp.service import method_callees_service as service
from yasa_mcp.service.models import FindCalleesByMethodOutput


def _unwrap_service():
    fn = service.find_callees_by_method_name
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
        CREATE INDEX idx_nodes_name ON nodes(name);
        CREATE INDEX idx_nodes_qualified_name ON nodes(qualified_name);
        CREATE INDEX idx_edges_target_kind ON edges(target, kind);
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


def _build_sample_java_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "sample-java"
    repo.mkdir()

    _write_file(
        repo,
        "src/com/example/model/User.java",
        """
        package com.example.model;

        public class User {
            private String name;
            private String email;

            public String getName() {
                return name;
            }

            public String getEmail() {
                return email;
            }

            public String getDisplayName() {
                return name;
            }

            public void activate() {}

            public void cleanup() {}
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/exception/UserNotFoundException.java",
        """
        package com.example.exception;

        public class UserNotFoundException extends RuntimeException {
            public UserNotFoundException() {}
            public UserNotFoundException(Long id) {}
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/event/AuditEvent.java",
        """
        package com.example.event;

        public class AuditEvent {
            public AuditEvent(String action) {}
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/util/StringUtils.java",
        """
        package com.example.util;

        public class StringUtils {
            public static boolean isBlank(String value) {
                return value == null || value.trim().isEmpty();
            }
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/builder/ReportBuilder.java",
        """
        package com.example.builder;

        public class ReportBuilder {
            public ReportBuilder withTitle(String title) {
                return this;
            }

            public String build() {
                return "ok";
            }
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/dao/UserDao.java",
        """
        package com.example.dao;

        import java.util.Optional;
        import com.example.model.User;

        public class UserDao {
            public Optional<User> findById(Long id) {
                return Optional.empty();
            }

            public User findByEmail(String email) {
                return null;
            }

            public User findDefault() {
                return null;
            }

            public void deleteAll() {}

            public void ping() {}

            public void touch() {}

            public void deferred() {}
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/validator/RequestValidator.java",
        """
        package com.example.validator;

        public interface RequestValidator {
            void validate(String payload);
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/validator/AbstractRequestValidator.java",
        """
        package com.example.validator;

        public abstract class AbstractRequestValidator implements RequestValidator {
            public void logStep() {}
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/validator/JsonRequestValidator.java",
        """
        package com.example.validator;

        public class JsonRequestValidator implements RequestValidator {
            @Override
            public void validate(String payload) {}
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/validator/XmlRequestValidator.java",
        """
        package com.example.validator;

        public class XmlRequestValidator extends AbstractRequestValidator {
            @Override
            public void validate(String payload) {}
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/notify/AbstractNotifier.java",
        """
        package com.example.notify;

        public abstract class AbstractNotifier {
            public abstract void send(String msg);
            public void format(String msg) {}
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/notify/EmailNotifier.java",
        """
        package com.example.notify;

        public class EmailNotifier extends AbstractNotifier {
            @Override
            public void send(String msg) {}
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/notify/BaseAsyncNotifier.java",
        """
        package com.example.notify;

        public abstract class BaseAsyncNotifier extends AbstractNotifier {
            public void send(String msg) {}
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/notify/PushNotifier.java",
        """
        package com.example.notify;

        public class PushNotifier extends BaseAsyncNotifier {
        }
        """,
    )
    _write_file(
        repo,
        "src/com/example/service/UserService.java",
        """
        package com.example.service;

        import java.lang.reflect.Method;
        import java.util.ArrayList;
        import java.util.List;
        import java.util.function.Function;
        import com.example.builder.ReportBuilder;
        import com.example.dao.UserDao;
        import com.example.event.AuditEvent;
        import com.example.exception.UserNotFoundException;
        import com.example.model.User;
        import com.example.notify.AbstractNotifier;
        import com.example.util.StringUtils;
        import com.example.validator.RequestValidator;

        public class UserService {
            private final UserDao userDao;
            private final RequestValidator validator;
            private final AbstractNotifier notifier;

            public UserService(UserDao userDao, RequestValidator validator, AbstractNotifier notifier) {
                super();
                this.userDao = userDao;
                this.validator = validator;
                this.notifier = notifier;
                this.initDefaults();
            }

            private void initDefaults() {}

            public User getUserOrThrow(Long id, List<User> users) {
                User found = userDao.findById(id).orElseThrow(UserNotFoundException::new);
                if (!StringUtils.isBlank(found.getName())) {
                    new AuditEvent("fetch");
                }
                ReportBuilder builder = new ReportBuilder();
                builder.withTitle(found.getName()).build();
                users.stream().map(User::getName).forEach(validator::validate);
                notifier.send("done");
                List<String> tags = new ArrayList<>();
                System.out.println(tags.size());
                return found;
            }

            public Runnable lambdaShowcase(List<User> users, User single) {
                Runnable unusedLambda = () -> userDao.deleteAll();
                Function<User, String> unusedRef = User::getEmail;
                Runnable usedLambda = () -> userDao.ping();
                usedLambda.run();
                ((Runnable) () -> userDao.touch()).run();
                Function<User, String> usedRef = User::getDisplayName;
                usedRef.apply(single);
                users.forEach(u -> {
                    Runnable deadInner = u::cleanup;
                    u.activate();
                });
                return () -> userDao.deferred();
            }

            public User find() {
                return userDao.findDefault();
            }

            public User find(Long id) {
                return userDao.findById(id).orElse(null);
            }

            public User find(String email, boolean active) {
                return userDao.findByEmail(email);
            }

            public void reflectDynamic(String className, Object target, Object dynamicHandle) throws Exception {
                Class.forName(className).getMethod("execute").invoke(target);
                dynamicHandle.invoke(target);
                userDao.ping();
            }
        }
        """,
    )
    return repo


# ── 测试 1：实例/静态/构造器/方法引用/链式调用 + JDK 过滤 ─────────────────


def test_instance_static_constructor_chained_and_method_ref_calls(tmp_path: Path) -> None:
    repo = _build_sample_java_repo(tmp_path)
    ctx = _make_context(repo, all_ready=False)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        result = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.getUserOrThrow",
            resolve_polymorphic=True,
            include_jdk_calls=False,
            max_depth=1,
        )
        result_with_jdk = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.getUserOrThrow",
            resolve_polymorphic=True,
            include_jdk_calls=True,
            max_depth=1,
        )

    assert result.source_method == "com.example.service.UserService.getUserOrThrow"
    assert result.total_callees == len(result.callees)

    fqns = [c.callee_method_full_name for c in result.callees]
    # 实例调用
    assert "com.example.dao.UserDao.findById" in fqns
    assert "com.example.model.User.getName" in fqns
    # 构造器方法引用 & 普通构造器
    assert "com.example.exception.UserNotFoundException.<init>" in fqns
    assert "com.example.event.AuditEvent.<init>" in fqns
    assert "com.example.builder.ReportBuilder.<init>" in fqns
    # 静态调用
    assert "com.example.util.StringUtils.isBlank" in fqns
    # 链式调用（withTitle -> build）
    assert "com.example.builder.ReportBuilder.withTitle" in fqns
    assert "com.example.builder.ReportBuilder.build" in fqns
    # 方法引用（User::getName / validator::validate）
    assert "com.example.validator.RequestValidator.validate" in fqns
    assert "com.example.notify.AbstractNotifier.send" in fqns

    # 默认排除 JDK
    assert all(not c.is_jdk_call for c in result.callees)
    assert "java.util.Optional.orElseThrow" not in fqns
    assert "java.util.ArrayList.<init>" not in fqns
    assert "java.io.PrintStream.println" not in fqns

    # 打开 include_jdk_calls 后包含 JDK 调用且标记 is_jdk_call=True
    jdk_items = {c.callee_method_full_name: c for c in result_with_jdk.callees if c.is_jdk_call}
    assert "java.util.Optional.orElseThrow" in jdk_items
    assert "java.util.List.stream" in jdk_items
    assert "java.util.stream.Stream.map" in jdk_items
    assert "java.util.stream.Stream.forEach" in jdk_items
    assert "java.util.ArrayList.<init>" in jdk_items
    assert "java.io.PrintStream.println" in jdk_items


# ── 测试 2：多态解析（接口 + 抽象类 + 多层继承 + 开关控制）────────────────


def test_polymorphic_resolution_interface_and_abstract_class(tmp_path: Path) -> None:
    repo = _build_sample_java_repo(tmp_path)
    ctx = _make_context(repo, all_ready=False)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        poly_on = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.getUserOrThrow",
            resolve_polymorphic=True,
            include_jdk_calls=False,
        )
        poly_off = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.getUserOrThrow",
            resolve_polymorphic=False,
            include_jdk_calls=False,
        )

    by_fqn_on = {c.callee_method_full_name: c for c in poly_on.callees}
    validator_call = by_fqn_on["com.example.validator.RequestValidator.validate"]
    assert validator_call.is_polymorphic_resolved is True
    assert validator_call.resolved_implementations == [
        "com.example.validator.JsonRequestValidator.validate",
        "com.example.validator.XmlRequestValidator.validate",
    ]

    notifier_call = by_fqn_on["com.example.notify.AbstractNotifier.send"]
    assert notifier_call.is_polymorphic_resolved is True
    # EmailNotifier 直接覆写 send；PushNotifier 继承中间抽象类 BaseAsyncNotifier.send
    assert notifier_call.resolved_implementations == [
        "com.example.notify.BaseAsyncNotifier.send",
        "com.example.notify.EmailNotifier.send",
    ]

    # 非多态具体类不展开
    dao_call = by_fqn_on["com.example.dao.UserDao.findById"]
    assert dao_call.is_polymorphic_resolved is False
    assert dao_call.resolved_implementations is None

    # resolve_polymorphic=False 时所有条目均不展开
    assert all(not c.is_polymorphic_resolved and c.resolved_implementations is None for c in poly_off.callees)


# ── 测试 3：未触发的 lambda / 方法引用跳过，已触发路径保留 ────────────────


def test_uninvoked_lambda_and_method_reference_skipped_while_triggered_kept(
    tmp_path: Path,
) -> None:
    repo = _build_sample_java_repo(tmp_path)
    ctx = _make_context(repo, all_ready=False)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        result = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.lambdaShowcase",
            resolve_polymorphic=True,
            include_jdk_calls=False,
        )

    fqns = {c.callee_method_full_name for c in result.callees}

    # 已触发的 lambda / IIFE / 方法引用 / 回调体调用全部保留
    assert "com.example.dao.UserDao.ping" in fqns
    assert "com.example.dao.UserDao.touch" in fqns
    assert "com.example.model.User.getDisplayName" in fqns
    assert "com.example.model.User.activate" in fqns

    # 未触发的 lambda、未触发的方法引用、lambda 内未触发方法引用、return 延迟 lambda 全部跳过
    assert "com.example.dao.UserDao.deleteAll" not in fqns
    assert "com.example.model.User.getEmail" not in fqns
    assert "com.example.model.User.cleanup" not in fqns
    assert "com.example.dao.UserDao.deferred" not in fqns


# ── 测试 4：parameter_types 重载消歧 ──────────────────────────────────────


def test_overload_disambiguation_with_parameter_types(tmp_path: Path) -> None:
    repo = _build_sample_java_repo(tmp_path)
    ctx = _make_context(repo, all_ready=False)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        zero_arg = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.find",
            parameter_types=[],
        )
        long_simple = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.find",
            parameter_types=["Long"],
        )
        long_fqn = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.find",
            parameter_types=["java.lang.Long"],
        )
        two_args_json = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.find",
            parameter_types='["java.lang.String", "boolean"]',
        )
        unmatched = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.find",
            parameter_types=["Double"],
        )

    assert [c.callee_method_full_name for c in zero_arg.callees] == [
        "com.example.dao.UserDao.findDefault"
    ]
    assert [c.callee_method_full_name for c in long_simple.callees] == [
        "com.example.dao.UserDao.findById"
    ]
    assert [c.callee_method_full_name for c in long_fqn.callees] == [
        "com.example.dao.UserDao.findById"
    ]
    assert [c.callee_method_full_name for c in two_args_json.callees] == [
        "com.example.dao.UserDao.findByEmail"
    ]
    assert unmatched.total_callees == 0
    assert unmatched.callees == []


# ── 测试 5：未解析的反射调用 ──────────────────────────────────────────────


def test_unresolved_reflective_calls_handled_gracefully(tmp_path: Path) -> None:
    repo = _build_sample_java_repo(tmp_path)
    ctx = _make_context(repo, all_ready=False)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        no_jdk = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.reflectDynamic",
            include_jdk_calls=False,
        )
        with_jdk = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.reflectDynamic",
            include_jdk_calls=True,
        )

    no_jdk_fqns = {c.callee_method_full_name for c in no_jdk.callees}
    # 确定性的普通业务调用正常保留，动态未解析的 dynamicHandle.invoke 不被误杀也不崩溃
    assert "com.example.dao.UserDao.ping" in no_jdk_fqns
    assert "dynamicHandle.invoke" in no_jdk_fqns
    assert "java.lang.Class.forName" not in no_jdk_fqns
    assert "java.lang.reflect.Method.invoke" not in no_jdk_fqns

    with_jdk_map = {c.callee_method_full_name: c for c in with_jdk.callees}
    assert with_jdk_map["java.lang.Class.forName"].is_jdk_call is True
    assert with_jdk_map["java.lang.Class.getMethod"].is_jdk_call is True
    assert with_jdk_map["java.lang.reflect.Method.invoke"].is_jdk_call is True
    assert with_jdk_map["dynamicHandle.invoke"].is_jdk_call is False


# ── 测试 6：构造器作为源方法（super / this 调用）─────────────────────────


def test_constructor_source_method_extracts_super_and_instance_calls(tmp_path: Path) -> None:
    repo = _build_sample_java_repo(tmp_path)
    ctx = _make_context(repo, all_ready=False)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        res_no_jdk = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.UserService",
            include_jdk_calls=False,
        )
        res_with_jdk = _unwrap_service()(
            ctx,
            method_full_name="com.example.service.UserService.<init>",
            include_jdk_calls=True,
        )

    assert "com.example.service.UserService.initDefaults" in {
        c.callee_method_full_name for c in res_no_jdk.callees
    }
    assert "java.lang.Object.<init>" in {
        c.callee_method_full_name for c in res_with_jdk.callees
    }


# ── 测试 7：CallGraph DuckDB + CodeGraph SQLite 混合模式 & 循环继承保护 ──


def test_hybrid_duckdb_and_codegraph_with_uninvoked_lambda_edge_filtering_and_cycle(
    tmp_path: Path,
) -> None:
    repo = _build_sample_java_repo(tmp_path)
    svc_file = "src/com/example/service/UserService.java"
    svc_lines = (repo / svc_file).read_text(encoding="utf-8").splitlines()

    # 定位 lambdaShowcase 及其内未执行 deleteAll 行/列号与已执行 ping 行/列号
    lambda_start = next(i + 1 for i, ln in enumerate(svc_lines) if "lambdaShowcase(" in ln)
    delete_line = next(i + 1 for i, ln in enumerate(svc_lines) if "userDao.deleteAll()" in ln)
    delete_col = svc_lines[delete_line - 1].index("userDao.deleteAll()")
    ping_line = next(i + 1 for i, ln in enumerate(svc_lines) if "userDao.ping()" in ln)
    ping_col = svc_lines[ping_line - 1].index("userDao.ping()")
    get_user_start = next(i + 1 for i, ln in enumerate(svc_lines) if "getUserOrThrow(" in ln)
    validate_line = next(i + 1 for i, ln in enumerate(svc_lines) if "validator::validate" in ln)
    validate_col = svc_lines[validate_line - 1].index("validator::validate")

    # 构造 CodeGraph SQLite（含接口实现边 + 循环继承边测试防护）
    cg_sqlite = _create_codegraph_db(
        tmp_path / "codegraph.db",
        nodes=[
            ("cls-svc", "class", "UserService", "com.example.service::UserService", None, None, svc_file, 16, 0, 80, 1),
            ("m-lambda", "method", "lambdaShowcase", "com.example.service::UserService::lambdaShowcase", "(List<User> users, User single)", "Runnable", svc_file, lambda_start, 4, lambda_start + 13, 5),
            ("m-get", "method", "getUserOrThrow", "com.example.service::UserService::getUserOrThrow", "(Long id, List<User> users)", "User", svc_file, get_user_start, 4, get_user_start + 12, 5),
            ("iface-val", "interface", "RequestValidator", "com.example.validator::RequestValidator", None, None, "src/com/example/validator/RequestValidator.java", 3, 0, 5, 1),
            ("cls-abs", "class", "AbstractRequestValidator", "com.example.validator::AbstractRequestValidator", None, None, "src/com/example/validator/AbstractRequestValidator.java", 3, 0, 5, 1),
            ("cls-json", "class", "JsonRequestValidator", "com.example.validator::JsonRequestValidator", None, None, "src/com/example/validator/JsonRequestValidator.java", 3, 0, 6, 1),
            ("cls-xml", "class", "XmlRequestValidator", "com.example.validator::XmlRequestValidator", None, None, "src/com/example/validator/XmlRequestValidator.java", 3, 0, 6, 1),
            ("m-json-val", "method", "validate", "com.example.validator::JsonRequestValidator::validate", "(String payload)", "void", "src/com/example/validator/JsonRequestValidator.java", 5, 4, 5, 40),
            ("m-xml-val", "method", "validate", "com.example.validator::XmlRequestValidator::validate", "(String payload)", "void", "src/com/example/validator/XmlRequestValidator.java", 5, 4, 5, 40),
            ("cls-dao", "class", "UserDao", "com.example.dao::UserDao", None, None, "src/com/example/dao/UserDao.java", 6, 0, 26, 1),
            ("m-find", "method", "findById", "com.example.dao::UserDao::findById", "(java.lang.Long id)", "java.util.Optional<User>", "src/com/example/dao/UserDao.java", 7, 4, 9, 5),
            ("m-ping", "method", "ping", "com.example.dao::UserDao::ping", "()", "void", "src/com/example/dao/UserDao.java", 21, 4, 21, 25),
        ],
        edges=[
            ("e1", "cls-json", "iface-val", "implements", "{}", "extractor"),
            ("e2", "cls-abs", "iface-val", "implements", "{}", "extractor"),
            ("e3", "cls-xml", "cls-abs", "extends", "{}", "extractor"),
            # 人为构造循环边：iface-val -> cls-abs，验证不会死循环
            ("e-cycle", "iface-val", "cls-abs", "extends", "{}", "test"),
        ],
    )

    # 构造 CallGraph DuckDB（故意给未执行的 deleteAll 造一条边，验证被 AST span 过滤掉）
    cg_duck = _create_callgraph_accessor(
        repo,
        tmp_path / "yasa.db",
        nodes=[
            ("java", "n-lambda", "com.example.service.UserService.lambdaShowcase", "lambdaShowcase", svc_file, lambda_start, 4, lambda_start + 13, 5, False, "com.example.service.userservice.lambdashowcase"),
            ("java", "n-get", "com.example.service.UserService.getUserOrThrow", "getUserOrThrow", svc_file, get_user_start, 4, get_user_start + 12, 5, False, "com.example.service.userservice.getuserorthrow"),
            ("java", "n-delete", "com.example.dao.UserDao.deleteAll", "deleteAll", "src/com/example/dao/UserDao.java", 19, 4, 19, 30, False, "com.example.dao.userdao.deleteall"),
            ("java", "n-ping", "com.example.dao.UserDao.ping", "ping", "src/com/example/dao/UserDao.java", 21, 4, 21, 25, False, "com.example.dao.userdao.ping"),
            ("java", "n-validate", "com.example.validator.RequestValidator.validate", "validate", "src/com/example/validator/RequestValidator.java", 4, 4, 4, 34, False, "com.example.validator.requestvalidator.validate"),
        ],
        call_sites=[
            (f"{svc_file}#{delete_line}:{delete_col}", "java", svc_file, delete_line, delete_col, delete_line, delete_col + 19),
            (f"{svc_file}#{ping_line}:{ping_col}", "java", svc_file, ping_line, ping_col, ping_line, ping_col + 14),
            (f"{svc_file}#{validate_line}:{validate_col}", "java", svc_file, validate_line, validate_col, validate_line, validate_col + 19),
        ],
        edges=[
            (1, "java", "re1", "n-lambda", "n-delete", f"{svc_file}#{delete_line}:{delete_col}"),
            (2, "java", "re2", "n-lambda", "n-ping", f"{svc_file}#{ping_line}:{ping_col}"),
            (3, "java", "re3", "n-get", "n-validate", f"{svc_file}#{validate_line}:{validate_col}"),
        ],
    )

    ctx = _make_context(repo, all_ready=True)
    try:
        with (
            patch.object(service, "get_callgraph_repository", return_value=cg_duck),
            patch.object(service, "get_codegraph_repository", return_value=cg_sqlite),
        ):
            res_lambda = _unwrap_service()(
                ctx,
                method_full_name="com.example.service.UserService.lambdaShowcase",
            )
            res_get = _unwrap_service()(
                ctx,
                method_full_name="com.example.service::UserService::getUserOrThrow",
                resolve_polymorphic=True,
            )
    finally:
        cg_sqlite.close()

    lambda_fqns = {c.callee_method_full_name for c in res_lambda.callees}
    # 未执行 lambda 里的 CallGraph 边被精准过滤
    assert "com.example.dao.UserDao.deleteAll" not in lambda_fqns
    assert "com.example.dao.UserDao.ping" in lambda_fqns

    get_map = {c.callee_method_full_name: c for c in res_get.callees}
    assert get_map["com.example.dao.UserDao.findById"].callee_signature == (
        "findById(java.lang.Long): java.util.Optional<User>"
    )
    val_item = get_map["com.example.validator.RequestValidator.validate"]
    assert val_item.is_polymorphic_resolved is True
    assert val_item.resolved_implementations == [
        "com.example.validator.JsonRequestValidator.validate",
        "com.example.validator.XmlRequestValidator.validate",
    ]


# ── 测试 8：多跳深度遍历（max_depth）与调用环路终止 ──────────────────────


def test_multi_depth_traversal_and_cycle_termination(tmp_path: Path) -> None:
    repo = tmp_path / "cycle-repo"
    _write_file(
        repo,
        "src/com/demo/Flow.java",
        """
        package com.demo;

        public class Flow {
            public void stepA() {
                stepB();
            }

            public void stepB() {
                stepC();
            }

            public void stepC() {
                stepA();
            }
        }
        """,
    )
    ctx = _make_context(repo, all_ready=False)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        d1 = _unwrap_service()(ctx, method_full_name="com.demo.Flow.stepA", max_depth=1)
        d2 = _unwrap_service()(ctx, method_full_name="com.demo.Flow.stepA", max_depth=2)
        d5 = _unwrap_service()(ctx, method_full_name="com.demo.Flow.stepA", max_depth=5)

    assert [(c.callee_method_full_name, c.depth) for c in d1.callees] == [
        ("com.demo.Flow.stepB", 1)
    ]
    assert [(c.callee_method_full_name, c.depth) for c in d2.callees] == [
        ("com.demo.Flow.stepB", 1),
        ("com.demo.Flow.stepC", 2),
    ]
    # 环路 C -> A 出现后自动剪枝，不会无限循环
    assert [(c.callee_method_full_name, c.depth) for c in d5.callees] == [
        ("com.demo.Flow.stepB", 1),
        ("com.demo.Flow.stepC", 2),
        ("com.demo.Flow.stepA", 3),
    ]


# ── 测试 9：参数校验与缺失方法 ───────────────────────────────────────────


def test_parameter_validation_and_missing_method(tmp_path: Path) -> None:
    ctx = _make_context(tmp_path, all_ready=False)
    impl = _unwrap_service()

    with pytest.raises(InvalidParameterError):
        impl(ctx, method_full_name="   ")

    with pytest.raises(InvalidParameterError):
        impl(ctx, method_full_name="com.example.Foo.bar", max_depth=0)

    with (
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        missing = impl(ctx, method_full_name="com.example.Missing.nope")
    assert missing.source_method == "com.example.Missing.nope"
    assert missing.total_callees == 0
    assert missing.callees == []


# ── 测试 10：MCP server wrapper 与 tools_service 分发 ─────────────────────


def test_mcp_wrapper_and_tools_service_dispatch_forwarding() -> None:
    expected = FindCalleesByMethodOutput(
        source_method="com.example.Foo.bar",
        total_callees=0,
        callees=[],
    )
    fake_ctx = Mock()
    fake_service = AsyncMock(return_value=expected)

    with (
        patch.object(server, "get_project_context", return_value=fake_ctx) as get_ctx_server,
        patch.object(
            server.method_callees_service,
            "find_callees_by_method_name",
            fake_service,
        ),
    ):
        mcp_out = asyncio.run(
            server.find_callees_by_method_name.fn(
                None,
                repository_path="/repo",
                method_full_name="com.example.Foo.bar",
                parameter_types=["String"],
                resolve_polymorphic=False,
                include_jdk_calls=True,
                max_depth=2,
            )
        )

    assert mcp_out == expected
    get_ctx_server.assert_called_once_with("/repo")
    fake_ctx.set_default_task.assert_called_once()
    fake_service.assert_awaited_once_with(
        context=fake_ctx,
        method_full_name="com.example.Foo.bar",
        parameter_types=["String"],
        resolve_polymorphic=False,
        include_jdk_calls=True,
        max_depth=2,
    )

    fake_service.reset_mock()
    fake_ctx.reset_mock()
    with (
        patch.object(tools_service, "get_project_context", return_value=fake_ctx),
        patch.object(
            tools_service.method_callees_service,
            "find_callees_by_method_name",
            fake_service,
        ),
    ):
        cli_out = asyncio.run(
            tools_service.dispatch(
                "find_callees_by_method_name",
                {
                    "project_path": "/repo",
                    "method_full_name": "com.example.Foo.bar",
                    "parameter_types": ["Long"],
                    "resolve_polymorphic": True,
                    "include_jdk_calls": False,
                    "max_depth": 1,
                },
            )
        )

    assert cli_out == expected
    fake_service.assert_awaited_once_with(
        context=fake_ctx,
        method_full_name="com.example.Foo.bar",
        parameter_types=["Long"],
        resolve_polymorphic=True,
        include_jdk_calls=False,
        max_depth=1,
    )


# ── 测试 11：中型仓库响应耗时验收（要求 < 10s）────────────────────────────


def test_medium_repo_latency_well_under_10s(tmp_path: Path) -> None:
    repo = tmp_path / "medium-repo"
    nodes: list[tuple] = []
    edges: list[tuple] = []

    _write_file(
        repo,
        "src/com/bench/Handler.java",
        """
        package com.bench;

        public interface Handler {
            void handle(String req);
        }
        """,
    )
    nodes.append(
        ("iface-handler", "interface", "Handler", "com.bench::Handler", None, None, "src/com/bench/Handler.java", 3, 0, 5, 1)
    )

    # 构造 120 个类及接口实现，模拟中型 Java 仓库
    for i in range(120):
        rel = f"src/com/bench/Impl{i}.java"
        _write_file(
            repo,
            rel,
            f"""
            package com.bench;

            public class Impl{i} implements Handler {{
                @Override
                public void handle(String req) {{}}
            }}
            """,
        )
        nodes.append(
            (f"cls-{i}", "class", f"Impl{i}", f"com.bench::Impl{i}", None, None, rel, 3, 0, 6, 1)
        )
        nodes.append(
            (f"m-{i}", "method", "handle", f"com.bench::Impl{i}::handle", "(String req)", "void", rel, 5, 4, 5, 36)
        )
        edges.append((f"e-{i}", f"cls-{i}", "iface-handler", "implements", "{}", "extractor"))

    entry_rel = "src/com/bench/Controller.java"
    _write_file(
        repo,
        entry_rel,
        """
        package com.bench;

        public class Controller {
            private Handler handler;

            public void dispatch(String req) {
                handler.handle(req);
            }
        }
        """,
    )
    nodes.append(
        ("cls-ctrl", "class", "Controller", "com.bench::Controller", None, None, entry_rel, 3, 0, 9, 1)
    )
    nodes.append(
        ("m-dispatch", "method", "dispatch", "com.bench::Controller::dispatch", "(String req)", "void", entry_rel, 6, 4, 8, 5)
    )

    cg_sqlite = _create_codegraph_db(tmp_path / "bench_codegraph.db", nodes, edges)
    ctx = _make_context(repo, all_ready=False)

    try:
        t0 = time.perf_counter()
        with (
            patch.object(service, "get_callgraph_repository", return_value=None),
            patch.object(service, "get_codegraph_repository", return_value=cg_sqlite),
        ):
            result = _unwrap_service()(
                ctx,
                method_full_name="com.bench.Controller.dispatch",
                resolve_polymorphic=True,
            )
        elapsed = time.perf_counter() - t0
    finally:
        cg_sqlite.close()

    assert result.total_callees == 1
    assert result.callees[0].is_polymorphic_resolved is True
    assert len(result.callees[0].resolved_implementations or []) == 120
    assert elapsed < 10.0


# ── 测试 12：FastMCP 协议端到端调用验证 ──────────────────────────────────


def test_fastmcp_protocol_end_to_end_call(tmp_path: Path) -> None:
    from fastmcp import Client

    repo = _build_sample_java_repo(tmp_path)
    ctx = _make_context(repo, all_ready=False)

    async def _invoke():
        async with Client(server.mcp) as client:
            tools = await client.list_tools()
            assert any(t.name == "find_callees_by_method_name" for t in tools)
            return await client.call_tool(
                "find_callees_by_method_name",
                {
                    "repository_path": str(repo),
                    "method_full_name": "com.example.service.UserService.getUserOrThrow",
                    "resolve_polymorphic": True,
                    "include_jdk_calls": False,
                    "max_depth": 1,
                },
            )

    with (
        patch.object(server, "get_project_context", return_value=ctx),
        patch.object(service, "get_callgraph_repository", return_value=None),
        patch.object(service, "get_codegraph_repository", return_value=None),
    ):
        tool_result = asyncio.run(_invoke())

    assert tool_result.is_error is False
    data = tool_result.structured_content
    assert data is not None
    assert data["source_method"] == "com.example.service.UserService.getUserOrThrow"
    assert data["total_callees"] == len(data["callees"])
    validator_items = [
        item
        for item in data["callees"]
        if item["callee_method_full_name"] == "com.example.validator.RequestValidator.validate"
    ]
    assert len(validator_items) == 1
    assert validator_items[0]["is_polymorphic_resolved"] is True
    assert validator_items[0]["resolved_implementations"] == [
        "com.example.validator.JsonRequestValidator.validate",
        "com.example.validator.XmlRequestValidator.validate",
    ]
