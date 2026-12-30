# Python 参数化感知 SQL / ORM 注入检查器（CWE-89）

## 1. 背景与目标

Python 通用默认规则将 `cursor.execute`、`session.execute` 等方法配置为 `args: ["*"]`，导致两类问题：
1. **安全参数化查询误报**：如 `cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))` 或 `session.execute(text("SELECT ... WHERE id = :uid"), {"uid": user_id})` 会因 `params` 携带污点触发误报；
2. **ORM 专属原语漏报**：SQLAlchemy `text()` / `literal_column()` / `exec_driver_sql()`、Django `RawSQL()` / `QuerySet.extra(where=[...])`、psycopg2 `sql.SQL()` 及 asyncpg `conn.fetch()` 等常见入口未被精细覆盖。

`taint_flow_python_sqli_input` 检查器专门面向 Python SQL / ORM 生态实现参数位置区分与数值强转净化识别。

## 2. 覆盖范围

- **DB-API 2.0 / 异步驱动**（`sqlite3`、`psycopg`/`psycopg2`、`pymysql`、`MySQLdb`、`mysql`、`asyncpg`、`aiosqlite`、`pyodbc`、`oracledb`、`databases`）：`execute`、`executemany`、`executescript`、`execute_sql`、`exec_driver_sql`、`fetch`、`fetchrow`、`fetchval`（仅检查 SQL 文本首参，忽略绑定参数 `params`），以及 `psycopg2.sql.SQL`（排除安全的 `sql.Identifier` / `sql.Literal`）。
- **SQLAlchemy / SQLModel**：`sqlalchemy.text()`、`literal_column()`、`session.execute()`、`engine.execute()`、`conn.exec_driver_sql()`。
- **Django ORM**：`RawSQL(sql, params)`、`objects.raw(raw_query, params)`、`objects.extra(select=..., where=..., tables=..., order_by=...)`（严格排除 `params` 参数）。
- **净化与零误报控制**：识别 `int()` / `float()` / `bool()` / `len()` / `UUID()` 数值强转净化，并依赖文件级 SQL 库导入表或接收者语义门控，避免对非 SQL 同名方法产生误报。

## 3. 使用与测试

```bash
# 独立运行参数化感知 SQLi 规则包
yasa --language python --checkerPackIds taint-flow-python-sqli --report ./report /path/to/app

# 运行回归测试
npm run test-python-sqli
```
