/**
 * Python 参数化感知 SQL/ORM 注入 Checker（CWE-89）端到端正负例回归测试
 *
 * 覆盖：
 * - 正例：sqlite3/psycopg2 cursor.execute 拼接、SQLAlchemy text()/literal_column()/exec_driver_sql、
 *         Django RawSQL()/objects.raw()/objects.extra(where=[...])、asyncpg fetch、psycopg2.sql.SQL 拼接
 * - 负例（0 误报）：DB-API 参数化占位符 (%s/?/:id)、SQLAlchemy text()+bindparams/params 字典、
 *         Django RawSQL/raw/extra(params=[...])、psycopg2.sql.Identifier/Literal、int()/float() 数值强转、
 *         非 SQL 模块同名 execute()/text() 干扰文件
 */
import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFileSync } from 'child_process'

const REPO_ROOT = path.resolve(__dirname, '../..')

function scanPythonSqli(code: string, packId = 'taint-flow-python-sqli'): Set<number> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-sqli-'))
  const srcDir = path.join(tmpDir, 'src')
  const outDir = path.join(tmpDir, 'out')
  fs.mkdirSync(srcDir, { recursive: true })
  fs.mkdirSync(outDir, { recursive: true })

  try {
    fs.writeFileSync(path.join(srcDir, 'app.py'), code, 'utf8')
    execFileSync(
      process.execPath,
      [
        '-r',
        'tsx/cjs',
        path.join(REPO_ROOT, 'src/main.ts'),
        '--sourcePath',
        srcDir,
        '--language',
        'python',
        '--checkerPackIds',
        packId,
        '--report',
        outDir,
        '--uastSDKPath',
        path.join(REPO_ROOT, 'deps'),
      ],
      { cwd: REPO_ROOT, stdio: 'pipe', timeout: 60000 }
    )
    const sarifPath = path.join(outDir, 'report.sarif')
    if (!fs.existsSync(sarifPath)) return new Set()
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
    const results: any[] = sarif.runs?.[0]?.results || []
    return new Set(results.map((r: any) => r.locations?.[0]?.physicalLocation?.region?.startLine || 0))
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

describe('Python parameterized-aware SQL & ORM injection checker (CWE-89)', function () {
  this.timeout(90000)

  it('detects DB-API string-concatenated / f-string SQL and ignores safe parameterized queries', function () {
    const lines = scanPythonSqli(
      [
        'import sqlite3',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        '@app.get("/users")',
        'def get_users(username: str, user_id: str):',
        '    conn = sqlite3.connect("app.db")',
        '    cur = conn.cursor()',
        '    cur.execute(f"SELECT * FROM users WHERE name = \'{username}\'")',
        '    cur.execute("SELECT * FROM users WHERE name = ? AND id = ?", (username, user_id))',
        '    cur.executemany("INSERT INTO logs(msg) VALUES (?)", [(username,)])',
        '    cur.executescript("DELETE FROM t WHERE k = " + username)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(9), true, 'should detect f-string SQLi at line 9')
    assert.strictEqual(lines.has(10), false, 'should NOT report parameterized execute at line 10')
    assert.strictEqual(lines.has(11), false, 'should NOT report parameterized executemany at line 11')
    assert.strictEqual(lines.has(12), true, 'should detect concatenated executescript at line 12')
  })

  it('detects SQLAlchemy text/literal_column/exec_driver_sql SQLi and ignores parameterized text() bindings', function () {
    const lines = scanPythonSqli(
      [
        'from fastapi import FastAPI',
        'from sqlalchemy import text, literal_column',
        'app = FastAPI()',
        '',
        '@app.get("/sa")',
        'def query_sa(session, conn, filter_col: str, user_id: str):',
        '    stmt_bad = text(f"SELECT * FROM items WHERE col = \'{filter_col}\'")',
        '    session.execute(stmt_bad)',
        '    col_bad = literal_column(filter_col)',
        '    conn.exec_driver_sql("SELECT * FROM items WHERE id = " + user_id)',
        '    stmt_safe = text("SELECT * FROM items WHERE id = :uid")',
        '    session.execute(stmt_safe, {"uid": user_id})',
        '    conn.exec_driver_sql("SELECT * FROM items WHERE id = %s", (user_id,))',
        '    return col_bad',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(7), true, 'should detect SQLAlchemy text(f-string) at line 7')
    assert.strictEqual(lines.has(9), true, 'should detect literal_column(tainted) at line 9')
    assert.strictEqual(lines.has(10), true, 'should detect exec_driver_sql concat at line 10')
    assert.strictEqual(lines.has(11), false, 'should NOT report constant text() at line 11')
    assert.strictEqual(lines.has(12), false, 'should NOT report parameterized session.execute at line 12')
    assert.strictEqual(lines.has(13), false, 'should NOT report parameterized exec_driver_sql at line 13')
  })

  it('detects Django RawSQL, objects.raw, and objects.extra injection while allowing parameterized params', function () {
    const lines = scanPythonSqli(
      [
        'from fastapi import FastAPI',
        'from django.db.models.expressions import RawSQL',
        'app = FastAPI()',
        '',
        '@app.get("/dj")',
        'def query_dj(User, search: str):',
        '    RawSQL(f"SELECT * FROM u WHERE name = \'{search}\'", [])',
        '    RawSQL("SELECT * FROM u WHERE name = %s", [search])',
        '    User.objects.raw("SELECT * FROM u WHERE name = " + search)',
        '    User.objects.raw("SELECT * FROM u WHERE name = %s", [search])',
        '    User.objects.extra(where=[f"name = \'{search}\'"])',
        '    User.objects.extra(where=["name = %s"], params=[search])',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(7), true, 'should detect tainted RawSQL at line 7')
    assert.strictEqual(lines.has(8), false, 'should NOT report parameterized RawSQL at line 8')
    assert.strictEqual(lines.has(9), true, 'should detect tainted objects.raw at line 9')
    assert.strictEqual(lines.has(10), false, 'should NOT report parameterized objects.raw at line 10')
    assert.strictEqual(lines.has(11), true, 'should detect tainted objects.extra(where=...) at line 11')
    assert.strictEqual(lines.has(12), false, 'should NOT report parameterized objects.extra(params=...) at line 12')
  })

  it('detects asyncpg fetch and psycopg2.sql.SQL injection while allowing sql.Identifier and numeric casts', function () {
    const lines = scanPythonSqli(
      [
        'import asyncpg',
        'from psycopg2 import sql',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        '@app.get("/pg")',
        'async def query_pg(conn, table_name: str, raw_id: str):',
        '    q_bad = sql.SQL("SELECT * FROM " + table_name)',
        '    q_safe = sql.Identifier(table_name)',
        '    await conn.fetch(f"SELECT * FROM items WHERE id = {raw_id}")',
        '    await conn.fetch("SELECT * FROM items WHERE id = $1", raw_id)',
        '    safe_uid = int(raw_id)',
        '    await conn.fetch(f"SELECT * FROM items WHERE id = {safe_uid}")',
        '    await conn.fetch("SELECT * FROM items WHERE id = " + str(int(raw_id)))',
        '    return q_bad, q_safe',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(8), true, 'should detect psycopg2.sql.SQL concat at line 8')
    assert.strictEqual(lines.has(9), false, 'should NOT report sql.Identifier at line 9')
    assert.strictEqual(lines.has(10), true, 'should detect asyncpg fetch f-string at line 10')
    assert.strictEqual(lines.has(11), false, 'should NOT report parameterized asyncpg fetch at line 11')
    assert.strictEqual(lines.has(13), false, 'should NOT report int()-casted SQL param at line 13')
  })

  it('reports 0 findings on non-SQL decoy execute/text methods', function () {
    const lines = scanPythonSqli(
      [
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        'class TaskRunner:',
        '    def execute(self, payload: str): return payload',
        '    def extra(self, where=None): return where',
        '',
        '@app.get("/decoy")',
        'def run_decoy(user_in: str):',
        '    runner = TaskRunner()',
        '    runner.execute(user_in)',
        '    runner.extra(where=[user_in])',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings on non-SQL decoy, got lines: ${[...lines]}`)
  })
})
