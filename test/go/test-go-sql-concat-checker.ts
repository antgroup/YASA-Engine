import { describe, it, afterEach } from 'mocha'
import * as assert from 'assert'
import * as path from 'path'
import * as fs from 'fs'
import * as os from 'os'

const config = require('../../src/config')
const GoAnalyzer = require('../../src/engine/analyzer/golang/common/go-analyzer')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const FullCallGraphFileEntryPoint = require('../../src/checker/common/full-callgraph-file-entrypoint')

interface FindingLike {
  type?: string
  sinkRule?: string
  sinkAttribute?: string[]
  ruleName?: string
  line?: number
  trace?: Array<{ tag?: string; affectedNodeName?: string; line?: number | number[] }>
}

const tempDirs: string[] = []

function makeTempGoFile(code: string, filename = 'main.go'): { dir: string; filePath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-go-sql-'))
  tempDirs.push(dir)
  const filePath = path.join(dir, filename)
  fs.writeFileSync(filePath, code, 'utf8')
  return { dir, filePath }
}

async function analyzeGoSqlConcat(code: string, filename = 'main.go'): Promise<FindingLike[]> {
  const { dir, filePath } = makeTempGoFile(code, filename)
  const prevRuleConfigFile = config.ruleConfigFile
  const prevCheckerIds = config.checkerIds
  const prevCheckerPackIds = config.checkerPackIds
  const prevLanguage = config.language
  const prevMaindirPrefix = config.maindirPrefix
  const prevEntryPointMode = config.entryPointMode
  const prevUastSDKPath = config.uastSDKPath

  try {
    config.ruleConfigFile = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_go.json')
    config.checkerIds = ['taint_flow_go_sql_concat']
    config.checkerPackIds = []
    config.uastSDKPath = path.resolve(__dirname, '../../deps')
    config.language = 'golang'
    config.maindirPrefix = dir
    config.entryPointMode = 'BOTH'
    BasicRuleHandler.setPreprocessReady(false)

    const analyzer = new GoAnalyzer({
      ...config,
      language: 'golang',
      checkerIds: ['taint_flow_go_sql_concat'],
      checkerPackIds: [],
      examineIssues: true,
      mode: { intra: true },
      sanity: true,
    })

    const res = await analyzer.analyzeSingleFile(code, filePath)
    const taintFlows = (res?.taintflow ?? []) as FindingLike[]
    return taintFlows.filter((f) => f.type === 'taint_flow_go_sql_concat')
  } finally {
    config.ruleConfigFile = prevRuleConfigFile
    config.checkerIds = prevCheckerIds
    config.checkerPackIds = prevCheckerPackIds
    config.language = prevLanguage
    config.maindirPrefix = prevMaindirPrefix
    config.entryPointMode = prevEntryPointMode
    config.uastSDKPath = prevUastSDKPath
  }
}

describe('go-sql-concat-taint-checker 端到端测试 (real uast4go + GoAnalyzer)', function () {
  this.timeout(120000)

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('正例1: + 字符串拼接构造 SQL 流入 database/sql Query 与 QueryRow 应检出 CWE-89', async () => {
    const code = `package main

import (
	"database/sql"
	"net/http"
)

func getUser(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("id")
	q1 := "SELECT * FROM users WHERE id = '" + userID + "'"
	_, _ = db.Query(q1)
	_ = db.QueryRow("SELECT name FROM users WHERE id = " + userID)
}
`
    const findings = await analyzeGoSqlConcat(code)
    const rules = findings.map((f) => f.sinkRule)
    assert.ok(rules.includes('database/sql.Query'), `应检出 database/sql.Query，实际: ${JSON.stringify(rules)}`)
    assert.ok(rules.includes('database/sql.QueryRow'), `应检出 database/sql.QueryRow，实际: ${JSON.stringify(rules)}`)
    assert.ok(findings.every((f) => f.sinkAttribute?.includes('CWE-89')))
  })

  it('正例2: fmt.Sprintf 构造 SQL 流入 QueryContext 与 ExecContext 应检出 CWE-89', async () => {
    const code = `package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
)

func deleteItem(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	id := r.FormValue("id")
	q := fmt.Sprintf("SELECT * FROM items WHERE id = %s", id)
	_, _ = db.QueryContext(context.Background(), q)
	_, _ = db.ExecContext(context.Background(), fmt.Sprintf("DELETE FROM items WHERE id = '%s'", id))
}
`
    const findings = await analyzeGoSqlConcat(code)
    const rules = findings.map((f) => f.sinkRule)
    assert.ok(rules.includes('database/sql.QueryContext'), `应检出 database/sql.QueryContext，实际: ${JSON.stringify(rules)}`)
    assert.ok(rules.includes('database/sql.ExecContext'), `应检出 database/sql.ExecContext，实际: ${JSON.stringify(rules)}`)
    assert.ok(findings.some((f) => f.sinkAttribute?.includes('fmt.Sprintf')))
  })

  it('正例3: strings.Builder.WriteString 写入污点后经 sb.String() 流入 db.Exec 应检出 CWE-89', async () => {
    const code = `package main

import (
	"database/sql"
	"net/http"
	"strings"
)

func searchUsers(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	keyword := r.URL.Query().Get("q")
	var sb strings.Builder
	sb.WriteString("SELECT * FROM users WHERE name LIKE '%")
	sb.WriteString(keyword)
	sb.WriteString("%'")
	_, _ = db.Exec(sb.String())
}
`
    const findings = await analyzeGoSqlConcat(code)
    assert.ok(findings.length >= 1, `strings.Builder 污点拼接应检出 >=1 条，实际 ${findings.length}`)
    assert.strictEqual(findings[0].sinkRule, 'database/sql.Exec')
    assert.ok(findings[0].sinkAttribute?.includes('strings.Builder'))
  })

  it('正例4: strings.Join 拼接污点 SQL 片段流入 db.Query 应检出 CWE-89', async () => {
    const code = `package main

import (
	"database/sql"
	"net/http"
	"strings"
)

func filterOrders(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	parts := []string{"SELECT * FROM orders WHERE status =", status}
	query := strings.Join(parts, " ")
	_, _ = db.Query(query)
}
`
    const findings = await analyzeGoSqlConcat(code)
    assert.ok(findings.length >= 1, `strings.Join 污点拼接应检出 >=1 条，实际 ${findings.length}`)
    assert.strictEqual(findings[0].sinkRule, 'database/sql.Query')
    assert.ok(findings[0].sinkAttribute?.includes('strings.Join'))
  })

  it('正例5: gorm Raw / Exec / Where 拼接污点 SQL 应检出 CWE-89', async () => {
    const code = `package repo

import (
	"fmt"
	"net/http"
	"gorm.io/gorm"
)

func queryGorm(db *gorm.DB, r *http.Request) {
	name := r.URL.Query().Get("name")
	_ = db.Raw(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name))
	_ = db.Exec("DELETE FROM logs WHERE user = '" + name + "'")
	_ = db.Where("role = '" + name + "'")
}
`
    const findings = await analyzeGoSqlConcat(code, 'repo.go')
    const rules = findings.map((f) => f.sinkRule)
    assert.ok(rules.includes('gorm.Raw'), `应检出 gorm.Raw，实际: ${JSON.stringify(rules)}`)
    assert.ok(rules.includes('gorm.Exec'), `应检出 gorm.Exec，实际: ${JSON.stringify(rules)}`)
    assert.ok(rules.includes('gorm.Where'), `应检出 gorm.Where，实际: ${JSON.stringify(rules)}`)
  })

  it('正例6: sqlx Select (arg1) 与 GetContext (arg2) 动态拼接 SQL 应检出 CWE-89', async () => {
    const code = `package repo

import (
	"context"
	"fmt"
	"net/http"
	"github.com/jmoiron/sqlx"
)

func querySqlx(db *sqlx.DB, r *http.Request) {
	col := r.URL.Query().Get("sort")
	var out []string
	_ = db.Select(&out, fmt.Sprintf("SELECT id FROM users ORDER BY %s", col))
	var one string
	_ = db.GetContext(context.Background(), &one, "SELECT name FROM users WHERE id = " + col)
}
`
    const findings = await analyzeGoSqlConcat(code, 'sqlx_repo.go')
    const rules = findings.map((f) => f.sinkRule)
    assert.ok(rules.includes('sqlx.Select'), `应检出 sqlx.Select，实际: ${JSON.stringify(rules)}`)
    assert.ok(rules.includes('sqlx.GetContext'), `应检出 sqlx.GetContext，实际: ${JSON.stringify(rules)}`)
  })

  it('正例7: 混合场景——查询模板动态拼接污点表名且同时传绑定参数仍应检出 CWE-89', async () => {
    const code = `package main

import (
	"database/sql"
	"fmt"
	"net/http"
)

func dynamicTable(db *sql.DB, r *http.Request) {
	table := r.URL.Query().Get("table")
	id := r.URL.Query().Get("id")
	q := fmt.Sprintf("SELECT * FROM %s WHERE id = ?", table)
	_, _ = db.Query(q, id)
}
`
    const findings = await analyzeGoSqlConcat(code)
    assert.strictEqual(findings.length, 1, `表名拼接污点即使带 ? 占位符仍存在 SQL 注入，应检出 1 条，实际 ${findings.length}`)
  })

  it('负例1: database/sql 参数化 ? 占位符绑定污点参数应 0 误报', async () => {
    const code = `package main

import (
	"database/sql"
	"net/http"
)

func safeQueryQuestion(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("id")
	email := r.FormValue("email")
	_, _ = db.Query("SELECT * FROM users WHERE id = ?", userID)
	_ = db.QueryRow("SELECT name FROM users WHERE email = ? AND id = ?", email, userID)
	_, _ = db.Exec("UPDATE users SET email = ? WHERE id = ?", email, userID)
}
`
    const findings = await analyzeGoSqlConcat(code)
    assert.strictEqual(findings.length, 0, `参数化 ? 查询应 0 误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('负例2: database/sql ExecContext / QueryContext 参数化 $1 占位符应 0 误报', async () => {
    const code = `package main

import (
	"context"
	"database/sql"
	"net/http"
)

func safeQueryDollar(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	owner := r.Header.Get("X-User")
	_, _ = db.ExecContext(context.Background(), "DELETE FROM items WHERE id = $1 AND owner = $2", id, owner)
	_, _ = db.QueryContext(context.Background(), "SELECT * FROM items WHERE id = $1", id)
}
`
    const findings = await analyzeGoSqlConcat(code)
    assert.strictEqual(findings.length, 0, `参数化 $1 查询应 0 误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('负例3: gorm 与 sqlx 参数化占位符绑定污点参数应 0 误报', async () => {
    const code = `package repo

import (
	"context"
	"net/http"
	"github.com/jmoiron/sqlx"
	"gorm.io/gorm"
)

func safeOrmAndSqlx(gdb *gorm.DB, xdb *sqlx.DB, r *http.Request) {
	id := r.URL.Query().Get("id")
	_ = gdb.Raw("SELECT * FROM users WHERE id = ?", id)
	_ = gdb.Exec("DELETE FROM users WHERE id = ?", id)
	_ = gdb.Where("id = ?", id)
	var users []string
	_ = xdb.Select(&users, "SELECT name FROM users WHERE id = $1", id)
	var one string
	_ = xdb.GetContext(context.Background(), &one, "SELECT name FROM users WHERE id = $1", id)
}
`
    const findings = await analyzeGoSqlConcat(code, 'safe_orm.go')
    assert.strictEqual(findings.length, 0, `gorm/sqlx 参数化查询应 0 误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('负例4: 纯硬编码 SQL 及仅写入常量的 strings.Builder 搭配绑定参数应 0 误报', async () => {
    const code = `package main

import (
	"database/sql"
	"net/http"
	"strings"
)

func safeConstBuilder(db *sql.DB, r *http.Request) {
	id := r.URL.Query().Get("id")
	var sb strings.Builder
	sb.WriteString("SELECT id, name FROM users ")
	sb.WriteString("WHERE id = ?")
	_, _ = db.Query(sb.String(), id)
	_, _ = db.Exec("DELETE FROM sessions WHERE expired = 1")
}
`
    const findings = await analyzeGoSqlConcat(code)
    assert.strictEqual(findings.length, 0, `常量 strings.Builder 与硬编码 SQL 应 0 误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('负例5: 预编译 *sql.Stmt.Query(userID) 传绑定参数应 0 误报', async () => {
    const code = `package main

import (
	"database/sql"
	"net/http"
)

func safePreparedStmt(stmt *sql.Stmt, r *http.Request) {
	id := r.URL.Query().Get("id")
	_, _ = stmt.Query(id)
	_, _ = stmt.Exec(id)
}
`
    const findings = await analyzeGoSqlConcat(code)
    assert.strictEqual(findings.length, 0, `预编译 *sql.Stmt 传绑定参数应 0 误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('对抗回归 FP2: 同文件内 UserRepo.db (*sql.DB) 与 CacheClient.db (*MyCache) 同名字段隔离，CacheClient 应 0 误报', async () => {
    const code = `package main

import (
	"database/sql"
	"fmt"
	"net/http"
)

type MyCache struct{}

func (c *MyCache) Query(key string) (string, error) {
	return key, nil
}

type UserRepo struct {
	db *sql.DB
}

type CacheClient struct {
	db *MyCache
}

func (cc *CacheClient) Lookup(r *http.Request) {
	id := r.URL.Query().Get("id")
	_, _ = cc.db.Query(fmt.Sprintf("cache:user:%s", id))
}

func (u *UserRepo) FindUser(r *http.Request) {
	id := r.URL.Query().Get("id")
	_, _ = u.db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", id))
}

func handleParams(cc *CacheClient, r *http.Request) {
	id := r.URL.Query().Get("id")
	_, _ = cc.db.Query(fmt.Sprintf("cache:param:%s", id))
}
`
    const findings = await analyzeGoSqlConcat(code)
    assert.strictEqual(
      findings.length,
      1,
      `仅 UserRepo.db.Query 应产生 1 条 SQL 注入告警，CacheClient.db.Query 必须 0 误报，实际: ${JSON.stringify(findings.map((f) => ({ line: f.line, sinkRule: f.sinkRule })))}`
    )
    assert.strictEqual(findings[0].line, 30, `告警应精准落在第 30 行 u.db.Query，实际第 ${findings[0].line} 行`)
  })

  it('对抗回归 FN2: gorm.Order / Group / Having 直接传入非字面量污点应检出 CWE-89，常量字面量应 0 误报', async () => {
    const code = `package repo

import (
	"net/http"
	"gorm.io/gorm"
)

func listUsers(db *gorm.DB, r *http.Request) {
	sort := r.URL.Query().Get("sort")
	groupCol := r.URL.Query().Get("group")
	havingCond := r.URL.Query().Get("having")
	_ = db.Order(sort)
	_ = db.Group(groupCol)
	_ = db.Having(havingCond)
	_ = db.Order("created_at DESC")
}
`
    const findings = await analyzeGoSqlConcat(code, 'gorm_order.go')
    const rules = findings.map((f) => f.sinkRule)
    assert.strictEqual(findings.length, 3, `应检出 Order/Group/Having 共 3 条且忽略常量 Order，实际: ${JSON.stringify(rules)}`)
    assert.ok(rules.includes('gorm.Order'))
    assert.ok(rules.includes('gorm.Group'))
    assert.ok(rules.includes('gorm.Having'))
  })

  it('对抗回归: fmt.Fprintf(&sb, ...) 写入污点与跨函数 buildSQL helper 应准确检出 CWE-89', async () => {
    const code = `package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
)

func buildSQL(user string) string {
	return fmt.Sprintf("SELECT * FROM accounts WHERE owner = '%s'", user)
}

func queryHelperAndFprintf(db *sql.DB, r *http.Request) {
	user := r.URL.Query().Get("user")
	var sb strings.Builder
	_, _ = fmt.Fprintf(&sb, "SELECT * FROM audit WHERE actor = '%s'", user)
	_, _ = db.Query(sb.String())

	sqlText := buildSQL(user)
	_, _ = db.Exec(sqlText)
}
`
    const findings = await analyzeGoSqlConcat(code)
    const rules = findings.map((f) => f.sinkRule)
    assert.ok(rules.includes('database/sql.Query'), `fmt.Fprintf(&sb, ...) 应检出 database/sql.Query，实际: ${JSON.stringify(rules)}`)
    assert.ok(rules.includes('database/sql.Exec'), `跨函数 buildSQL helper 应检出 database/sql.Exec，实际: ${JSON.stringify(rules)}`)
  })

  it('性能护栏: 无 SQL 库导入的普通 Go 项目不应触发 makeFullCallGraph', async () => {
    const code = `package main

import "fmt"

func main() {
	fmt.Println("no sql here")
}
`
    const origMakeFull = FullCallGraphFileEntryPoint.makeFullCallGraph
    const origMakeFullByType = FullCallGraphFileEntryPoint.makeFullCallGraphByType
    let cgCalls = 0
    FullCallGraphFileEntryPoint.makeFullCallGraph = (...args: any[]) => {
      cgCalls += 1
      return origMakeFull.apply(FullCallGraphFileEntryPoint, args)
    }
    FullCallGraphFileEntryPoint.makeFullCallGraphByType = (...args: any[]) => {
      cgCalls += 1
      return origMakeFullByType.apply(FullCallGraphFileEntryPoint, args)
    }
    try {
      const findings = await analyzeGoSqlConcat(code)
      assert.strictEqual(findings.length, 0)
      assert.strictEqual(cgCalls, 0, `无 SQL 库导入项目不应触发 makeFullCallGraph，实际 ${cgCalls} 次`)
    } finally {
      FullCallGraphFileEntryPoint.makeFullCallGraph = origMakeFull
      FullCallGraphFileEntryPoint.makeFullCallGraphByType = origMakeFullByType
    }
  })
})
