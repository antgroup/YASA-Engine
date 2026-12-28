import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

import {
  parseGo122RoutePattern,
  processGoHttpServeMuxBuiltinCall,
} from '../../src/engine/analyzer/golang/common/entrypoint-collector/go-servemux-collector'

const config = require('../../src/config')
const Analyzer = require('../../src/engine/analyzer/golang/common/go-analyzer')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')

interface EntryPointInfo {
  functionName?: string
  framework?: string
  attribute?: string
  routePattern?: {
    raw: string
    method?: string
    host?: string
    path: string
    params: string[]
    hasWildcardRemainder: boolean
    hasExactEndAnchor: boolean
  }
}

interface ScanOutcome {
  findings: Record<string, any[]>
  entryPoints: EntryPointInfo[]
}

function resolveUastSDKPath(): string {
  const localDeps = path.join(__dirname, '../../deps')
  if (!fs.existsSync(localDeps)) {
    throw new Error(`UAST dependencies not found at repository path: ${localDeps}`)
  }
  return localDeps
}

function buildGoHttpRuleConfig(): any[] {
  return [
    {
      checkerIds: ['taint_flow_go_input', 'taint_flow_go_http_input'],
      sources: {},
      sinks: {
        FuncCallTaintSink: [
          {
            fsig: 'Query',
            calleeType: '*sql.DB',
            args: [0],
            attribute: 'SQL_INJECTION',
          },
          {
            fsig: 'http.Get',
            calleeType: '',
            args: [0],
            attribute: 'SSRF',
          },
          {
            fsig: 'exec.Command',
            calleeType: '',
            args: ['*'],
            attribute: 'COMMAND_INJECTION',
          },
          {
            fsig: 'exec.CommandContext',
            calleeType: '',
            args: ['*'],
            attribute: 'COMMAND_INJECTION',
          },
        ],
      },
    },
  ]
}

async function analyzeGoHttpSingleFile(code: string, caseName: string): Promise<ScanOutcome> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `yasa-go122-${caseName}-`))
  const goFile = path.join(tmpDir, 'main.go')
  const ruleFile = path.join(tmpDir, 'rule_config.json')
  fs.writeFileSync(goFile, code, 'utf8')
  fs.writeFileSync(ruleFile, JSON.stringify(buildGoHttpRuleConfig(), null, 2), 'utf8')

  const prevRuleConfig = config.ruleConfigFile
  const prevCheckerIds = config.checkerIds
  const prevUastPath = config.uastSDKPath
  const prevLanguage = config.language
  const prevMaindir = config.maindirPrefix
  const prevEntryPointMode = config.entryPointMode

  try {
    const checkerIds = ['taint_flow_go_http_input', 'taint_flow_go_input']
    config.ruleConfigFile = ruleFile
    config.checkerIds = checkerIds
    config.uastSDKPath = resolveUastSDKPath()
    config.language = 'golang'
    config.maindirPrefix = tmpDir
    config.entryPointMode = 'BOTH'
    BasicRuleHandler.setPreprocessReady(false)

    const analyzer = new Analyzer({
      language: 'golang',
      examineIssues: true,
      checkers: Object.fromEntries(checkerIds.map((id) => [id, true])),
      ...config,
      mode: { intra: true },
      sanity: true,
    })

    const findings = await analyzer.analyzeSingleFile(code, goFile)
    return {
      findings,
      entryPoints: (analyzer.entryPoints || []) as EntryPointInfo[],
    }
  } finally {
    config.ruleConfigFile = prevRuleConfig
    config.checkerIds = prevCheckerIds
    config.uastSDKPath = prevUastPath
    config.language = prevLanguage
    config.maindirPrefix = prevMaindir
    config.entryPointMode = prevEntryPointMode
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

function getTaintFindings(findings: Record<string, any[]>): any[] {
  return findings.taintflow || []
}

describe('Go 1.22+ net/http ServeMux 路由模式与 r.PathValue 支持', function () {
  this.timeout(90000)

  describe('parseGo122RoutePattern 模式解析', () => {
    it('应正确解析带 HTTP 方法与单段通配符的 Go 1.22 模式', () => {
      const parsed = parseGo122RoutePattern('"GET /users/{id}/posts/{postId}"')
      assert.ok(parsed)
      assert.strictEqual(parsed.method, 'GET')
      assert.strictEqual(parsed.host, undefined)
      assert.strictEqual(parsed.path, '/users/{id}/posts/{postId}')
      assert.deepStrictEqual(parsed.params, ['id', 'postId'])
      assert.strictEqual(parsed.hasWildcardRemainder, false)
      assert.strictEqual(parsed.hasExactEndAnchor, false)
    })

    it('应正确解析剩余路径通配符 {path...}、host 与精确结束锚点 {$}', () => {
      const parsedWildcard = parseGo122RoutePattern('"POST /files/{path...}"')
      assert.ok(parsedWildcard)
      assert.strictEqual(parsedWildcard.method, 'POST')
      assert.deepStrictEqual(parsedWildcard.params, ['path'])
      assert.strictEqual(parsedWildcard.hasWildcardRemainder, true)

      const parsedHostExact = parseGo122RoutePattern('"DELETE api.example.com/items/{id}/{$}"')
      assert.ok(parsedHostExact)
      assert.strictEqual(parsedHostExact.method, 'DELETE')
      assert.strictEqual(parsedHostExact.host, 'api.example.com')
      assert.strictEqual(parsedHostExact.path, '/items/{id}/{$}')
      assert.deepStrictEqual(parsedHostExact.params, ['id'])
      assert.strictEqual(parsedHostExact.hasExactEndAnchor, true)
    })

    it('应兼容传统无方法前缀的 net/http 路径模式', () => {
      const parsed = parseGo122RoutePattern('"/legacy/items/"')
      assert.ok(parsed)
      assert.strictEqual(parsed.method, undefined)
      assert.strictEqual(parsed.path, '/legacy/items/')
      assert.deepStrictEqual(parsed.params, [])
    })

    it('两个不同位置的 http.HandlerFunc 匿名闭包适配器 qid 不应碰撞', () => {
      const httpPkg = { vtype: 'package', qid: '<global>.packageManager.net/http', sid: 'http', name: 'http' }
      const anonFn = { vtype: 'fclos', sid: '<anonymous>' }
      const adapterA: any = processGoHttpServeMuxBuiltinCall({
        analyzer: {} as any,
        scope: { qid: 'main' } as any,
        node: { loc: { start: { line: 10, column: 8 } } } as any,
        state: {} as any,
        fclos: null,
        argvalues: [anonFn as any],
        methodName: 'HandlerFunc',
        receiver: httpPkg as any,
      })
      const adapterB: any = processGoHttpServeMuxBuiltinCall({
        analyzer: {} as any,
        scope: { qid: 'main' } as any,
        node: { loc: { start: { line: 22, column: 8 } } } as any,
        state: {} as any,
        fclos: null,
        argvalues: [anonFn as any],
        methodName: 'HandlerFunc',
        receiver: httpPkg as any,
      })
      assert.ok(adapterA && adapterB)
      assert.notStrictEqual(adapterA.qid, adapterB.qid)
      assert.ok(String(adapterA.qid).includes('10_8'))
      assert.ok(String(adapterB.qid).includes('22_8'))
    })
  })

  describe('端到端真实 uast4go 污点检测与入口采集', () => {
    it('1. mux.HandleFunc("GET /users/{id}", inline) + r.PathValue("id") 应检出 SQL 注入并采集路由元数据', async () => {
      const code = `
package main

import (
	"database/sql"
	"net/http"
)

func main() {
	db, _ := sql.Open("mysql", "dsn")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /users/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		db.Query("SELECT * FROM users WHERE id = " + id)
	})
	_ = mux
}
`
      const { findings, entryPoints } = await analyzeGoHttpSingleFile(code, 'inline-sqli')
      const taintFindings = getTaintFindings(findings)
      assert.ok(taintFindings.length > 0, `expected >=1 SQLi finding, got ${taintFindings.length}`)
      assert.ok(
        taintFindings.some((f) => String(f.ruleName || '').includes('SQL_INJECTION')),
        `expected SQL_INJECTION finding, got ${JSON.stringify(taintFindings.map((f) => f.ruleName))}`
      )
      const collected = entryPoints.find(
        (ep) => ep.framework === 'net/http' && ep.routePattern?.method === 'GET' && ep.routePattern?.params.includes('id')
      )
      assert.ok(collected, 'expected net/http ServeMux route entrypoint with GET /users/{id} metadata')
    })

    it('2. mux.HandleFunc("GET /proxy/{target}", fn) + r.PathValue("target") 应检出 SSRF', async () => {
      const code = `
package main

import "net/http"

func proxyHandler(w http.ResponseWriter, r *http.Request) {
	target := r.PathValue("target")
	http.Get("http://internal.svc/" + target)
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /proxy/{target}", proxyHandler)
	_ = mux
}
`
      const { findings, entryPoints } = await analyzeGoHttpSingleFile(code, 'named-ssrf')
      const taintFindings = getTaintFindings(findings)
      assert.ok(
        taintFindings.some((f) => String(f.ruleName || '').includes('SSRF')),
        `expected SSRF finding, got ${JSON.stringify(taintFindings.map((f) => f.ruleName))}`
      )
      const collected = entryPoints.filter((ep) => ep.framework === 'net/http' && ep.functionName === 'proxyHandler')
      assert.strictEqual(
        collected.length,
        1,
        `expected proxyHandler to appear once without duplicate entrypoints, got ${collected.length}`
      )
      const allProxyEntries = entryPoints.filter((ep) => ep.functionName === 'proxyHandler')
      assert.strictEqual(
        allProxyEntries.length,
        1,
        `expected no duplicate analyzer.entryPoints for proxyHandler, got ${allProxyEntries.length}`
      )
      assert.strictEqual(
        taintFindings.length,
        1,
        `expected exact 1 SSRF finding without duplicate execution, got ${taintFindings.length}`
      )
    })

    it('3. mux.HandleFunc("POST /exec/{tool}", fn) + r.PathValue("tool") 应检出命令注入', async () => {
      const code = `
package main

import (
	"net/http"
	"os/exec"
)

func runTool(w http.ResponseWriter, r *http.Request) {
	tool := r.PathValue("tool")
	exec.Command("sh", "-c", tool)
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /exec/{tool}", runTool)
	_ = mux
}
`
      const { findings } = await analyzeGoHttpSingleFile(code, 'cmdi')
      const taintFindings = getTaintFindings(findings)
      assert.ok(
        taintFindings.some((f) => String(f.ruleName || '').includes('COMMAND_INJECTION')),
        `expected COMMAND_INJECTION finding, got ${JSON.stringify(taintFindings.map((f) => f.ruleName))}`
      )
    })

    it('4. mux.Handle("POST /files/{path...}", &FileHandler{}) 结构体 ServeHTTP 应自动解析并检出污点', async () => {
      const code = `
package main

import (
	"net/http"
	"os/exec"
)

type FileHandler struct{}

func (h *FileHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.PathValue("path")
	exec.Command("cat", p)
}

func main() {
	mux := http.NewServeMux()
	mux.Handle("POST /files/{path...}", &FileHandler{})
	_ = mux
}
`
      const { findings, entryPoints } = await analyzeGoHttpSingleFile(code, 'struct-servehttp')
      const taintFindings = getTaintFindings(findings)
      assert.ok(
        taintFindings.some((f) => String(f.ruleName || '').includes('COMMAND_INJECTION')),
        `expected COMMAND_INJECTION finding from FileHandler.ServeHTTP, got ${taintFindings.length}`
      )
      const collected = entryPoints.find(
        (ep) =>
          ep.framework === 'net/http' &&
          ep.functionName === 'ServeHTTP' &&
          ep.routePattern?.method === 'POST' &&
          ep.routePattern?.hasWildcardRemainder === true
      )
      assert.ok(collected, 'expected ServeHTTP method collected from &FileHandler{} with {path...} wildcard metadata')
    })

    it('5. mux.Handle("PUT /items/{id}", http.HandlerFunc(updateItem)) 应解包 HandlerFunc 并检出污点', async () => {
      const code = `
package main

import "net/http"

func updateItem(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	http.Get("http://backend/items/" + id)
}

func main() {
	mux := http.NewServeMux()
	mux.Handle("PUT /items/{id}", http.HandlerFunc(updateItem))
	_ = mux
}
`
      const { findings, entryPoints } = await analyzeGoHttpSingleFile(code, 'handlerfunc-wrap')
      const taintFindings = getTaintFindings(findings)
      assert.ok(
        taintFindings.some((f) => String(f.ruleName || '').includes('SSRF')),
        `expected SSRF finding through http.HandlerFunc, got ${taintFindings.length}`
      )
      assert.ok(
        entryPoints.some(
          (ep) =>
            ep.framework === 'net/http' &&
            ep.functionName === 'updateItem' &&
            ep.routePattern?.method === 'PUT'
        ),
        'expected updateItem collected via http.HandlerFunc unwrapping'
      )
    })

    it('6. 自定义包装中间件 withAuth(http.HandlerFunc(inner)) 应穿透 next.ServeHTTP 检出污点', async () => {
      const code = `
package main

import (
	"net/http"
	"os/exec"
)

func withAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		audit := r.PathValue("tenant")
		exec.Command("audit-cli", audit)
		next.ServeHTTP(w, r)
	})
}

func innerEndpoint(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	http.Get("http://tenant-api/" + id)
}

func main() {
	mux := http.NewServeMux()
	mux.Handle("GET /tenants/{tenant}/items/{id}", withAuth(http.HandlerFunc(innerEndpoint)))
	_ = mux
}
`
      const { findings, entryPoints } = await analyzeGoHttpSingleFile(code, 'middleware-wrap')
      const taintFindings = getTaintFindings(findings)
      assert.ok(
        taintFindings.some((f) => String(f.ruleName || '').includes('COMMAND_INJECTION')),
        `expected COMMAND_INJECTION finding from middleware closure, got ${JSON.stringify(taintFindings.map((f) => f.ruleName))}`
      )
      assert.ok(
        taintFindings.some((f) => String(f.ruleName || '').includes('SSRF')),
        `expected SSRF finding from innerEndpoint via next.ServeHTTP, got ${JSON.stringify(taintFindings.map((f) => f.ruleName))}`
      )
      assert.ok(
        entryPoints.some((ep) => ep.framework === 'net/http' && ep.routePattern?.params.includes('tenant')),
        'expected middleware-wrapped handler collected with Go 1.22 route pattern'
      )
    })

    it('7. 包级 http.HandleFunc 与跨函数 *http.ServeMux 形参注册应正常采集并检出污点', async () => {
      const code = `
package main

import (
	"net/http"
	"os/exec"
)

func deleteItem(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	http.Get("http://delete-svc/" + id)
}

func subHandler(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	exec.Command("rm", name)
}

func mountSubRoutes(mux *http.ServeMux) {
	mux.HandleFunc("DELETE /sub/{name}", subHandler)
}

func main() {
	http.HandleFunc("DELETE /items/{id}", deleteItem)
	mux := http.NewServeMux()
	mountSubRoutes(mux)
}
`
      const { findings, entryPoints } = await analyzeGoHttpSingleFile(code, 'pkg-and-param-mux')
      const taintFindings = getTaintFindings(findings)
      assert.ok(
        taintFindings.some((f) => String(f.ruleName || '').includes('SSRF')),
        'expected SSRF finding from package-level http.HandleFunc'
      )
      assert.ok(
        taintFindings.some((f) => String(f.ruleName || '').includes('COMMAND_INJECTION')),
        'expected COMMAND_INJECTION finding from *http.ServeMux parameter registration'
      )
      assert.ok(
        entryPoints.some((ep) => ep.framework === 'net/http' && ep.functionName === 'deleteItem'),
        'expected deleteItem collected from http.HandleFunc'
      )
      assert.ok(
        entryPoints.some((ep) => ep.framework === 'net/http' && ep.functionName === 'subHandler'),
        'expected subHandler collected from *http.ServeMux parameter'
      )
    })

    it('8. 负例：非 *http.Request 对象的 .PathValue() 调用不应产生误报（0 FP）', async () => {
      const code = `
package main

import "net/http"

type StaticConfig struct{}

func (c *StaticConfig) PathValue(key string) string {
	return "fixed-safe-host"
}

func handleSafe(cfg *StaticConfig) {
	host := cfg.PathValue("backend")
	http.Get("http://" + host + "/health")
}

func main() {
	cfg := &StaticConfig{}
	handleSafe(cfg)
}
`
      const { findings } = await analyzeGoHttpSingleFile(code, 'neg-non-http-request')
      const taintFindings = getTaintFindings(findings)
      assert.strictEqual(
        taintFindings.length,
        0,
        `expected 0 findings for non-*http.Request PathValue(), got ${taintFindings.length}`
      )
    })

    it('9. 负例：r.Context() 不应被 r.PathValue 污染，exec.CommandContext(r.Context(), "ls") 保持 0 误报', async () => {
      const code = `
package main

import (
	"net/http"
	"os/exec"
)

func safeContextHandler(w http.ResponseWriter, r *http.Request) {
	_ = r.PathValue("id")
	ctx := r.Context()
	exec.CommandContext(ctx, "ls", "-la")
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /safe/{id}", safeContextHandler)
	_ = mux
}
`
      const { findings } = await analyzeGoHttpSingleFile(code, 'neg-r-context-clean')
      const taintFindings = getTaintFindings(findings)
      assert.strictEqual(
        taintFindings.length,
        0,
        `expected 0 findings when only clean r.Context() is passed to exec.CommandContext, got ${taintFindings.length}`
      )
    })

    it('10. 负例：非 net/http.ServeMux 自定义路由器的 HandleFunc 不应被误采集为 net/http 入口', async () => {
      const code = `
package main

type CustomRouter struct{}

func (c *CustomRouter) HandleFunc(pattern string, fn func()) {}

func customAction() {}

func main() {
	r := &CustomRouter{}
	r.HandleFunc("GET /custom/{id}", customAction)
}
`
      const { entryPoints } = await analyzeGoHttpSingleFile(code, 'neg-custom-router')
      const httpCollected = entryPoints.filter((ep) => ep.framework === 'net/http')
      assert.strictEqual(
        httpCollected.length,
        0,
        `expected 0 net/http entrypoints for CustomRouter, got ${httpCollected.length}`
      )
    })

    it('11. 入口去重：重复注册同一命名 handler 不重复追加 entryPoints 且不产生重复告警', async () => {
      const code = `
package main

import "net/http"

func sharedHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	http.Get("http://shared.svc/" + id)
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/{id}", sharedHandler)
	mux.HandleFunc("GET /v2/{id}", sharedHandler)
	_ = mux
}
`
      const { findings, entryPoints } = await analyzeGoHttpSingleFile(code, 'dedup-named-handler')
      const taintFindings = getTaintFindings(findings)
      const sharedEntries = entryPoints.filter((ep) => ep.functionName === 'sharedHandler')
      assert.strictEqual(
        sharedEntries.length,
        1,
        `expected sharedHandler deduplicated to 1 entrypoint, got ${sharedEntries.length}`
      )
      assert.strictEqual(
        sharedEntries[0].framework,
        'net/http',
        'expected existing sharedHandler entrypoint enriched with net/http framework metadata'
      )
      assert.strictEqual(
        sharedEntries[0].routePattern?.raw,
        'GET /v1/{id}',
        'expected existing sharedHandler entrypoint enriched with routePattern metadata'
      )
      const ssrfFindings = taintFindings.filter((f) => String(f.ruleName || '').includes('SSRF'))
      assert.strictEqual(
        ssrfFindings.length,
        1,
        `expected exact 1 SSRF finding for single handler without duplicate alerts, got ${ssrfFindings.length}`
      )
    })
  })
})
