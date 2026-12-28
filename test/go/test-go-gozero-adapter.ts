import { describe, it, beforeEach } from 'mocha'
import * as assert from 'assert'
import * as path from 'path'
import * as fs from 'fs'
import * as os from 'os'

const Config = require('../../src/config')
const Analyzer = require('../../src/engine/analyzer/golang/common/go-analyzer')
const GoZeroEntryPoint = require('../../src/engine/analyzer/golang/gozero/entrypoint-collector/gozero-default-entrypoint')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')

interface FindingLike {
  ruleName?: string
  sinkRule?: string
  desc?: string
  trace?: Array<{ tag?: string; affectedNodeName?: string }>
}

type TaintFindings = Record<string, FindingLike[]>

function resolveUastSDKPath(): string {
  const localDeps = path.join(__dirname, '../../deps')
  if (!fs.existsSync(localDeps)) {
    throw new Error(`UAST dependencies not found at repository path: ${localDeps}`)
  }
  return localDeps
}

function getAllFindings(findings: TaintFindings | null | undefined): FindingLike[] {
  if (!findings || typeof findings !== 'object') return []
  const result: FindingLike[] = []
  for (const items of Object.values(findings)) {
    if (Array.isArray(items)) result.push(...items)
  }
  return result
}

function summarizeFindings(findings: TaintFindings | FindingLike[] | null | undefined): string {
  const list = Array.isArray(findings) ? findings : getAllFindings(findings)
  return JSON.stringify(
    list.map((f) => ({
      ruleName: f.ruleName,
      sinkRule: f.sinkRule,
      desc: f.desc,
    }))
  )
}

function hasFindingMatching(findings: TaintFindings | null | undefined, pattern: RegExp): boolean {
  return getAllFindings(findings).some((f) => {
    const text = `${f.ruleName || ''} ${f.sinkRule || ''} ${f.desc || ''}`
    return pattern.test(text)
  })
}

async function analyzeGoZeroSingleFile(
  code: string,
  fileName: string,
  options: {
    checkerIds?: string[]
    checkerPackIds?: string[]
    ruleConfigFile?: string
  } = {}
): Promise<TaintFindings> {
  const prevRuleConfigFile = Config.ruleConfigFile
  const prevCheckerIds = Config.checkerIds
  const prevCheckerPackIds = Config.checkerPackIds
  const prevUastSDKPath = Config.uastSDKPath
  const prevLanguage = Config.language
  const prevMaindirPrefix = Config.maindirPrefix
  const prevEntryPointMode = Config.entryPointMode

  GoZeroEntryPoint.clearProcessedRouteRegistry()
  GoZeroEntryPoint.clearDiscoveredRoutes()
  BasicRuleHandler.reset?.()

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-gozero-single-'))
  const fullPath = path.join(tmpDir, fileName)
  fs.writeFileSync(fullPath, code, 'utf8')

  const checkerIds = options.checkerIds ?? ['taint_flow_gozero_input', 'go-main-entryPoints-collection']

  try {
    Config.ruleConfigFile =
      options.ruleConfigFile ?? path.join(__dirname, '../../resource/example-rule-config/rule_config_go.json')
    Config.checkerIds = options.checkerPackIds ? [] : checkerIds
    Config.checkerPackIds = options.checkerPackIds ?? []
    Config.uastSDKPath = resolveUastSDKPath()
    Config.language = 'golang'
    Config.maindirPrefix = tmpDir
    Config.entryPointMode = 'BOTH'

    const analyzer = new Analyzer({
      language: 'golang',
      examineIssues: true,
      checkers: options.checkerPackIds ? undefined : Object.fromEntries(checkerIds.map((id) => [id, true])),
      checkerIds: Config.checkerIds,
      checkerPackIds: Config.checkerPackIds,
      ...Config,
      mode: { intra: true },
      sanity: true,
    })
    const result = await analyzer.analyzeSingleFile(code, fullPath)
    if (!result || typeof result !== 'object') {
      throw new Error(`analyzeSingleFile returned invalid result for ${fileName} (possible uast4go parse failure)`)
    }
    return result
  } finally {
    Config.ruleConfigFile = prevRuleConfigFile
    Config.checkerIds = prevCheckerIds
    Config.checkerPackIds = prevCheckerPackIds
    Config.uastSDKPath = prevUastSDKPath
    Config.language = prevLanguage
    Config.maindirPrefix = prevMaindirPrefix
    Config.entryPointMode = prevEntryPointMode
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

async function analyzeGoZeroProjectFiles(
  files: Record<string, string>,
  options: {
    checkerIds?: string[]
    checkerPackIds?: string[]
    ruleConfigFile?: string
  } = {}
): Promise<TaintFindings> {
  const prevRuleConfigFile = Config.ruleConfigFile
  const prevCheckerIds = Config.checkerIds
  const prevCheckerPackIds = Config.checkerPackIds
  const prevUastSDKPath = Config.uastSDKPath
  const prevLanguage = Config.language
  const prevMaindir = Config.maindir
  const prevMaindirPrefix = Config.maindirPrefix
  const prevEntryPointMode = Config.entryPointMode

  GoZeroEntryPoint.clearProcessedRouteRegistry()
  GoZeroEntryPoint.clearDiscoveredRoutes()
  BasicRuleHandler.reset?.()

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-gozero-proj-'))
  for (const [relPath, content] of Object.entries(files)) {
    const absPath = path.join(tmpDir, relPath)
    fs.mkdirSync(path.dirname(absPath), { recursive: true })
    fs.writeFileSync(absPath, content, 'utf8')
  }

  const checkerIds = options.checkerIds ?? ['taint_flow_gozero_input', 'go-main-entryPoints-collection']

  try {
    Config.ruleConfigFile =
      options.ruleConfigFile ?? path.join(__dirname, '../../resource/example-rule-config/rule_config_go.json')
    Config.checkerIds = options.checkerPackIds ? [] : checkerIds
    Config.checkerPackIds = options.checkerPackIds ?? []
    Config.uastSDKPath = resolveUastSDKPath()
    Config.language = 'golang'
    Config.maindir = tmpDir
    Config.maindirPrefix = tmpDir
    Config.entryPointMode = 'BOTH'

    const analyzer = new Analyzer({
      language: 'golang',
      examineIssues: true,
      checkers: options.checkerPackIds ? undefined : Object.fromEntries(checkerIds.map((id) => [id, true])),
      checkerIds: Config.checkerIds,
      checkerPackIds: Config.checkerPackIds,
      maindir: tmpDir,
      ...Config,
      mode: { intra: true },
      sanity: true,
    })
    const result = await analyzer.analyzeProject(tmpDir)
    if (!result || typeof result !== 'object') {
      throw new Error('analyzeProject returned invalid result (possible uast4go parse failure)')
    }
    return result
  } finally {
    Config.ruleConfigFile = prevRuleConfigFile
    Config.checkerIds = prevCheckerIds
    Config.checkerPackIds = prevCheckerPackIds
    Config.uastSDKPath = prevUastSDKPath
    Config.language = prevLanguage
    Config.maindir = prevMaindir
    Config.maindirPrefix = prevMaindirPrefix
    Config.entryPointMode = prevEntryPointMode
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

describe('Go go-zero adapter pure configuration tests', function () {
  beforeEach(() => {
    GoZeroEntryPoint.clearProcessedRouteRegistry()
    GoZeroEntryPoint.clearDiscoveredRoutes()
  })

  it('getGoZeroEntryPointAndSource should populate *http.Request sources while strictly excluding Context()', function () {
    const { TaintSource, FuncCallArgTaintSource, FuncCallReturnValueTaintSource } =
      GoZeroEntryPoint.getGoZeroEntryPointAndSource()

    assert.ok(Array.isArray(TaintSource) && TaintSource.length > 0)
    assert.ok(Array.isArray(FuncCallArgTaintSource))
    assert.ok(Array.isArray(FuncCallReturnValueTaintSource) && FuncCallReturnValueTaintSource.length > 0)

    assert.ok(
      TaintSource.some((r: any) => r.className === '*http.Request' && r.path === 'URL' && r.kind === 'GO_INPUT')
    )
    assert.ok(
      TaintSource.some((r: any) => r.className === '*http.Request' && r.path === 'Header' && r.kind === 'GO_INPUT')
    )
    assert.ok(
      FuncCallReturnValueTaintSource.some(
        (r: any) => r.calleeType === '*http.Request' && r.fsig === 'FormValue' && r.kind === 'GO_INPUT'
      )
    )
    // r.Context() must NEVER be tainted
    assert.strictEqual(
      TaintSource.some((r: any) => r.path === 'Context'),
      false
    )
    assert.strictEqual(
      FuncCallReturnValueTaintSource.some((r: any) => r.fsig === 'Context'),
      false
    )
  })

  it('getGoZeroDefaultSinks should specify exact argument positions for Redirect, sqlx.SqlConn, and sqlc.CachedConn', function () {
    const sinks = GoZeroEntryPoint.getGoZeroDefaultSinks()
    assert.ok(
      sinks.some(
        (s: any) =>
          s.calleeType === 'net/http' &&
          s.fsig === 'Redirect' &&
          s.attribute === 'GoOpenRedirect' &&
          Array.isArray(s.args) &&
          s.args.length === 1 &&
          s.args[0] === '2'
      )
    )
    assert.ok(
      sinks.some(
        (s: any) =>
          s.calleeType === 'sqlx.SqlConn' &&
          s.fsig === 'QueryRowCtx' &&
          s.attribute === 'GoSqlInjection' &&
          Array.isArray(s.args) &&
          s.args.length === 1 &&
          s.args[0] === '2'
      )
    )
    assert.ok(
      sinks.some(
        (s: any) =>
          s.calleeType === 'sqlc.CachedConn' &&
          s.fsig === 'QueryRowsNoCacheCtx' &&
          s.attribute === 'GoSqlInjection' &&
          Array.isArray(s.args) &&
          s.args.length === 1 &&
          s.args[0] === '2'
      )
    )
    assert.strictEqual(
      sinks.some((s: any) => s.attribute === 'GoResponseWrite'),
      false
    )
  })
})

describe('Go go-zero adapter E2E tests (real uast4go + GoAnalyzer)', function () {
  this.timeout(60000)

  it('1. server.AddRoute(rest.Route{...}) + httpx.Parse(r, &req) -> http.Get SSRF', async function () {
    const code = `package main

import (
	"net/http"
	"github.com/zeromicro/go-zero/rest"
	"github.com/zeromicro/go-zero/rest/httpx"
)

type FetchReq struct {
	TargetURL string \`json:"target_url"\`
}

func main() {
	server := rest.MustNewServer(rest.RestConf{})
	defer server.Stop()
	server.AddRoute(rest.Route{
		Method: http.MethodPost,
		Path:   "/fetch",
		Handler: func(w http.ResponseWriter, r *http.Request) {
			var req FetchReq
			if err := httpx.Parse(r, &req); err != nil {
				httpx.Error(w, err)
				return
			}
			_, _ = http.Get(req.TargetURL)
		},
	})
	server.Start()
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'addroute_parse.go')
    const routes = GoZeroEntryPoint.getDiscoveredRoutes()
    assert.strictEqual(routes.length, 1)
    assert.strictEqual(routes[0].path, '/fetch')
    assert.strictEqual(hasFindingMatching(findings, /GoSSRF|http\.Get/), true, `Expected GoSSRF, got: ${summarizeFindings(findings)}`)
  })

  it('2. server.AddRoutes([]rest.Route{...}, rest.WithPrefix, rest.WithJwt, rest.WithTimeout) + all httpx.Parse* variants & nested structs', async function () {
    const code = `package main

import (
	"net/http"
	"os"
	"os/exec"
	"github.com/zeromicro/go-zero/rest"
	"github.com/zeromicro/go-zero/rest/httpx"
)

type MetaInfo struct {
	Endpoint string \`json:"endpoint"\`
}

type JsonReq struct {
	Meta MetaInfo \`json:"meta"\`
}

type FormReq struct {
	Cmd string \`form:"cmd"\`
}

type PathReq struct {
	File string \`path:"file"\`
}

type HeaderReq struct {
	Callback string \`header:"X-Callback"\`
}

func jsonHandler(w http.ResponseWriter, r *http.Request) {
	var req JsonReq
	_ = httpx.ParseJsonBody(r, &req)
	_, _ = http.Get(req.Meta.Endpoint)
}

func formHandler(w http.ResponseWriter, r *http.Request) {
	var req FormReq
	_ = httpx.ParseForm(r, &req)
	_ = exec.Command("sh", "-c", req.Cmd).Run()
}

func pathHandler(w http.ResponseWriter, r *http.Request) {
	var req PathReq
	_ = httpx.ParsePath(r, &req)
	_, _ = os.OpenFile(req.File, os.O_RDONLY, 0600)
}

func headerHandler(w http.ResponseWriter, r *http.Request) {
	var req HeaderReq
	_ = httpx.ParseHeaders(r, &req)
	http.Redirect(w, r, req.Callback, http.StatusFound)
}

func main() {
	server := rest.MustNewServer(rest.RestConf{})
	server.AddRoutes(
		[]rest.Route{
			{Method: http.MethodPost, Path: "/json", Handler: jsonHandler},
			{Method: http.MethodPost, Path: "/form", Handler: formHandler},
			{Method: http.MethodGet, Path: "/file/:file", Handler: pathHandler},
			{Method: http.MethodGet, Path: "/redir", Handler: headerHandler},
		},
		rest.WithPrefix("/api/v1"),
		rest.WithJwt("secret"),
		rest.WithTimeout(5000),
	)
	server.Start()
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'addroutes_variants.go')
    const routes = GoZeroEntryPoint.getDiscoveredRoutes()
    assert.strictEqual(routes.length, 4)
    assert.deepStrictEqual(
      routes.map((r: any) => r.path),
      ['/api/v1/json', '/api/v1/form', '/api/v1/file/:file', '/api/v1/redir']
    )
    assert.strictEqual(hasFindingMatching(findings, /GoSSRF|http\.Get/), true, 'Expected GoSSRF from nested struct ParseJsonBody')
    assert.strictEqual(hasFindingMatching(findings, /GoCommandExec|GoCommandInjection|exec\.Command/), true, 'Expected CommandExec from ParseForm')
    assert.strictEqual(hasFindingMatching(findings, /GoPathTraversal|OpenFile/), true, 'Expected PathTraversal from ParsePath')
    assert.strictEqual(hasFindingMatching(findings, /GoOpenRedirect|Redirect/), true, 'Expected GoOpenRedirect from ParseHeaders')
  })

  it('3. rest.NewServer(c) 2-tuple + pathvar.Vars(r) -> SSRF & OpenRedirect', async function () {
    const code = `package main

import (
	"net/http"
	"github.com/zeromicro/go-zero/rest"
	"github.com/zeromicro/go-zero/rest/pathvar"
)

func main() {
	server, err := rest.NewServer(rest.RestConf{})
	if err != nil {
		return
	}
	server.AddRoute(rest.Route{
		Method: http.MethodGet,
		Path:   "/proxy/:dest",
		Handler: func(w http.ResponseWriter, r *http.Request) {
			vars := pathvar.Vars(r)
			dest := vars["dest"]
			_, _ = http.Get(dest)
			http.Redirect(w, r, dest, http.StatusFound)
		},
	})
	server.Start()
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'newserver_pathvar.go')
    const routes = GoZeroEntryPoint.getDiscoveredRoutes()
    assert.strictEqual(routes.length, 1)
    assert.strictEqual(hasFindingMatching(findings, /GoSSRF|http\.Get/), true, 'Expected GoSSRF from pathvar.Vars')
    assert.strictEqual(hasFindingMatching(findings, /GoOpenRedirect|Redirect/), true, 'Expected GoOpenRedirect from pathvar.Vars')
  })

  it('4. Multi-file goctl layout: Handler(svcCtx) factory closure -> Logic layer -> sqlx.SqlConn SQLi (and safe parameterized query 0 FP)', async function () {
    const findings = await analyzeGoZeroProjectFiles({
      'go.mod': `module demoapp

go 1.21

require github.com/zeromicro/go-zero v1.6.0
`,
      'main.go': `package main

import (
	"demoapp/internal/handler"
	"demoapp/internal/svc"
	"github.com/zeromicro/go-zero/rest"
)

func main() {
	ctx := svc.NewServiceContext()
	server := rest.MustNewServer(rest.RestConf{})
	defer server.Stop()
	handler.RegisterHandlers(server, ctx)
	server.Start()
}
`,
      'internal/svc/servicecontext.go': `package svc

import "github.com/zeromicro/go-zero/core/stores/sqlx"

type ServiceContext struct {
	Conn sqlx.SqlConn
}

func NewServiceContext() *ServiceContext {
	return &ServiceContext{
		Conn: sqlx.NewMysql("dsn"),
	}
}
`,
      'internal/types/types.go': `package types

type UserQueryReq struct {
	Name string \`form:"name"\`
	Id   string \`form:"id"\`
}

type UserResp struct {
	Name string \`json:"name"\`
}
`,
      'internal/logic/userlogic.go': `package logic

import (
	"context"
	"fmt"
	"demoapp/internal/svc"
	"demoapp/internal/types"
)

type UserLogic struct {
	ctx    context.Context
	svcCtx *svc.ServiceContext
}

func NewUserLogic(ctx context.Context, svcCtx *svc.ServiceContext) *UserLogic {
	return &UserLogic{
		ctx:    ctx,
		svcCtx: svcCtx,
	}
}

func (l *UserLogic) UnsafeQuery(req *types.UserQueryReq) (*types.UserResp, error) {
	var resp types.UserResp
	query := fmt.Sprintf("SELECT name FROM users WHERE name = '%s'", req.Name)
	_ = l.svcCtx.Conn.QueryRowCtx(l.ctx, &resp, query)
	return &resp, nil
}

func (l *UserLogic) SafeQuery(req *types.UserQueryReq) (*types.UserResp, error) {
	var resp types.UserResp
	_ = l.svcCtx.Conn.QueryRowCtx(l.ctx, &resp, "SELECT name FROM users WHERE id = ?", req.Id)
	return &resp, nil
}
`,
      'internal/handler/userhandler.go': `package handler

import (
	"net/http"
	"demoapp/internal/logic"
	"demoapp/internal/svc"
	"demoapp/internal/types"
	"github.com/zeromicro/go-zero/rest/httpx"
)

func UnsafeUserHandler(svcCtx *svc.ServiceContext) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req types.UserQueryReq
		if err := httpx.Parse(r, &req); err != nil {
			httpx.ErrorCtx(r.Context(), w, err)
			return
		}
		l := logic.NewUserLogic(r.Context(), svcCtx)
		resp, _ := l.UnsafeQuery(&req)
		httpx.OkJsonCtx(r.Context(), w, resp)
	}
}

func SafeUserHandler(svcCtx *svc.ServiceContext) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req types.UserQueryReq
		if err := httpx.Parse(r, &req); err != nil {
			httpx.ErrorCtx(r.Context(), w, err)
			return
		}
		l := logic.NewUserLogic(r.Context(), svcCtx)
		resp, _ := l.SafeQuery(&req)
		httpx.OkJsonCtx(r.Context(), w, resp)
	}
}
`,
      'internal/handler/routes.go': `package handler

import (
	"net/http"
	"demoapp/internal/svc"
	"github.com/zeromicro/go-zero/rest"
)

func RegisterHandlers(server *rest.Server, serverCtx *svc.ServiceContext) {
	server.AddRoutes(
		[]rest.Route{
			{Method: http.MethodGet, Path: "/user/unsafe", Handler: UnsafeUserHandler(serverCtx)},
			{Method: http.MethodGet, Path: "/user/safe", Handler: SafeUserHandler(serverCtx)},
		},
		rest.WithPrefix("/v1"),
	)
}
`,
    })

    const routes = GoZeroEntryPoint.getDiscoveredRoutes()
    assert.strictEqual(routes.length, 2)
    const all = getAllFindings(findings)
    assert.strictEqual(
      all.some((f) => /GoSqlInjection|QueryRowCtx/.test(`${f.ruleName || ''} ${f.sinkRule || ''}`)),
      true,
      `Expected GoSqlInjection in UnsafeQuery, got: ${summarizeFindings(all)}`
    )
    // Ensure SafeQuery (parameterized query + l.ctx) did NOT produce any finding
    assert.strictEqual(
      all.filter((f) => /GoSqlInjection|QueryRowCtx/.test(`${f.ruleName || ''} ${f.sinkRule || ''}`)).length,
      1,
      `Expected exactly 1 SQLi (UnsafeQuery only, 0 FP on SafeQuery), got: ${summarizeFindings(all)}`
    )
  })

  it('5. server.Use(middleware) & rest.ToMiddleware(...) unwrap inner http.HandlerFunc and detect SSRF', async function () {
    const code = `package main

import (
	"net/http"
	"github.com/zeromicro/go-zero/rest"
)

func auditMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		target := r.Header.Get("X-Proxy-Target")
		_, _ = http.Get(target)
		next(w, r)
	}
}

func stdHttpMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redir := r.URL.Query().Get("next")
		http.Redirect(w, r, redir, http.StatusFound)
		next.ServeHTTP(w, r)
	})
}

func main() {
	server := rest.MustNewServer(rest.RestConf{})
	server.Use(auditMiddleware)
	server.Use(rest.ToMiddleware(stdHttpMiddleware))
	server.Start()
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'use_middleware.go')
    const routes = GoZeroEntryPoint.getDiscoveredRoutes()
    assert.strictEqual(routes.length, 2)
    assert.strictEqual(hasFindingMatching(findings, /GoSSRF|http\.Get/), true, 'Expected GoSSRF in server.Use middleware')
    assert.strictEqual(hasFindingMatching(findings, /GoOpenRedirect|Redirect/), true, 'Expected GoOpenRedirect in rest.ToMiddleware')
  })

  it('6. rest.WithMiddlewares([]rest.Middleware{svcCtx.Auth}, []rest.Route{...}...) & rest.WithMiddleware collect both middlewares and routes', async function () {
    const code = `package main

import (
	"net/http"
	"os/exec"
	"github.com/zeromicro/go-zero/rest"
	"github.com/zeromicro/go-zero/rest/httpx"
)

type AuthMiddleware struct{}

func NewAuthMiddleware() *AuthMiddleware { return &AuthMiddleware{} }

func (m *AuthMiddleware) Handle(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		webhook := r.Header.Get("X-Audit-Hook")
		_, _ = http.Get(webhook)
		next(w, r)
	}
}

type ServiceContext struct {
	Auth rest.Middleware
}

type RunReq struct {
	Arg string \`json:"arg"\`
}

func RunHandler(svcCtx *ServiceContext) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req RunReq
		_ = httpx.Parse(r, &req)
		_ = exec.Command("sh", "-c", req.Arg).Run()
	}
}

func main() {
	ctx := &ServiceContext{
		Auth: NewAuthMiddleware().Handle,
	}
	server := rest.MustNewServer(rest.RestConf{})
	server.AddRoutes(
		rest.WithMiddlewares(
			[]rest.Middleware{ctx.Auth},
			[]rest.Route{
				{Method: http.MethodPost, Path: "/run", Handler: RunHandler(ctx)},
			}...,
		),
		rest.WithPrefix("/admin"),
	)
	server.Start()
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'with_middlewares.go')
    const routes = GoZeroEntryPoint.getDiscoveredRoutes()
    assert.strictEqual(routes.filter((r: any) => r.kind === 'route').length, 1)
    assert.strictEqual(routes.filter((r: any) => r.kind === 'middleware').length, 1)
    assert.strictEqual(hasFindingMatching(findings, /GoSSRF|http\.Get/), true, 'Expected GoSSRF inside AuthMiddleware')
    assert.strictEqual(hasFindingMatching(findings, /GoCommandExec|GoCommandInjection|exec\.Command/), true, 'Expected CommandExec inside RunHandler')
  })

  it('7. Context-sensitive HTML XSS positive cases: w.Write, io.WriteString, fmt.Fprintf when text/html Content-Type is set', async function () {
    const code = `package main

import (
	"fmt"
	"io"
	"net/http"
	"github.com/zeromicro/go-zero/rest"
	"github.com/zeromicro/go-zero/rest/httpx"
)

type PageReq struct {
	Title string \`form:"title"\`
}

func main() {
	server := rest.MustNewServer(rest.RestConf{})
	server.AddRoutes([]rest.Route{
		{
			Method: http.MethodGet,
			Path:   "/xss1",
			Handler: func(w http.ResponseWriter, r *http.Request) {
				var req PageReq
				_ = httpx.Parse(r, &req)
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte(req.Title))
			},
		},
		{
			Method: http.MethodGet,
			Path:   "/xss2",
			Handler: func(w http.ResponseWriter, r *http.Request) {
				var req PageReq
				_ = httpx.Parse(r, &req)
				w.Header().Add("Content-Type", "text/html")
				_, _ = io.WriteString(w, req.Title)
			},
		},
		{
			Method: http.MethodGet,
			Path:   "/xss3",
			Handler: func(w http.ResponseWriter, r *http.Request) {
				var req PageReq
				_ = httpx.Parse(r, &req)
				w.Header().Set("Content-Type", "text/html")
				_, _ = fmt.Fprintf(w, "<h1>%s</h1>", req.Title)
			},
		},
	})
	server.Start()
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'xss_positive.go')
    const allFindings = getAllFindings(findings)
    const xssFindings = allFindings.filter((f) => /GoZeroXSS/.test(`${f.ruleName || ''} ${f.sinkRule || ''}`))
    assert.strictEqual(
      allFindings.length,
      3,
      `Expected exactly 3 total findings with 0 duplicate GoResponseWrite alerts, got ${allFindings.length}: ${summarizeFindings(allFindings)}`
    )
    assert.strictEqual(
      xssFindings.length,
      3,
      `Expected 3 GoZeroXSS findings (w.Write, io.WriteString, fmt.Fprintf), got ${xssFindings.length}: ${summarizeFindings(xssFindings)}`
    )
    assert.strictEqual(
      hasFindingMatching(findings, /GoResponseWrite/),
      false,
      `Expected 0 GoResponseWrite duplicates alongside GoZeroXSS, got: ${summarizeFindings(allFindings)}`
    )
  })

  it('8. NEGATIVE: httpx.OkJson* / WriteJson*, application/json fmt.Fprintf/io.WriteString/w.Write, and unset Content-Type produce 0 findings', async function () {
    const code = `package main

import (
	"fmt"
	"io"
	"net/http"
	"github.com/zeromicro/go-zero/rest"
	"github.com/zeromicro/go-zero/rest/httpx"
)

type EchoReq struct {
	Msg string \`json:"msg"\`
}

func main() {
	server := rest.MustNewServer(rest.RestConf{})
	server.AddRoutes([]rest.Route{
		{
			Method: http.MethodPost,
			Path:   "/json1",
			Handler: func(w http.ResponseWriter, r *http.Request) {
				var req EchoReq
				_ = httpx.Parse(r, &req)
				httpx.OkJson(w, req)
				httpx.OkJsonCtx(r.Context(), w, req)
				httpx.WriteJson(w, http.StatusOK, req)
				httpx.WriteJsonCtx(r.Context(), w, http.StatusOK, req)
			},
		},
		{
			Method: http.MethodPost,
			Path:   "/json2",
			Handler: func(w http.ResponseWriter, r *http.Request) {
				var req EchoReq
				_ = httpx.Parse(r, &req)
				w.Header().Set("Content-Type", "text/html")
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(req.Msg))
			},
		},
		{
			Method: http.MethodPost,
			Path:   "/json3",
			Handler: func(w http.ResponseWriter, r *http.Request) {
				var req EchoReq
				_ = httpx.Parse(r, &req)
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, "{\\\"msg\\\":\\\"%s\\\"}", req.Msg)
				_, _ = io.WriteString(w, req.Msg)
			},
		},
		{
			Method: http.MethodPost,
			Path:   "/plain",
			Handler: func(w http.ResponseWriter, r *http.Request) {
				var req EchoReq
				_ = httpx.Parse(r, &req)
				_, _ = w.Write([]byte(req.Msg))
				_, _ = fmt.Fprintf(w, "%s", req.Msg)
				_, _ = io.WriteString(w, req.Msg)
			},
		},
	})
	server.Start()
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'xss_negative.go')
    const routes = GoZeroEntryPoint.getDiscoveredRoutes()
    assert.strictEqual(routes.length, 4, `Expected all 4 routes to be parsed and analyzed, got ${routes.length}`)
    const allFindings = getAllFindings(findings)
    assert.strictEqual(
      allFindings.length,
      0,
      `Expected 0 total FP (0 GoZeroXSS, 0 GoResponseWrite) on JSON/non-HTML responses, got ${allFindings.length}: ${summarizeFindings(allFindings)}`
    )
  })

  it('9. NEGATIVE: r.Context() passed to exec.CommandContext / db.QueryContext / sqlx.QueryRowCtx produces 0 findings', async function () {
    const code = `package main

import (
	"database/sql"
	"net/http"
	"os/exec"
	"github.com/zeromicro/go-zero/core/stores/sqlx"
	"github.com/zeromicro/go-zero/rest"
)

func main() {
	db, _ := sql.Open("mysql", "dsn")
	conn := sqlx.NewMysql("dsn")
	server := rest.MustNewServer(rest.RestConf{})
	server.AddRoute(rest.Route{
		Method: http.MethodGet,
		Path:   "/health",
		Handler: func(w http.ResponseWriter, r *http.Request) {
			var out string
			_ = exec.CommandContext(r.Context(), "ls", "-la").Run()
			_, _ = db.QueryContext(r.Context(), "SELECT 1")
			_ = conn.QueryRowCtx(r.Context(), &out, "SELECT 1")
		},
	})
	server.Start()
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'context_zero_fp.go')
    assert.strictEqual(GoZeroEntryPoint.getDiscoveredRoutes().length, 1, 'Expected 1 route parsed in context_zero_fp.go')
    const all = getAllFindings(findings)
    assert.strictEqual(all.length, 0, `Expected 0 FP from r.Context(), got: ${summarizeFindings(all)}`)
  })

  it('10. NEGATIVE: non-go-zero myutil.Parse(r, &cfg) and otherpathvar.Vars(r) produce 0 FP while aliased gzhttpx.Parse IS detected', async function () {
    const code = `package main

import (
	"net/http"
	"example.com/myutil"
	otherpathvar "example.com/other/pathvar"
	"github.com/zeromicro/go-zero/rest"
	gzhttpx "github.com/zeromicro/go-zero/rest/httpx"
)

type SafeCfg struct {
	Endpoint string
}

type TaintedReq struct {
	URL string \`json:"url"\`
}

func main() {
	server := rest.MustNewServer(rest.RestConf{})
	server.AddRoutes([]rest.Route{
		{
			Method: http.MethodGet,
			Path:   "/safe",
			Handler: func(w http.ResponseWriter, r *http.Request) {
				var cfg SafeCfg
				_ = myutil.Parse(r, &cfg)
				vals := otherpathvar.Vars(r)
				_, _ = http.Get(cfg.Endpoint)
				_, _ = http.Get(vals["id"])
			},
		},
		{
			Method: http.MethodPost,
			Path:   "/aliased",
			Handler: func(w http.ResponseWriter, r *http.Request) {
				var req TaintedReq
				_ = gzhttpx.Parse(r, &req)
				_, _ = http.Get(req.URL)
			},
		},
	})
	server.Start()
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'non_gozero_pkg_zero_fp.go')
    const ssrfFindings = getAllFindings(findings).filter((f) => /GoSSRF|http\.Get/.test(`${f.ruleName || ''} ${f.sinkRule || ''}`))
    assert.strictEqual(
      ssrfFindings.length,
      1,
      `Expected exactly 1 GoSSRF (from aliased gzhttpx.Parse only, 0 FP on myutil.Parse/otherpathvar.Vars), got ${ssrfFindings.length}: ${summarizeFindings(ssrfFindings)}`
    )
  })

  it('11. Static fallback (no main(), with RegisterHandlers): dynamically collects routes via RegisterHandlers', async function () {
    const code = `package handler

import (
	"net/http"
	"github.com/zeromicro/go-zero/rest"
	"github.com/zeromicro/go-zero/rest/httpx"
)

type SearchReq struct {
	Target string \`form:"target"\`
}

type ServiceContext struct{}

func SearchHandler(svcCtx *ServiceContext) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req SearchReq
		_ = httpx.Parse(r, &req)
		_, _ = http.Get(req.Target)
	}
}

func RegisterHandlers(server *rest.Server, serverCtx *ServiceContext) {
	server.AddRoutes([]rest.Route{
		{Method: http.MethodGet, Path: "/search", Handler: SearchHandler(serverCtx)},
	})
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'fallback_register_handlers.go')
    const routes = GoZeroEntryPoint.getDiscoveredRoutes()
    assert.strictEqual(routes.length, 1)
    assert.strictEqual(hasFindingMatching(findings, /GoSSRF|http\.Get/), true, 'Expected GoSSRF via RegisterHandlers fallback')
  })

  it('12. Static fallback (no main(), no RegisterHandlers): collects standalone go-zero *Handler factory', async function () {
    const code = `package handler

import (
	"net/http"
	"os"
	"github.com/zeromicro/go-zero/rest/httpx"
)

type ExportReq struct {
	Path string \`form:"path"\`
}

type ServiceContext struct{}

func ExportHandler(svcCtx *ServiceContext) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req ExportReq
		_ = httpx.Parse(r, &req)
		_, _ = os.OpenFile(req.Path, os.O_RDONLY, 0600)
	}
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'fallback_factory.go')
    assert.strictEqual(hasFindingMatching(findings, /GoPathTraversal|OpenFile/), true, 'Expected GoPathTraversal via static factory fallback')
  })

  it('13. Static fallback after CLI-wrapped main() with 0 dynamic routes collected', async function () {
    const code = `package main

import (
	"net/http"
	"example.com/cli"
	"github.com/zeromicro/go-zero/rest"
	"github.com/zeromicro/go-zero/rest/httpx"
)

type ProxyReq struct {
	URL string \`form:"url"\`
}

func ProxyHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req ProxyReq
		_ = httpx.Parse(r, &req)
		_, _ = http.Get(req.URL)
	}
}

func RegisterHandlers(server *rest.Server) {
	server.AddRoute(rest.Route{
		Method:  http.MethodGet,
		Path:    "/proxy",
		Handler: ProxyHandler(),
	})
}

func main() {
	cli.RunApp(func() {
		server := rest.MustNewServer(rest.RestConf{})
		RegisterHandlers(server)
		server.Start()
	})
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'cli_wrapped_fallback.go')
    assert.strictEqual(hasFindingMatching(findings, /GoSSRF|http\.Get/), true, 'Expected GoSSRF via post-main RegisterHandlers fallback')
  })

  it('14. NEGATIVE: Plain net/http library without go-zero import must NOT activate go-zero static fallback', async function () {
    const code = `package plainhttp

import (
	"net/http"
)

func PlainHandler(w http.ResponseWriter, r *http.Request) {
	_, _ = http.Get(r.FormValue("url"))
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'plain_net_http.go', {
      checkerIds: ['taint_flow_gozero_input', 'go-main-entryPoints-collection'],
    })
    assert.strictEqual(getAllFindings(findings).length, 0, 'Plain net/http file must not trigger go-zero static fallback')
  })

  it('15. Full taint-flow-golang-default pack integration: go-zero + net/http sources & sinks with 0 FP on r.Context() and httpx.OkJson', async function () {
    const code = `package main

import (
	"net/http"
	"os/exec"
	"github.com/zeromicro/go-zero/rest"
	"github.com/zeromicro/go-zero/rest/httpx"
)

type WebhookReq struct {
	Callback string \`json:"callback"\`
}

func main() {
	server := rest.MustNewServer(rest.RestConf{})
	server.AddRoutes([]rest.Route{
		{
			Method: http.MethodPost,
			Path:   "/webhook",
			Handler: func(w http.ResponseWriter, r *http.Request) {
				var req WebhookReq
				_ = httpx.Parse(r, &req)
				_, _ = http.Get(req.Callback)
				http.Redirect(w, r, r.URL.Query().Get("redir"), http.StatusFound)
				_ = exec.CommandContext(r.Context(), "echo", "safe").Run()
				httpx.OkJson(w, req)
			},
		},
	})
	server.Start()
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'default_pack_integration.go', {
      checkerPackIds: ['taint-flow-golang-default'],
    })
    assert.strictEqual(hasFindingMatching(findings, /GoSSRF|http\.Get/), true, 'Expected GoSSRF in default pack')
    assert.strictEqual(hasFindingMatching(findings, /GoOpenRedirect|Redirect/), true, 'Expected GoOpenRedirect in default pack')
    assert.strictEqual(
      hasFindingMatching(findings, /CommandContext|GoCommandExec|GoCommandInjection/),
      false,
      `Expected 0 CommandContext FP in default pack, got: ${summarizeFindings(findings)}`
    )
    assert.strictEqual(
      hasFindingMatching(findings, /GoZeroXSS|OkJson/),
      false,
      `Expected 0 XSS/OkJson FP in default pack, got: ${summarizeFindings(findings)}`
    )
  })

  it('16. NEGATIVE: Local custom myapp/rest.Server must NOT be misidentified as go-zero (0 route, 0 finding)', async function () {
    const findings = await analyzeGoZeroProjectFiles({
      'go.mod': `module myapp

go 1.21
`,
      'rest/server.go': `package rest

import "net/http"

type Route struct {
	Method  string
	Path    string
	Handler http.HandlerFunc
}

type Server struct{}

func NewServer() *Server {
	return &Server{}
}

func (s *Server) AddRoute(r Route) {}
func (s *Server) Start() {}
`,
      'handler/routes.go': `package handler

import (
	"net/http"
	"myapp/rest"
)

func RegisterHandlers(server *rest.Server) {
	server.AddRoute(rest.Route{
		Method: http.MethodGet,
		Path:   "/internal",
		Handler: func(w http.ResponseWriter, r *http.Request) {
			_, _ = http.Get(r.FormValue("url"))
		},
	})
}
`,
      'main.go': `package main

import (
	"net/http"
	"myapp/handler"
	"myapp/rest"
)

func main() {
	server := rest.NewServer()
	server.AddRoute(rest.Route{
		Method: http.MethodGet,
		Path:   "/direct",
		Handler: func(w http.ResponseWriter, r *http.Request) {
			_, _ = http.Get(r.FormValue("direct"))
		},
	})
	handler.RegisterHandlers(server)
	server.Start()
}
`,
    })

    const routes = GoZeroEntryPoint.getDiscoveredRoutes()
    const allFindings = getAllFindings(findings)
    assert.strictEqual(
      routes.length,
      0,
      `Expected 0 discovered go-zero routes for local myapp/rest.Server, got: ${JSON.stringify(routes)}`
    )
    assert.strictEqual(
      allFindings.length,
      0,
      `Expected 0 findings for local myapp/rest.Server, got: ${summarizeFindings(allFindings)}`
    )
  })

  it('17. NEGATIVE: Local custom myapp/rest.Server without main() must NOT trigger go-zero RegisterHandlers static fallback (0 route, 0 finding)', async function () {
    const findings = await analyzeGoZeroProjectFiles({
      'go.mod': `module myapp

go 1.21
`,
      'rest/server.go': `package rest

import "net/http"

type Route struct {
	Method  string
	Path    string
	Handler http.HandlerFunc
}

type Server struct{}

func (s *Server) AddRoute(r Route) {}
`,
      'handler/routes.go': `package handler

import (
	"net/http"
	"myapp/rest"
)

func RegisterHandlers(server *rest.Server) {
	server.AddRoute(rest.Route{
		Method: http.MethodGet,
		Path:   "/internal",
		Handler: func(w http.ResponseWriter, r *http.Request) {
			_, _ = http.Get(r.FormValue("url"))
		},
	})
}
`,
    })

    const routes = GoZeroEntryPoint.getDiscoveredRoutes()
    const allFindings = getAllFindings(findings)
    assert.strictEqual(
      routes.length,
      0,
      `Expected 0 discovered routes on local myapp/rest.Server without main(), got: ${JSON.stringify(routes)}`
    )
    assert.strictEqual(
      allFindings.length,
      0,
      `Expected 0 findings on local myapp/rest.Server without main(), got: ${summarizeFindings(allFindings)}`
    )
  })

  it('18. Legacy github.com/tal-tech/go-zero/rest + httpx.Parse + pathvar.Vars E2E detection', async function () {
    const code = `package main

import (
	"net/http"
	"github.com/tal-tech/go-zero/rest"
	"github.com/tal-tech/go-zero/rest/httpx"
	"github.com/tal-tech/go-zero/rest/pathvar"
)

type LegacyReq struct {
	Target string \`json:"target"\`
}

func main() {
	server := rest.MustNewServer(rest.RestConf{})
	server.AddRoute(rest.Route{
		Method: http.MethodPost,
		Path:   "/legacy/:dest",
		Handler: func(w http.ResponseWriter, r *http.Request) {
			var req LegacyReq
			_ = httpx.Parse(r, &req)
			_, _ = http.Get(req.Target)
			vars := pathvar.Vars(r)
			http.Redirect(w, r, vars["dest"], http.StatusFound)
		},
	})
	server.Start()
}
`
    const findings = await analyzeGoZeroSingleFile(code, 'legacy_tal_tech.go')
    const routes = GoZeroEntryPoint.getDiscoveredRoutes()
    assert.strictEqual(routes.length, 1)
    assert.strictEqual(routes[0].path, '/legacy/:dest')
    assert.strictEqual(hasFindingMatching(findings, /GoSSRF|http\.Get/), true, `Expected GoSSRF on legacy tal-tech httpx.Parse, got: ${summarizeFindings(findings)}`)
    assert.strictEqual(hasFindingMatching(findings, /GoOpenRedirect|Redirect/), true, `Expected GoOpenRedirect on legacy tal-tech pathvar.Vars, got: ${summarizeFindings(findings)}`)
  })
})
