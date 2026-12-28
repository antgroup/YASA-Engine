import { describe, it, beforeEach, afterEach } from 'mocha'
import * as assert from 'assert'
import * as path from 'path'
import * as fs from 'fs'
import * as os from 'os'

const Config = require('../../src/config')
const Analyzer = require('../../src/engine/analyzer/golang/common/go-analyzer')
const FiberTaintChecker = require('../../src/checker/taint/go/fiber-taint-checker')
const FiberEntryPoint = require('../../src/engine/analyzer/golang/fiber/entrypoint-collector/fiber-default-entrypoint')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')

interface FindingLike {
  ruleName?: string
  sinkRule?: string
  desc?: string
  trace?: Array<{ tag?: string; affectedNodeName?: string }>
}

type TaintFindings = Record<string, FindingLike[]>

const FINDING_KEY = 'taintflow'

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

function hasFindingMatching(findings: TaintFindings | null | undefined, pattern: RegExp): boolean {
  return getAllFindings(findings).some((f) => {
    const text = `${f.ruleName || ''} ${f.sinkRule || ''} ${f.desc || ''}`
    return pattern.test(text)
  })
}

async function analyzeFiberSingleFile(
  code: string,
  fileName: string,
  checkerIds: string[] = ['taint_flow_fiber_input', 'taint_flow_go_input', 'go-main-entryPoints-collection'],
  ruleConfigFile?: string
): Promise<TaintFindings> {
  const prevRuleConfigFile = Config.ruleConfigFile
  const prevCheckerIds = Config.checkerIds
  const prevUastSDKPath = Config.uastSDKPath
  const prevLanguage = Config.language
  const prevMaindirPrefix = Config.maindirPrefix
  const prevEntryPointMode = Config.entryPointMode

  FiberEntryPoint.clearProcessedRouteRegistry()
  FiberEntryPoint.clearDiscoveredRoutes()
  BasicRuleHandler.reset?.()

  try {
    Config.ruleConfigFile = ruleConfigFile ?? path.join(__dirname, '../../resource/example-rule-config/rule_config_go.json')
    Config.checkerIds = checkerIds
    Config.uastSDKPath = resolveUastSDKPath()
    Config.language = 'golang'
    Config.maindirPrefix = path.dirname(fileName)
    Config.entryPointMode = 'BOTH'

    const analyzer = new Analyzer({
      language: 'golang',
      examineIssues: true,
      checkers: Object.fromEntries(checkerIds.map((id) => [id, true])),
      ...Config,
      mode: { intra: true },
      sanity: true,
    })
    return await analyzer.analyzeSingleFile(code, fileName)
  } finally {
    Config.ruleConfigFile = prevRuleConfigFile
    Config.checkerIds = prevCheckerIds
    Config.uastSDKPath = prevUastSDKPath
    Config.language = prevLanguage
    Config.maindirPrefix = prevMaindirPrefix
    Config.entryPointMode = prevEntryPointMode
  }
}

describe('Go Fiber adapter unit tests', function () {
  beforeEach(() => {
    FiberEntryPoint.clearProcessedRouteRegistry()
    FiberEntryPoint.clearDiscoveredRoutes()
  })

  it('prepareEntryPoints should populate Fiber sources cleanly without cross-field contamination', function () {
    const origEntryPointMode = Config.entryPointMode
    Config.entryPointMode = 'BOTH'
    try {
      const stub: any = {
        checkerRuleConfigContent: {
          sources: {
            TaintSource: [{ path: 'ExistingField' }],
            FuncCallArgTaintSource: [{ fsig: 'ExistingArg' }],
            FuncCallReturnValueTaintSource: [{ fsig: 'ExistingRet' }],
          },
        },
      }
      const analyzerStub = { ruleEntrypoints: [] as any[] }
      const topScopeStub = { context: { packages: {} } }
      FiberTaintChecker.prototype.prepareEntryPoints.call(stub, analyzerStub, topScopeStub)

      assert.strictEqual(stub.checkerRuleConfigContent.sources.TaintSource.length, 1)
      assert.ok(
        stub.checkerRuleConfigContent.sources.FuncCallArgTaintSource.some(
          (r: any) => r.calleeType === '*fiber.Ctx' && r.fsig === 'BodyParser'
        )
      )
      assert.ok(
        stub.checkerRuleConfigContent.sources.FuncCallArgTaintSource.some(
          (r: any) => r.calleeType === 'fiber.Bind' && r.fsig === 'Body'
        )
      )
      assert.ok(
        stub.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource.some(
          (r: any) => r.calleeType === '*fiber.Ctx' && r.fsig === 'Query'
        )
      )
      assert.ok(
        stub.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource.some(
          (r: any) => r.calleeType === 'fiber.Ctx' && r.fsig === 'Params'
        )
      )
    } finally {
      Config.entryPointMode = origEntryPointMode
    }
  })

  it('isFiberRouteRegistrar should recognize v1/v2/v3 New(), *fiber.App, fiber.Router, and marked routers', function () {
    assert.strictEqual(
      FiberEntryPoint.isFiberRouteRegistrar({ qid: '<global>.packageManager.github.com/gofiber/fiber/v2.New()' }),
      true
    )
    assert.strictEqual(
      FiberEntryPoint.isFiberRouteRegistrar({ qid: '<global>.packageManager.github.com/gofiber/fiber/v3.New(cfg)' }),
      true
    )
    assert.strictEqual(
      FiberEntryPoint.isFiberRouteRegistrar({ rtype: '*fiber.App' }),
      true
    )
    assert.strictEqual(
      FiberEntryPoint.isFiberRouteRegistrar({ rtype: 'fiber.Router' }),
      true
    )
    assert.strictEqual(
      FiberEntryPoint.isFiberRouteRegistrar({ misc_: { isFiberRouter: true } }),
      true
    )
    assert.strictEqual(
      FiberEntryPoint.isFiberRouteRegistrar({ rtype: '*gin.Engine', qid: '<global>.packageManager.github.com/gin-gonic/gin.Default()' }),
      false
    )
    assert.strictEqual(
      FiberEntryPoint.isFiberRouteRegistrar({ rtype: '*myCustomStore' }),
      false
    )
  })

  it('collectRouteRegistry should collect multi-handler middleware chains and deduplicate by callsite', function () {
    const mkHandler = (name: string, line: number) => ({
      vtype: 'fclos',
      sid: name,
      ast: {
        node: {
          id: { name },
          parameters: [{ type: 'VariableDeclaration', id: { name: 'c' }, varType: { type: 'Identifier', name: '*fiber.Ctx' } }],
          loc: { sourcefile: 'app.go', start: { line }, end: { line: line + 3 } },
        },
      },
    })
    const mw = mkHandler('authMiddleware', 10)
    const handler = mkHandler('getUser', 20)
    const callNode = {
      type: 'CallExpression',
      callee: { type: 'MemberAccess', property: { name: 'Get' } },
      arguments: [{ type: 'Literal', value: '"/users/:id"' }, {}, {}],
      loc: { sourcefile: 'app.go', start: { line: 5 }, end: { line: 5 } },
    }
    const routerObj = { rtype: '*fiber.App' }

    const first = FiberEntryPoint.collectRouteRegistry(callNode, routerObj, [{ vtype: 'primitive', value: '"/users/:id"' }, mw, handler], {})
    assert.ok(first)
    assert.strictEqual(first.routeFCloses.length, 2)
    assert.strictEqual(FiberEntryPoint.getDiscoveredRoutes().length, 2)

    // Re-running on exact same callsite should deduplicate
    const second = FiberEntryPoint.collectRouteRegistry(callNode, routerObj, [{ vtype: 'primitive', value: '"/users/:id"' }, mw, handler], {})
    assert.ok(second)
    assert.strictEqual(second.routeFCloses.length, 0)
  })
})

describe('Go Fiber adapter E2E tests (real uast4go + GoAnalyzer)', function () {
  this.timeout(90000)

  let tmpDir: string

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-fiber-e2e-'))
  })

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  })

  it('should discover routes across app, nested groups, sub-router Route(), Add(), Use(), and middleware chains', async function () {
    const file = path.join(tmpDir, 'routes.go')
    const code = `
package main

import (
	"net/http"
	"os/exec"

	"github.com/gofiber/fiber/v2"
)

func authMiddleware(c *fiber.Ctx) error {
	tokenURL := c.Get("X-Auth-Callback")
	http.Get(tokenURL)
	return c.Next()
}

func nestedGroupHandler(c *fiber.Ctx) error {
	cmd := c.Query("cmd")
	exec.Command("sh", "-c", cmd)
	return nil
}

func subRouterHandler(c *fiber.Ctx) error {
	p := c.Params("file")
	return c.SendFile(p)
}

func addRouteHandler(c *fiber.Ctx) error {
	next := c.Query("next")
	return c.Redirect(next)
}

func main() {
	app := fiber.New()
	app.Use(authMiddleware)

	api := app.Group("/api")
	v1 := api.Group("/v1")
	v1.Post("/run", nestedGroupHandler)

	app.Route("/files", func(router fiber.Router) {
		router.Get("/:file", subRouterHandler)
	})

	app.Add("GET", "/redir", addRouteHandler)
	app.Listen(":3000")
}
`
    fs.writeFileSync(file, code)
    const findings = await analyzeFiberSingleFile(code, file)

    const discovered = FiberEntryPoint.getDiscoveredRoutes()
    const handlerNames = discovered.map((r: any) => r.handlerName)
    assert.ok(handlerNames.includes('authMiddleware'), `expected authMiddleware in ${JSON.stringify(handlerNames)}`)
    assert.ok(handlerNames.includes('nestedGroupHandler'), `expected nestedGroupHandler in ${JSON.stringify(handlerNames)}`)
    assert.ok(handlerNames.includes('subRouterHandler'), `expected subRouterHandler in ${JSON.stringify(handlerNames)}`)
    assert.ok(handlerNames.includes('addRouteHandler'), `expected addRouteHandler in ${JSON.stringify(handlerNames)}`)

    assert.ok(hasFindingMatching(findings, /GoSSRF/), 'expected GoSSRF finding in middleware')
    assert.ok(hasFindingMatching(findings, /GoCommand/), 'expected GoCommandInjection/Exec finding in nested group handler')
    assert.ok(hasFindingMatching(findings, /GoPathTraversal/), 'expected GoPathTraversal finding in sub-router SendFile')
    assert.ok(hasFindingMatching(findings, /GoOpenRedirect/), 'expected GoOpenRedirect finding in Add() Redirect handler')
  })

  it('should detect BodyParser, QueryParser, ParamsParser, ReqHeaderParser, CookieParser struct-field taint flows', async function () {
    const file = path.join(tmpDir, 'parsers.go')
    const code = `
package main

import (
	"net/http"
	"os/exec"

	"github.com/gofiber/fiber/v2"
)

type ExecPayload struct {
	TargetURL string ` + '`json:"url"`' + `
	Command   string ` + '`json:"cmd"`' + `
}

type FilterQuery struct {
	FilePath string ` + '`query:"path"`' + `
}

func handleBodyParser(c *fiber.Ctx) error {
	var req ExecPayload
	if err := c.BodyParser(&req); err != nil {
		return err
	}
	http.Get(req.TargetURL)
	exec.Command("sh", "-c", req.Command)
	return nil
}

func handleQueryParser(c *fiber.Ctx) error {
	q := new(FilterQuery)
	if err := c.QueryParser(q); err != nil {
		return err
	}
	return c.Download(q.FilePath)
}

func main() {
	app := fiber.New()
	app.Post("/exec", handleBodyParser)
	app.Get("/download", handleQueryParser)
}
`
    fs.writeFileSync(file, code)
    const findings = await analyzeFiberSingleFile(code, file)

    assert.ok(hasFindingMatching(findings, /GoSSRF/), 'expected GoSSRF from BodyParser(&req).TargetURL')
    assert.ok(hasFindingMatching(findings, /GoCommand/), 'expected GoCommand from BodyParser(&req).Command')
    assert.ok(hasFindingMatching(findings, /GoPathTraversal/), 'expected GoPathTraversal from QueryParser(q).FilePath -> Download')
  })

  it('should detect SaveFile (arg 1), Render (template injection), fluent chaining, Locals, and ParamsInt', async function () {
    const file = path.join(tmpDir, 'advanced.go')
    const code = `
package main

import (
	"net/http"
	"os/exec"

	"github.com/gofiber/fiber/v2"
)

func handleUpload(c *fiber.Ctx) error {
	fh, _ := c.FormFile("upload")
	dst := c.FormValue("dest")
	return c.SaveFile(fh, dst)
}

func handleTemplate(c *fiber.Ctx) error {
	tpl := c.Query("view")
	return c.Render(tpl, nil)
}

func handleFluentRedirect(c *fiber.Ctx) error {
	target := c.Cookies("return_to")
	return c.Status(302).Redirect(target)
}

func handleLocals(c *fiber.Ctx) error {
	c.Locals("endpoint", c.Query("url"))
	v := c.Locals("endpoint")
	http.Get(v.(string))
	return nil
}

func handleParamsInt(c *fiber.Ctx) error {
	id, _ := c.ParamsInt("id")
	exec.Command("worker", string(id))
	return nil
}

func main() {
	app := fiber.New()
	app.Post("/upload", handleUpload)
	app.Get("/view", handleTemplate)
	app.Get("/redir", handleFluentRedirect)
	app.Get("/locals", handleLocals)
	app.Get("/jobs/:id", handleParamsInt)
}
`
    fs.writeFileSync(file, code)
    const findings = await analyzeFiberSingleFile(code, file)

    assert.ok(hasFindingMatching(findings, /SaveFile[\s\S]*GoPathTraversal/), 'expected GoPathTraversal on SaveFile arg 1')
    assert.ok(hasFindingMatching(findings, /Render[\s\S]*GoTemplateInjection/), 'expected GoTemplateInjection on Render')
    assert.ok(hasFindingMatching(findings, /Redirect[\s\S]*GoOpenRedirect/), 'expected GoOpenRedirect on c.Status(302).Redirect(...)')
    assert.ok(hasFindingMatching(findings, /GoSSRF/), 'expected GoSSRF through c.Locals propagation')
    assert.ok(hasFindingMatching(findings, /GoCommand/), 'expected GoCommand from c.ParamsInt multi-return')
  })

  it('should detect context-sensitive Fiber XSS only when HTML Content-Type is set', async function () {
    const posFile = path.join(tmpDir, 'xss_pos.go')
    const posCode = `
package main

import "github.com/gofiber/fiber/v2"

func xssViaSetHeader(c *fiber.Ctx) error {
	name := c.Query("name")
	c.Set("Content-Type", "text/html; charset=utf-8")
	return c.SendString("<h1>" + name + "</h1>")
}

func xssViaTypeChain(c *fiber.Ctx) error {
	raw := c.Body()
	return c.Type("html").Send(raw)
}

func xssViaConstant(c *fiber.Ctx) error {
	msg := c.Params("msg")
	c.Set(fiber.HeaderContentType, fiber.MIMETextHTML)
	return c.SendString(msg)
}

func xssViaWriteString(c *fiber.Ctx) error {
	html := c.Query("html")
	_, err := c.Type("html").WriteString(html)
	return err
}

func main() {
	app := fiber.New()
	app.Get("/xss1", xssViaSetHeader)
	app.Post("/xss2", xssViaTypeChain)
	app.Get("/xss3/:msg", xssViaConstant)
	app.Get("/xss4", xssViaWriteString)
}
`
    fs.writeFileSync(posFile, posCode)
    const posFindings = await analyzeFiberSingleFile(posCode, posFile)
    const xssFindings = getAllFindings(posFindings).filter((f) => /GoFiberXSS/.test(String(f.ruleName || f.sinkRule || '')))
    assert.ok(xssFindings.length >= 4, `expected >=4 GoFiberXSS findings, got ${xssFindings.length}`)

    // Negative: default text/plain and explicit application/json should NOT produce XSS findings
    const negFile = path.join(tmpDir, 'xss_neg.go')
    const negCode = `
package main

import "github.com/gofiber/fiber/v2"

func plainTextResponse(c *fiber.Ctx) error {
	name := c.Query("name")
	return c.SendString("hello " + name)
}

func jsonResponse(c *fiber.Ctx) error {
	data := c.Body()
	c.Set("Content-Type", "application/json")
	return c.Send(data)
}

func typeJsonResponse(c *fiber.Ctx) error {
	q := c.Query("q")
	return c.Type("json").SendString(q)
}

func main() {
	app := fiber.New()
	app.Get("/plain", plainTextResponse)
	app.Post("/json", jsonResponse)
	app.Get("/typejson", typeJsonResponse)
}
`
    fs.writeFileSync(negFile, negCode)
    const negFindings = await analyzeFiberSingleFile(negCode, negFile)
    assert.strictEqual(
      hasFindingMatching(negFindings, /GoFiberXSS/),
      false,
      `expected 0 GoFiberXSS findings for text/plain and application/json responses, got ${JSON.stringify(getAllFindings(negFindings))}`
    )
  })

  it('should support Fiber v3 fiber.Ctx interface, c.Bind().Body(&req), and c.Redirect().To(url)', async function () {
    const file = path.join(tmpDir, 'fiber_v3.go')
    const code = `
package main

import (
	"net/http"

	"github.com/gofiber/fiber/v3"
)

type ProxyReq struct {
	URL string ` + '`json:"url"`' + `
}

func v3BindHandler(c fiber.Ctx) error {
	var req ProxyReq
	if err := c.Bind().Body(&req); err != nil {
		return err
	}
	http.Get(req.URL)
	return nil
}

func v3RedirectHandler(c fiber.Ctx) error {
	dest := c.Query("next")
	return c.Redirect().To(dest)
}

func v3SendFileHandler(c fiber.Ctx) error {
	p := c.Params("path")
	return c.SendFile(p)
}

func main() {
	app := fiber.New()
	app.Post("/proxy", v3BindHandler)
	app.Get("/go", v3RedirectHandler)
	app.Get("/static/*", v3SendFileHandler)
}
`
    fs.writeFileSync(file, code)
    const findings = await analyzeFiberSingleFile(code, file)

    assert.ok(hasFindingMatching(findings, /GoSSRF/), 'expected GoSSRF from Fiber v3 c.Bind().Body(&req)')
    assert.ok(hasFindingMatching(findings, /GoOpenRedirect/), 'expected GoOpenRedirect from Fiber v3 c.Redirect().To(dest)')
    assert.ok(hasFindingMatching(findings, /GoPathTraversal/), 'expected GoPathTraversal from Fiber v3 c.Params -> c.SendFile')
  })

  it('should produce 0 findings on safe negative cases (constants, safe SaveFile dest, non-Fiber types)', async function () {
    const file = path.join(tmpDir, 'safe_neg.go')
    const code = `
package main

import (
	"net/http"

	"github.com/gofiber/fiber/v2"
)

func safeStaticFile(c *fiber.Ctx) error {
	_ = c.Query("ignored")
	return c.SendFile("/var/www/static/index.html")
}

func safeRedirect(c *fiber.Ctx) error {
	return c.Redirect("/dashboard")
}

func safeUploadFixedDest(c *fiber.Ctx) error {
	fh, _ := c.FormFile("avatar")
	return c.SaveFile(fh, "/var/uploads/avatar.png")
}

func safeOutbound(c *fiber.Ctx) error {
	http.Get("https://api.example.com/health")
	return c.SendString("ok")
}

func main() {
	app := fiber.New()
	app.Get("/static", safeStaticFile)
	app.Get("/home", safeRedirect)
	app.Post("/avatar", safeUploadFixedDest)
	app.Get("/health", safeOutbound)
}
`
    fs.writeFileSync(file, code)
    const findings = await analyzeFiberSingleFile(code, file)
    const all = getAllFindings(findings)
    assert.strictEqual(
      all.length,
      0,
      `expected 0 findings on safe Fiber handlers, got ${all.length}: ${all.map((f) => f.ruleName || f.sinkRule).join('; ')}`
    )
  })

  it('should work standalone with only taint_flow_fiber_input and no main() (static handler signature fallback)', async function () {
    const file = path.join(tmpDir, 'handlers_only.go')
    const code = `
package handlers

import (
	"net/http"

	"github.com/gofiber/fiber/v2"
)

func FetchProxy(c *fiber.Ctx) error {
	target := c.Query("url")
	http.Get(target)
	return nil
}

func ServeDoc(c *fiber.Ctx) error {
	doc := c.Params("doc")
	return c.SendFile(doc)
}

func internalHelper(c *fiber.Ctx, tag string) error {
	return c.SendString(tag)
}
`
    fs.writeFileSync(file, code)
    const findings = await analyzeFiberSingleFile(code, file, ['taint_flow_fiber_input'])

    assert.ok(hasFindingMatching(findings, /GoSSRF/), 'expected GoSSRF via static fallback without main()')
    assert.ok(hasFindingMatching(findings, /GoPathTraversal/), 'expected GoPathTraversal via static fallback without main()')
  })

  it('should ignore unrelated non-Fiber structs that happen to have Get/Query/SendFile methods', async function () {
    const file = path.join(tmpDir, 'non_fiber.go')
    const code = `
package main

type FakeCtx struct{}

func (f *FakeCtx) Query(k string) string { return "const" }
func (f *FakeCtx) SendFile(p string) error { return nil }

type FakeRouter struct{}

func (r *FakeRouter) Get(p string, h func(*FakeCtx) error) {}

func fakeHandler(c *FakeCtx) error {
	v := c.Query("x")
	return c.SendFile(v)
}

func main() {
	r := &FakeRouter{}
	r.Get("/fake", fakeHandler)
}
`
    fs.writeFileSync(file, code)
    const findings = await analyzeFiberSingleFile(code, file)

    assert.strictEqual(
      FiberEntryPoint.getDiscoveredRoutes().length,
      0,
      'FakeRouter.Get must not be collected as a Fiber route'
    )
    assert.strictEqual(
      getAllFindings(findings).length,
      0,
      'FakeCtx.Query/SendFile must not trigger Fiber findings'
    )
  })

  it('should work seamlessly inside the full taint-flow-golang-default checker pack alongside Gin and net/http', async function () {
    const packs = require('../../resource/checker/checker-pack-config.json')
    const defaultPack = packs.find((p: any) => p.checkerPackId === 'taint-flow-golang-default')
    assert.ok(defaultPack && defaultPack.checkerIds.includes('taint_flow_fiber_input'))

    const file = path.join(tmpDir, 'full_pack.go')
    const code = `
package main

import (
	"os/exec"

	"github.com/gofiber/fiber/v2"
)

func runCmd(c *fiber.Ctx) error {
	arg := c.Query("arg")
	exec.Command("ls", arg)
	return c.Redirect(c.Params("next"))
}

func main() {
	app := fiber.New()
	app.Get("/cmd/:next", runCmd)
}
`
    fs.writeFileSync(file, code)
    const findings = await analyzeFiberSingleFile(code, file, defaultPack.checkerIds)

    assert.ok(hasFindingMatching(findings, /GoCommand/), 'expected GoCommand finding under full default Go pack')
    assert.ok(hasFindingMatching(findings, /GoOpenRedirect/), 'expected GoOpenRedirect finding under full default Go pack')
  })

  it('should NOT falsely taint non-Fiber repo.Query(c, "fixed") calls (v3 generic helper regression)', async function () {
    const file = path.join(tmpDir, 'neg_repo_query.go')
    const code = `
package main

import (
	"net/http"

	"github.com/gofiber/fiber/v2"
)

type Repo struct{}

func (r *Repo) Query(c *fiber.Ctx, key string) string {
	return "https://internal.example.com/" + key
}

func handler(c *fiber.Ctx) error {
	repo := &Repo{}
	endpoint := repo.Query(c, "fixed")
	http.Get(endpoint)
	return nil
}

func main() {
	app := fiber.New()
	app.Get("/safe-repo", handler)
}
`
    fs.writeFileSync(file, code)
    const findings = await analyzeFiberSingleFile(code, file)
    const all = getAllFindings(findings)
    assert.strictEqual(
      all.length,
      0,
      `expected 0 findings for repo.Query(c, "fixed"), got ${all.length}: ${all.map((f) => f.ruleName || f.sinkRule).join('; ')}`
    )
  })

  it('should NOT falsely taint c.Context() in exec.CommandContext or gorm WithContext().Where() (Context FP regression)', async function () {
    const file = path.join(tmpDir, 'neg_context_fp.go')
    const code = `
package main

import (
	"os/exec"

	"github.com/gofiber/fiber/v2"
	"gorm.io/gorm"
)

type Handler struct {
	DB *gorm.DB
}

func (h *Handler) RunSafe(c *fiber.Ctx) error {
	exec.CommandContext(c.Context(), "ls", "-la")
	h.DB.WithContext(c.Context()).Where("status = ?", "active")
	return nil
}

func main() {
	app := fiber.New()
	h := &Handler{}
	app.Get("/safe-ctx", h.RunSafe)
}
`
    fs.writeFileSync(file, code)
    const findings = await analyzeFiberSingleFile(code, file)
    const all = getAllFindings(findings)
    assert.strictEqual(
      all.length,
      0,
      `expected 0 findings for c.Context() usage, got ${all.length}: ${all.map((f) => f.ruleName || f.sinkRule).join('; ')}`
    )
  })

  it('should NOT flag c.Type("html").SendStatus(code) as XSS even with tainted status code (SendStatus FP regression)', async function () {
    const file = path.join(tmpDir, 'neg_send_status.go')
    const code = `
package main

import "github.com/gofiber/fiber/v2"

func statusHandler(c *fiber.Ctx) error {
	code := c.QueryInt("code")
	return c.Type("html").SendStatus(code)
}

func main() {
	app := fiber.New()
	app.Get("/status", statusHandler)
}
`
    fs.writeFileSync(file, code)
    const findings = await analyzeFiberSingleFile(code, file)
    assert.strictEqual(
      hasFindingMatching(findings, /GoFiberXSS/),
      false,
      `expected 0 GoFiberXSS findings for c.Type("html").SendStatus(code), got ${JSON.stringify(getAllFindings(findings))}`
    )
  })
})
