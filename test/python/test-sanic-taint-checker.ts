import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { parseSingleFile } = require('../../src/engine/parser/python/python-ast-builder') as {
  parseSingleFile: (code: string, options: { uastSDKPath: string }) => Record<string, unknown>
}
const { findSanicEntryPointAndSource } =
  require('../../src/engine/analyzer/python/sanic/entrypoint-collector/sanic-entrypoint') as {
    findSanicEntryPointAndSource: (
      files: Record<string, unknown>,
      dir: string
    ) => {
      sanicEntryPointArray: Array<{
        filePath?: string
        functionName?: string
        attribute?: string
        funcLocStart?: number
        funcLocEnd?: number
        funcColStart?: number
        funcColEnd?: number
        funcReceiverType?: string
      }>
      sanicEntryPointSourceArray: Array<{
        introPoint?: number
        kind?: string
        path?: string
        scopeFunc?: string
        scopeFile?: string
        attribute?: string
        locStart?: number
        locEnd?: number
        locColumnStart?: number
        locColumnEnd?: number
      }>
      sanicBlueprintRegistrations: string[]
    }
  }
const { execute } = require('../../src/interface/starter') as {
  execute: (
    context: unknown,
    args: string[],
    printer: (...args: unknown[]) => void
  ) => Promise<unknown>
}
const Config = require('../../src/config') as Record<string, unknown>

const REPO_ROOT = path.resolve(__dirname, '../..')
const UAST4PY_PATH =
  process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')
const SANIC_RULE_CONFIG = path.join(
  REPO_ROOT,
  'resource/example-rule-config/rule_config_python_sanic.json'
)
const SANIC_BENCH_DIR = path.join(REPO_ROOT, 'test/python/fixtures/sanic')
const CHECKER_PACK_CONFIG = path.join(
  REPO_ROOT,
  'resource/checker/checker-pack-config.json'
)
const CHECKER_CONFIG = path.join(
  REPO_ROOT,
  'resource/checker/checker-config.json'
)

interface SarifResult {
  message?: { text?: string }
  properties?: {
    sinkInfo?: {
      sinkRule?: string
      sinkAttribute?: string[] | string
    }
  }
  sinkInfo?: {
    sinkRule?: string
    sinkAttribute?: string[] | string
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number }
    }
  }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: Array<{
        location?: {
          physicalLocation?: {
            artifactLocation?: { uri?: string }
            region?: { startLine?: number }
          }
        }
      }>
    }>
  }>
}

function collectFromFiles(files: Record<string, string>) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-sanic-unit-'))
  try {
    const filenameAstObj: Record<string, unknown> = {}
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(dir, relPath)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content)
      filenameAstObj[fullPath] = parseSingleFile(content, {
        uastSDKPath: UAST4PY_PATH,
      })
    }
    return findSanicEntryPointAndSource(filenameAstObj, dir)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

async function runSanicPackOnDir(targetDir: string): Promise<SarifResult[]> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-sanic-report-'))
  const savedConfig = {
    ruleConfigFile: Config.ruleConfigFile,
    maindir: Config.maindir,
    maindirPrefix: Config.maindirPrefix,
    reportDir: Config.reportDir,
    language: Config.language,
    analyzer: Config.analyzer,
    checkerIds: Config.checkerIds,
    checkerPackIds: Config.checkerPackIds,
    uastSDKPath: Config.uastSDKPath,
  }
  const outputChunks: string[] = []
  const origLog = console.log
  try {
    console.log = (...args: unknown[]) => {
      outputChunks.push(args.map((a) => String(a)).join(' '))
    }
    const execResult = await execute(
      null,
      [
        targetDir,
        '--ruleConfigFile',
        SANIC_RULE_CONFIG,
        '--report',
        reportDir,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerPackIds',
        'taint-flow-python-sanic',
        '--uastSDKPath',
        UAST4PY_PATH,
      ],
      (...args: unknown[]) => {
        outputChunks.push(args.map((a) => String(a)).join(' '))
      }
    )

    const combinedOutput = outputChunks.join('\n')
    const sarifPath = path.join(reportDir, 'report.sarif')
    if (!fs.existsSync(sarifPath)) {
      const hasZeroFindings = /Findings\s*:\s*0/.test(combinedOutput)
      assert.ok(
        hasZeroFindings ||
          (execResult &&
            typeof execResult === 'object' &&
            Object.keys(execResult as Record<string, unknown>).length === 0),
        `Missing report.sarif without verified zero findings. Output tail:\n${combinedOutput.slice(-800)}`
      )
      return []
    }
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
      runs?: Array<{ results?: SarifResult[] }>
    }
    return sarif.runs?.flatMap((run) => run.results ?? []) ?? []
  } finally {
    console.log = origLog
    Object.assign(Config, savedConfig)
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

async function runSanicPackOnSingleFixture(
  fixtureName: string
): Promise<SarifResult[]> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-sanic-fix-'))
  try {
    fs.copyFileSync(
      path.join(SANIC_BENCH_DIR, fixtureName),
      path.join(dir, fixtureName)
    )
    return await runSanicPackOnDir(dir)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

function getSinkInfo(result: SarifResult): {
  sinkRule?: string
  sinkAttribute?: string[] | string
} {
  return result.sinkInfo ?? result.properties?.sinkInfo ?? {}
}

function getFindingLocation(result: SarifResult): {
  uri?: string
  startLine?: number
} {
  const phys = result.locations?.[0]?.physicalLocation
  return {
    uri: phys?.artifactLocation?.uri,
    startLine: phys?.region?.startLine,
  }
}

function assertValidSarifFinding(
  result: SarifResult,
  expectedRule: string,
  expected?: { uriSuffix?: string; startLine?: number }
): void {
  assert.ok(
    typeof result.message?.text === 'string' && result.message.text.length > 0,
    `Expected non-empty SARIF message.text: ${JSON.stringify(result)}`
  )
  assert.ok(
    Array.isArray(result.locations) && result.locations.length >= 1,
    `Expected non-empty SARIF locations: ${JSON.stringify(result)}`
  )
  const loc = getFindingLocation(result)
  assert.ok(loc.uri, 'Missing SARIF location uri')
  assert.strictEqual(typeof loc.startLine, 'number')
  if (expected?.uriSuffix) {
    assert.ok(
      loc.uri.replace(/\\/g, '/').endsWith(expected.uriSuffix),
      `Expected uri ending with ${expected.uriSuffix}, got ${loc.uri}`
    )
  }
  if (typeof expected?.startLine === 'number') {
    assert.strictEqual(
      loc.startLine,
      expected.startLine,
      `Expected sink startLine=${expected.startLine}, got ${loc.startLine}`
    )
  }
  assert.ok(
    Array.isArray(result.codeFlows) && result.codeFlows.length >= 1,
    `Expected non-empty SARIF codeFlows: ${JSON.stringify(result)}`
  )
  const threadLocations = result.codeFlows[0]?.threadFlows?.[0]?.locations ?? []
  assert.ok(
    threadLocations.length >= 2,
    `Expected source-to-sink codeFlow with >=2 steps, got ${threadLocations.length}`
  )
  const sinkInfo = getSinkInfo(result)
  assert.strictEqual(
    sinkInfo.sinkRule,
    expectedRule,
    `Expected sinkRule=${expectedRule}, got ${JSON.stringify(sinkInfo)}`
  )
  assert.ok(
    Array.isArray(sinkInfo.sinkAttribute)
      ? sinkInfo.sinkAttribute.length >= 1
      : typeof sinkInfo.sinkAttribute === 'string' && sinkInfo.sinkAttribute.length > 0,
    `Expected non-empty sinkAttribute: ${JSON.stringify(sinkInfo)}`
  )
}

describe('Sanic standalone pack registration', () => {
  it('registers taint_flow_python_sanic_input only in standalone taint-flow-python-sanic pack', () => {
    const packs = JSON.parse(
      fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8')
    ) as Array<{ checkerPackId: string; checkerIds: string[] }>
    const checkers = JSON.parse(
      fs.readFileSync(CHECKER_CONFIG, 'utf8')
    ) as Array<{
      checkerId: string
      checkerPath: string
      demoRuleConfigPath?: string
    }>

    const sanicChecker = checkers.find(
      (c) => c.checkerId === 'taint_flow_python_sanic_input'
    )
    assert.ok(sanicChecker, 'Missing taint_flow_python_sanic_input in checker-config.json')
    assert.strictEqual(
      sanicChecker.checkerPath,
      'checker/taint/python/sanic-taint-checker.ts'
    )
    assert.strictEqual(
      sanicChecker.demoRuleConfigPath,
      'resource/example-rule-config/rule_config_python_sanic.json'
    )

    const sanicPack = packs.find(
      (p) => p.checkerPackId === 'taint-flow-python-sanic'
    )
    assert.ok(sanicPack, 'Missing taint-flow-python-sanic pack')
    assert.deepStrictEqual(sanicPack.checkerIds, [
      'taint_flow_python_sanic_input',
      'callgraph',
      'sanitizer',
    ])

    const defaultPack = packs.find(
      (p) => p.checkerPackId === 'taint-flow-python-default'
    )
    const innerPack = packs.find(
      (p) => p.checkerPackId === 'taint-flow-python-inner'
    )
    assert.strictEqual(
      defaultPack?.checkerIds.includes('taint_flow_python_sanic_input'),
      false
    )
    assert.strictEqual(
      innerPack?.checkerIds.includes('taint_flow_python_sanic_input'),
      false
    )
  })
})

describe('Sanic entrypoint collector', () => {
  it('collects aliased imports, HTTP decorators, websocket, and middleware', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'app.py': [
        'import sanic as s',
        'from sanic import Sanic as S, Blueprint as BP',
        'app = S("demo")',
        'bp = BP("v1", url_prefix="/v1")',
        'bp2 = s.Blueprint("v2")',
        '@app.route("/r")',
        'async def h_route(request): pass',
        '@app.get("/g")',
        'def h_get(request): pass',
        '@app.post("/p")',
        'async def h_post(request): pass',
        '@app.put("/u/<uid>")',
        'async def h_put(request, uid): pass',
        '@app.delete("/d")',
        'async def h_delete(request): pass',
        '@app.patch("/pa")',
        'async def h_patch(request): pass',
        '@app.head("/hd")',
        'async def h_head(request): pass',
        '@app.options("/op")',
        'async def h_options(request): pass',
        '@bp.websocket("/ws")',
        'async def h_ws(request, ws): pass',
        '@app.middleware("request")',
        'async def mw_req(request): pass',
        '@app.middleware(attach_to="request")',
        'async def mw_req_kw(request): pass',
        '@app.middleware("response")',
        'async def mw_resp(request, response): pass',
        '@app.on_request',
        'async def mw_on_req(request): pass',
        '@bp2.on_request',
        'async def mw_bp_on_req(request): pass',
        'grp = BP.group(bp, bp2, url_prefix="/api")',
        'app.blueprint(grp)',
      ].join('\n'),
    })

    const names = result.sanicEntryPointArray.map((e) => e.functionName).sort()
    assert.deepStrictEqual(names, [
      'h_delete',
      'h_get',
      'h_head',
      'h_options',
      'h_patch',
      'h_post',
      'h_put',
      'h_route',
      'h_ws',
      'mw_bp_on_req',
      'mw_on_req',
      'mw_req',
      'mw_req_kw',
    ])
    assert.strictEqual(result.sanicBlueprintRegistrations.length, 2)
    const wsSources = result.sanicEntryPointSourceArray.filter(
      (src) => src.scopeFunc === 'h_ws'
    )
    assert.deepStrictEqual(
      wsSources.map((src) => `${src.path}:${src.attribute}`).sort(),
      ['request:sanic_request', 'ws:sanic_websocket']
    )
    const putSources = result.sanicEntryPointSourceArray.filter(
      (src) => src.scopeFunc === 'h_put'
    )
    assert.deepStrictEqual(
      putSources.map((src) => `${src.path}:${src.attribute}`).sort(),
      ['request:sanic_request', 'uid:sanic_path_param']
    )
  })

  it('collects HTTPMethodView subclasses, transitive subclasses, and imperative add_route', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'app.py': [
        'from sanic import Sanic',
        'from sanic.views import HTTPMethodView',
        'app = Sanic("cbv")',
        'class BaseView(HTTPMethodView):',
        '    pass',
        'class ItemView(BaseView):',
        '    def get(self, request, item_id): pass',
        '    async def post(self, request): pass',
        '    def helper(self, x): pass',
        'def plain_handler(request): pass',
        'def ws_handler(request, ws): pass',
        'app.add_route(ItemView.as_view(), "/items/<item_id>")',
        'app.add_route(handler=plain_handler, uri="/plain")',
        'app.add_websocket_route(ws_handler, "/ws")',
      ].join('\n'),
    })

    const names = result.sanicEntryPointArray.map((e) => e.functionName).sort()
    assert.deepStrictEqual(names, ['get', 'plain_handler', 'post', 'ws_handler'])
    const getSources = result.sanicEntryPointSourceArray.filter(
      (src) => src.scopeFunc === 'get'
    )
    assert.deepStrictEqual(
      getSources.map((src) => `${src.path}:${src.attribute}`).sort(),
      ['item_id:sanic_path_param', 'request:sanic_request']
    )
  })

  it('rejects non-Sanic classes, shadowed parameters, and isolated nested reassignments', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'app.py': [
        'from sanic import Sanic',
        'app = Sanic("real")',
        'class FakeApp:',
        '    def get(self, path): pass',
        '    def route(self, path): pass',
        'fake = FakeApp()',
        '@fake.get("/fake")',
        'def fake_get(request): pass',
        'def shadowed(app):',
        '    @app.get("/shadowed")',
        '    def inner_shadowed(request): pass',
        'def isolated():',
        '    local_app = Sanic("nested")',
        '    @local_app.get("/nested")',
        '    def inner_real(request): pass',
        '@local_app.get("/leaked")',
        'def should_not_collect(request): pass',
      ].join('\n'),
    })

    const names = result.sanicEntryPointArray.map((e) => e.functionName).sort()
    assert.deepStrictEqual(names, ['inner_real'])
  })

  it('extracts only URI path params and unions params across multiple registrations', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'app.py': [
        'from sanic import Sanic',
        'app = Sanic("uri_params")',
        '@app.get("/health")',
        'async def health(request, mode="readonly"): pass',
        'async def multi(request, first="a", second="b", extra="c"): pass',
        'app.add_route(multi, "/first/<first:int>")',
        'app.add_route(multi, "/second/<second>")',
      ].join('\n'),
    })

    const healthSources = result.sanicEntryPointSourceArray.filter(
      (src) => src.scopeFunc === 'health'
    )
    assert.deepStrictEqual(
      healthSources.map((src) => `${src.path}:${src.attribute}`).sort(),
      ['request:sanic_request']
    )

    const multiSources = result.sanicEntryPointSourceArray.filter(
      (src) => src.scopeFunc === 'multi'
    )
    assert.deepStrictEqual(
      multiSources.map((src) => `${src.path}:${src.attribute}`).sort(),
      ['first:sanic_path_param', 'request:sanic_request', 'second:sanic_path_param']
    )
  })

  it('filters unmounted blueprints when a Sanic app exists in the scan scope', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'app.py': [
        'from sanic import Sanic, Blueprint',
        'app = Sanic("mounted_test")',
        'bp_mounted = Blueprint("mounted")',
        'bp_unmounted = Blueprint("unmounted")',
        '@bp_mounted.get("/ok")',
        'async def mounted_handler(request): pass',
        '@bp_unmounted.get("/dead")',
        'async def unmounted_handler(request): pass',
        'grp = Blueprint.group(bp_mounted, url_prefix="/api")',
        'app.blueprint(grp)',
      ].join('\n'),
    })

    assert.deepStrictEqual(
      result.sanicEntryPointArray.map((e) => e.functionName),
      ['mounted_handler']
    )
  })

  it('tracks distinct Blueprint instance identities across variable rebinding', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'app.py': [
        'from sanic import Sanic, Blueprint',
        'app = Sanic("rebind")',
        'bp = Blueprint("old")',
        '@bp.get("/old")',
        'async def old_handler(request): pass',
        'bp = Blueprint("new")',
        '@bp.get("/new")',
        'async def new_handler(request): pass',
        'app.blueprint(bp)',
      ].join('\n'),
    })

    assert.deepStrictEqual(
      result.sanicEntryPointArray.map((e) => e.functionName),
      ['new_handler']
    )
  })

  it('handles same-scope handler reassignment and local non-Sanic class shadowing', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'app.py': [
        'from sanic import Sanic',
        'from sanic.views import HTTPMethodView',
        'app = Sanic("shadow_rebind")',
        'class ItemView(HTTPMethodView):',
        '    def get(self, request): pass',
        'async def dead_h(request): pass',
        'dead_h = None',
        'app.add_route(dead_h, "/dead")',
        'async def old_h(request): pass',
        'async def new_h(request): pass',
        'old_h = new_h',
        'app.add_route(old_h, "/live")',
        'def local_scope():',
        '    class ItemView:',
        '        def get(self, request): pass',
        '    app.add_route(ItemView.as_view(), "/shadowed-view")',
      ].join('\n'),
    })

    assert.deepStrictEqual(
      result.sanicEntryPointArray.map((e) => e.functionName),
      ['new_h']
    )
  })

  it('collects verified Blueprint routes in standalone blueprint modules without a Sanic app', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'bp_only.py': [
        'from sanic import Blueprint',
        'bp = Blueprint("standalone", url_prefix="/s")',
        '@bp.get("/ping")',
        'async def standalone_ping(request): pass',
      ].join('\n'),
    })

    assert.deepStrictEqual(
      result.sanicEntryPointArray.map((e) => `${e.filePath}:${e.functionName}`),
      ['bp_only.py:standalone_ping']
    )
  })

  it('resolves explicit relative imports strictly before root modules and rejects shadowed constructors/handlers', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'routes.py': [
        'from sanic import Blueprint',
        'bp = Blueprint("root_bp")',
        '@bp.get("/root")',
        'async def root_route(request): pass',
      ].join('\n'),
      'admin/routes.py': [
        'from sanic import Blueprint',
        'bp = Blueprint("admin_bp")',
        '@bp.get("/panel")',
        'async def admin_route(request): pass',
      ].join('\n'),
      'admin/app.py': [
        'from sanic import Sanic',
        'from .routes import bp',
        'app = Sanic("admin")',
        'app.blueprint(bp)',
        'def top_handler(request): pass',
        'def configure(Sanic):',
        '    fake = Sanic("shadowed")',
        '    @fake.get("/bad")',
        '    def shadowed_ctor_route(request): pass',
        'def wire(top_handler):',
        '    app.add_route(top_handler, "/shadowed")',
      ].join('\n'),
    })

    const entries = result.sanicEntryPointArray
      .map((e) => `${e.filePath}:${e.functionName}`)
      .sort()
    assert.deepStrictEqual(entries, ['admin/routes.py:admin_route'])
  })

  it('resolves cross-file blueprints and HTTPMethodView classes', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'routes.py': [
        'from sanic import Blueprint',
        'bp = Blueprint("users")',
        '@bp.get("/<uid>")',
        'async def get_user(request, uid): pass',
      ].join('\n'),
      'views.py': [
        'from sanic.views import HTTPMethodView',
        'class UserView(HTTPMethodView):',
        '    async def delete(self, request): pass',
      ].join('\n'),
      'app.py': [
        'from sanic import Sanic',
        'from routes import bp',
        'from views import UserView',
        'app = Sanic("multi")',
        'app.blueprint(bp)',
        'app.add_route(UserView.as_view(), "/u")',
      ].join('\n'),
    })

    const entries = result.sanicEntryPointArray
      .map((e) => `${e.filePath}:${e.functionName}`)
      .sort()
    assert.deepStrictEqual(entries, ['routes.py:get_user', 'views.py:delete'])
    assert.strictEqual(result.sanicBlueprintRegistrations.length, 1)
  })
})

describe('Sanic end-to-end taint analysis (standalone pack)', () => {
  it('detects command injection, eval, SQLi, and path traversal in routes_app.py', async function () {
    this.timeout(60000)
    const results = await runSanicPackOnSingleFixture('routes_app.py')
    assert.strictEqual(
      results.length,
      4,
      `Expected 4 findings in routes_app.py, got ${results.length}: ${JSON.stringify(results)}`
    )
    const byRule = new Map<string, SarifResult>()
    for (const r of results) {
      const rule = getSinkInfo(r).sinkRule
      if (rule) byRule.set(rule, r)
    }
    assertValidSarifFinding(byRule.get('os.system') as SarifResult, 'os.system', {
      uriSuffix: 'routes_app.py',
      startLine: 11,
    })
    assertValidSarifFinding(byRule.get('eval') as SarifResult, 'eval', {
      uriSuffix: 'routes_app.py',
      startLine: 18,
    })
    assertValidSarifFinding(
      byRule.get('cursor.execute') as SarifResult,
      'cursor.execute',
      { uriSuffix: 'routes_app.py', startLine: 26 }
    )
    assertValidSarifFinding(byRule.get('open') as SarifResult, 'open', {
      uriSuffix: 'routes_app.py',
      startLine: 33,
    })
  })

  it('detects sinks inside Blueprint.group routes in blueprints_app.py', async function () {
    this.timeout(60000)
    const results = await runSanicPackOnSingleFixture('blueprints_app.py')
    assert.strictEqual(
      results.length,
      2,
      `Expected 2 findings in blueprints_app.py, got ${results.length}: ${JSON.stringify(results)}`
    )
    const rules = results.map((r) => getSinkInfo(r).sinkRule).sort()
    assert.deepStrictEqual(rules, ['subprocess.call', 'subprocess.run'])
    const byLine = new Map(results.map((r) => [getFindingLocation(r).startLine, r]))
    assertValidSarifFinding(byLine.get(12) as SarifResult, 'subprocess.run', {
      uriSuffix: 'blueprints_app.py',
      startLine: 12,
    })
    assertValidSarifFinding(byLine.get(18) as SarifResult, 'subprocess.call', {
      uriSuffix: 'blueprints_app.py',
      startLine: 18,
    })
  })

  it('detects sinks in HTTPMethodView.as_view() and add_route handlers in views_app.py', async function () {
    this.timeout(60000)
    const results = await runSanicPackOnSingleFixture('views_app.py')
    assert.strictEqual(
      results.length,
      3,
      `Expected 3 findings in views_app.py, got ${results.length}: ${JSON.stringify(results)}`
    )
    const rules = results.map((r) => getSinkInfo(r).sinkRule).sort()
    assert.deepStrictEqual(rules, ['cursor.execute', 'os.popen', 'os.system'])
    const byLine = new Map(results.map((r) => [getFindingLocation(r).startLine, r]))
    assertValidSarifFinding(byLine.get(13) as SarifResult, 'cursor.execute', {
      uriSuffix: 'views_app.py',
      startLine: 13,
    })
    assertValidSarifFinding(byLine.get(18) as SarifResult, 'os.system', {
      uriSuffix: 'views_app.py',
      startLine: 18,
    })
    assertValidSarifFinding(byLine.get(24) as SarifResult, 'os.popen', {
      uriSuffix: 'views_app.py',
      startLine: 24,
    })
  })

  it('detects sinks in request middleware, on_request, and websocket handlers', async function () {
    this.timeout(60000)
    const results = await runSanicPackOnSingleFixture('middleware_ws_app.py')
    assert.strictEqual(
      results.length,
      3,
      `Expected 3 findings in middleware_ws_app.py, got ${results.length}: ${JSON.stringify(results)}`
    )
    const byLine = new Map(results.map((r) => [getFindingLocation(r).startLine, r]))
    assertValidSarifFinding(byLine.get(10) as SarifResult, 'os.system', {
      uriSuffix: 'middleware_ws_app.py',
      startLine: 10,
    })
    assertValidSarifFinding(byLine.get(16) as SarifResult, 'os.popen', {
      uriSuffix: 'middleware_ws_app.py',
      startLine: 16,
    })
    assertValidSarifFinding(byLine.get(22) as SarifResult, 'os.system', {
      uriSuffix: 'middleware_ws_app.py',
      startLine: 22,
    })
  })

  it('reports zero findings on non-Sanic, response middleware, and safe fixtures', async function () {
    this.timeout(60000)
    const results = await runSanicPackOnSingleFixture('safe_and_negative.py')
    assert.strictEqual(
      results.length,
      0,
      `Expected 0 findings in safe_and_negative.py, got ${results.length}: ${JSON.stringify(results)}`
    )
  })

  it('does not taint non-URI default params, unmounted blueprints, internal request props, SQL bind args, or shadowed inner request', async function () {
    this.timeout(60000)
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-sanic-neg-'))
    try {
      fs.writeFileSync(
        path.join(dir, 'neg.py'),
        [
          'import os',
          'import sqlite3',
          'from sanic import Sanic, Blueprint',
          'app = Sanic("neg")',
          'bp_unused = Blueprint("unused")',
          '@bp_unused.get("/dead")',
          'async def dead_route(request):',
          '    os.system(request.args.get("cmd"))',
          '@app.get("/health")',
          'async def health(request, mode="readonly"):',
          '    os.system(mode)',
          '@app.get("/internal")',
          'async def internal_attrs(request):',
          '    os.system(request.ctx.safe_val)',
          '    os.system(request.app.config)',
          '    os.system(request.route)',
          '@app.get("/sql/<user_id:int>")',
          'async def safe_sql(request, user_id):',
          '    conn = sqlite3.connect(":memory:")',
          '    cursor = conn.cursor()',
          '    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
          '@app.get("/shadow")',
          'async def shadow_request(request):',
          '    def inner(request):',
          '        os.system(request.args.get("x"))',
          '    inner({"args": {"x": "safe"}})',
          '    fn = lambda request: os.system(request.args.get("y"))',
          '    fn({"args": {"y": "safe"}})',
        ].join('\n')
      )
      const results = await runSanicPackOnDir(dir)
      assert.strictEqual(
        results.length,
        0,
        `Expected 0 findings on R2 negative suite, got ${results.length}: ${JSON.stringify(results)}`
      )
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('detects cross-file blueprint and HTTPMethodView sinks', async function () {
    this.timeout(60000)
    const results = await runSanicPackOnDir(
      path.join(SANIC_BENCH_DIR, 'cross_file')
    )
    assert.strictEqual(
      results.length,
      2,
      `Expected 2 findings in cross_file, got ${results.length}: ${JSON.stringify(results)}`
    )
    const rules = results.map((r) => getSinkInfo(r).sinkRule).sort()
    assert.deepStrictEqual(rules, ['os.popen', 'os.system'])
    const byRule = new Map(results.map((r) => [getSinkInfo(r).sinkRule, r]))
    assertValidSarifFinding(byRule.get('os.system') as SarifResult, 'os.system', {
      uriSuffix: 'routes.py',
      startLine: 9,
    })
    assertValidSarifFinding(byRule.get('os.popen') as SarifResult, 'os.popen', {
      uriSuffix: 'views.py',
      startLine: 7,
    })
  })
})
