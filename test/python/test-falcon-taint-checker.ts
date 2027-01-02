import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { parseSingleFile } = require('../../src/engine/parser/python/python-ast-builder') as {
  parseSingleFile: (code: string, options: { uastSDKPath: string }) => Record<string, unknown>
}
const { findFalconEntryPointAndSource } =
  require('../../src/engine/analyzer/python/falcon/entrypoint-collector/falcon-entrypoint') as {
    findFalconEntryPointAndSource: (
      files: Record<string, unknown>,
      dir: string
    ) => {
      falconEntryPointArray: Array<{
        filePath?: string
        functionName?: string
        attribute?: string
        funcLocStart?: number
        funcLocEnd?: number
        funcColStart?: number
        funcColEnd?: number
        funcReceiverType?: string
      }>
      falconEntryPointSourceArray: Array<{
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
const FALCON_RULE_CONFIG = path.join(
  REPO_ROOT,
  'resource/example-rule-config/rule_config_python_falcon.json'
)
const FALCON_FIXTURE_DIR = path.join(REPO_ROOT, 'test/python/fixtures/falcon')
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-falcon-unit-'))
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
    return findFalconEntryPointAndSource(filenameAstObj, dir)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

async function runFalconPackOnDir(
  targetDir: string,
  expectedZeroEntrypoints?: number
): Promise<SarifResult[]> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-falcon-report-'))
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
  const origStdoutWrite = process.stdout.write.bind(process.stdout)
  try {
    console.log = (...args: unknown[]) => {
      outputChunks.push(args.map((a) => String(a)).join(' '))
    }
    process.stdout.write = ((chunk: unknown, ...rest: unknown[]) => {
      outputChunks.push(String(chunk))
      return (origStdoutWrite as (...args: unknown[]) => boolean)(chunk, ...rest)
    }) as typeof process.stdout.write
    await execute(
      null,
      [
        targetDir,
        '--ruleConfigFile',
        FALCON_RULE_CONFIG,
        '--report',
        reportDir,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerPackIds',
        'taint-flow-python-falcon',
        '--uastSDKPath',
        UAST4PY_PATH,
      ],
      (...args: unknown[]) => {
        outputChunks.push(args.map((a) => String(a)).join(' '))
      }
    )

    const combinedOutput = outputChunks.join('\n')
    assert.ok(
      combinedOutput.includes('analyze done'),
      `Expected analyzer to complete execution ("analyze done"). Output tail:\n${combinedOutput.slice(-800)}`
    )
    const epMatches = combinedOutput.match(/Execute entrypoint \(\d+\/\d+\):/g) ?? []
    const zeroMatches = combinedOutput.match(/Find 0 findings/g) ?? []
    if (typeof expectedZeroEntrypoints === 'number') {
      assert.strictEqual(
        epMatches.length,
        expectedZeroEntrypoints,
        `Expected ${expectedZeroEntrypoints} analyzed entrypoints on zero-finding run, got ${epMatches.length}`
      )
      assert.strictEqual(
        zeroMatches.length,
        expectedZeroEntrypoints,
        `Expected ${expectedZeroEntrypoints} "Find 0 findings" entries on zero-finding run, got ${zeroMatches.length}`
      )
    }
    const sarifPath = path.join(reportDir, 'report.sarif')
    if (!fs.existsSync(sarifPath)) {
      assert.strictEqual(
        typeof expectedZeroEntrypoints,
        'number',
        `Missing report.sarif without expectedZeroEntrypoints. Output tail:\n${combinedOutput.slice(-800)}`
      )
      return []
    }
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
      runs?: Array<{ results?: SarifResult[] }>
    }
    assert.ok(
      Array.isArray(sarif.runs) && sarif.runs.length >= 1,
      `Expected non-empty SARIF runs array in ${sarifPath}`
    )
    assert.ok(
      Array.isArray(sarif.runs[0].results),
      `Expected SARIF runs[0].results array in ${sarifPath}`
    )
    const allResults = sarif.runs.flatMap((run) => run.results ?? [])
    if (typeof expectedZeroEntrypoints === 'number') {
      assert.strictEqual(
        allResults.length,
        0,
        `Expected 0 SARIF findings on zero-finding run, got ${allResults.length}`
      )
    }
    return allResults
  } finally {
    process.stdout.write = origStdoutWrite
    console.log = origLog
    Object.assign(Config, savedConfig)
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

async function runFalconPackOnSingleFixture(
  fixtureName: string,
  expectedZeroEntrypoints?: number
): Promise<SarifResult[]> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-falcon-fix-'))
  try {
    fs.copyFileSync(
      path.join(FALCON_FIXTURE_DIR, fixtureName),
      path.join(dir, fixtureName)
    )
    return await runFalconPackOnDir(dir, expectedZeroEntrypoints)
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
  expected?: {
    uriSuffix?: string
    startLine?: number
    sourceStartLine?: number
    sinkEndLine?: number
  }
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
  const firstFlowLine = threadLocations[0]?.location?.physicalLocation?.region?.startLine
  const lastFlowLine =
    threadLocations[threadLocations.length - 1]?.location?.physicalLocation?.region?.startLine
  if (typeof expected?.sourceStartLine === 'number') {
    assert.strictEqual(
      firstFlowLine,
      expected.sourceStartLine,
      `Expected codeFlow source startLine=${expected.sourceStartLine}, got ${firstFlowLine}`
    )
  }
  if (typeof expected?.sinkEndLine === 'number') {
    assert.strictEqual(
      lastFlowLine,
      expected.sinkEndLine,
      `Expected codeFlow sink endLine=${expected.sinkEndLine}, got ${lastFlowLine}`
    )
  }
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

describe('Falcon standalone pack registration', () => {
  it('registers taint_flow_python_falcon_input only in standalone taint-flow-python-falcon pack', () => {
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

    const falconChecker = checkers.find(
      (c) => c.checkerId === 'taint_flow_python_falcon_input'
    )
    assert.ok(falconChecker, 'Missing taint_flow_python_falcon_input in checker-config.json')
    assert.strictEqual(
      falconChecker.checkerPath,
      'checker/taint/python/falcon-taint-checker.ts'
    )
    assert.strictEqual(
      falconChecker.demoRuleConfigPath,
      'resource/example-rule-config/rule_config_python_falcon.json'
    )

    const falconPack = packs.find(
      (p) => p.checkerPackId === 'taint-flow-python-falcon'
    )
    assert.ok(falconPack, 'Missing taint-flow-python-falcon pack')
    assert.deepStrictEqual(falconPack.checkerIds, [
      'taint_flow_python_falcon_input',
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
      defaultPack?.checkerIds.includes('taint_flow_python_falcon_input'),
      false
    )
    assert.strictEqual(
      innerPack?.checkerIds.includes('taint_flow_python_falcon_input'),
      false
    )

    const rules = JSON.parse(
      fs.readFileSync(FALCON_RULE_CONFIG, 'utf8')
    ) as Array<{
      checkerIds: string[]
      sinks: { FuncCallTaintSink: Array<{ fsig: string; args: string[] }> }
    }>
    const sqlSinks = rules[0].sinks.FuncCallTaintSink.filter((s) =>
      ['cursor.execute', 'session.execute', 'engine.execute', 'db.execute_sql'].includes(s.fsig)
    )
    assert.strictEqual(sqlSinks.length, 4)
    for (const s of sqlSinks) {
      assert.deepStrictEqual(s.args, ['0'])
    }
  })
})

describe('Falcon entrypoint collector', () => {
  it('collects WSGI/ASGI aliased apps, standard and suffixed responders, sinks, and inbound middleware', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'app.py': [
        'import falcon as f',
        'import falcon.asgi as fa',
        'from falcon import App as FApp, API as FAPI',
        'from falcon.asgi import App as AsyncApp',
        'class AuthMiddleware:',
        '    def process_request(self, req, resp): pass',
        '    def process_resource(self, req, resp, resource, params): pass',
        '    def process_response(self, req, resp, resource, req_succeeded): pass',
        'class WsgiMethods:',
        '    def on_get(self, req, resp): pass',
        '    def on_post(self, req, resp): pass',
        '    def on_put(self, req, resp): pass',
        '    def on_delete(self, req, resp): pass',
        '    def on_patch(self, req, resp): pass',
        '    def on_head(self, req, resp): pass',
        '    def on_options(self, req, resp): pass',
        '    def helper(self, x): pass',
        'class AsgiMethods:',
        '    async def on_websocket(self, req, ws): pass',
        '    async def on_post_item(self, req, resp, item_id): pass',
        'class Suffixed:',
        '    def on_get_item(self, req, resp, item_id): pass',
        '    def on_get(self, req, resp): pass',
        'async def my_sink(req, resp): pass',
        'class CustomApp(f.App): pass',
        'app1 = FApp(middleware=[AuthMiddleware()])',
        'app2 = FAPI()',
        'app3 = fa.App()',
        'app4 = AsyncApp()',
        'app5 = CustomApp()',
        'res = WsgiMethods()',
        'app1.add_route("/all", res)',
        'app2.add_route("/items/{item_id:int}", Suffixed(), suffix="item")',
        'app3.add_sink(my_sink, prefix="/static")',
        'app3.add_route("/ws", AsgiMethods())',
        'app4.add_route("/async/{item_id}", AsgiMethods(), suffix="item")',
        'app4.add_route("/dynamic", WsgiMethods(), suffix=dyn_suffix)',
        'app5.add_route("/empty", Suffixed(), suffix=None)',
      ].join('\n'),
    })

    const entries = result.falconEntryPointArray
      .map((e) => `${e.funcReceiverType ?? ''}:${e.functionName}`)
      .sort()
    assert.deepStrictEqual(entries, [
      ':my_sink',
      'AsgiMethods:on_post_item',
      'AsgiMethods:on_websocket',
      'AuthMiddleware:process_request',
      'AuthMiddleware:process_resource',
      'Suffixed:on_get',
      'Suffixed:on_get_item',
      'WsgiMethods:on_delete',
      'WsgiMethods:on_get',
      'WsgiMethods:on_head',
      'WsgiMethods:on_options',
      'WsgiMethods:on_patch',
      'WsgiMethods:on_post',
      'WsgiMethods:on_put',
    ])

    const getItemSources = result.falconEntryPointSourceArray.filter(
      (s) => s.scopeFunc === 'on_get_item'
    )
    assert.deepStrictEqual(
      getItemSources.map((s) => `${s.path}:${s.attribute}`).sort(),
      ['item_id:falcon_path_param', 'req:falcon_request']
    )

    const sinkSources = result.falconEntryPointSourceArray.filter(
      (s) => s.scopeFunc === 'my_sink'
    )
    assert.deepStrictEqual(
      sinkSources.map((s) => `${s.path}:${s.attribute}`).sort(),
      ['req:falcon_request']
    )
  })

  it('extracts only URI template path params and unions across multiple registrations', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'app.py': [
        'import falcon',
        'class MultiRes:',
        '    def on_get(self, req, resp, first="a", second="b", mode="readonly"): pass',
        'res = MultiRes()',
        'app = falcon.App()',
        'app.add_route("/first/{first:int}", res)',
        'app.add_route("/second/{second}", res)',
      ].join('\n'),
    })

    const sources = result.falconEntryPointSourceArray.filter(
      (s) => s.scopeFunc === 'on_get'
    )
    assert.deepStrictEqual(
      sources.map((s) => `${s.path}:${s.attribute}`).sort(),
      ['first:falcon_path_param', 'req:falcon_request', 'second:falcon_path_param']
    )
  })

  it('rejects fake App, shadowed App constructor, invalidated bindings, and nested app leaks', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'app.py': [
        'from falcon import App',
        'class FakeApp:',
        '    def add_route(self, uri, res): pass',
        'class RealRes:',
        '    def on_get(self, req, resp): pass',
        'class DeadRes:',
        '    def on_get(self, req, resp): pass',
        'class LeakedRes:',
        '    def on_get(self, req, resp): pass',
        'class ShadowedCtorRes:',
        '    def on_get(self, req, resp): pass',
        'fake = FakeApp()',
        'fake.add_route("/fake", RealRes())',
        'app = App()',
        'dead = DeadRes()',
        'dead = None',
        'app.add_route("/dead", dead)',
        'def configure(App):',
        '    shadowed = App()',
        '    shadowed.add_route("/bad", ShadowedCtorRes())',
        'def isolated():',
        '    local_app = App()',
        '    class LocalRes:',
        '        def on_get(self, req, resp): pass',
        '    local_app.add_route("/local", LocalRes())',
        'local_app.add_route("/leaked", LeakedRes())',
      ].join('\n'),
    })

    const entries = result.falconEntryPointArray.map(
      (e) => `${e.funcReceiverType}:${e.functionName}`
    )
    assert.deepStrictEqual(entries, ['LocalRes:on_get'])
  })

  it('handles same-scope handler reassignment, local class shadowing, and relative import precedence', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'resources.py': [
        'class ItemRes:',
        '    def on_get(self, req, resp): pass',
      ].join('\n'),
      'pkg/resources.py': [
        'class ItemRes:',
        '    def on_post(self, req, resp): pass',
      ].join('\n'),
      'pkg/app.py': [
        'import falcon',
        'from .resources import ItemRes',
        'app = falcon.App()',
        'app.add_route("/pkg", ItemRes())',
        'def dead_sink(req, resp): pass',
        'dead_sink = None',
        'app.add_sink(dead_sink, prefix="/dead")',
        'def old_sink(req, resp): pass',
        'def new_sink(req, resp): pass',
        'old_sink = new_sink',
        'app.add_sink(old_sink, prefix="/live")',
        'def wire(ItemRes):',
        '    app.add_route("/shadow", ItemRes())',
      ].join('\n'),
    })

    const entries = result.falconEntryPointArray
      .map((e) => `${e.filePath}:${e.functionName}`)
      .sort()
    assert.deepStrictEqual(entries, [
      'pkg/app.py:new_sink',
      'pkg/resources.py:on_post',
    ])
  })

  it('fails closed on ambiguous non-relative suffix imports', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'a/res.py': [
        'class SharedRes:',
        '    def on_get(self, req, resp): pass',
      ].join('\n'),
      'b/res.py': [
        'class SharedRes:',
        '    def on_get(self, req, resp): pass',
      ].join('\n'),
      'app.py': [
        'import falcon',
        'from res import SharedRes',
        'app = falcon.App()',
        'app.add_route("/ambiguous", SharedRes())',
      ].join('\n'),
    })

    assert.strictEqual(result.falconEntryPointArray.length, 0)
  })

  it('rejects local class, function, and module-alias shadowing of Falcon imports', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'shadow_cls.py': [
        'from falcon import App',
        'class App:',
        '    def add_route(self, uri, res): pass',
        'class ResA:',
        '    def on_get(self, req, resp): pass',
        'app = App()',
        'app.add_route("/a", ResA())',
      ].join('\n'),
      'shadow_fn.py': [
        'from falcon import API',
        'def API():',
        '    return object()',
        'class ResB:',
        '    def on_get(self, req, resp): pass',
        'app = API()',
        'app.add_route("/b", ResB())',
      ].join('\n'),
      'shadow_mod.py': [
        'import falcon',
        'class FakeFalcon:',
        '    def App(self): pass',
        'class ResC:',
        '    def on_get(self, req, resp): pass',
        'falcon = FakeFalcon()',
        'app = falcon.App()',
        'app.add_route("/c", ResC())',
      ].join('\n'),
      'shadow_super.py': [
        'from falcon import App',
        'class App:',
        '    def add_route(self, uri, res): pass',
        'class LocalApp(App):',
        '    pass',
        'class ResD:',
        '    def on_get(self, req, resp): pass',
        'app = LocalApp()',
        'app.add_route("/local", ResD())',
      ].join('\n'),
    })

    assert.strictEqual(result.falconEntryPointArray.length, 0)
  })

  it('collects inherited Resource and Middleware methods across files while respecting subclass overrides', function () {
    this.timeout(30000)
    const result = collectFromFiles({
      'base.py': [
        'class BaseResource:',
        '    def on_get(self, req, resp): pass',
        '    def on_post(self, req, resp): pass',
        'class BaseMiddleware:',
        '    def process_resource(self, req, resp, resource, params): pass',
      ].join('\n'),
      'app.py': [
        'import falcon',
        'from base import BaseResource, BaseMiddleware',
        'class ChildResource(BaseResource):',
        '    def on_get(self, req, resp): pass',
        'class ChildMiddleware(BaseMiddleware):',
        '    def process_request(self, req, resp): pass',
        'app = falcon.App(middleware=[ChildMiddleware()])',
        'app.add_route("/items", ChildResource())',
      ].join('\n'),
    })

    const entries = result.falconEntryPointArray
      .map((e) => `${e.filePath}:${e.funcReceiverType}:${e.functionName}`)
      .sort()
    assert.deepStrictEqual(entries, [
      'app.py:ChildMiddleware:process_request',
      'app.py:ChildResource:on_get',
      'base.py:ChildMiddleware:process_resource',
      'base.py:ChildResource:on_post',
    ])
  })
})

describe('Falcon end-to-end taint analysis (standalone pack)', () => {
  it('detects SQLi, eval, command injection, and path traversal in wsgi_asgi_app.py', async function () {
    this.timeout(60000)
    const results = await runFalconPackOnSingleFixture('wsgi_asgi_app.py')
    assert.strictEqual(
      results.length,
      5,
      `Expected 5 findings in wsgi_asgi_app.py, got ${results.length}: ${JSON.stringify(results)}`
    )
    const byLine = new Map(results.map((r) => [getFindingLocation(r).startLine, r]))
    assertValidSarifFinding(byLine.get(11) as SarifResult, 'cursor.execute', {
      uriSuffix: 'wsgi_asgi_app.py',
      startLine: 11,
      sourceStartLine: 8,
      sinkEndLine: 11,
    })
    assertValidSarifFinding(byLine.get(15) as SarifResult, 'eval', {
      uriSuffix: 'wsgi_asgi_app.py',
      startLine: 15,
      sourceStartLine: 14,
      sinkEndLine: 15,
    })
    assertValidSarifFinding(byLine.get(19) as SarifResult, 'os.system', {
      uriSuffix: 'wsgi_asgi_app.py',
      startLine: 19,
      sourceStartLine: 18,
      sinkEndLine: 19,
    })
    assertValidSarifFinding(byLine.get(25) as SarifResult, 'open', {
      uriSuffix: 'wsgi_asgi_app.py',
      startLine: 25,
      sourceStartLine: 24,
      sinkEndLine: 25,
    })
    assertValidSarifFinding(byLine.get(29) as SarifResult, 'os.popen', {
      uriSuffix: 'wsgi_asgi_app.py',
      startLine: 29,
      sourceStartLine: 28,
      sinkEndLine: 29,
    })
  })

  it('detects sinks in inbound middleware and add_sink while excluding process_response', async function () {
    this.timeout(60000)
    const results = await runFalconPackOnSingleFixture('sink_and_middleware_app.py')
    assert.strictEqual(
      results.length,
      4,
      `Expected 4 findings in sink_and_middleware_app.py, got ${results.length}: ${JSON.stringify(results)}`
    )
    const byLine = new Map(results.map((r) => [getFindingLocation(r).startLine, r]))
    assertValidSarifFinding(byLine.get(9) as SarifResult, 'os.system', {
      uriSuffix: 'sink_and_middleware_app.py',
      startLine: 9,
      sourceStartLine: 8,
      sinkEndLine: 9,
    })
    assertValidSarifFinding(byLine.get(13) as SarifResult, 'subprocess.run', {
      uriSuffix: 'sink_and_middleware_app.py',
      startLine: 13,
      sourceStartLine: 12,
      sinkEndLine: 13,
    })
    assertValidSarifFinding(byLine.get(22) as SarifResult, 'subprocess.call', {
      uriSuffix: 'sink_and_middleware_app.py',
      startLine: 22,
      sourceStartLine: 21,
      sinkEndLine: 22,
    })
    assertValidSarifFinding(byLine.get(27) as SarifResult, 'open', {
      uriSuffix: 'sink_and_middleware_app.py',
      startLine: 27,
      sourceStartLine: 26,
      sinkEndLine: 27,
    })
  })

  it('reports zero findings on fake App, safe attributes, non-URI defaults, parameterized SQL, and shadowed req', async function () {
    this.timeout(60000)
    const results = await runFalconPackOnSingleFixture('safe_and_negative.py', 2)
    assert.strictEqual(
      results.length,
      0,
      `Expected 0 findings in safe_and_negative.py, got ${results.length}: ${JSON.stringify(results)}`
    )
  })

  it('detects cross-file resource and middleware sinks', async function () {
    this.timeout(60000)
    const results = await runFalconPackOnDir(
      path.join(FALCON_FIXTURE_DIR, 'cross_file')
    )
    assert.strictEqual(
      results.length,
      2,
      `Expected 2 findings in cross_file, got ${results.length}: ${JSON.stringify(results)}`
    )
    const byRule = new Map(results.map((r) => [getSinkInfo(r).sinkRule, r]))
    assertValidSarifFinding(byRule.get('os.system') as SarifResult, 'os.system', {
      uriSuffix: 'resources.py',
      startLine: 6,
      sourceStartLine: 5,
      sinkEndLine: 6,
    })
    assertValidSarifFinding(byRule.get('os.popen') as SarifResult, 'os.popen', {
      uriSuffix: 'middleware.py',
      startLine: 7,
      sourceStartLine: 6,
      sinkEndLine: 7,
    })
  })

  it('stops tainting req after local reassignment while preserving reads before reassignment', async function () {
    this.timeout(60000)
    const negDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-falcon-rebind-neg-'))
    const mixDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-falcon-rebind-mix-'))
    try {
      fs.writeFileSync(
        path.join(negDir, 'rebind_neg.py'),
        [
          'import os',
          'import falcon',
          'class LocalConfig:',
          '    def get_param(self, k):',
          '        return "safe"',
          'class RebindOnlyRes:',
          '    def on_get(self, req, resp):',
          '        req = LocalConfig()',
          '        value = req.get_param("mode")',
          '        os.system(value)',
          'app = falcon.App()',
          'app.add_route("/rebind", RebindOnlyRes())',
        ].join('\n')
      )
      const negResults = await runFalconPackOnDir(negDir, 1)
      assert.strictEqual(
        negResults.length,
        0,
        `Expected 0 findings after req = LocalConfig(), got ${negResults.length}: ${JSON.stringify(negResults)}`
      )

      fs.writeFileSync(
        path.join(mixDir, 'rebind_mix.py'),
        [
          'import os',
          'import falcon',
          'class LocalConfig:',
          '    def get_param(self, k):',
          '        return "safe"',
          'class MixedRes:',
          '    def on_get(self, req, resp):',
          '        before = req.get_param("a")',
          '        os.system(before)',
          '        req = LocalConfig()',
          '        after = req.get_param("b")',
          '        os.system(after)',
          'app = falcon.App()',
          'app.add_route("/mix", MixedRes())',
        ].join('\n')
      )
      const mixResults = await runFalconPackOnDir(mixDir)
      assert.strictEqual(
        mixResults.length,
        1,
        `Expected exactly 1 finding before req rebinding, got ${mixResults.length}: ${JSON.stringify(mixResults)}`
      )
      assertValidSarifFinding(mixResults[0], 'os.system', {
        uriSuffix: 'rebind_mix.py',
        startLine: 9,
        sourceStartLine: 8,
        sinkEndLine: 9,
      })
    } finally {
      fs.rmSync(negDir, { recursive: true, force: true })
      fs.rmSync(mixDir, { recursive: true, force: true })
    }
  })

  it('taints inherited cross-file resource and middleware methods', async function () {
    this.timeout(60000)
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-falcon-inherit-'))
    try {
      fs.writeFileSync(
        path.join(dir, 'base.py'),
        [
          'import os',
          'class BaseResource:',
          '    def on_post(self, req, resp):',
          '        os.system(req.get_param("cmd"))',
          'class BaseMiddleware:',
          '    def process_resource(self, req, resp, resource, params):',
          '        os.popen(req.get_header("X-MW"))',
        ].join('\n')
      )
      fs.writeFileSync(
        path.join(dir, 'app.py'),
        [
          'import falcon',
          'from base import BaseResource, BaseMiddleware',
          'class ChildResource(BaseResource):',
          '    pass',
          'class ChildMiddleware(BaseMiddleware):',
          '    pass',
          'app = falcon.App(middleware=[ChildMiddleware()])',
          'app.add_route("/inherit", ChildResource())',
        ].join('\n')
      )
      const results = await runFalconPackOnDir(dir)
      assert.strictEqual(
        results.length,
        2,
        `Expected 2 inherited findings, got ${results.length}: ${JSON.stringify(results)}`
      )
      const byRule = new Map(results.map((r) => [getSinkInfo(r).sinkRule, r]))
      assertValidSarifFinding(byRule.get('os.system') as SarifResult, 'os.system', {
        uriSuffix: 'base.py',
        startLine: 4,
        sourceStartLine: 4,
        sinkEndLine: 4,
      })
      assertValidSarifFinding(byRule.get('os.popen') as SarifResult, 'os.popen', {
        uriSuffix: 'base.py',
        startLine: 7,
        sourceStartLine: 7,
        sinkEndLine: 7,
      })
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('taints the remaining whitelisted Falcon request properties, headers/cookies dict getters, stream.read(), and getter methods', async function () {
    this.timeout(60000)
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-falcon-attrs-'))
    try {
      const code = [
        'import os',
        'import falcon',
        'class AttrRes:',
        '    def on_get(self, req, resp):',
        '        os.system(req.query_string)',
        '        os.system(req.path)',
        '        os.system(req.uri)',
        '        os.system(req.url)',
        '        os.system(req.forwarded_uri)',
        '        os.system(req.stream.read())',
        '        os.system(req.auth)',
        '        os.system(req.user_agent)',
        '        os.system(req.referer)',
        '        os.system(req.host)',
        '        os.system(req.remote_addr)',
        '        os.system(req.access_route)',
        '        os.system(req.content_type)',
        '        os.system(req.cookies.get("sid"))',
        '        os.system(req.headers.get("X-Raw"))',
        '    def on_post(self, req, resp):',
        '        os.system(req.get_param_as_list("ids"))',
        '    def on_put(self, req, resp):',
        '        os.system(req.get_param_as_json("cfg"))',
        '    def on_patch(self, req, resp):',
        '        os.system(req.get_media())',
        'app = falcon.App()',
        'app.add_route("/attrs", AttrRes())',
      ].join('\n')
      fs.writeFileSync(path.join(dir, 'attrs.py'), code)
      const results = await runFalconPackOnDir(dir)
      assert.strictEqual(
        results.length,
        18,
        `Expected 18 findings for whitelisted attributes/methods, got ${results.length}: ${JSON.stringify(results)}`
      )
      const lines = results.map((r) => getFindingLocation(r).startLine).sort((a, b) => (a ?? 0) - (b ?? 0))
      assert.deepStrictEqual(
        lines,
        [5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 23, 25]
      )
      for (const r of results) {
        const sinkLine = getFindingLocation(r).startLine
        assertValidSarifFinding(r, 'os.system', {
          uriSuffix: 'attrs.py',
          startLine: sinkLine,
          sourceStartLine: sinkLine,
          sinkEndLine: sinkLine,
        })
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})
