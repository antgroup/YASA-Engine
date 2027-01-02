import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { parseSingleFile } = require('../../src/engine/parser/python/python-ast-builder') as {
  parseSingleFile: (code: string, options: { uastSDKPath: string }) => Record<string, unknown>
}
const { findLitestarEntryPointAndSource } =
  require('../../src/engine/analyzer/python/litestar/entrypoint-collector/litestar-entrypoint') as {
    findLitestarEntryPointAndSource: (
      files: Record<string, unknown>,
      dir: string
    ) => {
      litestarEntryPointArray: Array<{
        filePath?: string
        functionName?: string
        attribute?: string
        funcLocStart?: number
        funcLocEnd?: number
        funcColStart?: number
        funcColEnd?: number
        funcReceiverType?: string
      }>
      litestarEntryPointSourceArray: Array<{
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
      litestarRouterRegistrations: string[]
    }
  }
const { matchesEntryPointLoc, matchesScopedLitestarSource } =
  require('../../src/checker/taint/python/litestar-util') as {
    matchesEntryPointLoc: (fclos: unknown, entryPoint: unknown) => boolean
    matchesScopedLitestarSource: (
      nodeLoc: unknown,
      identName: string,
      rule: Record<string, unknown>,
      expectedAttr: string,
      baseDir: string,
      context: unknown
    ) => boolean
  }
const LitestarTaintChecker = require('../../src/checker/taint/python/litestar-taint-checker') as new (
  resultManager: unknown
) => {
  sourceScope: { value: Array<Record<string, unknown>> }
  triggerAtStartOfAnalyze: (analyzer: unknown) => void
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
const LITESTAR_RULE_CONFIG = path.join(
  REPO_ROOT,
  'resource/example-rule-config/rule_config_python_litestar.json'
)
const LITESTAR_FIXTURE_DIR = path.join(REPO_ROOT, 'test/python/fixtures/litestar')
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
  entrypoint?: {
    functionName?: string
  }
  matchedSanitizerTags?: string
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

interface ExecutedEntrypointInfo {
  name: string
  findings: number
}

interface PackRunOutput {
  results: SarifResult[]
  executedEntrypoints: ExecutedEntrypointInfo[]
  output: string
}

function collectFromFiles(files: Record<string, string>) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-litestar-unit-'))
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
    return findLitestarEntryPointAndSource(filenameAstObj, dir)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

function parseExecutedEntrypoints(combinedOutput: string): ExecutedEntrypointInfo[] {
  const executed: ExecutedEntrypointInfo[] = []
  const lines = combinedOutput.split(/\r?\n/)
  let currentName: string | null = null
  for (const line of lines) {
    const startMatch = line.match(/Execute entrypoint \(\d+\/\d+\):\s*(\S+)/)
    if (startMatch) {
      currentName = startMatch[1]
      continue
    }
    const findingMatch = line.match(/Find\s+(\d+)\s+findings/)
    if (findingMatch && currentName) {
      executed.push({ name: currentName, findings: Number(findingMatch[1]) })
      currentName = null
    }
  }
  return executed
}

async function runLitestarPackOnDir(
  targetDir: string,
  ruleConfigFile: string = LITESTAR_RULE_CONFIG
): Promise<PackRunOutput> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-litestar-rep-'))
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
  const origInfo = console.info
  const origStdoutWrite = process.stdout.write.bind(process.stdout)
  try {
    const capture = (...args: unknown[]) => {
      outputChunks.push(args.map((a) => String(a)).join(' '))
    }
    console.log = capture
    console.info = capture
    process.stdout.write = ((chunk: unknown, ...rest: unknown[]) => {
      outputChunks.push(String(chunk))
      const cb = rest.find((r) => typeof r === 'function') as (() => void) | undefined
      if (cb) cb()
      return true
    }) as typeof process.stdout.write
    await execute(
      null,
      [
        targetDir,
        '--ruleConfigFile',
        ruleConfigFile,
        '--report',
        reportDir,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerPackIds',
        'taint-flow-python-litestar',
        '--uastSDKPath',
        UAST4PY_PATH,
      ],
      capture
    )
    const combinedOutput = outputChunks.join('\n')
    assert.ok(
      combinedOutput.includes('analyze done'),
      `Expected 'analyze done' in YASA output. Tail:\n${combinedOutput.slice(-800)}`
    )
    const executedEntrypoints = parseExecutedEntrypoints(combinedOutput)
    const sarifPath = path.join(reportDir, 'report.sarif')
    if (!fs.existsSync(sarifPath)) {
      const totalFindings = executedEntrypoints.reduce((sum, ep) => sum + ep.findings, 0)
      assert.strictEqual(
        totalFindings,
        0,
        `Missing report.sarif while executed entrypoints reported ${totalFindings} findings`
      )
      return { results: [], executedEntrypoints, output: combinedOutput }
    }
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
      runs?: Array<{ results?: SarifResult[] }>
    }
    assert.ok(Array.isArray(sarif.runs), 'SARIF report must contain runs array')
    const results: SarifResult[] = []
    for (const run of sarif.runs) {
      assert.ok(Array.isArray(run.results), 'Each SARIF run must contain results array')
      results.push(...run.results)
    }
    return { results, executedEntrypoints, output: combinedOutput }
  } finally {
    console.log = origLog
    console.info = origInfo
    process.stdout.write = origStdoutWrite
    Object.assign(Config, savedConfig)
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

async function runLitestarPackOnSingleFixture(
  fixtureName: string
): Promise<PackRunOutput> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-litestar-fix-'))
  try {
    fs.copyFileSync(
      path.join(LITESTAR_FIXTURE_DIR, fixtureName),
      path.join(dir, fixtureName)
    )
    return await runLitestarPackOnDir(dir)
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

function getCodeFlowLines(result: SarifResult): {
  firstLine?: number
  lastLine?: number
  count: number
} {
  const locs = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  return {
    firstLine: locs[0]?.location?.physicalLocation?.region?.startLine,
    lastLine: locs[locs.length - 1]?.location?.physicalLocation?.region?.startLine,
    count: locs.length,
  }
}

interface ExpectedFinding {
  entrypoint: string
  uriSuffix: string
  startLine: number
  sourceLine?: number
  sinkRule: string
  sinkAttribute: string
}

function assertExactFindings(
  results: SarifResult[],
  expectedList: ExpectedFinding[]
): void {
  const summary = results.map((r) => {
    const loc = getFindingLocation(r)
    const sink = getSinkInfo(r)
    const flow = getCodeFlowLines(r)
    return `${r.entrypoint?.functionName ?? '?'} -> ${loc.uri}:${loc.startLine} (${sink.sinkRule} / ${JSON.stringify(sink.sinkAttribute)}) flow=${flow.firstLine}->${flow.lastLine}`
  })
  assert.strictEqual(
    results.length,
    expectedList.length,
    `Expected ${expectedList.length} findings, got ${results.length}:\n${summary.join('\n')}`
  )

  const usedIndices = new Set<number>()
  for (const exp of expectedList) {
    const idx = results.findIndex((r, i) => {
      if (usedIndices.has(i)) return false
      const loc = getFindingLocation(r)
      const sink = getSinkInfo(r)
      const attr = sink.sinkAttribute
      const attrOk = Array.isArray(attr)
        ? attr.includes(exp.sinkAttribute)
        : attr === exp.sinkAttribute
      return (
        r.entrypoint?.functionName === exp.entrypoint &&
        Boolean(loc.uri?.replace(/\\/g, '/').endsWith(exp.uriSuffix)) &&
        loc.startLine === exp.startLine &&
        sink.sinkRule === exp.sinkRule &&
        attrOk
      )
    })
    assert.ok(
      idx !== -1,
      `Missing expected finding ${exp.entrypoint} -> ${exp.uriSuffix}:${exp.startLine} (${exp.sinkRule} / ${exp.sinkAttribute}). Actual:\n${summary.join('\n')}`
    )
    usedIndices.add(idx)

    const result = results[idx]
    assert.ok(
      typeof result.message?.text === 'string' && result.message.text.length > 0,
      `Expected non-empty message.text for ${exp.uriSuffix}:${exp.startLine}`
    )
    const flow = getCodeFlowLines(result)
    assert.ok(
      flow.count >= 2,
      `Expected codeFlow >= 2 steps for ${exp.uriSuffix}:${exp.startLine}, got ${flow.count}`
    )
    assert.strictEqual(
      flow.lastLine,
      exp.startLine,
      `Expected codeFlow tail line ${exp.startLine} for ${exp.entrypoint}, got ${flow.lastLine}`
    )
    if (typeof exp.sourceLine === 'number') {
      assert.strictEqual(
        flow.firstLine,
        exp.sourceLine,
        `Expected codeFlow source line ${exp.sourceLine} for ${exp.entrypoint}, got ${flow.firstLine}`
      )
    }
  }
}

describe('Python Litestar framework taint analysis', function () {
  this.timeout(120000)

  it('registers Litestar checker strictly in standalone pack', () => {
    const checkers = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8')) as Array<{
      checkerId: string
      checkerPath: string
    }>
    const litestarChecker = checkers.find(
      (c) => c.checkerId === 'taint_flow_python_litestar_input'
    )
    assert.ok(litestarChecker, 'Missing taint_flow_python_litestar_input in checker-config.json')
    assert.strictEqual(
      litestarChecker?.checkerPath,
      'checker/taint/python/litestar-taint-checker.ts'
    )

    const packs = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8')) as Array<{
      checkerPackId: string
      checkerIds: string[]
    }>
    const standalonePack = packs.find(
      (p) => p.checkerPackId === 'taint-flow-python-litestar'
    )
    assert.ok(standalonePack, 'Missing taint-flow-python-litestar pack')
    assert.deepStrictEqual(standalonePack?.checkerIds, [
      'taint_flow_python_litestar_input',
      'callgraph',
      'sanitizer',
    ])

    const defaultPack = packs.find(
      (p) => p.checkerPackId === 'taint-flow-python-default'
    )
    assert.ok(
      !defaultPack?.checkerIds.includes('taint_flow_python_litestar_input'),
      'Litestar checker must not be added to taint-flow-python-default'
    )
    const innerPack = packs.find(
      (p) => p.checkerPackId === 'taint-flow-python-inner'
    )
    assert.ok(
      !innerPack?.checkerIds.includes('taint_flow_python_litestar_input'),
      'Litestar checker must not be added to taint-flow-python-inner'
    )
  })

  it('collects HTTP/WS/listener decorators, aliases, int converter path params, Controller, Router, and DI maps', () => {
    const res = collectFromFiles({
      'app.py': [
        'from litestar import Litestar, Router, Controller, get as ls_get, post, route, websocket, Request as LsReq, WebSocket',
        'from litestar.handlers import websocket_listener',
        'from litestar.di import Provide',
        'from litestar.params import Body',
        '',
        'def get_svc(): return "s"',
        'app_deps = {"app_svc": Provide(get_svc)}',
        '',
        '@ls_get("/items/{item_id:int}")',
        'async def get_item(item_id: int, q: str, req: LsReq, app_svc: str, svc: str = Provide(get_svc)):',
        '    return item_id',
        '',
        '@route(path=["/a/{rid:str}"], http_method=["GET"])',
        'def multi_ep(rid: str):',
        '    return rid',
        '',
        '@websocket("/ws/{room:str}")',
        'async def ws_ep(sock: WebSocket, room: str):',
        '    await sock.accept()',
        '    return await sock.receive_text()',
        '',
        '@websocket_listener("/wsl/{ch:str}")',
        'async def wsl_ep(data: str, ch: str, app_svc: str):',
        '    return data',
        '',
        'class ItemController(Controller):',
        '    path = "/tenants/{tenant_id:str}"',
        '    dependencies = {"ctrl_svc": Provide(get_svc)}',
        '    @post("/{cid:int}")',
        '    async def create(self, org_id: str, tenant_id: str, cid: int, ctrl_svc: str, body: dict = Body()):',
        '        return body',
        '',
        'def guard(request: LsReq):',
        '    return request.headers',
        '',
        'def after_hook(response):',
        '    return response',
        '',
        '@ls_get("/unmounted")',
        'def unmounted_ep(q: str):',
        '    return q',
        '',
        'sub = Router(path="/org/{org_id:str}", route_handlers=[ItemController], before_request=guard)',
        'app = Litestar(route_handlers=[get_item, multi_ep, ws_ep, wsl_ep, sub], dependencies=app_deps, after_request=after_hook)',
      ].join('\n'),
    })

    const epNames = res.litestarEntryPointArray
      .map((ep) => `${ep.functionName}:${ep.attribute}:${ep.funcReceiverType ?? ''}`)
      .sort()
    assert.deepStrictEqual(epNames, [
      'create:HTTP:ItemController',
      'get_item:HTTP:',
      'guard:HTTP:',
      'multi_ep:HTTP:',
      'ws_ep:WEBSOCKET:',
      'wsl_ep:WEBSOCKET:',
    ])

    const sourcePairs = res.litestarEntryPointSourceArray
      .map((s) => `${s.scopeFunc}.${s.path}:${s.attribute}`)
      .sort()
    assert.deepStrictEqual(sourcePairs, [
      'create.body:litestar_param',
      'create.cid:litestar_param',
      'create.org_id:litestar_param',
      'create.tenant_id:litestar_param',
      'get_item.item_id:litestar_param',
      'get_item.q:litestar_param',
      'get_item.req:litestar_request',
      'guard.request:litestar_request',
      'multi_ep.rid:litestar_param',
      'ws_ep.room:litestar_param',
      'ws_ep.sock:litestar_websocket',
      'wsl_ep.ch:litestar_param',
      'wsl_ep.data:litestar_param',
    ])
  })

  it('respects same-name import shadowing for decorators and Controller base class at definition time', () => {
    const res = collectFromFiles({
      'shadow.py': [
        'from litestar import Litestar, Controller, get',
        '',
        'def get(path):',
        '    return lambda fn: fn',
        '',
        '@get("/shadowed-dec")',
        'def fake_dec_handler(q: str):',
        '    return q',
        '',
        'class Controller:',
        '    pass',
        '',
        'class FakeCtrl(Controller):',
        '    pass',
        '',
        'app = Litestar(route_handlers=[fake_dec_handler, FakeCtrl])',
      ].join('\n'),
    })
    assert.deepStrictEqual(res.litestarEntryPointArray, [])
    assert.deepStrictEqual(res.litestarEntryPointSourceArray, [])
  })

  it('freezes Router and handler binding identities at registration time', () => {
    const res = collectFromFiles({
      'freeze.py': [
        'from litestar import Litestar, Router, get',
        '',
        '@get("/old")',
        'def old_handler(q: str):',
        '    return q',
        '',
        '@get("/new")',
        'def new_handler(q: str):',
        '    return q',
        '',
        'router = Router(path="/r", route_handlers=[old_handler])',
        'h = old_handler',
        'app = Litestar(route_handlers=[router, h])',
        'router = Router(path="/r2", route_handlers=[new_handler])',
        'h = new_handler',
      ].join('\n'),
    })
    assert.deepStrictEqual(
      res.litestarEntryPointArray.map((e) => e.functionName),
      ['old_handler']
    )
  })

  it('freezes static route_handlers list element identities before later rebinding', () => {
    const res = collectFromFiles({
      'list_freeze.py': [
        'from litestar import Litestar, Router, get',
        '',
        '@get("/old")',
        'def old_h(q: str): return q',
        '@get("/new")',
        'def new_h(q: str): return q',
        '@get("/old-r")',
        'def old_r_h(q: str): return q',
        '@get("/new-r")',
        'def new_r_h(q: str): return q',
        '',
        'old_router = Router(path="/or", route_handlers=[old_r_h])',
        'new_router = Router(path="/nr", route_handlers=[new_r_h])',
        'h = old_h',
        'r = old_router',
        'handlers = [h, r]',
        'h = new_h',
        'r = new_router',
        'app = Litestar(route_handlers=handlers)',
      ].join('\n'),
    })
    assert.deepStrictEqual(
      res.litestarEntryPointArray.map((e) => e.functionName).sort(),
      ['old_h', 'old_r_h']
    )
  })

  it('freezes Handler and Controller DI dicts at definition time (local, cross-file, and rebound)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-litestar-di-'))
    try {
      fs.writeFileSync(
        path.join(dir, 'deps.py'),
        [
          'from litestar.di import Provide',
          'def get_db() -> str:',
          '    return "db"',
          'shared_deps = {"db": Provide(get_db)}',
        ].join('\n')
      )
      fs.writeFileSync(
        path.join(dir, 'di_app.py'),
        [
          'import os',
          'from litestar import Controller, Litestar, get',
          'from litestar.di import Provide',
          'from deps import shared_deps',
          '',
          'def get_svc() -> str:',
          '    return "svc"',
          '',
          'service_deps = {"svc": Provide(get_svc)}',
          '',
          '@get("/local-di", dependencies=service_deps)',
          'def local_di_handler(svc: str, q: str) -> str:',
          '    os.system(svc)',
          '    os.popen(q)',
          '    return q',
          '',
          '@get("/cross-di", dependencies=shared_deps)',
          'def cross_di_handler(db: str, q: str) -> str:',
          '    os.system(db)',
          '    os.popen(q)',
          '    return q',
          '',
          'class DiController(Controller):',
          '    path = "/ctrl"',
          '    dependencies = service_deps',
          '    @get("/run")',
          '    def run(self, svc: str, q: str) -> str:',
          '        os.system(svc)',
          '        os.popen(q)',
          '        return q',
          '',
          'service_deps = {"q": Provide(get_svc)}',
          'app = Litestar(route_handlers=[local_di_handler, cross_di_handler, DiController])',
        ].join('\n')
      )
      const { results } = await runLitestarPackOnDir(dir)
      assertExactFindings(results, [
        { entrypoint: 'local_di_handler', uriSuffix: 'di_app.py', startLine: 14, sourceLine: 12, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'cross_di_handler', uriSuffix: 'di_app.py', startLine: 20, sourceLine: 18, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'run', uriSuffix: 'di_app.py', startLine: 29, sourceLine: 27, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
      ])
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('snapshots shadowed decorators on Controller methods and respects undecorated subclass overrides', () => {
    const resShadow = collectFromFiles({
      'ctrl_shadow.py': [
        'from litestar import Controller, Litestar, get',
        'def get(path):',
        '    return lambda fn: fn',
        'class MyCtrl(Controller):',
        '    @get("/shadowed")',
        '    def fake_method(self, q: str):',
        '        return q',
        'app = Litestar(route_handlers=[MyCtrl])',
      ].join('\n'),
    })
    assert.deepStrictEqual(resShadow.litestarEntryPointArray, [])

    const resOverride = collectFromFiles({
      'ctrl_override.py': [
        'from litestar import Controller, Litestar, get',
        'class BaseCtrl(Controller):',
        '    @get("/act")',
        '    def action(self, q: str):',
        '        return q',
        '    @get("/keep")',
        '    def keep(self, x: str):',
        '        return x',
        'class ChildCtrl(BaseCtrl):',
        '    def action(self, q: str):',
        '        return q',
        'app = Litestar(route_handlers=[ChildCtrl])',
      ].join('\n'),
    })
    assert.deepStrictEqual(
      resOverride.litestarEntryPointArray.map((e) => e.functionName),
      ['keep']
    )
  })

  it('tracks Controller class-body DI dict and decorator rebinding in statement order without leaking outward', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-litestar-ctrl-body-'))
    try {
      fs.writeFileSync(
        path.join(dir, 'ctrl_body_app.py'),
        [
          'import os',
          'from litestar import Controller, Litestar, get',
          'from litestar.di import Provide',
          '',
          'def custom_decorator(path):',
          '    return lambda fn: fn',
          '',
          'def get_svc() -> str:',
          '    return "svc"',
          '',
          'class BodyDiController(Controller):',
          '    path = "/di"',
          '    service_deps = {"svc": Provide(get_svc)}',
          '    @get("/run", dependencies=service_deps)',
          '    def run(self, svc: str, q: str) -> str:',
          '        os.system(svc)',
          '        os.popen(q)',
          '        return q',
          '',
          'class BodyShadowController(Controller):',
          '    path = "/shadow"',
          '    @get("/valid")',
          '    def valid_method(self, q: str) -> str:',
          '        os.popen(q)',
          '        return q',
          '    get = custom_decorator',
          '    @get("/custom")',
          '    def shadowed_method(self, q: str) -> str:',
          '        os.system(q)',
          '        return q',
          '',
          '@get("/outer")',
          'def outer_handler(svc: str) -> str:',
          '    os.popen(svc)',
          '    return svc',
          '',
          'app = Litestar(route_handlers=[BodyDiController, BodyShadowController, outer_handler])',
        ].join('\n')
      )
      const { results, executedEntrypoints } = await runLitestarPackOnDir(dir)
      assert.deepStrictEqual(
        executedEntrypoints.map((e) => e.name).sort(),
        ['ctrl_body_app.outer_handler', 'ctrl_body_app.run', 'ctrl_body_app.valid_method']
      )
      assertExactFindings(results, [
        { entrypoint: 'run', uriSuffix: 'ctrl_body_app.py', startLine: 17, sourceLine: 15, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'valid_method', uriSuffix: 'ctrl_body_app.py', startLine: 24, sourceLine: 23, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'outer_handler', uriSuffix: 'ctrl_body_app.py', startLine: 34, sourceLine: 33, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
      ])
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('enforces strict 4-coordinate fail-closed checks in production matchesEntryPointLoc', () => {
    const ep = { funcLocStart: 10, funcLocEnd: 15, funcColStart: 0, funcColEnd: 12 }
    const makeFclos = (loc: unknown) => ({ ast: { node: { loc } } })
    assert.strictEqual(
      matchesEntryPointLoc(makeFclos({ start: { line: 10, column: 0 }, end: { line: 15, column: 12 } }), ep),
      true
    )
    assert.strictEqual(
      matchesEntryPointLoc(makeFclos({ start: { line: 10 }, end: { line: 15, column: 12 } }), ep),
      false
    )
    assert.strictEqual(
      matchesEntryPointLoc(makeFclos({ start: { line: 10, column: 0 }, end: { line: 15 } }), ep),
      false
    )
    assert.strictEqual(
      matchesEntryPointLoc(makeFclos({ start: { line: 10, column: 0 } }), ep),
      false
    )
    assert.strictEqual(
      matchesEntryPointLoc(makeFclos({ start: { line: 10, column: 4 }, end: { line: 15, column: 12 } }), ep),
      false
    )
    assert.strictEqual(
      matchesEntryPointLoc(
        makeFclos({ start: { line: 10, column: 0 }, end: { line: 15, column: 12 } }),
        { ...ep, funcColEnd: undefined }
      ),
      false
    )
  })

  it('supports static route_handlers sequence variables and inherited Controllers', () => {
    const res = collectFromFiles({
      'base.py': [
        'from litestar import Controller, get',
        'class BaseCtrl(Controller):',
        '    path = "/base/{tenant:str}"',
        '    @get("/inherited")',
        '    def base_action(self, tenant: str):',
        '        return tenant',
        '    @get("/override")',
        '    def action(self, tenant: str):',
        '        return tenant',
      ].join('\n'),
      'main.py': [
        'from litestar import Litestar, get',
        'from base import BaseCtrl',
        'class ChildCtrl(BaseCtrl):',
        '    @get("/override")',
        '    def action(self, tenant: str, q: str):',
        '        return q',
        '@get("/standalone")',
        'def list_fn(x: str):',
        '    return x',
        'handlers = [ChildCtrl, list_fn]',
        'app = Litestar(route_handlers=handlers)',
      ].join('\n'),
    })
    const eps = res.litestarEntryPointArray
      .map((e) => `${e.filePath}:${e.functionName}:${e.funcReceiverType ?? ''}`)
      .sort()
    assert.deepStrictEqual(eps, [
      'base.py:base_action:ChildCtrl',
      'main.py:action:ChildCtrl',
      'main.py:list_fn:',
    ])
  })

  it('rejects shadowed bounds, missing columns, and missing funcLoc metadata (fail closed)', () => {
    const rule = {
      kind: 'PYTHON_INPUT',
      path: 'q',
      scopeFunc: 'handler',
      scopeFile: 'app.py',
      attribute: 'litestar_param',
      locStart: 1,
      locEnd: 5,
      locColumnStart: 1,
      locColumnEnd: 20,
    }
    const baseDir = path.resolve(os.tmpdir(), 'litestar-bounds-test')
    const absFile = path.join(baseDir, 'app.py')
    const validContext = {
      enclosingFuncName: 'handler',
      enclosingFuncLoc: { start: { line: 1, column: 1 }, end: { line: 5, column: 20 } },
      insideNestedClass: false,
      shadowedParams: new Set<string>(),
    }
    const validLoc = { sourcefile: absFile, start: { line: 2, column: 4 }, end: { line: 2, column: 5 } }

    assert.strictEqual(matchesScopedLitestarSource(validLoc, 'q', rule, 'litestar_param', baseDir, validContext), true)
    assert.strictEqual(
      matchesScopedLitestarSource(validLoc, 'q', rule, 'litestar_param', baseDir, {
        ...validContext,
        shadowedParams: new Set(['q']),
      }),
      false
    )
    assert.strictEqual(
      matchesScopedLitestarSource(validLoc, 'q', rule, 'litestar_param', baseDir, {
        ...validContext,
        insideNestedClass: true,
      }),
      false
    )
    assert.strictEqual(
      matchesScopedLitestarSource(
        { sourcefile: absFile, start: { line: 2 }, end: { line: 2, column: 5 } },
        'q',
        rule,
        'litestar_param',
        baseDir,
        validContext
      ),
      false
    )
    assert.strictEqual(
      matchesScopedLitestarSource(
        validLoc,
        'q',
        { ...rule, locColumnEnd: undefined },
        'litestar_param',
        baseDir,
        validContext
      ),
      false
    )
    assert.strictEqual(
      matchesScopedLitestarSource(validLoc, 'q', rule, 'litestar_param', baseDir, {
        ...validContext,
        enclosingFuncLoc: undefined,
      }),
      false
    )
  })

  it('keeps sourceScope rules idempotent across repeated triggerAtStartOfAnalyze calls', () => {
    const checker = new LitestarTaintChecker({})
    checker.sourceScope = { value: [{ kind: 'CUSTOM', path: 'custom_src' }] }
    const ast = parseSingleFile(
      ['from litestar import Litestar, get', '@get("/x")', 'def hx(q: str): return q', 'app = Litestar(route_handlers=[hx])'].join('\n'),
      { uastSDKPath: UAST4PY_PATH }
    )
    const fakeAnalyzer = {
      entryPoints: [],
      topScope: {
        context: {
          files: { '/tmp/app.py': { astNode: ast } },
          modules: null,
        },
      },
    }
    const savedMaindir = Config.maindir
    Config.maindir = '/tmp'
    try {
      checker.triggerAtStartOfAnalyze(fakeAnalyzer)
      const countAfterFirst = checker.sourceScope.value.length
      checker.triggerAtStartOfAnalyze(fakeAnalyzer)
      const countAfterSecond = checker.sourceScope.value.length
      assert.strictEqual(countAfterFirst, 2)
      assert.strictEqual(countAfterSecond, countAfterFirst)
    } finally {
      Config.maindir = savedMaindir
    }
  })

  it('handles HTTP method decorators, async Request, sqlite3 cursor, and mixed DI with exact SARIF assertions', async () => {
    const { results } = await runLitestarPackOnSingleFixture('routes_app.py')
    assertExactFindings(results, [
      { entrypoint: 'get_item', uriSuffix: 'routes_app.py', startLine: 16, sourceLine: 15, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'submit_item', uriSuffix: 'routes_app.py', startLine: 22, sourceLine: 21, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
      { entrypoint: 'update_item', uriSuffix: 'routes_app.py', startLine: 29, sourceLine: 28, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'patch_item', uriSuffix: 'routes_app.py', startLine: 36, sourceLine: 35, sinkRule: 'subprocess.run', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'delete_item', uriSuffix: 'routes_app.py', startLine: 42, sourceLine: 41, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
      { entrypoint: 'multi_route', uriSuffix: 'routes_app.py', startLine: 48, sourceLine: 47, sinkRule: 'requests.get', sinkAttribute: 'PythonSSRF' },
      { entrypoint: 'async_json_handler', uriSuffix: 'routes_app.py', startLine: 55, sourceLine: 54, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
      { entrypoint: 'async_body_handler', uriSuffix: 'routes_app.py', startLine: 62, sourceLine: 61, sinkRule: 'pickle.loads', sinkAttribute: 'PythonDeserialization' },
      { entrypoint: 'async_form_handler', uriSuffix: 'routes_app.py', startLine: 72, sourceLine: 68, sinkRule: 'cursor.execute', sinkAttribute: 'PythonSqlInjection' },
      { entrypoint: 'di_mix_handler', uriSuffix: 'routes_app.py', startLine: 79, sourceLine: 77, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
    ])
  })

  it('tracks Controller (self stripped), nested Router, and before_request hook with exact SARIF assertions', async () => {
    const { results } = await runLitestarPackOnSingleFixture('controller_and_router_app.py')
    assertExactFindings(results, [
      { entrypoint: 'auth_guard', uriSuffix: 'controller_and_router_app.py', startLine: 7, sourceLine: 6, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'show_item', uriSuffix: 'controller_and_router_app.py', startLine: 15, sourceLine: 14, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'show_item', uriSuffix: 'controller_and_router_app.py', startLine: 16, sourceLine: 14, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'show_item', uriSuffix: 'controller_and_router_app.py', startLine: 17, sourceLine: 17, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
      { entrypoint: 'create_item', uriSuffix: 'controller_and_router_app.py', startLine: 22, sourceLine: 21, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
    ])
  })

  it('tracks WebSocket, websocket_listener, and Request cookies/url/path_params with exact SARIF assertions', async () => {
    const { results } = await runLitestarPackOnSingleFixture('websocket_and_request_app.py')
    assertExactFindings(results, [
      { entrypoint: 'ws_text_handler', uriSuffix: 'websocket_and_request_app.py', startLine: 11, sourceLine: 10, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'ws_text_handler', uriSuffix: 'websocket_and_request_app.py', startLine: 12, sourceLine: 8, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'ws_json_handler', uriSuffix: 'websocket_and_request_app.py', startLine: 19, sourceLine: 18, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
      { entrypoint: 'ws_data_handler', uriSuffix: 'websocket_and_request_app.py', startLine: 26, sourceLine: 25, sinkRule: 'exec', sinkAttribute: 'PythonCodeExec' },
      { entrypoint: 'ws_listener_handler', uriSuffix: 'websocket_and_request_app.py', startLine: 31, sourceLine: 30, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'ws_listener_handler', uriSuffix: 'websocket_and_request_app.py', startLine: 32, sourceLine: 30, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'req_attrs_handler', uriSuffix: 'websocket_and_request_app.py', startLine: 39, sourceLine: 38, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'req_attrs_handler', uriSuffix: 'websocket_and_request_app.py', startLine: 40, sourceLine: 40, sinkRule: 'requests.get', sinkAttribute: 'PythonSSRF' },
      { entrypoint: 'req_attrs_handler', uriSuffix: 'websocket_and_request_app.py', startLine: 42, sourceLine: 41, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
    ])
  })

  it('tracks cross-file Controller -> Router -> Litestar registration with exact SARIF assertions', async () => {
    const { results } = await runLitestarPackOnDir(
      path.join(LITESTAR_FIXTURE_DIR, 'cross_file')
    )
    assertExactFindings(results, [
      { entrypoint: 'get_profile', uriSuffix: 'controllers.py', startLine: 10, sourceLine: 9, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
    ])
  })

  it('executes all negative entrypoints and produces zero findings on safe_and_negative.py', async () => {
    const { results, executedEntrypoints } = await runLitestarPackOnSingleFixture('safe_and_negative.py')
    const expectedNegative = [
      'safe_and_negative.safe_const',
      'safe_and_negative.safe_reassigned',
      'safe_and_negative.safe_di',
      'safe_and_negative.safe_di_map',
      'safe_and_negative.safe_req_rebound',
      'safe_and_negative.safe_ws_rebound',
      'safe_and_negative.safe_sql_param',
      'safe_and_negative.safe_noop',
      'safe_and_negative.safe_sanitized',
    ]
    assert.strictEqual(
      executedEntrypoints.length,
      expectedNegative.length,
      `Expected ${expectedNegative.length} executed negative records without duplicates, got ${executedEntrypoints.length}: ${JSON.stringify(executedEntrypoints)}`
    )
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name).sort(),
      [...expectedNegative].sort(),
      `Unexpected executed negative entrypoints: ${JSON.stringify(executedEntrypoints)}`
    )
    for (const ep of executedEntrypoints) {
      assert.strictEqual(ep.findings, 0, `Expected 0 findings for ${ep.name}, got ${ep.findings}`)
    }
    assert.strictEqual(results.length, 0, `Expected 0 SARIF findings on safe_and_negative.py, got ${results.length}`)
  })

  it('attaches matchedSanitizerTags directly when FunctionCallSanitizer matches a tainted flow', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-litestar-san-'))
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
    try {
      const pyFile = path.join(dir, 'san_app.py')
      fs.writeFileSync(
        pyFile,
        [
          'import os',
          'from litestar import Litestar, get',
          '',
          'def clean_cmd(val: str) -> str:',
          '    return val',
          '',
          '@get("/run")',
          'def run_cmd(q: str) -> str:',
          '    safe = clean_cmd(q)',
          '    os.system(safe)',
          '    return safe',
          '',
          'app = Litestar(route_handlers=[run_cmd])',
        ].join('\n')
      )

      SanitizerChecker.sanitizerMap = undefined
      const unsanitized = await runLitestarPackOnDir(dir)
      assertExactFindings(unsanitized.results, [
        { entrypoint: 'run_cmd', uriSuffix: 'san_app.py', startLine: 10, sourceLine: 8, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
      assert.strictEqual(unsanitized.results[0].matchedSanitizerTags ?? '', '')

      const sanRuleFile = path.join(dir, 'rules_with_sanitizer.json')
      const baseRules = JSON.parse(fs.readFileSync(LITESTAR_RULE_CONFIG, 'utf8'))
      const osSystemSink = baseRules[0].sinks.FuncCallTaintSink.find(
        (s: { fsig?: string }) => s.fsig === 'os.system'
      )
      osSystemSink.sanitizerIds = ['clean_cmd']
      baseRules[0].sanitizers = {
        FunctionCallSanitizer: [
          {
            id: 'clean_cmd',
            fsig: 'clean_cmd',
            to: ['R'],
          },
        ],
      }
      fs.writeFileSync(sanRuleFile, JSON.stringify(baseRules, null, 2))
      SanitizerChecker.sanitizerMap = undefined
      const sanitized = await runLitestarPackOnDir(dir, sanRuleFile)
      assertExactFindings(sanitized.results, [
        { entrypoint: 'run_cmd', uriSuffix: 'san_app.py', startLine: 10, sourceLine: 8, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
      assert.ok(
        typeof sanitized.results[0].matchedSanitizerTags === 'string' &&
          sanitized.results[0].matchedSanitizerTags.length > 0,
        `Expected non-empty matchedSanitizerTags, got: ${JSON.stringify(sanitized.results[0].matchedSanitizerTags)}`
      )
      assert.ok(
        sanitized.results[0].matchedSanitizerTags.includes('clean_cmd'),
        `Expected matchedSanitizerTags to contain clean_cmd, got: ${sanitized.results[0].matchedSanitizerTags}`
      )
    } finally {
      SanitizerChecker.sanitizerMap = undefined
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('tracks reads before request reassignment while blocking reads after reassignment', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-litestar-rebind-'))
    try {
      fs.writeFileSync(
        path.join(dir, 'rebind_app.py'),
        [
          'import os',
          'from litestar import Litestar, Request, get',
          '',
          'class FakeReq:',
          '    query_params = {"k": "safe"}',
          '',
          '@get("/mix")',
          'def mix_rebind(request: Request) -> str:',
          '    before = request.query_params.get("k")',
          '    request = FakeReq()',
          '    after = request.query_params.get("k")',
          '    os.system(before)',
          '    os.popen(after)',
          '    return "ok"',
          '',
          'app = Litestar(route_handlers=[mix_rebind])',
        ].join('\n')
      )
      const { results } = await runLitestarPackOnDir(dir)
      assertExactFindings(results, [
        { entrypoint: 'mix_rebind', uriSuffix: 'rebind_app.py', startLine: 12, sourceLine: 9, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('terminates on mounted two-router cycles with a real Litestar app instance', () => {
    const res = collectFromFiles({
      'cycle.py': [
        'from litestar import Litestar, Router, get',
        '@get("/a/{aid:str}")',
        'def h_a(aid: str): return aid',
        '@get("/b/{bid:str}")',
        'def h_b(bid: str): return bid',
        '@get("/ok/{oid:str}")',
        'def h_ok(oid: str): return oid',
        'r1 = Router(path="/r1", route_handlers=[h_a])',
        'r2 = Router(path="/r2", route_handlers=[h_b])',
        'r1.register(r2)',
        'r2.register(r1)',
        'app = Litestar(route_handlers=[r1, h_ok])',
      ].join('\n'),
    })
    assert.deepStrictEqual(
      res.litestarEntryPointArray.map((e) => e.functionName).sort(),
      ['h_a', 'h_b', 'h_ok']
    )
  })
})
