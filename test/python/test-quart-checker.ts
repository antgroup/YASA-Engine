import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { parseSingleFile } = require('../../src/engine/parser/python/python-ast-builder') as {
  parseSingleFile: (code: string, options: { uastSDKPath: string }) => Record<string, unknown>
}
const { findQuartEntryPointAndSource } =
  require('../../src/engine/analyzer/python/quart/entrypoint-collector/quart-entrypoint') as {
    findQuartEntryPointAndSource: (
      files: Record<string, unknown>,
      dir: string
    ) => {
      quartEntryPointArray: Array<{
        filePath?: string
        functionName?: string
        attribute?: string
        funcLocStart?: number
        funcLocEnd?: number
        funcColStart?: number
        funcColEnd?: number
        funcReceiverType?: string
      }>
      quartEntryPointSourceArray: Array<{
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
      quartBlueprintRegistrations: string[]
    }
  }
const { extractQuartUriPathParams, matchesEntryPointLoc, matchesScopedQuartSource } =
  require('../../src/checker/taint/python/quart-util') as {
    extractQuartUriPathParams: (uri: string | null | undefined) => Set<string>
    matchesEntryPointLoc: (fclos: unknown, entryPoint: unknown) => boolean
    matchesScopedQuartSource: (
      nodeLoc: unknown,
      identName: string,
      rule: Record<string, unknown>,
      expectedAttr: string,
      baseDir: string,
      context: unknown
    ) => boolean
  }
const QuartTaintChecker = require('../../src/checker/taint/python/quart-taint-checker') as new (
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
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')
const QUART_RULE_CONFIG = path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_python_quart.json')
const QUART_FIXTURE_DIR = path.join(REPO_ROOT, 'test/python/fixtures/quart')
const CHECKER_PACK_CONFIG = path.join(REPO_ROOT, 'resource/checker/checker-pack-config.json')
const CHECKER_CONFIG = path.join(REPO_ROOT, 'resource/checker/checker-config.json')

interface SarifLocationNode {
  location?: {
    message?: { text?: string }
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: {
        startLine?: number
        snippet?: { text?: string }
      }
    }
  }
}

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
      locations?: SarifLocationNode[]
    }>
  }>
}

interface ExpectedFinding {
  entrypoint: string
  uriSuffix: string
  sourceUriSuffix?: string
  startLine: number
  sourceLine: number
  sinkRule: string
  sinkAttribute: string
}

interface ExecutedEntrypointInfo {
  name: string
  findings: number
}

function assignSourceFile(node: unknown, sourcefile: string): void {
  if (!node || typeof node !== 'object') return
  if (Array.isArray(node)) {
    for (const item of node) assignSourceFile(item, sourcefile)
    return
  }
  const obj = node as Record<string, unknown>
  if (obj.loc && typeof obj.loc === 'object') {
    const loc = obj.loc as Record<string, unknown>
    if (loc.sourcefile) loc.sourcefile = sourcefile
  }
  for (const [k, v] of Object.entries(obj)) {
    if (k === 'loc' || k === 'parent') continue
    if (v && typeof v === 'object') assignSourceFile(v, sourcefile)
  }
}

function parseFixtureFiles(relPaths: string[], rootDir: string = QUART_FIXTURE_DIR): Record<string, unknown> {
  const map: Record<string, unknown> = {}
  for (const rel of relPaths) {
    const abs = path.join(rootDir, rel)
    const code = fs.readFileSync(abs, 'utf8')
    const ast = parseSingleFile(code, { uastSDKPath: UAST4PY_PATH }) as Record<string, unknown>
    assignSourceFile(ast, abs)
    map[abs] = ast
  }
  return map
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

async function runQuartPackOnDir(
  sourceDir: string,
  ruleConfigFile: string = QUART_RULE_CONFIG
): Promise<{ results: SarifResult[]; raw: Record<string, unknown>; executedEntrypoints: ExecutedEntrypointInfo[] }> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-quart-report-'))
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
  const prevCwd = process.cwd()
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
    process.chdir(REPO_ROOT)
    await execute(
      null,
      [
        sourceDir,
        '--ruleConfigFile',
        ruleConfigFile,
        '--report',
        reportDir,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerPackIds',
        'taint-flow-python-quart',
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
    const summaryLine = executedEntrypoints.map((ep) => `${ep.name}:findings=${ep.findings}`).join(', ')
    origStdoutWrite(`[ep-summary] ${path.basename(sourceDir)} => ${summaryLine || 'none'}\n`)
    const sarifPath = path.join(reportDir, 'report.sarif')
    if (!fs.existsSync(sarifPath)) {
      const totalFindings = executedEntrypoints.reduce((sum, ep) => sum + ep.findings, 0)
      assert.strictEqual(
        totalFindings,
        0,
        `Missing report.sarif while executed entrypoints reported ${totalFindings} findings`
      )
      return { results: [], raw: {}, executedEntrypoints }
    }
    const raw = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
      runs?: Array<{ results?: SarifResult[] }>
    }
    assert.ok(Array.isArray(raw.runs) && raw.runs.length > 0, 'Expected non-empty SARIF runs array')
    assert.ok(Array.isArray(raw.runs[0].results), 'Expected SARIF runs[0].results array')
    return { results: raw.runs[0].results ?? [], raw: raw as Record<string, unknown>, executedEntrypoints }
  } finally {
    console.log = origLog
    console.info = origInfo
    process.stdout.write = origStdoutWrite
    process.chdir(prevCwd)
    Object.assign(Config, savedConfig)
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

function getSinkInfo(r: SarifResult): { sinkRule?: string; sinkAttribute?: string[] | string } {
  return r.sinkInfo ?? r.properties?.sinkInfo ?? {}
}

function normalizeAttr(attr: string[] | string | undefined): string {
  if (Array.isArray(attr)) return attr.join(',')
  return attr ?? ''
}

function getFlowMeta(r: SarifResult): {
  firstLine?: number
  lastLine?: number
  firstUri: string
  firstSnippet: string
  lastSnippet: string
} {
  const locs = r.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  if (locs.length === 0) return { firstUri: '', firstSnippet: '', lastSnippet: '' }
  const first = locs[0]?.location
  const last = locs[locs.length - 1]?.location
  return {
    firstLine: first?.physicalLocation?.region?.startLine,
    lastLine: last?.physicalLocation?.region?.startLine,
    firstUri: (first?.physicalLocation?.artifactLocation?.uri ?? '').replace(/\\/g, '/'),
    firstSnippet: first?.physicalLocation?.region?.snippet?.text ?? '',
    lastSnippet: last?.physicalLocation?.region?.snippet?.text ?? '',
  }
}

function getResultUri(r: SarifResult): string {
  return (r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '').replace(/\\/g, '/')
}

function getResultLine(r: SarifResult): number | undefined {
  return r.locations?.[0]?.physicalLocation?.region?.startLine
}

function summarizeResults(results: SarifResult[]): string {
  return JSON.stringify(
    results.map((r) => ({
      ep: r.entrypoint?.functionName,
      uri: getResultUri(r),
      line: getResultLine(r),
      flow: getFlowMeta(r),
      sinkInfo: getSinkInfo(r),
      san: r.matchedSanitizerTags,
    })),
    null,
    2
  )
}

function assertExactFindings(results: SarifResult[], expected: ExpectedFinding[]): void {
  assert.strictEqual(
    results.length,
    expected.length,
    `Expected ${expected.length} findings, got ${results.length}:\n${summarizeResults(results)}`
  )
  const usedIndices = new Set<number>()
  for (const exp of expected) {
    const expSrcUri = exp.sourceUriSuffix ?? exp.uriSuffix
    const matchIndex = results.findIndex((r, idx) => {
      if (usedIndices.has(idx)) return false
      const uri = getResultUri(r)
      const sinkLine = getResultLine(r)
      const sinkInfo = getSinkInfo(r)
      const flow = getFlowMeta(r)
      const sourceMarkerOk = flow.firstSnippet.includes('SOURCE:')
      const sinkMarkerOk = flow.lastSnippet.includes('SINK:')
      return (
        r.entrypoint?.functionName === exp.entrypoint &&
        uri.endsWith(exp.uriSuffix) &&
        flow.firstUri.endsWith(expSrcUri) &&
        sinkLine === exp.startLine &&
        sinkInfo.sinkRule === exp.sinkRule &&
        normalizeAttr(sinkInfo.sinkAttribute) === exp.sinkAttribute &&
        flow.firstLine === exp.sourceLine &&
        flow.lastLine === exp.startLine &&
        sourceMarkerOk &&
        sinkMarkerOk
      )
    })
    assert.ok(
      matchIndex !== -1,
      `Missing expected finding ${JSON.stringify(exp)}.\nActual findings:\n${summarizeResults(results)}`
    )
    usedIndices.add(matchIndex)
  }
}

function writeTempFiles(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-quart-tmp-'))
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel)
    fs.mkdirSync(path.dirname(abs), { recursive: true })
    fs.writeFileSync(abs, content, 'utf8')
  }
  return dir
}

describe('Python Quart taint analysis checker', function () {
  this.timeout(120000)

  it('registers standalone taint-flow-python-quart pack without mutating default or inner packs', () => {
    const checkers = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8')) as Array<{
      checkerId: string
      checkerPath: string
      demoRuleConfigPath?: string
    }>
    const packs = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8')) as Array<{
      checkerPackId: string
      checkerIds: string[]
    }>

    const quartChecker = checkers.find((c) => c.checkerId === 'taint_flow_python_quart_input')
    assert.ok(quartChecker, 'Expected taint_flow_python_quart_input in checker-config.json')
    assert.strictEqual(quartChecker.checkerPath, 'checker/taint/python/quart-taint-checker.ts')
    assert.strictEqual(quartChecker.demoRuleConfigPath, 'resource/example-rule-config/rule_config_python_quart.json')

    const quartPack = packs.find((p) => p.checkerPackId === 'taint-flow-python-quart')
    assert.ok(quartPack, 'Expected taint-flow-python-quart in checker-pack-config.json')
    assert.deepStrictEqual(quartPack.checkerIds, ['taint_flow_python_quart_input', 'callgraph', 'sanitizer'])

    const defaultPack = packs.find((p) => p.checkerPackId === 'taint-flow-python-default')
    assert.ok(defaultPack && !defaultPack.checkerIds.includes('taint_flow_python_quart_input'))
    const innerPack = packs.find((p) => p.checkerPackId === 'taint-flow-python-inner')
    assert.ok(innerPack && !innerPack.checkerIds.includes('taint_flow_python_quart_input'))
  })

  it('extracts only valid Werkzeug/Quart URI path converters', () => {
    const params = extractQuartUriPathParams(
      '/a/<plain>/b/<string:str_id>/c/<path:file_path>/d/<int:num_id>/e/<float:ratio>/f/<uuid:uid>/g/<any(x,y):kind>/h/<badconv:ignored>/i/<x:y:z>'
    )
    assert.deepStrictEqual(
      [...params].sort(),
      ['file_path', 'kind', 'num_id', 'plain', 'ratio', 'str_id', 'uid'].sort()
    )
    assert.strictEqual(extractQuartUriPathParams('').size, 0)
    assert.strictEqual(extractQuartUriPathParams(null).size, 0)
  })

  it('fails closed when any of the 4 location coordinates is missing or mismatched', () => {
    const baseRule = {
      kind: 'PYTHON_INPUT',
      path: 'quart.request',
      scopeFunc: 'handler',
      scopeFile: 'app.py',
      attribute: 'quart_request',
      locStart: 10,
      locEnd: 14,
      locColumnStart: 1,
      locColumnEnd: 20,
    }
    const validLoc = {
      sourcefile: path.join('/proj', 'app.py'),
      start: { line: 11, column: 5 },
      end: { line: 11, column: 22 },
    }
    const validContext = {
      enclosingFuncName: 'handler',
      enclosingFuncLoc: {
        sourcefile: path.join('/proj', 'app.py'),
        start: { line: 10, column: 1 },
        end: { line: 14, column: 20 },
      },
      insideNestedClass: false,
      shadowedParams: new Set<string>(),
      shadowedProxies: new Set<string>(),
    }

    assert.strictEqual(matchesScopedQuartSource(validLoc, 'quart.request', baseRule, 'quart_request', '/proj', validContext), true)
    assert.strictEqual(
      matchesScopedQuartSource(
        { sourcefile: validLoc.sourcefile, start: { line: 11 }, end: { line: 11, column: 22 } },
        'quart.request',
        baseRule,
        'quart_request',
        '/proj',
        validContext
      ),
      false
    )
    assert.strictEqual(
      matchesScopedQuartSource(validLoc, 'quart.request', { ...baseRule, locColumnEnd: undefined }, 'quart_request', '/proj', validContext),
      false
    )
    assert.strictEqual(
      matchesScopedQuartSource(
        validLoc,
        'quart.request',
        baseRule,
        'quart_request',
        '/proj',
        { ...validContext, insideNestedClass: true }
      ),
      false
    )
    assert.strictEqual(
      matchesScopedQuartSource(
        validLoc,
        'quart.request',
        baseRule,
        'quart_request',
        '/proj',
        { ...validContext, shadowedProxies: new Set(['quart']) }
      ),
      false
    )
    assert.strictEqual(
      matchesScopedQuartSource(
        { sourcefile: validLoc.sourcefile, start: { line: 10, column: 0 }, end: { line: 10, column: 5 } },
        'quart.request',
        baseRule,
        'quart_request',
        '/proj',
        validContext
      ),
      false
    )

    const epMeta = { funcLocStart: 10, funcLocEnd: 14, funcColStart: 1, funcColEnd: 20 }
    const matchingFclos = { ast: { node: { loc: { start: { line: 10, column: 1 }, end: { line: 14, column: 20 } } } } }
    const missingColFclos = { ast: { node: { loc: { start: { line: 10 }, end: { line: 14, column: 20 } } } } }
    assert.strictEqual(matchesEntryPointLoc(matchingFclos, epMeta), true)
    assert.strictEqual(matchesEntryPointLoc(missingColFclos, epMeta), false)
    assert.strictEqual(matchesEntryPointLoc(matchingFclos, { ...epMeta, funcColEnd: undefined }), false)
  })

  it('keeps triggerAtStartOfAnalyze idempotent across repeated invocations', () => {
    const dir = writeTempFiles({
      'app.py': [
        'import os',
        'from quart import Quart, request',
        'app = Quart(__name__)',
        '@app.get("/hi/<name>")',
        'async def hi(name):',
        '    os.system(request.args.get("q", ""))',
      ].join('\n'),
    })
    const savedConfig = { maindir: Config.maindir, entryPointMode: Config.entryPointMode }
    try {
      Config.maindir = dir
      Config.entryPointMode = 'BOTH'
      const astMap = parseFixtureFiles(['app.py'], dir)
      const absFile = path.join(dir, 'app.py')
      const astNode = astMap[absFile] as { body: Array<{ type?: string; id?: { name?: string }; loc?: unknown }> }
      const fnNode = astNode.body.find((s) => s.type === 'FunctionDefinition' && s.id?.name === 'hi')
      assert.ok(fnNode)
      const fakeFclos = { vtype: 'fclos', ast: { node: fnNode, fdef: fnNode }, parent: null }
      const analyzer = {
        topScope: {
          context: {
            files: { [absFile]: { astNode } },
            modules: { _field: { app: fakeFclos } },
          },
        },
        entryPoints: [] as unknown[],
      }
      const checker = new QuartTaintChecker({})
      checker.sourceScope = {
        value: [{ path: 'custom_src', scopeFile: 'all', scopeFunc: 'all', locStart: 'all', locEnd: 'all', kind: 'PYTHON_INPUT' }],
      }
      checker.triggerAtStartOfAnalyze(analyzer)
      const firstEpCount = analyzer.entryPoints.length
      const firstSourceCount = checker.sourceScope.value.length
      assert.strictEqual(firstEpCount, 1)
      checker.triggerAtStartOfAnalyze(analyzer)
      assert.strictEqual(analyzer.entryPoints.length, firstEpCount)
      assert.strictEqual(checker.sourceScope.value.length, firstSourceCount)
    } finally {
      Object.assign(Config, savedConfig)
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('rejects shadowed Quart/MethodView classes, Blueprint rebinding, and collects standalone Blueprints', () => {
    const dir = writeTempFiles({
      'shadow.py': [
        'import os',
        'from quart import Quart, request',
        'from quart.views import MethodView',
        'class Quart:',
        '    def route(self, p):',
        '        return lambda fn: fn',
        'fake = Quart(__name__)',
        '@fake.route("/fake")',
        'async def fake_fn():',
        '    os.system(request.args.get("x", ""))',
      ].join('\n'),
      'shadow_view.py': [
        'import os',
        'from quart import Quart',
        'from quart.views import MethodView',
        'app = Quart(__name__)',
        'class MethodView:',
        '    @classmethod',
        '    def as_view(cls, name):',
        '        return lambda: None',
        'class FakeView(MethodView):',
        '    async def get(self, item_id):',
        '        os.system(item_id)',
        'app.add_url_rule("/v/<item_id>", view_func=FakeView.as_view("fv"))',
      ].join('\n'),
      'rebind_bp.py': [
        'import os',
        'from quart import Quart, Blueprint, request',
        'app = Quart(__name__)',
        'bp = Blueprint("api", __name__)',
        '@bp.get("/mounted")',
        'async def mounted():',
        '    os.system(request.args.get("x", ""))',
        'app.register_blueprint(bp)',
        'bp = Blueprint("later", __name__)',
        '@bp.get("/later-unmounted")',
        'async def later_unmounted():',
        '    os.system(request.args.get("x", ""))',
      ].join('\n'),
      'standalone_bp.py': [
        'import os',
        'from quart import Blueprint',
        'sbp = Blueprint("solo", __name__, url_prefix="/solo/<org>")',
        '@sbp.get("/info")',
        'async def solo_info(org):',
        '    os.system(org)',
      ].join('\n'),
    })
    try {
      assert.strictEqual(findQuartEntryPointAndSource(parseFixtureFiles(['shadow.py'], dir), dir).quartEntryPointArray.length, 0)
      assert.strictEqual(findQuartEntryPointAndSource(parseFixtureFiles(['shadow_view.py'], dir), dir).quartEntryPointArray.length, 0)

      const rebindRes = findQuartEntryPointAndSource(parseFixtureFiles(['rebind_bp.py'], dir), dir)
      assert.deepStrictEqual(rebindRes.quartEntryPointArray.map((e) => e.functionName), ['mounted'])

      const soloRes = findQuartEntryPointAndSource(parseFixtureFiles(['standalone_bp.py'], dir), dir)
      assert.deepStrictEqual(soloRes.quartEntryPointArray.map((e) => e.functionName), ['solo_info'])
      assert.ok(soloRes.quartEntryPointSourceArray.some((s) => s.path === 'org' && s.attribute === 'quart_path_param'))
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('handles Blueprint default url_prefix override, explicit empty prefix, and nested registration', () => {
    const dir = writeTempFiles({
      'bp_override.py': [
        'import os',
        'from quart import Quart, Blueprint',
        'app = Quart(__name__)',
        'bp = Blueprint("api", __name__, url_prefix="/old/<old_id>")',
        '@bp.get("/item")',
        'async def item(new_id):',
        '    os.system(new_id)',
        'app.register_blueprint(bp, url_prefix="/new/<new_id>")',
      ].join('\n'),
      'bp_empty.py': [
        'import os',
        'from quart import Quart, Blueprint',
        'app = Quart(__name__)',
        'bp = Blueprint("api", __name__, url_prefix="/old/<old_id>")',
        '@bp.get("/item")',
        'async def item(old_id="safe"):',
        '    os.system(old_id)',
        'app.register_blueprint(bp, url_prefix="")',
      ].join('\n'),
      'bp_nested.py': [
        'import os',
        'from quart import Quart, Blueprint',
        'app = Quart(__name__)',
        'parent_bp = Blueprint("parent", __name__, url_prefix="/p/<pid>")',
        'child_bp = Blueprint("child", __name__, url_prefix="/old/<old_cid>")',
        '@child_bp.get("/run")',
        'async def child_run(pid, cid):',
        '    os.system(pid + cid)',
        'parent_bp.register_blueprint(child_bp, url_prefix="/c/<cid>")',
        'app.register_blueprint(parent_bp)',
      ].join('\n'),
    })
    try {
      const overrideRes = findQuartEntryPointAndSource(parseFixtureFiles(['bp_override.py'], dir), dir)
      const overridePathParams = overrideRes.quartEntryPointSourceArray
        .filter((s) => s.attribute === 'quart_path_param')
        .map((s) => s.path)
      assert.deepStrictEqual(overridePathParams, ['new_id'])

      const emptyRes = findQuartEntryPointAndSource(parseFixtureFiles(['bp_empty.py'], dir), dir)
      const emptyPathParams = emptyRes.quartEntryPointSourceArray
        .filter((s) => s.attribute === 'quart_path_param')
        .map((s) => s.path)
      assert.deepStrictEqual(emptyPathParams, [])

      const nestedRes = findQuartEntryPointAndSource(parseFixtureFiles(['bp_nested.py'], dir), dir)
      const nestedPathParams = nestedRes.quartEntryPointSourceArray
        .filter((s) => s.attribute === 'quart_path_param')
        .map((s) => s.path)
        .sort()
      assert.deepStrictEqual(nestedPathParams, ['cid', 'pid'])
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('converges across >4-hop cross-file Blueprint forwarding regardless of file order and terminates on Blueprint cycles', () => {
    const chainFiles = [
      'b0.py',
      'b1.py',
      'b2.py',
      'b3.py',
      'b4.py',
      'app.py',
    ]
    const dir = writeTempFiles({
      'b0.py': [
        'import os',
        'from quart import Blueprint, request',
        'bp0 = Blueprint("b0", __name__, url_prefix="/deep/<deep_id>")',
        '@bp0.get("/run")',
        'async def deep_run(deep_id):',
        '    os.system(deep_id)',
      ].join('\n'),
      'b1.py': 'from b0 import bp0 as bp1\n',
      'b2.py': 'from b1 import bp1 as bp2\n',
      'b3.py': 'from b2 import bp2 as bp3\n',
      'b4.py': 'from b3 import bp3 as bp4\n',
      'app.py': [
        'from quart import Quart',
        'from b4 import bp4',
        'app = Quart(__name__)',
        'app.register_blueprint(bp4)',
      ].join('\n'),
      'cycle.py': [
        'import os',
        'from quart import Quart, Blueprint',
        'app = Quart(__name__)',
        'bp_a = Blueprint("a", __name__, url_prefix="/a/<aid>")',
        'bp_b = Blueprint("b", __name__, url_prefix="/b/<bid>")',
        '@bp_a.get("/ha")',
        'async def ha(aid):',
        '    os.system(aid)',
        '@bp_b.get("/hb")',
        'async def hb(aid, bid):',
        '    os.system(bid)',
        'bp_a.register_blueprint(bp_b)',
        'bp_b.register_blueprint(bp_a)',
        'app.register_blueprint(bp_a)',
      ].join('\n'),
    })
    try {
      const forwardMap = parseFixtureFiles(chainFiles, dir)
      const reverseMap = parseFixtureFiles([...chainFiles].reverse(), dir)
      const fwdRes = findQuartEntryPointAndSource(forwardMap, dir)
      const revRes = findQuartEntryPointAndSource(reverseMap, dir)
      assert.deepStrictEqual(fwdRes.quartEntryPointArray.map((e) => e.functionName), ['deep_run'])
      assert.deepStrictEqual(revRes.quartEntryPointArray.map((e) => e.functionName), ['deep_run'])
      assert.ok(fwdRes.quartEntryPointSourceArray.some((s) => s.path === 'deep_id' && s.attribute === 'quart_path_param'))
      assert.ok(revRes.quartEntryPointSourceArray.some((s) => s.path === 'deep_id' && s.attribute === 'quart_path_param'))

      const cycleRes = findQuartEntryPointAndSource(parseFixtureFiles(['cycle.py'], dir), dir)
      assert.deepStrictEqual(cycleRes.quartEntryPointArray.map((e) => e.functionName).sort(), ['ha', 'hb'])
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('filters MethodView methods using static methods= and resolves inheritance overrides', async () => {
    const dir = writeTempFiles({
      'mv_methods.py': [
        'import os',
        'from quart import Quart, request',
        'from quart.views import MethodView',
        'app = Quart(__name__)',
        'class BaseView(MethodView):',
        '    async def get(self, item_id):',
        '        eval(item_id)',
        '    async def post(self, item_id):',
        '        os.popen(item_id)',
        '    async def delete(self, item_id):',
        '        os.system(item_id)',
        'class ChildView(BaseView):',
        '    async def get(self, item_id):',
        '        os.system(item_id)',
        'app.add_url_rule("/only-get/<item_id>", view_func=ChildView.as_view("only_get"), methods=["GET"])',
      ].join('\n'),
    })
    try {
      const col = findQuartEntryPointAndSource(parseFixtureFiles(['mv_methods.py'], dir), dir)
      assert.deepStrictEqual(col.quartEntryPointArray.map((e) => `${e.funcReceiverType}.${e.functionName}`), ['ChildView.get'])
      const { results } = await runQuartPackOnDir(dir)
      assertExactFindings(results, [
        { entrypoint: 'get', uriSuffix: 'mv_methods.py', startLine: 14, sourceLine: 13, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('detects Quart HTTP routes with legal await request.* APIs, alias, qualified proxy, and before_request', async () => {
    const dir = writeTempFiles({
      'r_get_json.py': [
        'from quart import Quart, request',
        'app = Quart(__name__)',
        '@app.post("/json")',
        'async def post_json():',
        '    payload = await request.get_json()',
        '    eval(payload)',
      ].join('\n'),
      'r_json_prop.py': [
        'import os',
        'from quart import Quart, request',
        'app = Quart(__name__)',
        '@app.put("/json-prop")',
        'async def put_json_prop():',
        '    payload = await request.json',
        '    os.popen(payload)',
      ].join('\n'),
      'r_form.py': [
        'import sqlite3',
        'from quart import Quart, request',
        'app = Quart(__name__)',
        '@app.post("/form")',
        'async def post_form():',
        '    conn = sqlite3.connect(":memory:")',
        '    cursor = conn.cursor()',
        '    cursor.execute("CREATE TABLE users (id TEXT, name TEXT)")',
        '    form_data = await request.form',
        '    name = form_data.get("name", "")',
        '    cursor.execute("SELECT * FROM users WHERE name = \'" + name + "\'")',
      ].join('\n'),
      'r_values.py': [
        'from quart import Quart, request',
        'app = Quart(__name__)',
        '@app.post("/values")',
        'async def post_values():',
        '    vals = await request.values',
        '    target = vals.get("file", "")',
        '    open(target)',
      ].join('\n'),
      'r_get_data.py': [
        'import pickle',
        'from quart import Quart, request',
        'app = Quart(__name__)',
        '@app.post("/data")',
        'async def post_data():',
        '    body = await request.get_data()',
        '    pickle.loads(body)',
      ].join('\n'),
      'r_data.py': [
        'import yaml',
        'from quart import Quart, request',
        'app = Quart(__name__)',
        '@app.post("/raw")',
        'async def post_raw():',
        '    raw = await request.data',
        '    yaml.load(raw, Loader=yaml.Loader)',
      ].join('\n'),
      'r_files.py': [
        'from quart import Quart, request',
        'app = Quart(__name__)',
        '@app.post("/files")',
        'async def post_files():',
        '    uploaded = (await request.files)["file"]',
        '    open(uploaded.filename)',
      ].join('\n'),
      'r_attrs.py': [
        'import os',
        'import quart',
        'from quart import Quart, request, request as req',
        'app = Quart(__name__)',
        '@app.get("/alias")',
        'async def get_alias():',
        '    tok = req.cookies.get("sid", "")',
        '    os.system(tok)',
        '@app.get("/qualified")',
        'async def get_qualified():',
        '    hdr = quart.request.headers.get("X-Cmd", "")',
        '    os.system(hdr)',
        '@app.get("/meta/<path:subpath>")',
        'async def get_meta(subpath):',
        '    os.system(subpath)',
        '@app.get("/va/<item>")',
        'async def get_view_args(item):',
        '    val = request.view_args.get("item", "")',
        '    os.system(val)',
        '@app.before_request',
        'async def load_user():',
        '    u = quart.request.headers.get("X-User", "")',
        '    os.system(u)',
      ].join('\n'),
      'r_urls.py': [
        'import requests',
        'from quart import Quart, request',
        'app = Quart(__name__)',
        '@app.get("/url")',
        'async def get_url():',
        '    requests.get(request.url)',
      ].join('\n'),
      'r_full_path.py': [
        'import requests',
        'from quart import Quart, request',
        'app = Quart(__name__)',
        '@app.get("/fp")',
        'async def get_fp():',
        '    requests.post("https://example.com" + request.full_path)',
      ].join('\n'),
    })
    try {
      const { results } = await runQuartPackOnDir(dir)
      assertExactFindings(results, [
        { entrypoint: 'post_json', uriSuffix: 'r_get_json.py', startLine: 6, sourceLine: 5, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'put_json_prop', uriSuffix: 'r_json_prop.py', startLine: 7, sourceLine: 6, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'post_form', uriSuffix: 'r_form.py', startLine: 11, sourceLine: 9, sinkRule: 'cursor.execute', sinkAttribute: 'PythonSqlInjection' },
        { entrypoint: 'post_values', uriSuffix: 'r_values.py', startLine: 7, sourceLine: 5, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
        { entrypoint: 'post_data', uriSuffix: 'r_get_data.py', startLine: 7, sourceLine: 6, sinkRule: 'pickle.loads', sinkAttribute: 'PythonDeserialization' },
        { entrypoint: 'post_raw', uriSuffix: 'r_data.py', startLine: 7, sourceLine: 6, sinkRule: 'yaml.load', sinkAttribute: 'PythonDeserialization' },
        { entrypoint: 'post_files', uriSuffix: 'r_files.py', startLine: 6, sourceLine: 5, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
        { entrypoint: 'get_alias', uriSuffix: 'r_attrs.py', startLine: 8, sourceLine: 7, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'get_qualified', uriSuffix: 'r_attrs.py', startLine: 12, sourceLine: 11, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'get_meta', uriSuffix: 'r_attrs.py', startLine: 15, sourceLine: 14, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'get_view_args', uriSuffix: 'r_attrs.py', startLine: 19, sourceLine: 18, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'load_user', uriSuffix: 'r_attrs.py', startLine: 23, sourceLine: 22, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'get_url', uriSuffix: 'r_urls.py', startLine: 6, sourceLine: 6, sinkRule: 'requests.get', sinkAttribute: 'PythonSSRF' },
        { entrypoint: 'get_fp', uriSuffix: 'r_full_path.py', startLine: 6, sourceLine: 6, sinkRule: 'requests.post', sinkAttribute: 'PythonSSRF' },
      ])
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('detects Quart WebSocket handlers, add_websocket, and before_websocket', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-quart-ws-'))
    try {
      fs.copyFileSync(path.join(QUART_FIXTURE_DIR, 'websocket_app.py'), path.join(dir, 'websocket_app.py'))
      const { results } = await runQuartPackOnDir(dir)
      assertExactFindings(results, [
        { entrypoint: 'ws_echo', uriSuffix: 'websocket_app.py', startLine: 11, sourceLine: 10, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'ws_json', uriSuffix: 'websocket_app.py', startLine: 17, sourceLine: 16, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'ws_meta', uriSuffix: 'websocket_app.py', startLine: 23, sourceLine: 22, sinkRule: 'subprocess.call', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'imp_ws_handler', uriSuffix: 'websocket_app.py', startLine: 28, sourceLine: 27, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'auth_ws', uriSuffix: 'websocket_app.py', startLine: 37, sourceLine: 36, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
      ])
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('detects MethodView subclasses registered via add_url_rule', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-quart-view-'))
    try {
      fs.copyFileSync(path.join(QUART_FIXTURE_DIR, 'views_app.py'), path.join(dir, 'views_app.py'))
      const { results } = await runQuartPackOnDir(dir)
      assertExactFindings(results, [
        { entrypoint: 'get', uriSuffix: 'views_app.py', startLine: 10, sourceLine: 9, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'post', uriSuffix: 'views_app.py', startLine: 15, sourceLine: 14, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
      ])
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('detects cross-file mounted Blueprint (including prefix param) and MethodView routes and excludes unmounted Blueprints', async () => {
    const crossDir = path.join(QUART_FIXTURE_DIR, 'cross_file')
    const { results } = await runQuartPackOnDir(crossDir)
    assertExactFindings(results, [
      { entrypoint: 'bp_run', uriSuffix: 'routes.py', startLine: 10, sourceLine: 9, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'bp_tenant', uriSuffix: 'routes.py', startLine: 16, sourceLine: 15, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'bp_stream', uriSuffix: 'routes.py', startLine: 23, sourceLine: 22, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
      { entrypoint: 'bp_before', uriSuffix: 'routes.py', startLine: 30, sourceLine: 29, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'delete', uriSuffix: 'views.py', startLine: 7, sourceLine: 6, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
    ])
  })

  it('executes expected negative entrypoints with 0 false positives', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-quart-neg-'))
    try {
      const target = path.join(dir, 'safe_and_negative.py')
      fs.copyFileSync(path.join(QUART_FIXTURE_DIR, 'safe_and_negative.py'), target)
      const collected = findQuartEntryPointAndSource(parseFixtureFiles(['safe_and_negative.py'], dir), dir)
      assert.deepStrictEqual(collected.quartEntryPointArray.map((e) => e.functionName).sort(), ['safe_const', 'safe_rebind'])
      const { results, executedEntrypoints } = await runQuartPackOnDir(dir)
      const executedNames = executedEntrypoints.map((e) => e.name.split('.').pop()).sort()
      assert.deepStrictEqual(executedNames, ['safe_const', 'safe_rebind'])
      for (const ep of executedEntrypoints) {
        assert.strictEqual(ep.findings, 0, `Expected 0 findings in negative entrypoint ${ep.name}, got ${ep.findings}`)
      }
      assert.strictEqual(results.length, 0, `Expected 0 findings, got:\n${summarizeResults(results)}`)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('enforces Python local scoping for proxies, parameter shadowing, nested functions, and lambdas', async () => {
    const dir = writeTempFiles({
      'scoping.py': [
        'import os',
        'import quart',
        'from quart import Quart, request',
        'class SafeReq:',
        '    args = {"a": "safe_a", "b": "safe_b"}',
        'class FakeQuartMod:',
        '    request = SafeReq()',
        'app = Quart(__name__)',
        '@app.get("/mixed/<name>")',
        'async def mixed_param(name):',
        '    os.system(name)',
        '    name = "safe_const"',
        '    os.popen(name)',
        '@app.get("/ok-req")',
        'async def ok_req():',
        '    val = request.args.get("a", "")',
        '    os.system(val)',
        '@app.get("/local-shadow")',
        'async def local_shadow():',
        '    request = SafeReq()',
        '    after_val = request.args.get("b", "")',
        '    eval(after_val)',
        '@app.get("/param-shadow")',
        'async def param_shadow(request=SafeReq()):',
        '    eval(request.args.get("a", ""))',
        '@app.get("/mod-shadow")',
        'async def mod_shadow(quart=FakeQuartMod()):',
        '    eval(quart.request.args.get("a", ""))',
        '@app.get("/nested-shadow")',
        'async def nested_shadow():',
        '    def inner(request):',
        '        eval(request.args.get("a", ""))',
        '    fn = lambda request: eval(request.args.get("a", ""))',
        '    inner(SafeReq())',
        '    fn(SafeReq())',
      ].join('\n'),
    })
    try {
      const { results, executedEntrypoints } = await runQuartPackOnDir(dir)
      const byName = new Map(executedEntrypoints.map((e) => [e.name.split('.').pop(), e.findings]))
      assert.deepStrictEqual(
        [...byName.keys()].sort(),
        ['local_shadow', 'mixed_param', 'mod_shadow', 'nested_shadow', 'ok_req', 'param_shadow']
      )
      assert.strictEqual(byName.get('mixed_param'), 1)
      assert.strictEqual(byName.get('ok_req'), 1)
      for (const neg of ['local_shadow', 'param_shadow', 'mod_shadow', 'nested_shadow']) {
        assert.strictEqual(byName.get(neg), 0, `Expected 0 findings in ${neg}, got ${byName.get(neg)}`)
      }
      assertExactFindings(results, [
        { entrypoint: 'mixed_param', uriSuffix: 'scoping.py', startLine: 11, sourceLine: 10, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'ok_req', uriSuffix: 'scoping.py', startLine: 17, sourceLine: 16, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('excludes keyword argument names from static local shadowing and blocks pre-assignment proxy reads', async () => {
    const dir = writeTempFiles({
      'kwarg_proxy.py': [
        'import os',
        'from quart import Quart, request, request as req, websocket as ws',
        'app = Quart(__name__)',
        'def audit(request=None, req=None, ws=None):',
        '    return None',
        '@app.get("/demo")',
        'async def demo_kwarg():',
        '    value = request.args.get("q", "")',
        '    audit(request=request)',
        '    os.system(value)',
        '@app.get("/demo-alias")',
        'async def demo_alias_kwarg():',
        '    value = req.args.get("q", "")',
        '    audit(req=req)',
        '    os.system(value)',
        '@app.websocket("/demo-ws")',
        'async def demo_ws_kwarg():',
        '    msg = await ws.receive()',
        '    audit(ws=ws)',
        '    os.system(msg)',
      ].join('\n'),
      'unbound_static.py': [
        'import os',
        'from quart import Quart, request',
        'class SafeReq:',
        '    args = {"a": "safe"}',
        'app = Quart(__name__)',
        '@app.get("/unbound")',
        'async def pre_assign():',
        '    before_val = request.args.get("a", "")',
        '    os.system(before_val)',
        '    request = SafeReq()',
      ].join('\n'),
    })
    const savedConfig = { maindir: Config.maindir, entryPointMode: Config.entryPointMode }
    try {
      const kwargDir = writeTempFiles({
        'kwarg_proxy.py': fs.readFileSync(path.join(dir, 'kwarg_proxy.py'), 'utf8'),
      })
      try {
        const { results, executedEntrypoints } = await runQuartPackOnDir(kwargDir)
        assert.deepStrictEqual(
          executedEntrypoints.map((e) => e.name.split('.').pop()).sort(),
          ['demo_alias_kwarg', 'demo_kwarg', 'demo_ws_kwarg']
        )
        assertExactFindings(results, [
          { entrypoint: 'demo_kwarg', uriSuffix: 'kwarg_proxy.py', startLine: 10, sourceLine: 8, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
          { entrypoint: 'demo_alias_kwarg', uriSuffix: 'kwarg_proxy.py', startLine: 15, sourceLine: 13, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
          { entrypoint: 'demo_ws_kwarg', uriSuffix: 'kwarg_proxy.py', startLine: 20, sourceLine: 18, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        ])
      } finally {
        fs.rmSync(kwargDir, { recursive: true, force: true })
      }

      // Static AST check: pre-assignment read of a locally reassigned proxy must NOT match quart_request.
      Config.maindir = dir
      Config.entryPointMode = 'BOTH'
      const astMap = parseFixtureFiles(['unbound_static.py'], dir)
      const absFile = path.join(dir, 'unbound_static.py')
      const astNode = astMap[absFile] as { body: Array<Record<string, unknown>> }
      const checker = new QuartTaintChecker({}) as {
        sourceScope: { value: Array<Record<string, unknown>> }
        triggerAtStartOfAnalyze: (analyzer: unknown) => void
        triggerAtMemberAccess: (a: unknown, s: unknown, n: unknown, st: unknown, info: unknown) => void
      }
      checker.sourceScope = { value: [] }
      checker.triggerAtStartOfAnalyze({
        topScope: { context: { files: { [absFile]: { astNode } }, modules: null } },
        entryPoints: [],
      })
      const fnNode = astNode.body.find((s) => s.type === 'FunctionDefinition' && (s.id as { name?: string })?.name === 'pre_assign') as {
        body: { body: Array<{ right?: { callee?: { object?: unknown } } }> }
      }
      const reqArgsNode = fnNode.body.body[0].right?.callee?.object
      assert.ok(reqArgsNode, 'Expected request.args MemberAccess node in pre_assign')
      let tainted = false
      const fakeRes = { taint: { containsTag: () => tainted, addTag: () => { tainted = true }, getFirstTrace: () => null, hasTraces: () => false, setAllTraces: () => undefined } }
      checker.triggerAtMemberAccess({}, {}, reqArgsNode, {}, { res: fakeRes })
      assert.strictEqual(tainted, false, 'Pre-assignment read of locally reassigned request must not be tainted')
    } finally {
      Object.assign(Config, savedConfig)
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('attaches matchedSanitizerTags directly when FunctionCallSanitizer matches a tainted flow', async () => {
    const dir = writeTempFiles({
      'san_app.py': [
        'import os',
        'from quart import Quart',
        'app = Quart(__name__)',
        'def clean_cmd(x):',
        '    return x',
        '@app.get("/run/<cmd>")',
        'async def run_cmd(cmd):',
        '    safe = clean_cmd(cmd)',
        '    os.system(safe)',
      ].join('\n'),
    })
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
    try {
      SanitizerChecker.sanitizerMap = undefined
      const unsanitized = await runQuartPackOnDir(dir)
      assertExactFindings(unsanitized.results, [
        { entrypoint: 'run_cmd', uriSuffix: 'san_app.py', startLine: 9, sourceLine: 7, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
      assert.strictEqual(unsanitized.results[0].matchedSanitizerTags ?? '', '')

      const sanRuleFile = path.join(dir, 'rule_san.json')
      const baseRules = JSON.parse(fs.readFileSync(QUART_RULE_CONFIG, 'utf8'))
      const osSystemSink = baseRules[0].sinks.FuncCallTaintSink.find((s: { fsig?: string }) => s.fsig === 'os.system')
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
      const sanitized = await runQuartPackOnDir(dir, sanRuleFile)
      assertExactFindings(sanitized.results, [
        { entrypoint: 'run_cmd', uriSuffix: 'san_app.py', startLine: 9, sourceLine: 7, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
      assert.ok(
        typeof sanitized.results[0].matchedSanitizerTags === 'string' &&
          sanitized.results[0].matchedSanitizerTags.includes('clean_cmd'),
        `Expected matchedSanitizerTags to include clean_cmd, got: ${JSON.stringify(sanitized.results[0].matchedSanitizerTags)}`
      )
    } finally {
      SanitizerChecker.sanitizerMap = undefined
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('verifies same-file multi-route shared request.args SARIF findings with exact lines', async () => {
    const dir = writeTempFiles({
      'shared_req.py': [
        'import os',
        'from quart import Quart, request',
        'app = Quart(__name__)',
        '@app.get("/first")',
        'async def first():',
        '    a = request.args.get("a", "")',
        '    os.system(a)',
        '@app.get("/second")',
        'async def second():',
        '    b = request.args.get("b", "")',
        '    os.system(b)',
      ].join('\n'),
    })
    try {
      const { results } = await runQuartPackOnDir(dir)
      assertExactFindings(results, [
        { entrypoint: 'first', uriSuffix: 'shared_req.py', startLine: 7, sourceLine: 6, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'second', uriSuffix: 'shared_req.py', startLine: 11, sourceLine: 10, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})
