import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { after, describe, it } from 'mocha'

const { parseSingleFile } = require('../../src/engine/parser/python/python-ast-builder') as {
  parseSingleFile: (code: string, options: { uastSDKPath: string }) => Record<string, unknown>
}
const { extractSourceSlice, findRobynEntryPointAndSource, toStatementArray } =
  require('../../src/engine/analyzer/python/robyn/entrypoint-collector/robyn-entrypoint') as {
    extractSourceSlice: (sourceLines: string[] | null, loc: unknown) => string | null
    toStatementArray: (node: unknown, depth?: number, visited?: Set<object>) => unknown[]
    findRobynEntryPointAndSource: (
      files: Record<string, unknown>,
      dir: string
    ) => {
      robynEntryPointArray: Array<{
        filePath?: string
        functionName?: string
        attribute?: string
        funcLocStart?: number
        funcLocEnd?: number
        funcColStart?: number
        funcColEnd?: number
        funcReceiverType?: string
      }>
      robynEntryPointSourceArray: Array<{
        introPoint?: number | string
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
      robynRoutes: string[]
    }
  }
const {
  ROBYN_DI_SOURCE_ATTR,
  ROBYN_PARAM_SOURCE_ATTR,
  ROBYN_REQUEST_SOURCE_ATTR,
  ROBYN_WS_LEGACY_SOURCE_ATTR,
  ROBYN_WS_MSG_SOURCE_ATTR,
  ROBYN_WS_SOURCE_ATTR,
  extractRouteParamNames,
  getRobynDiCallReceiver,
  getRobynRequestAttrReceiver,
  getRobynRequestCallReceiver,
  getRobynRequestSubscriptReceiver,
  getRobynWsCallReceiver,
  getRobynWsLegacyCallReceiver,
  isRobynDiCanonical,
  isRobynHttpMethodCanonical,
  isStandaloneParamType,
  isValidAddRouteStringMethod,
  isValidCoordSpan,
  matchesEntryPointLoc,
  matchesScopedRobynSource,
} = require('../../src/checker/taint/python/robyn-util') as {
  ROBYN_DI_SOURCE_ATTR: string
  ROBYN_PARAM_SOURCE_ATTR: string
  ROBYN_REQUEST_SOURCE_ATTR: string
  ROBYN_WS_LEGACY_SOURCE_ATTR: string
  ROBYN_WS_MSG_SOURCE_ATTR: string
  ROBYN_WS_SOURCE_ATTR: string
  extractRouteParamNames: (pattern: string) => string[]
  getRobynDiCallReceiver: (node: unknown) => string | null
  getRobynRequestAttrReceiver: (node: unknown) => string | null
  getRobynRequestCallReceiver: (node: unknown) => string | null
  getRobynRequestSubscriptReceiver: (node: unknown) => string | null
  getRobynWsCallReceiver: (node: unknown) => string | null
  getRobynWsLegacyCallReceiver: (node: unknown) => string | null
  isRobynDiCanonical: (canonical: string | null) => boolean
  isRobynHttpMethodCanonical: (canonical: string | null) => boolean
  isStandaloneParamType: (varType: unknown) => boolean
  isValidAddRouteStringMethod: (value: string) => boolean
  isValidCoordSpan: (sLine: unknown, sCol: unknown, eLine: unknown, eCol: unknown) => boolean
  matchesEntryPointLoc: (fclos: unknown, entryPoint: unknown) => boolean
  matchesScopedRobynSource: (
    nodeLoc: unknown,
    sourcePath: string,
    rule: Record<string, unknown>,
    expectedAttr: string,
    baseDir: string,
    context: unknown
  ) => boolean
}
const RobynTaintChecker = require('../../src/checker/taint/python/robyn-taint-checker') as new (
  resultManager: unknown
) => {
  sourceScope: { value: Array<Record<string, unknown>> }
  triggerAtStartOfAnalyze: (analyzer: unknown) => void
}
const { execute } = require('../../src/interface/starter') as {
  execute: (context: unknown, args: string[], printer: (...args: unknown[]) => void) => Promise<unknown>
}
const Config = require('../../src/config') as Record<string, unknown>

const REPO_ROOT = path.resolve(__dirname, '../..')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')
const ROBYN_RULE_CONFIG = path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_python_robyn.json')
const ROBYN_FIXTURE_DIR = path.join(REPO_ROOT, 'test/python/fixtures/robyn')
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

function parseFixtureFiles(relPaths: string[], rootDir: string = ROBYN_FIXTURE_DIR): Record<string, unknown> {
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

function assertExecutedEntrypoints(actual: ExecutedEntrypointInfo[], expected: Record<string, number>): void {
  const expectedKeys = Object.keys(expected).sort()
  assert.strictEqual(
    actual.length,
    expectedKeys.length,
    `Expected ${expectedKeys.length} unique executed entrypoints, got ${actual.length}: ${JSON.stringify(actual)}`
  )
  const actualMap: Record<string, number> = {}
  const seen = new Set<string>()
  for (const ep of actual) {
    assert.strictEqual(seen.has(ep.name), false, `Duplicate executed entrypoint detected: ${ep.name}`)
    seen.add(ep.name)
    actualMap[ep.name] = ep.findings
  }
  assert.deepStrictEqual(
    Object.keys(actualMap).sort(),
    expectedKeys,
    `Executed entrypoint set mismatch.\nActual: ${JSON.stringify(actual)}\nExpected: ${JSON.stringify(expected)}`
  )
  for (const key of expectedKeys) {
    assert.strictEqual(
      actualMap[key],
      expected[key],
      `Finding count mismatch for entrypoint ${key}: got ${actualMap[key]}, expected ${expected[key]}`
    )
  }
}

function withTempFixtureDir(relFile: string, fn: (tempDir: string) => Promise<void>): Promise<void> {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-robyn-src-'))
  const target = path.join(tempDir, path.basename(relFile))
  fs.copyFileSync(path.join(ROBYN_FIXTURE_DIR, relFile), target)
  return fn(tempDir).finally(() => {
    fs.rmSync(tempDir, { recursive: true, force: true })
  })
}

const suiteStats = {
  executedEntrypoints: 0,
  sarifFindings: 0,
  zeroFindingEntrypoints: 0,
  zeroEntrypointGroups: 0,
}

function recordSuiteRun(results: SarifResult[], executedEntrypoints: ExecutedEntrypointInfo[]): void {
  suiteStats.executedEntrypoints += executedEntrypoints.length
  suiteStats.sarifFindings += results.length
  for (const ep of executedEntrypoints) {
    if (ep.findings === 0) suiteStats.zeroFindingEntrypoints++
  }
  if (executedEntrypoints.length === 0) suiteStats.zeroEntrypointGroups++
}

async function runRobynPackOnDir(
  sourceDir: string,
  ruleConfigFile: string = ROBYN_RULE_CONFIG
): Promise<{ results: SarifResult[]; executedEntrypoints: ExecutedEntrypointInfo[] }> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-robyn-report-'))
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
        'taint-flow-python-robyn',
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
      recordSuiteRun([], executedEntrypoints)
      return { results: [], executedEntrypoints }
    }
    const raw = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
      runs?: Array<{ results?: SarifResult[] }>
    }
    assert.ok(Array.isArray(raw.runs) && raw.runs.length > 0, 'Expected non-empty SARIF runs array')
    assert.ok(Array.isArray(raw.runs[0].results), 'Expected SARIF runs[0].results array')
    const results = raw.runs[0].results ?? []
    recordSuiteRun(results, executedEntrypoints)
    return { results, executedEntrypoints }
  } finally {
    process.chdir(prevCwd)
    console.log = origLog
    console.info = origInfo
    process.stdout.write = origStdoutWrite
    Object.assign(Config, savedConfig)
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

function getSinkInfo(result: SarifResult): { sinkRule?: string; sinkAttribute?: string[] | string } {
  return result.sinkInfo ?? result.properties?.sinkInfo ?? {}
}

function hasSinkAttribute(sinkAttr: string[] | string | undefined, expected: string): boolean {
  if (typeof sinkAttr === 'string') return sinkAttr === expected
  if (Array.isArray(sinkAttr)) return sinkAttr.includes(expected)
  return false
}

function getFlowNodes(result: SarifResult): SarifLocationNode[] {
  return result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
}

function summarizeResults(results: SarifResult[]): string {
  return JSON.stringify(
    results.map((r) => {
      const sink = getSinkInfo(r)
      const flow = getFlowNodes(r)
      const firstLoc = flow[0]?.location?.physicalLocation
      const lastLoc = flow[flow.length - 1]?.location?.physicalLocation
      return {
        ep: r.entrypoint?.functionName,
        loc: r.locations?.[0]?.physicalLocation?.artifactLocation?.uri,
        line: r.locations?.[0]?.physicalLocation?.region?.startLine,
        sinkRule: sink.sinkRule,
        sinkAttr: sink.sinkAttribute,
        srcUri: firstLoc?.artifactLocation?.uri,
        srcLine: firstLoc?.region?.startLine,
        dstLine: lastLoc?.region?.startLine,
        firstSnippet: firstLoc?.region?.snippet?.text,
        lastSnippet: lastLoc?.region?.snippet?.text,
      }
    }),
    null,
    2
  )
}

function matchesExpectedFinding(result: SarifResult, exp: ExpectedFinding): boolean {
  const sink = getSinkInfo(result)
  const loc = result.locations?.[0]?.physicalLocation
  const uri = (loc?.artifactLocation?.uri ?? '').replace(/\\/g, '/')
  const startLine = loc?.region?.startLine
  if (result.entrypoint?.functionName !== exp.entrypoint) return false
  if (!uri.endsWith(exp.uriSuffix) || startLine !== exp.startLine) return false
  if (sink.sinkRule !== exp.sinkRule) return false
  if (!hasSinkAttribute(sink.sinkAttribute, exp.sinkAttribute)) return false
  const flow = getFlowNodes(result)
  if (flow.length < 2) return false
  const firstLoc = flow[0]?.location?.physicalLocation
  const lastLoc = flow[flow.length - 1]?.location?.physicalLocation
  const firstSnippet = firstLoc?.region?.snippet?.text ?? ''
  const lastSnippet = lastLoc?.region?.snippet?.text ?? ''
  if (!firstSnippet.includes('SOURCE:') || !lastSnippet.includes('SINK:')) return false
  const srcUri = (firstLoc?.artifactLocation?.uri ?? '').replace(/\\/g, '/')
  const dstUri = (lastLoc?.artifactLocation?.uri ?? '').replace(/\\/g, '/')
  const srcSuffix = exp.sourceUriSuffix ?? exp.uriSuffix
  if (!srcUri.endsWith(srcSuffix) || !dstUri.endsWith(exp.uriSuffix)) return false
  if (firstLoc?.region?.startLine !== exp.sourceLine) return false
  return lastLoc?.region?.startLine === exp.startLine
}

function assertExactFindings(results: SarifResult[], expected: ExpectedFinding[]): void {
  const remaining = [...results]
  for (const exp of expected) {
    const idx = remaining.findIndex((r) => matchesExpectedFinding(r, exp))
    assert.ok(
      idx >= 0,
      `Missing expected finding ${JSON.stringify(exp)}.\nActual results:\n${summarizeResults(results)}`
    )
    remaining.splice(idx, 1)
  }
  assert.strictEqual(
    remaining.length,
    0,
    `Unexpected extra findings (${remaining.length}):\n${summarizeResults(remaining)}`
  )
  assert.strictEqual(results.length, expected.length, 'Total finding count mismatch')
}

describe('Robyn web framework taint analysis', function () {
  this.timeout(120000)

  after(() => {
    process.stdout.write(
      `[suite-summary] executedEntrypoints=${suiteStats.executedEntrypoints}, sarifFindings=${suiteStats.sarifFindings}, zeroFindingEntrypoints=${suiteStats.zeroFindingEntrypoints}, zeroEntrypointGroups=${suiteStats.zeroEntrypointGroups}\n`
    )
  })

  it('registers standalone checker pack without touching default or inner packs', () => {
    const packConfig = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8')) as Array<{
      checkerPackId: string
      checkerIds: string[]
    }>
    const checkerConfig = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8')) as Array<{
      checkerId: string
      checkerPath: string
    }>

    const robynPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-robyn')
    assert.ok(robynPack, 'Expected standalone taint-flow-python-robyn pack')
    assert.ok(robynPack.checkerIds.includes('taint_flow_python_robyn_input'))

    const defaultPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-default')
    const innerPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-inner')
    assert.ok(defaultPack && !defaultPack.checkerIds.includes('taint_flow_python_robyn_input'))
    assert.ok(innerPack && !innerPack.checkerIds.includes('taint_flow_python_robyn_input'))

    const checkerEntry = checkerConfig.find((c) => c.checkerId === 'taint_flow_python_robyn_input')
    assert.ok(checkerEntry, 'Expected checker-config entry for taint_flow_python_robyn_input')
    assert.strictEqual(checkerEntry.checkerPath, 'checker/taint/python/robyn-taint-checker.ts')
  })

  it('validates util helpers, coordinate edge cases, HTTP methods, and UTF-8 slicing', () => {
    assert.strictEqual(isValidCoordSpan(1, 0, 5, 10), true)
    assert.strictEqual(isValidCoordSpan(5, 10, 5, 5), false)
    assert.strictEqual(isValidCoordSpan(0, 0, 1, 1), false)
    assert.strictEqual(isValidCoordSpan(1, -1, 1, 2), false)
    assert.strictEqual(isValidCoordSpan(NaN, 0, 1, 2), false)
    assert.strictEqual(isValidCoordSpan(Infinity, 0, 1, 2), false)
    assert.strictEqual(isValidCoordSpan(1.5, 0, 2, 3), false)
    assert.strictEqual(isValidCoordSpan(3, 0, 2, 10), false)

    assert.deepStrictEqual(extractRouteParamNames('/users/:user_id/posts/:post_id'), ['user_id', 'post_id'])
    assert.deepStrictEqual(extractRouteParamNames('/unicode/:参数'), ['参数'])
    assert.deepStrictEqual(extractRouteParamNames('http://example.com/static'), [])
    assert.deepStrictEqual(extractRouteParamNames('/items/{int:item_id}'), [])

    assert.strictEqual(isRobynDiCanonical('robyn.robyn.QueryParams'), true)
    assert.strictEqual(isRobynDiCanonical('robyn.types.PathParams'), true)
    assert.strictEqual(isRobynDiCanonical('robyn.Headers'), true)
    assert.strictEqual(isRobynDiCanonical('robyn.types.RequestBody'), false)

    assert.strictEqual(isStandaloneParamType(undefined), true)
    assert.strictEqual(isStandaloneParamType({ type: 'PrimitiveType', id: { type: 'Identifier', name: 'PrimitiveType' }, kind: 'string' }), true)
    assert.strictEqual(isStandaloneParamType({ type: 'DynamicType', id: 'str' }), true)
    assert.strictEqual(isStandaloneParamType({ type: 'DynamicType', id: { type: 'Identifier', name: 'CustomPayload' } }), false)

    assert.strictEqual(isValidAddRouteStringMethod('GET'), true)
    assert.strictEqual(isValidAddRouteStringMethod('OPTIONS'), true)
    assert.strictEqual(isValidAddRouteStringMethod('get'), false)
    assert.strictEqual(isValidAddRouteStringMethod('TRACE'), false)
    assert.strictEqual(isValidAddRouteStringMethod('CONNECT'), false)
    assert.strictEqual(isValidAddRouteStringMethod('BOGUS'), false)
    assert.strictEqual(isRobynHttpMethodCanonical('robyn.HttpMethod'), true)
    assert.strictEqual(isRobynHttpMethodCanonical('other.HttpMethod'), false)

    const utf8Line = 'x = "中文"  # QueryParams[str]'
    const startByte = Buffer.byteLength('x = "中文"  # ', 'utf8') + 1
    const endByte = startByte + Buffer.byteLength('QueryParams[str]', 'utf8')
    assert.strictEqual(
      extractSourceSlice([utf8Line], { start: { line: 1, column: startByte }, end: { line: 1, column: endByte } }),
      'QueryParams[str]'
    )
    assert.strictEqual(
      extractSourceSlice([utf8Line], { start: { line: 1, column: 999 }, end: { line: 1, column: 1000 } }),
      null
    )
    assert.strictEqual(
      extractSourceSlice([utf8Line], { start: { line: 1, column: Infinity }, end: { line: 1, column: 10 } }),
      null
    )

    assert.strictEqual(
      matchesEntryPointLoc(
        { ast: { node: { loc: { start: { line: 3, column: 0 }, end: { line: 5, column: 10 } } } } },
        { funcLocStart: 3, funcColStart: 0, funcLocEnd: 5, funcColEnd: 10 }
      ),
      true
    )
    assert.strictEqual(
      matchesEntryPointLoc(
        { ast: { node: { loc: { start: { line: 3, column: 0 }, end: { line: 5, column: 10 } } } } },
        { funcLocStart: 3, funcColStart: 1, funcLocEnd: 5, funcColEnd: 10 }
      ),
      false
    )
    assert.strictEqual(
      getRobynRequestAttrReceiver({
        type: 'MemberAccess',
        computed: false,
        object: { type: 'Identifier', name: 'request' },
        property: { type: 'Identifier', name: 'query_params' },
      }),
      'request'
    )
    assert.strictEqual(
      getRobynRequestSubscriptReceiver({
        type: 'MemberAccess',
        computed: false,
        object: {
          type: 'MemberAccess',
          computed: false,
          object: { type: 'Identifier', name: 'req' },
          property: { type: 'Identifier', name: 'headers' },
        },
        property: { type: 'Literal', value: 'x-cmd' },
      }),
      'req'
    )
    assert.strictEqual(
      getRobynRequestCallReceiver({
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          computed: false,
          object: { type: 'Identifier', name: 'request' },
          property: { type: 'Identifier', name: 'json' },
        },
      }),
      'request'
    )
    assert.strictEqual(
      getRobynRequestCallReceiver({
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          computed: false,
          object: { type: 'Identifier', name: 'request' },
          property: { type: 'Identifier', name: 'text' },
        },
      }),
      null
    )
    assert.strictEqual(
      getRobynWsCallReceiver({
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          computed: false,
          object: { type: 'Identifier', name: 'websocket' },
          property: { type: 'Identifier', name: 'receive_text' },
        },
      }),
      'websocket'
    )
    assert.strictEqual(
      getRobynWsLegacyCallReceiver({
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          computed: false,
          object: { type: 'Identifier', name: 'socket' },
          property: { type: 'Identifier', name: 'receive_text' },
        },
      }),
      null
    )
    assert.strictEqual(
      getRobynWsLegacyCallReceiver({
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          computed: false,
          object: {
            type: 'MemberAccess',
            computed: false,
            object: { type: 'Identifier', name: 'socket' },
            property: { type: 'Identifier', name: 'query_params' },
          },
          property: { type: 'Identifier', name: 'get' },
        },
      }),
      'socket'
    )
    assert.strictEqual(
      getRobynDiCallReceiver({
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          computed: false,
          object: { type: 'Identifier', name: 'query_params' },
          property: { type: 'Identifier', name: 'get' },
        },
      }),
      'query_params'
    )
    assert.strictEqual(
      matchesScopedRobynSource(
        { sourcefile: path.join(ROBYN_FIXTURE_DIR, 'a.py'), start: { line: 4, column: 4 }, end: { line: 4, column: 10 } },
        'request',
        {
          attribute: ROBYN_REQUEST_SOURCE_ATTR,
          path: 'request',
          scopeFunc: 'handler',
          scopeFile: 'a.py',
          locStart: 3,
          locColumnStart: 0,
          locEnd: 6,
          locColumnEnd: 20,
        },
        ROBYN_REQUEST_SOURCE_ATTR,
        ROBYN_FIXTURE_DIR,
        {
          enclosingFuncName: 'handler',
          enclosingFuncLoc: { start: { line: 3, column: 0 }, end: { line: 6, column: 20 } },
          insideNestedClass: false,
          shadowedReceivers: new Set(['request']),
        }
      ),
      false
    )

    const cyclic: Record<string, unknown> = {}
    cyclic.body = cyclic
    assert.deepStrictEqual(toStatementArray(cyclic), [])
    assert.ok(
      ROBYN_PARAM_SOURCE_ATTR &&
        ROBYN_DI_SOURCE_ATTR &&
        ROBYN_WS_SOURCE_ATTR &&
        ROBYN_WS_LEGACY_SOURCE_ATTR &&
        ROBYN_WS_MSG_SOURCE_ATTR
    )
  })

  it('collects decorator routes, aliases, and realistic Request properties end-to-end', async () => {
    await withTempFixtureDir('basic_routes.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'basic_routes.get_query': 1,
        'basic_routes.post_body': 1,
        'basic_routes.put_json': 1,
        'basic_routes.delete_headers': 1,
        'basic_routes.patch_form': 1,
        'basic_routes.post_files': 1,
        'basic_routes.options_meta': 1,
        'basic_routes.connect_url': 1,
        'basic_routes.trace_identity': 1,
        'basic_routes.positional_req': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'get_query', uriSuffix: 'basic_routes.py', startLine: 12, sourceLine: 11, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'post_body', uriSuffix: 'basic_routes.py', startLine: 17, sourceLine: 17, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'put_json', uriSuffix: 'basic_routes.py', startLine: 23, sourceLine: 22, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'delete_headers', uriSuffix: 'basic_routes.py', startLine: 29, sourceLine: 28, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'patch_form', uriSuffix: 'basic_routes.py', startLine: 35, sourceLine: 34, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'post_files', uriSuffix: 'basic_routes.py', startLine: 41, sourceLine: 40, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
        { entrypoint: 'options_meta', uriSuffix: 'basic_routes.py', startLine: 46, sourceLine: 46, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'connect_url', uriSuffix: 'basic_routes.py', startLine: 51, sourceLine: 51, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'trace_identity', uriSuffix: 'basic_routes.py', startLine: 57, sourceLine: 56, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'positional_req', uriSuffix: 'basic_routes.py', startLine: 62, sourceLine: 62, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('enforces copy-on-mount SubRouter timing and reachable-only factory traversal', async () => {
    await withTempFixtureDir('subrouter_and_mount.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'subrouter_and_mount.api_ping': 1,
        'subrouter_and_mount.v1_exec': 1,
        'subrouter_and_mount.factory_mounted': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'api_ping', uriSuffix: 'subrouter_and_mount.py', startLine: 12, sourceLine: 12, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'v1_exec', uriSuffix: 'subrouter_and_mount.py', startLine: 17, sourceLine: 17, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'factory_mounted', uriSuffix: 'subrouter_and_mount.py', startLine: 54, sourceLine: 54, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('tracks cross-file SubRouter and imported add_route handlers', async () => {
    const crossDir = path.join(ROBYN_FIXTURE_DIR, 'cross_file')
    const { results, executedEntrypoints } = await runRobynPackOnDir(crossDir)
    assertExecutedEntrypoints(executedEntrypoints, {
      'routes.cross_items': 1,
      'handlers.cross_route_handler': 1,
    })
    assertExactFindings(results, [
      { entrypoint: 'cross_items', uriSuffix: 'routes.py', sourceUriSuffix: 'routes.py', startLine: 9, sourceLine: 9, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'cross_route_handler', uriSuffix: 'handlers.py', sourceUriSuffix: 'handlers.py', startLine: 6, sourceLine: 6, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
    ])
  })

  it('supports add_route with uppercase strings, keywords, trusted HttpMethod enum, and rejects invalid verbs separately', async () => {
    await withTempFixtureDir('imperative_and_views.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'imperative_and_views.imperative_get': 1,
        'imperative_and_views.imperative_kw': 1,
        'imperative_and_views.imperative_enum': 1,
        'imperative_and_views.imperative_enum_trace': 1,
        'imperative_and_views.imperative_alias_target': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'imperative_get', uriSuffix: 'imperative_and_views.py', startLine: 8, sourceLine: 8, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'imperative_kw', uriSuffix: 'imperative_and_views.py', startLine: 12, sourceLine: 12, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'imperative_enum', uriSuffix: 'imperative_and_views.py', startLine: 16, sourceLine: 16, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'imperative_enum_trace', uriSuffix: 'imperative_and_views.py', startLine: 20, sourceLine: 20, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'imperative_alias_target', uriSuffix: 'imperative_and_views.py', startLine: 24, sourceLine: 24, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })

    await withTempFixtureDir('invalid_route_negative.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assert.strictEqual(executedEntrypoints.length, 0)
      assert.strictEqual(results.length, 0)
    })
  })

  it('supports called middleware hooks and rejects bare decorators, response-only, and internal deps', async () => {
    await withTempFixtureDir('middleware_hooks.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'middleware_hooks.before_parens': 1,
        'middleware_hooks.before_path': 1,
        'middleware_hooks.after_with_req': 1,
        'middleware_hooks.after_only_response': 0,
        'middleware_hooks.before_internal_deps': 0,
      })
      assertExactFindings(results, [
        { entrypoint: 'before_parens', uriSuffix: 'middleware_hooks.py', startLine: 9, sourceLine: 9, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'before_path', uriSuffix: 'middleware_hooks.py', startLine: 15, sourceLine: 15, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'after_with_req', uriSuffix: 'middleware_hooks.py', startLine: 27, sourceLine: 27, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('supports split legacy v0.65.0 and modern v0.88.0 WebSocket APIs and rejects fake/unbound WS', async () => {
    await withTempFixtureDir('websocket_legacy.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'websocket_legacy.on_ws_message': 1,
        'websocket_legacy.on_ws_connect': 1,
        'websocket_legacy.on_ws_close': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'on_ws_message', uriSuffix: 'websocket_legacy.py', startLine: 10, sourceLine: 10, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'on_ws_connect', uriSuffix: 'websocket_legacy.py', startLine: 15, sourceLine: 15, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'on_ws_close', uriSuffix: 'websocket_legacy.py', startLine: 21, sourceLine: 21, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })

    await withTempFixtureDir('websocket_modern.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'websocket_modern.live_ws': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'live_ws', uriSuffix: 'websocket_modern.py', startLine: 10, sourceLine: 9, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })

    await withTempFixtureDir('websocket_negative.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assert.strictEqual(executedEntrypoints.length, 0)
      assert.strictEqual(results.length, 0)
    })
  })

  it('models three-stage Robyn v0.88.0 parameter resolution with official DI import paths', async () => {
    await withTempFixtureDir('di_and_path_params.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'di_and_path_params.di_query': 1,
        'di_and_path_params.di_subclass': 1,
        'di_and_path_params.di_headers': 1,
        'di_and_path_params.di_path': 1,
        'di_and_path_params.di_form': 2,
        'di_and_path_params.di_body': 1,
        'di_and_path_params.reserved_names': 3,
        'di_and_path_params.reserved_annotated': 2,
        'di_and_path_params.http_res_param': 1,
        'di_and_path_params.path_colon': 1,
        'di_and_path_params.path_second': 1,
        'di_and_path_params.standalone_query': 3,
        'di_and_path_params.safe_custom_type': 0,
        'di_and_path_params.internal_deps': 0,
      })
      assertExactFindings(results, [
        { entrypoint: 'di_query', uriSuffix: 'di_and_path_params.py', startLine: 19, sourceLine: 19, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'di_subclass', uriSuffix: 'di_and_path_params.py', startLine: 24, sourceLine: 24, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'di_headers', uriSuffix: 'di_and_path_params.py', startLine: 29, sourceLine: 29, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'di_path', uriSuffix: 'di_and_path_params.py', startLine: 34, sourceLine: 34, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'di_form', uriSuffix: 'di_and_path_params.py', startLine: 39, sourceLine: 39, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'di_form', uriSuffix: 'di_and_path_params.py', startLine: 40, sourceLine: 40, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
        { entrypoint: 'di_body', uriSuffix: 'di_and_path_params.py', startLine: 45, sourceLine: 45, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'reserved_names', uriSuffix: 'di_and_path_params.py', startLine: 50, sourceLine: 50, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'reserved_names', uriSuffix: 'di_and_path_params.py', startLine: 51, sourceLine: 51, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'reserved_names', uriSuffix: 'di_and_path_params.py', startLine: 52, sourceLine: 52, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'reserved_annotated', uriSuffix: 'di_and_path_params.py', startLine: 57, sourceLine: 57, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'reserved_annotated', uriSuffix: 'di_and_path_params.py', startLine: 58, sourceLine: 58, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'http_res_param', uriSuffix: 'di_and_path_params.py', startLine: 63, sourceLine: 63, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'path_colon', uriSuffix: 'di_and_path_params.py', startLine: 68, sourceLine: 68, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'path_second', uriSuffix: 'di_and_path_params.py', startLine: 73, sourceLine: 73, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'standalone_query', uriSuffix: 'di_and_path_params.py', startLine: 78, sourceLine: 78, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'standalone_query', uriSuffix: 'di_and_path_params.py', startLine: 79, sourceLine: 79, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'standalone_query', uriSuffix: 'di_and_path_params.py', startLine: 80, sourceLine: 80, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('enforces lexical scope isolation, nested closures, finally overwrites, and standalone param taint', async () => {
    await withTempFixtureDir('control_flow_and_scope.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'control_flow_and_scope.nested_no_shadow': 1,
        'control_flow_and_scope.closure_reads_outer': 1,
        'control_flow_and_scope.closure_param_shadows': 0,
        'control_flow_and_scope.closure_rebinds_inner': 0,
        'control_flow_and_scope.single_branch_still_taints': 1,
        'control_flow_and_scope.loop_and_try': 1,
        'control_flow_and_scope.finally_zero_arg_call': 1,
        'control_flow_and_scope.finally_throw_before_shadow': 1,
        'control_flow_and_scope.finally_deterministic_shadow_safe': 0,
        'control_flow_and_scope.finally_unconditional_overwrite_safe': 0,
        'control_flow_and_scope.finally_normal_continuation_safe': 0,
        'control_flow_and_scope.finally_cond_init_local_unbound': 1,
        'control_flow_and_scope.finally_det_unreach_except_safe': 0,
        'control_flow_and_scope.finally_outer_det_nested_if_try_safe': 0,
        'control_flow_and_scope.finally_outer_cond_nested_try_taints': 1,
        'control_flow_and_scope.finally_outer_det_nested_throw_taints': 1,
        'control_flow_and_scope.sequential_rebind_safe': 0,
        'control_flow_and_scope.both_branches_shadow_safe': 0,
        'control_flow_and_scope.constant_safe': 0,
        'control_flow_and_scope.param_rebind_safe': 0,
        'control_flow_and_scope.early_return_shadow_safe': 0,
        'control_flow_and_scope.untyped_bare_param_taints': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'nested_no_shadow', uriSuffix: 'control_flow_and_scope.py', startLine: 28, sourceLine: 28, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'closure_reads_outer', uriSuffix: 'control_flow_and_scope.py', startLine: 34, sourceLine: 34, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'single_branch_still_taints', uriSuffix: 'control_flow_and_scope.py', startLine: 63, sourceLine: 63, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'loop_and_try', uriSuffix: 'control_flow_and_scope.py', startLine: 75, sourceLine: 72, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'finally_zero_arg_call', uriSuffix: 'control_flow_and_scope.py', startLine: 83, sourceLine: 83, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'finally_throw_before_shadow', uriSuffix: 'control_flow_and_scope.py', startLine: 93, sourceLine: 93, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'finally_cond_init_local_unbound', uriSuffix: 'control_flow_and_scope.py', startLine: 134, sourceLine: 134, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'finally_outer_cond_nested_try_taints', uriSuffix: 'control_flow_and_scope.py', startLine: 169, sourceLine: 169, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'finally_outer_det_nested_throw_taints', uriSuffix: 'control_flow_and_scope.py', startLine: 181, sourceLine: 181, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'untyped_bare_param_taints', uriSuffix: 'control_flow_and_scope.py', startLine: 224, sourceLine: 224, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('supports path-level factory traversal across multiple targets, dedup, and recursion guards', async () => {
    await withTempFixtureDir('factory_matrix.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'factory_matrix.fwd_ep': 1,
        'factory_matrix.rev_ep': 1,
        'factory_matrix.dup_ep': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'fwd_ep', uriSuffix: 'factory_matrix.py', startLine: 17, sourceLine: 17, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'rev_ep', uriSuffix: 'factory_matrix.py', startLine: 28, sourceLine: 28, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'dup_ep', uriSuffix: 'factory_matrix.py', startLine: 34, sourceLine: 34, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('propagates typed except, handler throws, and post-finally state across nested try/finally', async () => {
    await withTempFixtureDir('nested_try_finally_reg.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'nested_try_finally_reg.reachable_after_typed_except': 1,
        'nested_try_finally_reg.registered_in_same_finally_after_except_raise': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'reachable_after_typed_except', uriSuffix: 'nested_try_finally_reg.py', startLine: 13, sourceLine: 13, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'registered_in_same_finally_after_except_raise', uriSuffix: 'nested_try_finally_reg.py', startLine: 21, sourceLine: 21, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('tracks registration-time control flow including nested if inside try and finally', async () => {
    await withTempFixtureDir('registration_control_flow.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'registration_control_flow.reg_cond_handler': 1,
        'registration_control_flow.reg_try_nested_handler': 1,
        'registration_control_flow.reg_finally_handler': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'reg_cond_handler', uriSuffix: 'registration_control_flow.py', startLine: 13, sourceLine: 13, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'reg_try_nested_handler', uriSuffix: 'registration_control_flow.py', startLine: 17, sourceLine: 17, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'reg_finally_handler', uriSuffix: 'registration_control_flow.py', startLine: 21, sourceLine: 21, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('handles Unicode identifiers and multiline type annotations end-to-end', async () => {
    await withTempFixtureDir('unicode_and_edge.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'unicode_and_edge.中文入口': 1,
      })
      assertExactFindings(results, [
        { entrypoint: '中文入口', uriSuffix: 'unicode_and_edge.py', startLine: 17, sourceLine: 17, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('reports zero entrypoints for non-Robyn classes and both local file and package shadows', async () => {
    await withTempFixtureDir('non_robyn.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runRobynPackOnDir(tempDir)
      assert.strictEqual(executedEntrypoints.length, 0)
      assert.strictEqual(results.length, 0)
    })

    const shadowFileRes = await runRobynPackOnDir(path.join(ROBYN_FIXTURE_DIR, 'local_shadow_pkg'))
    assert.strictEqual(shadowFileRes.executedEntrypoints.length, 0)
    assert.strictEqual(shadowFileRes.results.length, 0)

    const shadowPkgRes = await runRobynPackOnDir(path.join(ROBYN_FIXTURE_DIR, 'local_shadow_package'))
    assert.strictEqual(shadowPkgRes.executedEntrypoints.length, 0)
    assert.strictEqual(shadowPkgRes.results.length, 0)
  })

  it('converges on deep cross-file export chains in forward and reverse order and circular imports', () => {
    const chainDir = path.join(ROBYN_FIXTURE_DIR, 'deep_router_chain')
    const chainFiles = [
      'app.py',
      'chain_a.py',
      'chain_b.py',
      'chain_c.py',
      'chain_d.py',
      'chain_e.py',
      'chain_f.py',
      'chain_g.py',
      'chain_h.py',
      'chain_i.py',
    ]
    const fwd = findRobynEntryPointAndSource(parseFixtureFiles(chainFiles, chainDir), chainDir)
    const rev = findRobynEntryPointAndSource(parseFixtureFiles([...chainFiles].reverse(), chainDir), chainDir)
    assert.strictEqual(fwd.robynEntryPointArray.length, 2)
    assert.strictEqual(rev.robynEntryPointArray.length, 2)
    assert.deepStrictEqual(
      fwd.robynEntryPointArray.map((e) => e.functionName).sort(),
      ['deep_handler', 'root_handler']
    )
    assert.deepStrictEqual(
      rev.robynEntryPointArray.map((e) => e.functionName).sort(),
      ['deep_handler', 'root_handler']
    )

    const circDir = path.join(ROBYN_FIXTURE_DIR, 'circular_imports')
    const circ = findRobynEntryPointAndSource(parseFixtureFiles(['mod_a.py', 'mod_b.py'], circDir), circDir)
    assert.strictEqual(circ.robynEntryPointArray.length, 0)
  })

  it('keeps repeated checker initialization idempotent and deduplicates overloaded closures', () => {
    const basicAstMap = parseFixtureFiles(['basic_routes.py'])
    const filePath = Object.keys(basicAstMap)[0]
    const astNode = basicAstMap[filePath] as { body?: Array<Record<string, unknown>> }
    const getQueryNode = (astNode.body ?? []).find(
      (n) => n.type === 'FunctionDefinition' && (n.id as { name?: string } | undefined)?.name === 'get_query'
    )
    assert.ok(getQueryNode)

    const baseFclos = {
      vtype: 'fclos',
      ast: { node: getQueryNode, fdef: getQueryNode },
      parent: {},
      overloaded: [getQueryNode, { ...getQueryNode }],
    }
    const existingExternalEp = {
      entryPointSymVal: {
        ast: {
          node: {
            id: { name: 'external_ep' },
            loc: { sourcefile: '/ext/file.py', start: { line: 1, column: 0 }, end: { line: 3, column: 5 } },
          },
        },
      },
    }
    const analyzer = {
      entryPoints: [existingExternalEp] as Array<Record<string, unknown>>,
      topScope: {
        context: {
          files: { [filePath]: { astNode } },
          modules: { _field: { basic_routes: { _field: { get_query: baseFclos } } } },
        },
      },
    }
    const savedMaindir = Config.maindir
    const savedMode = Config.entryPointMode
    try {
      Config.maindir = ROBYN_FIXTURE_DIR
      Config.entryPointMode = 'AUTO'
      const checker = new RobynTaintChecker(null)
      const externalRule = { kind: 'PYTHON_INPUT', path: 'ext_source', scopeFile: 'ext.py', scopeFunc: 'external_ep' }
      checker.sourceScope = { value: [externalRule] }
      checker.triggerAtStartOfAnalyze(analyzer)
      const countAfterFirst = analyzer.entryPoints.length
      const ruleCountAfterFirst = checker.sourceScope.value.length
      assert.strictEqual(countAfterFirst, 2)
      assert.ok(checker.sourceScope.value.includes(externalRule))

      checker.triggerAtStartOfAnalyze(analyzer)
      assert.strictEqual(analyzer.entryPoints.length, countAfterFirst)
      assert.strictEqual(checker.sourceScope.value.length, ruleCountAfterFirst)
      assert.ok(checker.sourceScope.value.includes(externalRule))
    } finally {
      Config.maindir = savedMaindir
      Config.entryPointMode = savedMode
    }
  })
})
