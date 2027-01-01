import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { after, describe, it } from 'mocha'

const { parseSingleFile } = require('../../src/engine/parser/python/python-ast-builder') as {
  parseSingleFile: (code: string, options: { uastSDKPath: string }) => Record<string, unknown>
}
const { extractSourceSlice, findBlackSheepEntryPointAndSource, toStatementArray } =
  require('../../src/engine/analyzer/python/blacksheep/entrypoint-collector/blacksheep-entrypoint') as {
    extractSourceSlice: (sourceLines: string[] | null, loc: unknown) => string | null
    toStatementArray: (node: unknown, depth?: number, visited?: Set<object>) => unknown[]
    findBlackSheepEntryPointAndSource: (
      files: Record<string, unknown>,
      dir: string
    ) => {
      blackSheepEntryPointArray: Array<{
        filePath?: string
        functionName?: string
        attribute?: string
        funcLocStart?: number
        funcLocEnd?: number
        funcColStart?: number
        funcColEnd?: number
        funcReceiverType?: string
      }>
      blackSheepEntryPointSourceArray: Array<{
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
      blackSheepRoutes: string[]
    }
  }
const {
  BLACKSHEEP_BINDER_SOURCE_ATTR,
  BLACKSHEEP_PARAM_SOURCE_ATTR,
  BLACKSHEEP_REQUEST_SOURCE_ATTR,
  extractRouteParamNames,
  getBlackSheepRequestAttrReceiver,
  getBlackSheepRequestCallReceiver,
  getBlackSheepRequestSubscriptReceiver,
  hasExplicitTypeAnnotation,
  isValidCoordSpan,
  matchesEntryPointLoc,
  matchesScopedBlackSheepSource,
} = require('../../src/checker/taint/python/blacksheep-util') as {
  BLACKSHEEP_BINDER_SOURCE_ATTR: string
  BLACKSHEEP_PARAM_SOURCE_ATTR: string
  BLACKSHEEP_REQUEST_SOURCE_ATTR: string
  extractRouteParamNames: (pattern: string) => string[]
  getBlackSheepRequestAttrReceiver: (node: unknown) => string | null
  getBlackSheepRequestCallReceiver: (node: unknown) => string | null
  getBlackSheepRequestSubscriptReceiver: (node: unknown) => string | null
  hasExplicitTypeAnnotation: (varType: unknown) => boolean
  isValidCoordSpan: (sLine: unknown, sCol: unknown, eLine: unknown, eCol: unknown) => boolean
  matchesEntryPointLoc: (fclos: unknown, entryPoint: unknown) => boolean
  matchesScopedBlackSheepSource: (
    nodeLoc: unknown,
    sourcePath: string,
    rule: Record<string, unknown>,
    expectedAttr: string,
    baseDir: string,
    context: unknown
  ) => boolean
}
const BlackSheepTaintChecker = require('../../src/checker/taint/python/blacksheep-taint-checker') as new (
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
const BLACKSHEEP_RULE_CONFIG = path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_python_blacksheep.json')
const BLACKSHEEP_FIXTURE_DIR = path.join(REPO_ROOT, 'test/python/fixtures/blacksheep')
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

function parseFixtureFiles(relPaths: string[], rootDir: string = BLACKSHEEP_FIXTURE_DIR): Record<string, unknown> {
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
  const expectedCount = Object.keys(expected).length
  assert.strictEqual(
    actual.length,
    expectedCount,
    `Expected ${expectedCount} executed entrypoint records, got ${actual.length}: ${JSON.stringify(actual)}`
  )
  const actualMap: Record<string, number> = {}
  for (const ep of actual) {
    actualMap[ep.name] = (actualMap[ep.name] ?? 0) + ep.findings
  }
  assert.deepStrictEqual(
    Object.keys(actualMap).sort(),
    Object.keys(expected).sort(),
    `Executed entrypoint set mismatch.\nActual: ${JSON.stringify(actual)}\nExpected: ${JSON.stringify(expected)}`
  )
  for (const key of Object.keys(expected).sort()) {
    assert.strictEqual(
      actualMap[key],
      expected[key],
      `Finding count mismatch for entrypoint ${key}: got ${actualMap[key]}, expected ${expected[key]}`
    )
  }
}

function withTempFixtureDir(relFile: string, fn: (tempDir: string) => Promise<void>): Promise<void> {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-blacksheep-src-'))
  const target = path.join(tempDir, path.basename(relFile))
  fs.copyFileSync(path.join(BLACKSHEEP_FIXTURE_DIR, relFile), target)
  return fn(tempDir).finally(() => {
    fs.rmSync(tempDir, { recursive: true, force: true })
  })
}

async function runBlackSheepPackOnDir(
  sourceDir: string,
  ruleConfigFile: string = BLACKSHEEP_RULE_CONFIG
): Promise<{ results: SarifResult[]; executedEntrypoints: ExecutedEntrypointInfo[] }> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-blacksheep-report-'))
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
        'taint-flow-python-blacksheep',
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
  assert.strictEqual(results.length, expected.length, `Total finding count mismatch`)
}

describe('BlackSheep ASGI web framework taint analysis', function () {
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

    const bsPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-blacksheep')
    assert.ok(bsPack, 'Expected standalone taint-flow-python-blacksheep pack')
    assert.ok(bsPack.checkerIds.includes('taint_flow_python_blacksheep_input'))

    const defaultPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-default')
    const innerPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-inner')
    assert.ok(defaultPack && !defaultPack.checkerIds.includes('taint_flow_python_blacksheep_input'))
    assert.ok(innerPack && !innerPack.checkerIds.includes('taint_flow_python_blacksheep_input'))

    const checkerEntry = checkerConfig.find((c) => c.checkerId === 'taint_flow_python_blacksheep_input')
    assert.ok(checkerEntry, 'Expected checker-config entry for taint_flow_python_blacksheep_input')
    assert.strictEqual(checkerEntry.checkerPath, 'checker/taint/python/blacksheep-taint-checker.ts')
  })

  it('validates util helpers with strict finite non-inverted 4-coordinate fail-closed spans', () => {
    assert.strictEqual(isValidCoordSpan(1, 0, 5, 10), true)
    assert.strictEqual(isValidCoordSpan(5, 3, 5, 3), true)
    assert.strictEqual(isValidCoordSpan(0, 0, 5, 10), false)
    assert.strictEqual(isValidCoordSpan(1, -1, 5, 10), false)
    assert.strictEqual(isValidCoordSpan(5, 10, 4, 10), false)
    assert.strictEqual(isValidCoordSpan(5, 10, 5, 9), false)
    assert.strictEqual(isValidCoordSpan(NaN, 0, 5, 10), false)
    assert.strictEqual(isValidCoordSpan(1, 0, Infinity, 10), false)

    assert.strictEqual(hasExplicitTypeAnnotation(null), false)
    assert.strictEqual(hasExplicitTypeAnnotation({ type: 'DynamicType', id: null, typeArguments: null }), false)
    assert.strictEqual(hasExplicitTypeAnnotation({ type: 'PrimitiveType', kind: 'string' }), true)
    assert.strictEqual(hasExplicitTypeAnnotation({ type: 'DynamicType', id: 'FromQuery', typeArguments: [] }), true)

    assert.deepStrictEqual(extractRouteParamNames('/items/{item_id}/users/{int:user_id}'), ['item_id', 'user_id'])
    assert.deepStrictEqual(extractRouteParamNames('/static/path'), [])

    const fclos = {
      ast: { node: { loc: { start: { line: 10, column: 0 }, end: { line: 14, column: 10 } } } },
    }
    assert.strictEqual(
      matchesEntryPointLoc(fclos, { funcLocStart: 10, funcColStart: 0, funcLocEnd: 14, funcColEnd: 10 }),
      true
    )
    assert.strictEqual(
      matchesEntryPointLoc(fclos, { funcLocStart: 10, funcColStart: 0, funcLocEnd: 14, funcColEnd: NaN }),
      false
    )

    const rule = {
      kind: 'PYTHON_INPUT',
      path: 'request',
      scopeFunc: 'show',
      scopeFile: 'app.py',
      attribute: BLACKSHEEP_REQUEST_SOURCE_ATTR,
      locStart: 10,
      locColumnStart: 0,
      locEnd: 20,
      locColumnEnd: 10,
    }
    assert.strictEqual(
      matchesScopedBlackSheepSource(
        { sourcefile: '/proj/app.py', start: { line: 12, column: 4 }, end: { line: 12, column: 18 } },
        'request',
        rule,
        BLACKSHEEP_REQUEST_SOURCE_ATTR,
        '/proj',
        {
          enclosingFuncName: 'show',
          enclosingFuncLoc: { start: { line: 10, column: 0 }, end: { line: 20, column: 10 } },
          insideNestedClass: false,
          shadowedReceivers: new Set(),
        }
      ),
      true
    )
    assert.strictEqual(
      matchesScopedBlackSheepSource(
        { sourcefile: '/proj/app.py', start: { line: 12, column: 4 }, end: { line: 12, column: 18 } },
        'request',
        { ...rule, locStart: 25, locEnd: 20 },
        BLACKSHEEP_REQUEST_SOURCE_ATTR,
        '/proj',
        {
          enclosingFuncName: 'show',
          enclosingFuncLoc: { start: { line: 25, column: 0 }, end: { line: 20, column: 10 } },
          insideNestedClass: false,
          shadowedReceivers: new Set(),
        }
      ),
      false
    )

    const reqQuerySub = {
      type: 'MemberAccess',
      computed: false,
      object: {
        type: 'MemberAccess',
        computed: false,
        object: { type: 'Identifier', name: 'request' },
        property: { type: 'Identifier', name: 'query' },
      },
      property: { type: 'Literal', value: 'q' },
    }
    assert.strictEqual(getBlackSheepRequestSubscriptReceiver(reqQuerySub), 'request')
    assert.strictEqual(getBlackSheepRequestAttrReceiver(reqQuerySub.object), 'request')
    assert.strictEqual(
      getBlackSheepRequestCallReceiver({
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          computed: false,
          object: { type: 'Identifier', name: 'req' },
          property: { type: 'Identifier', name: 'get_first_header' },
        },
        arguments: [],
      }),
      'req'
    )
  })

  it('collects cross-file routes independently of file enumeration order', () => {
    const relPaths = ['cross_file/routes.py', 'cross_file/handlers.py', 'cross_file/app.py']
    const rootDir = BLACKSHEEP_FIXTURE_DIR
    const forwardAsts = parseFixtureFiles(relPaths, rootDir)
    const reverseAsts = parseFixtureFiles([...relPaths].reverse(), rootDir)

    const fwd = findBlackSheepEntryPointAndSource(forwardAsts, path.join(rootDir, 'cross_file'))
    const rev = findBlackSheepEntryPointAndSource(reverseAsts, path.join(rootDir, 'cross_file'))

    assert.deepStrictEqual(
      fwd.blackSheepEntryPointArray.map((e) => e.functionName).sort(),
      ['cross_decorated', 'cross_show']
    )
    assert.deepStrictEqual(
      rev.blackSheepEntryPointArray.map((e) => e.functionName).sort(),
      ['cross_decorated', 'cross_show']
    )
    assert.deepStrictEqual([...fwd.blackSheepRoutes].sort(), [...rev.blackSheepRoutes].sort())

    const fwdSources = fwd.blackSheepEntryPointSourceArray
      .map((s) => `${s.scopeFunc}:${s.attribute}:${s.path}`)
      .sort()
    const revSources = rev.blackSheepEntryPointSourceArray
      .map((s) => `${s.scopeFunc}:${s.attribute}:${s.path}`)
      .sort()
    assert.deepStrictEqual(fwdSources, revSources)
    assert.deepStrictEqual(fwdSources, [
      `cross_decorated:${BLACKSHEEP_PARAM_SOURCE_ATTR}:dec_id`,
      `cross_decorated:${BLACKSHEEP_REQUEST_SOURCE_ATTR}:request`,
      `cross_show:${BLACKSHEEP_PARAM_SOURCE_ATTR}:cid`,
      `cross_show:${BLACKSHEEP_REQUEST_SOURCE_ATTR}:request`,
    ])
  })

  it('converges across >8-hop cross-file Router alias chain and terminates on circular imports', () => {
    const chainRels = [
      ...Array.from({ length: 10 }, (_, i) => `deep_router_chain/chain_0${i}.py`),
      'deep_router_chain/app.py',
    ]
    const fwdAsts = parseFixtureFiles(chainRels, BLACKSHEEP_FIXTURE_DIR)
    const revAsts = parseFixtureFiles([...chainRels].reverse(), BLACKSHEEP_FIXTURE_DIR)
    const baseDir = path.join(BLACKSHEEP_FIXTURE_DIR, 'deep_router_chain')
    const fwd = findBlackSheepEntryPointAndSource(fwdAsts, baseDir)
    const rev = findBlackSheepEntryPointAndSource(revAsts, baseDir)
    assert.deepStrictEqual(
      fwd.blackSheepEntryPointArray.map((e) => e.functionName),
      ['deep_route_view']
    )
    assert.deepStrictEqual(
      rev.blackSheepEntryPointArray.map((e) => e.functionName),
      ['deep_route_view']
    )
    assert.deepStrictEqual(fwd.blackSheepRoutes, ['/deep/{did}'])
    assert.deepStrictEqual(rev.blackSheepRoutes, ['/deep/{did}'])

    const circAsts = parseFixtureFiles(['circular_imports/mod_a.py', 'circular_imports/mod_b.py'], BLACKSHEEP_FIXTURE_DIR)
    const circ = findBlackSheepEntryPointAndSource(circAsts, path.join(BLACKSHEEP_FIXTURE_DIR, 'circular_imports'))
    assert.strictEqual(circ.blackSheepEntryPointArray.length, 0)
  })

  it('excludes local blacksheep.py file shadowing and blacksheep/ package directory shadowing', async () => {
    const fileShadowDir = path.join(BLACKSHEEP_FIXTURE_DIR, 'local_shadow_pkg')
    const fileRes = await runBlackSheepPackOnDir(fileShadowDir)
    assertExecutedEntrypoints(fileRes.executedEntrypoints, {})
    assertExactFindings(fileRes.results, [])

    const pkgShadowDir = path.join(BLACKSHEEP_FIXTURE_DIR, 'local_shadow_package')
    const pkgRes = await runBlackSheepPackOnDir(pkgShadowDir)
    assertExecutedEntrypoints(pkgRes.executedEntrypoints, {})
    assertExactFindings(pkgRes.results, [])
  })

  it('keeps double-init triggerAtStartOfAnalyze idempotent and purges stale rules', () => {
    const fileMap = parseFixtureFiles(['binders_and_params.py'], BLACKSHEEP_FIXTURE_DIR)
    const absPath = Object.keys(fileMap)[0]
    const ast = fileMap[absPath] as Record<string, unknown>
    const fclosList: Array<Record<string, unknown>> = []
    for (const node of (ast.body as Array<Record<string, unknown>>) || []) {
      if (node.type === 'FunctionDefinition') {
        fclosList.push({
          vtype: 'fclos',
          ast: { node, fdef: node },
          parent: null,
        })
      }
    }
    const checker = new BlackSheepTaintChecker({})
    checker.sourceScope = {
      value: [
        {
          kind: 'PYTHON_INPUT',
          path: 'stale_param',
          scopeFunc: 'stale_fn',
          scopeFile: 'stale.py',
          attribute: BLACKSHEEP_PARAM_SOURCE_ATTR,
        },
      ],
    }
    const savedMaindir = Config.maindir
    const savedMode = Config.entryPointMode
    Config.maindir = BLACKSHEEP_FIXTURE_DIR
    Config.entryPointMode = 'AUTO'
    const analyzer = {
      entryPoints: [] as Array<{ functionName?: string; filePath?: string }>,
      topScope: {
        context: {
          files: { [absPath]: { astNode: ast } },
          modules: {
            vtype: 'object',
            value: fclosList,
            _field: fclosList.reduce<Record<string, unknown>>((acc, f, idx) => {
              acc[`f${idx}`] = f
              return acc
            }, {}),
          },
        },
      },
    }
    try {
      checker.triggerAtStartOfAnalyze(analyzer)
      const firstEpKeys = analyzer.entryPoints.map((e) => `${e.filePath}::${e.functionName}`).sort()
      const firstRules = checker.sourceScope.value
        .map((r) => `${r.scopeFile}:${r.scopeFunc}:${r.attribute}:${r.path}`)
        .sort()
      assert.ok(firstEpKeys.length > 0)
      assert.ok(!firstRules.some((r) => r.includes('stale_param')), 'Stale rule must be purged on start')

      checker.triggerAtStartOfAnalyze(analyzer)
      const secondEpKeys = analyzer.entryPoints.map((e) => `${e.filePath}::${e.functionName}`).sort()
      const secondRules = checker.sourceScope.value
        .map((r) => `${r.scopeFile}:${r.scopeFunc}:${r.attribute}:${r.path}`)
        .sort()
      assert.deepStrictEqual(secondEpKeys, firstEpKeys, 'EntryPoint set must stay identical on rerun')
      assert.deepStrictEqual(secondRules, firstRules, 'Source rules must stay identical on rerun')
    } finally {
      Config.maindir = savedMaindir
      Config.entryPointMode = savedMode
    }
  })

  it('detects taint across @app.router HTTP method decorators and realistic Request methods', async () => {
    await withTempFixtureDir('router_decorators.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runBlackSheepPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'router_decorators.get_item': 2,
        'router_decorators.submit_json': 1,
        'router_decorators.submit_form': 1,
        'router_decorators.delete_raw': 1,
        'router_decorators.patch_bytes': 1,
        'router_decorators.head_header': 1,
        'router_decorators.options_cookie': 1,
        'router_decorators.route_values_view': 1,
        'router_decorators.header_sql_view': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'get_item', uriSuffix: 'router_decorators.py', startLine: 15, sourceLine: 14, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'get_item', uriSuffix: 'router_decorators.py', startLine: 16, sourceLine: 16, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'submit_json', uriSuffix: 'router_decorators.py', startLine: 24, sourceLine: 22, sinkRule: 'os.popen', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'submit_form', uriSuffix: 'router_decorators.py', startLine: 32, sourceLine: 30, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'delete_raw', uriSuffix: 'router_decorators.py', startLine: 39, sourceLine: 38, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
        { entrypoint: 'patch_bytes', uriSuffix: 'router_decorators.py', startLine: 46, sourceLine: 45, sinkRule: 'pickle.loads', sinkAttribute: 'PythonDeserialization' },
        { entrypoint: 'head_header', uriSuffix: 'router_decorators.py', startLine: 54, sourceLine: 52, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'options_cookie', uriSuffix: 'router_decorators.py', startLine: 62, sourceLine: 60, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'route_values_view', uriSuffix: 'router_decorators.py', startLine: 69, sourceLine: 68, sinkRule: 'requests.get', sinkAttribute: 'PythonSSRF' },
        { entrypoint: 'header_sql_view', uriSuffix: 'router_decorators.py', startLine: 77, sourceLine: 75, sinkRule: 'cursor.execute', sinkAttribute: 'PythonSqlInjection' },
      ])
    })
  })

  it('detects taint for custom Router() mounted via Application(router=router)', async () => {
    await withTempFixtureDir('custom_router.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runBlackSheepPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'custom_router.router_get_view': 2,
        'custom_router.upload_files': 1,
        'custom_router.list_headers': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'router_get_view', uriSuffix: 'custom_router.py', startLine: 10, sourceLine: 10, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'router_get_view', uriSuffix: 'custom_router.py', startLine: 11, sourceLine: 11, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'upload_files', uriSuffix: 'custom_router.py', startLine: 19, sourceLine: 17, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
        { entrypoint: 'list_headers', uriSuffix: 'custom_router.py', startLine: 27, sourceLine: 25, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('detects taint for top-level @get/@post/@route default shortcuts', async () => {
    await withTempFixtureDir('default_shortcuts.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runBlackSheepPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'default_shortcuts.shortcut_get': 1,
        'default_shortcuts.shortcut_post': 1,
        'default_shortcuts.shortcut_route': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'shortcut_get', uriSuffix: 'default_shortcuts.py', startLine: 9, sourceLine: 9, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'shortcut_post', uriSuffix: 'default_shortcuts.py', startLine: 15, sourceLine: 15, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
        { entrypoint: 'shortcut_route', uriSuffix: 'default_shortcuts.py', startLine: 21, sourceLine: 21, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('mounts only routers attached to Application and tracks reassignment identity', async () => {
    await withTempFixtureDir('router_mount_isolation.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runBlackSheepPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'router_mount_isolation.mounted_route': 2,
        'router_mount_isolation.alias_still_mounted': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'mounted_route', uriSuffix: 'router_mount_isolation.py', startLine: 12, sourceLine: 12, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'mounted_route', uriSuffix: 'router_mount_isolation.py', startLine: 13, sourceLine: 13, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'alias_still_mounted', uriSuffix: 'router_mount_isolation.py', startLine: 35, sourceLine: 35, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
      ])
    })
  })

  it('detects taint for mounted imperative add_get, add_post, and add routes while skipping unexposed helpers', async () => {
    await withTempFixtureDir('imperative_routes.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runBlackSheepPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'imperative_routes.imp_get': 1,
        'imperative_routes.imp_post': 1,
        'imperative_routes.imp_add': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'imp_get', uriSuffix: 'imperative_routes.py', startLine: 9, sourceLine: 9, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'imp_post', uriSuffix: 'imperative_routes.py', startLine: 15, sourceLine: 14, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'imp_add', uriSuffix: 'imperative_routes.py', startLine: 20, sourceLine: 20, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
      ])
    })
  })

  it('detects taint for all 7 BlackSheep Binder annotations, aliases, qualified types, and typed route params', async () => {
    await withTempFixtureDir('binders_and_params.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runBlackSheepPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'binders_and_params.bind_query': 1,
        'binders_and_params.bind_header': 1,
        'binders_and_params.bind_json': 1,
        'binders_and_params.bind_cookie': 1,
        'binders_and_params.bind_form': 1,
        'binders_and_params.bind_bytes': 1,
        'binders_and_params.bind_text': 1,
        'binders_and_params.bind_direct': 1,
        'binders_and_params.bind_qualified': 2,
        'binders_and_params.bind_alias': 2,
        'binders_and_params.typed_route': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'bind_query', uriSuffix: 'binders_and_params.py', startLine: 25, sourceLine: 25, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'bind_header', uriSuffix: 'binders_and_params.py', startLine: 31, sourceLine: 31, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'bind_json', uriSuffix: 'binders_and_params.py', startLine: 38, sourceLine: 37, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'bind_cookie', uriSuffix: 'binders_and_params.py', startLine: 44, sourceLine: 44, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
        { entrypoint: 'bind_form', uriSuffix: 'binders_and_params.py', startLine: 51, sourceLine: 50, sinkRule: 'cursor.execute', sinkAttribute: 'PythonSqlInjection' },
        { entrypoint: 'bind_bytes', uriSuffix: 'binders_and_params.py', startLine: 57, sourceLine: 57, sinkRule: 'pickle.loads', sinkAttribute: 'PythonDeserialization' },
        { entrypoint: 'bind_text', uriSuffix: 'binders_and_params.py', startLine: 63, sourceLine: 63, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'bind_direct', uriSuffix: 'binders_and_params.py', startLine: 69, sourceLine: 69, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'bind_qualified', uriSuffix: 'binders_and_params.py', startLine: 75, sourceLine: 75, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'bind_qualified', uriSuffix: 'binders_and_params.py', startLine: 76, sourceLine: 76, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'bind_alias', uriSuffix: 'binders_and_params.py', startLine: 82, sourceLine: 82, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'bind_alias', uriSuffix: 'binders_and_params.py', startLine: 83, sourceLine: 83, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'typed_route', uriSuffix: 'binders_and_params.py', startLine: 89, sourceLine: 89, sinkRule: 'cursor.execute', sinkAttribute: 'PythonSqlInjection' },
      ])
    })
  })

  it('detects taint on class-based Controller subclasses and skips undecorated helpers', async () => {
    await withTempFixtureDir('controllers.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runBlackSheepPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'controllers.get_item': 2,
        'controllers.create_item': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'get_item', uriSuffix: 'controllers.py', startLine: 13, sourceLine: 13, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'get_item', uriSuffix: 'controllers.py', startLine: 14, sourceLine: 14, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'create_item', uriSuffix: 'controllers.py', startLine: 20, sourceLine: 19, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('detects taint across cross-file Router and handler mounts', async () => {
    const crossDir = path.join(BLACKSHEEP_FIXTURE_DIR, 'cross_file')
    const { results, executedEntrypoints } = await runBlackSheepPackOnDir(crossDir)
    assertExecutedEntrypoints(executedEntrypoints, {
      'handlers.cross_decorated': 2,
      'handlers.cross_show': 2,
    })
    assertExactFindings(results, [
      { entrypoint: 'cross_decorated', uriSuffix: 'handlers.py', startLine: 8, sourceLine: 8, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      { entrypoint: 'cross_decorated', uriSuffix: 'handlers.py', startLine: 9, sourceLine: 9, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
      { entrypoint: 'cross_show', uriSuffix: 'handlers.py', startLine: 14, sourceLine: 14, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
      { entrypoint: 'cross_show', uriSuffix: 'handlers.py', startLine: 15, sourceLine: 15, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
    ])
  })

  it('enforces Request fallback exclusion, frozen def-time annotations, and branch-isolated handlers', async () => {
    await withTempFixtureDir('edge_semantics.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runBlackSheepPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'edge_semantics.req_annotated_str': 0,
        'edge_semantics.req_annotated_model': 0,
        'edge_semantics.req_annotated_binder': 1,
        'edge_semantics.frozen_real_req': 1,
        'edge_semantics.frozen_fake_req': 0,
        'edge_semantics.shadowed_binder': 0,
        'edge_semantics.branch_handler_a': 1,
        'edge_semantics.branch_handler_b': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'req_annotated_binder', uriSuffix: 'edge_semantics.py', startLine: 29, sourceLine: 29, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'frozen_real_req', uriSuffix: 'edge_semantics.py', startLine: 34, sourceLine: 34, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'branch_handler_a', uriSuffix: 'edge_semantics.py', startLine: 64, sourceLine: 64, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'branch_handler_b', uriSuffix: 'edge_semantics.py', startLine: 69, sourceLine: 69, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
      ])
    })
  })

  it('ignores non-BlackSheep decorators and controllers', async () => {
    await withTempFixtureDir('non_blacksheep.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runBlackSheepPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {})
      assertExactFindings(results, [])
    })
  })

  it('respects negative controls, dynamic branch overwrite joins, early exits, and class-body shadowing', async () => {
    await withTempFixtureDir('safe_and_negative.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runBlackSheepPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'safe_and_negative.rebound_request': 0,
        'safe_and_negative.rebound_param': 0,
        'safe_and_negative.both_branch_overwrite': 0,
        'safe_and_negative.elif_branch_overwrite': 0,
        'safe_and_negative.early_exit_overwrite': 0,
        'safe_and_negative.one_branch_overwrite': 1,
        'safe_and_negative.safe_literal': 0,
        'safe_and_negative.req_override': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'one_branch_overwrite', uriSuffix: 'safe_and_negative.py', startLine: 68, sourceLine: 68, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'req_override', uriSuffix: 'safe_and_negative.py', startLine: 81, sourceLine: 81, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('guards toStatementArray against cyclic body pointers and deep ScopedStatement nesting', () => {
    const cyclic: Record<string, unknown> = { type: 'ScopedStatement' }
    cyclic.body = cyclic
    assert.deepStrictEqual(toStatementArray(cyclic), [])

    let deep: Record<string, unknown> = { type: 'ExpressionStatement' }
    for (let i = 0; i < 45; i++) {
      deep = { type: 'ScopedStatement', body: deep }
    }
    assert.deepStrictEqual(toStatementArray(deep), [])
  })

  it('preserves bindings across top-level if, no-else if, RangeStatement, while, try/except, and try/finally', async () => {
    await withTempFixtureDir('r3_control_flow.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runBlackSheepPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'r3_control_flow.after_unrelated_if': 1,
        'r3_control_flow.no_else_handler_a': 1,
        'r3_control_flow.no_else_handler_b': 1,
        'r3_control_flow.no_else_router_view': 1,
        'r3_control_flow.for_pre_handler': 1,
        'r3_control_flow.for_loop_handler': 1,
        'r3_control_flow.while_pre_handler': 1,
        'r3_control_flow.while_loop_handler': 1,
        'r3_control_flow.try_before_handler': 1,
        'r3_control_flow.fin_both_a': 1,
        'r3_control_flow.fin_both_b': 1,
        'r3_control_flow.fin_cont_b': 1,
        'r3_control_flow.fin_rebind_c': 1,
        'r3_control_flow.det_new_safe_handler': 0,
        'r3_control_flow.cond_old_unsafe_handler': 1,
        'r3_control_flow.cond_new_safe_handler': 0,
        'r3_control_flow.cond_outer_old_unsafe_handler': 1,
        'r3_control_flow.cond_outer_new_safe_handler': 0,
      })
      assertExactFindings(results, [
        { entrypoint: 'after_unrelated_if', uriSuffix: 'r3_control_flow.py', startLine: 15, sourceLine: 15, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'no_else_handler_a', uriSuffix: 'r3_control_flow.py', startLine: 20, sourceLine: 20, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'no_else_handler_b', uriSuffix: 'r3_control_flow.py', startLine: 25, sourceLine: 25, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
        { entrypoint: 'no_else_router_view', uriSuffix: 'r3_control_flow.py', startLine: 44, sourceLine: 44, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'for_pre_handler', uriSuffix: 'r3_control_flow.py', startLine: 49, sourceLine: 49, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'for_loop_handler', uriSuffix: 'r3_control_flow.py', startLine: 54, sourceLine: 54, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
        { entrypoint: 'while_pre_handler', uriSuffix: 'r3_control_flow.py', startLine: 66, sourceLine: 66, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'while_loop_handler', uriSuffix: 'r3_control_flow.py', startLine: 71, sourceLine: 71, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
        { entrypoint: 'try_before_handler', uriSuffix: 'r3_control_flow.py', startLine: 84, sourceLine: 84, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'fin_both_a', uriSuffix: 'r3_control_flow.py', startLine: 103, sourceLine: 103, sinkRule: 'eval', sinkAttribute: 'PythonCodeExec' },
        { entrypoint: 'fin_both_b', uriSuffix: 'r3_control_flow.py', startLine: 108, sourceLine: 108, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
        { entrypoint: 'fin_cont_b', uriSuffix: 'r3_control_flow.py', startLine: 127, sourceLine: 127, sinkRule: 'open', sinkAttribute: 'PythonPathTraversal' },
        { entrypoint: 'fin_rebind_c', uriSuffix: 'r3_control_flow.py', startLine: 152, sourceLine: 152, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'cond_old_unsafe_handler', uriSuffix: 'r3_control_flow.py', startLine: 184, sourceLine: 184, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'cond_outer_old_unsafe_handler', uriSuffix: 'r3_control_flow.py', startLine: 205, sourceLine: 205, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })
  })

  it('rejects out-of-bounds UTF-8 byte offsets and unreadable source files fail-closed', () => {
    const lines = ['async def 查询(q: bs.FromQuery[str]):']
    const byteLen = Buffer.from(lines[0], 'utf8').length
    assert.strictEqual(
      extractSourceSlice(lines, { start: { line: 1, column: 21 }, end: { line: 1, column: 38 } }),
      'bs.FromQuery[str]'
    )
    assert.strictEqual(
      extractSourceSlice(lines, { start: { line: 1, column: 1 }, end: { line: 1, column: byteLen + 2 } }),
      null
    )
    assert.strictEqual(
      extractSourceSlice(['ab', 'cd'], { start: { line: 1, column: 5 }, end: { line: 2, column: 2 } }),
      null
    )
    assert.strictEqual(
      extractSourceSlice(null, { start: { line: 1, column: 1 }, end: { line: 1, column: 2 } }),
      null
    )

    const code = 'from blacksheep import Application, FromQuery\napp = Application()\n@app.router.get("/x")\nasync def h(q: FromQuery[str]):\n    return q.value\n'
    const ast = parseSingleFile(code, { uastSDKPath: UAST4PY_PATH }) as Record<string, unknown>
    const missingFile = path.join(os.tmpdir(), 'yasa-nonexistent-blacksheep-file.py')
    assignSourceFile(ast, missingFile)
    const res = findBlackSheepEntryPointAndSource({ [missingFile]: ast }, os.tmpdir())
    assert.strictEqual(res.blackSheepEntryPointArray.length, 1)
    assert.strictEqual(
      res.blackSheepEntryPointSourceArray.some((s) => s.attribute === BLACKSHEEP_BINDER_SOURCE_ATTR),
      false,
      'Binder annotation must fail closed when source file is unavailable'
    )
  })

  it('distinguishes UTF-8 CJK, spaced-dot, bs.FromQuery, models.FromQuery, FQ, bare, and local FromQuery', async () => {
    await withTempFixtureDir('generic_qualifier_matrix.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runBlackSheepPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'generic_qualifier_matrix.qual_bs_binder': 1,
        'generic_qualifier_matrix.qual_models_fake': 0,
        'generic_qualifier_matrix.qual_spaced_models_fake': 0,
        'generic_qualifier_matrix.qual_alias_fq': 1,
        'generic_qualifier_matrix.qual_bare_fq': 1,
        'generic_qualifier_matrix.查询接口': 1,
        'generic_qualifier_matrix.中文参数接口': 1,
      })
      assertExactFindings(results, [
        { entrypoint: 'qual_bs_binder', uriSuffix: 'generic_qualifier_matrix.py', startLine: 24, sourceLine: 24, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'qual_alias_fq', uriSuffix: 'generic_qualifier_matrix.py', startLine: 42, sourceLine: 42, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: 'qual_bare_fq', uriSuffix: 'generic_qualifier_matrix.py', startLine: 48, sourceLine: 48, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: '查询接口', uriSuffix: 'generic_qualifier_matrix.py', startLine: 54, sourceLine: 54, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
        { entrypoint: '中文参数接口', uriSuffix: 'generic_qualifier_matrix.py', startLine: 60, sourceLine: 60, sinkRule: 'os.system', sinkAttribute: 'PythonCommandInjection' },
      ])
    })

    await withTempFixtureDir('generic_qualifier_shadow.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runBlackSheepPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'generic_qualifier_shadow.local_fq_shadow': 0,
      })
      assertExactFindings(results, [])
    })
  })

  it('collector emits exact binder attribute rules for FromQuery and FromHeader annotations', () => {
    const asts = parseFixtureFiles(['binders_and_params.py'], BLACKSHEEP_FIXTURE_DIR)
    const result = findBlackSheepEntryPointAndSource(asts, BLACKSHEEP_FIXTURE_DIR)
    const qRule = result.blackSheepEntryPointSourceArray.find(
      (r) => r.scopeFunc === 'bind_query' && r.path === 'q'
    )
    const hRule = result.blackSheepEntryPointSourceArray.find(
      (r) => r.scopeFunc === 'bind_header' && r.path === 'h'
    )
    assert.ok(qRule, 'Expected binder source rule for bind_query.q')
    assert.strictEqual(qRule.attribute, BLACKSHEEP_BINDER_SOURCE_ATTR)
    assert.ok(hRule, 'Expected binder source rule for bind_header.h')
    assert.strictEqual(hRule.attribute, BLACKSHEEP_BINDER_SOURCE_ATTR)
  })
})
