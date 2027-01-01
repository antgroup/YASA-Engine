import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer') as typeof import('../../src/engine/analyzer/python/common/python-analyzer')
const PythonJwtTaintChecker = require('../../src/checker/taint/python/python-jwt-taint-checker')
const Config = require('../../src/config') as typeof import('../../src/config')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

const REPO_ROOT = path.resolve(__dirname, '../..')
const FIXTURES_DIR = path.join(__dirname, 'fixtures/jwt')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

interface JwtFindingLike {
  ruleId?: string
  cwe?: string
  desc?: string
  line?: number
  sourcefile?: string
  entrypoint?: {
    functionName?: string
  }
  sinkInfo?: {
    sinkRule?: string
    sinkAttribute?: string[]
  }
}

interface SarifFlowLocationLike {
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

interface SarifResultLike {
  message?: { text?: string }
  sinkInfo?: {
    sinkRule?: string
    sinkAttribute?: string[]
  }
  entrypoint?: {
    functionName?: string
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number }
    }
  }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: SarifFlowLocationLike[]
    }>
  }>
}

interface ScanResult {
  findings: JwtFindingLike[]
  registeredIds: string[]
  sarifResults: SarifResultLike[]
  sarifExists: boolean
  firstRoundByEp: Record<string, number>
  cumulativeByEp: Record<string, number>
  execCountsByEp: Record<string, number>
}

interface AnalyzerHarness {
  analyzeProject: (dir: string) => Promise<unknown>
  topScope: {
    context: {
      files: Record<string, unknown>
      modules: Record<string, unknown>
    }
  }
  symbolTable: Map<string, unknown>
  entryPoints: unknown[]
  checkerManager: {
    getResultManager: () => {
      getFindings: () => Record<string, JwtFindingLike[]>
    }
    registered_checkers: Record<string, any>
    checkAtSymbolInterpretOfEntryPointBefore: (...args: unknown[]) => unknown
    checkAtSymbolInterpretOfEntryPointAfter: (...args: unknown[]) => unknown
  }
}

interface ExpectedSarifSpec {
  uriSuffix: string
  line: number
  sourceLine: number
  sinkRule: string
  entrypointName: string
  descIncludes?: string
}

function summarize(findings: JwtFindingLike[]): string {
  return JSON.stringify(
    findings.map((f) => ({
      ruleId: f.ruleId,
      line: f.line,
      ep: f.entrypoint?.functionName,
      desc: f.desc,
    }))
  )
}

function assertFirstRoundOnly(
  firstRoundByEp: Record<string, number>,
  cumulativeByEp: Record<string, number>,
  execCountsByEp: Record<string, number>,
  expectedHttp: Record<string, number>
): void {
  const actualHttpKeys = Object.keys(firstRoundByEp)
    .filter((k) => k.startsWith('HTTP:'))
    .sort()
  const expectedHttpKeys = Object.keys(expectedHttp).sort()
  assert.deepStrictEqual(
    actualHttpKeys,
    expectedHttpKeys,
    `HTTP entrypoint key set mismatch: ${JSON.stringify(firstRoundByEp)}`
  )
  for (const [epKey, count] of Object.entries(expectedHttp)) {
    assert.strictEqual(
      firstRoundByEp[epKey],
      count,
      `First-round mismatch for ${epKey}: ${JSON.stringify(firstRoundByEp)}`
    )
    assert.strictEqual(
      cumulativeByEp[epKey],
      count,
      `Cumulative mismatch for ${epKey}: ${JSON.stringify(cumulativeByEp)}`
    )
    assert.strictEqual(
      execCountsByEp[epKey],
      1,
      `Expected exactly 1 HTTP execution for ${epKey}, got ${JSON.stringify(execCountsByEp)}`
    )
  }
  for (const [epKey, count] of Object.entries(cumulativeByEp)) {
    if (!epKey.startsWith('HTTP:')) {
      assert.strictEqual(count, 0, `Unexpected cumulative post-HTTP findings for ${epKey}: ${JSON.stringify(cumulativeByEp)}`)
    }
  }
}

function getFlowEntries(result: SarifResultLike): Array<{ uri: string; line: number; msg: string; snippet: string }> {
  const locs = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  return locs.map((loc) => ({
    uri: String(loc.location?.physicalLocation?.artifactLocation?.uri ?? ''),
    line: loc.location?.physicalLocation?.region?.startLine ?? -1,
    msg: String(loc.location?.message?.text ?? ''),
    snippet: String(loc.location?.physicalLocation?.region?.snippet?.text ?? ''),
  }))
}

function assertSarifResults(sarifResults: SarifResultLike[], expected: ExpectedSarifSpec[]): void {
  assert.strictEqual(
    sarifResults.length,
    expected.length,
    `SARIF count mismatch: got ${sarifResults.length}, expected ${expected.length}`
  )
  const sortFn = (a: { line: number; rule: string }, b: { line: number; rule: string }) =>
    a.line !== b.line ? a.line - b.line : a.rule.localeCompare(b.rule)

  const sortedActual = [...sarifResults].sort((a, b) =>
    sortFn(
      { line: a.locations?.[0]?.physicalLocation?.region?.startLine ?? -1, rule: String(a.sinkInfo?.sinkRule ?? '') },
      { line: b.locations?.[0]?.physicalLocation?.region?.startLine ?? -1, rule: String(b.sinkInfo?.sinkRule ?? '') }
    )
  )
  const sortedExpected = [...expected].sort((a, b) =>
    sortFn({ line: a.line, rule: a.sinkRule }, { line: b.line, rule: b.sinkRule })
  )

  for (let i = 0; i < sortedExpected.length; i++) {
    const actual = sortedActual[i]
    const spec = sortedExpected[i]
    const physLoc = actual.locations?.[0]?.physicalLocation
    assert.strictEqual(
      physLoc?.artifactLocation?.uri?.endsWith(spec.uriSuffix),
      true,
      `Expected URI ending with ${spec.uriSuffix}, got ${physLoc?.artifactLocation?.uri}`
    )
    assert.strictEqual(physLoc?.region?.startLine, spec.line, `Line mismatch for ${spec.sinkRule}`)
    assert.strictEqual(actual.sinkInfo?.sinkRule, spec.sinkRule)
    assert.deepStrictEqual(actual.sinkInfo?.sinkAttribute, ['CWE-347'])
    assert.strictEqual(actual.entrypoint?.functionName, spec.entrypointName, `Entrypoint mismatch at line ${spec.line}`)
    if (spec.descIncludes !== undefined) {
      assert.ok(
        actual.message?.text?.includes(spec.descIncludes),
        `Expected message at line ${spec.line} to include "${spec.descIncludes}", got "${actual.message?.text}"`
      )
    }
    const flow = getFlowEntries(actual)
    assert.ok(flow.length >= 2, `Expected >=2 codeFlow locations at line ${spec.line}, got ${flow.length}`)
    assert.strictEqual(
      flow[0].uri.endsWith(spec.uriSuffix),
      true,
      `Expected codeFlow start URI ending with ${spec.uriSuffix}, got ${flow[0].uri}`
    )
    assert.strictEqual(
      flow[flow.length - 1].uri.endsWith(spec.uriSuffix),
      true,
      `Expected codeFlow end URI ending with ${spec.uriSuffix}, got ${flow[flow.length - 1].uri}`
    )
    assert.strictEqual(
      flow[0].line,
      spec.sourceLine,
      `Expected codeFlow start at source line ${spec.sourceLine}, got ${JSON.stringify(flow)}`
    )
    assert.strictEqual(
      flow[flow.length - 1].line,
      spec.line,
      `Expected codeFlow end at sink line ${spec.line}, got ${JSON.stringify(flow)}`
    )
    assert.strictEqual(flow[0].msg, 'Step 0', `Expected Step 0 at flow[0], got "${flow[0].msg}"`)
    assert.ok(flow[0].snippet.includes('SOURCE:'), `Expected SOURCE: in flow[0] snippet, got "${flow[0].snippet}"`)
    assert.ok(
      flow[flow.length - 1].snippet.includes('SINK:'),
      `Expected SINK: in flow[last] snippet, got "${flow[flow.length - 1].snippet}"`
    )
  }
}

function copyDirSingleFile(fixtureName: string): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-jwt-'))
  fs.copyFileSync(path.join(FIXTURES_DIR, fixtureName), path.join(tmpDir, fixtureName))
  return tmpDir
}

function writeTempFiles(files: Record<string, string>): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-jwt-tmp-'))
  for (const [relPath, content] of Object.entries(files)) {
    const full = path.join(tmpDir, relPath)
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, content, 'utf8')
  }
  return tmpDir
}

async function scanDirectory(
  sourceDir: string,
  options: { cleanupSourceDir?: boolean; expectSarifFile?: boolean; label?: string } = {}
): Promise<ScanResult> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-jwt-report-'))
  const previousMainDir = Config.maindir
  const previousMainDirPrefix = Config.maindirPrefix
  const previousReportDir = Config.reportDir
  const previousLanguage = Config.language
  const previousAnalyzer = Config.analyzer
  const previousRuleConfigFile = Config.ruleConfigFile
  try {
    Config.maindir = sourceDir
    Config.maindirPrefix = `${sourceDir}/`
    Config.reportDir = reportDir
    Config.language = 'python'
    Config.analyzer = 'PythonAnalyzer'
    Config.ruleConfigFile = ''

    const analyzer = new PythonAnalyzer({
      checkerIds: [],
      checkerPackIds: ['taint-flow-python-jwt'],
      printers: [],
      language: 'python',
      uastSDKPath: UAST4PY_PATH,
      maindir: sourceDir,
      reportDir,
      ruleConfigFile: '',
    }) as unknown as AnalyzerHarness

    const firstRoundSeen = new Set<string>()
    const firstRoundByEp: Record<string, number> = {}
    const cumulativeByEp: Record<string, number> = {}
    const execCountsByEp: Record<string, number> = {}
    let curEpKey = ''
    let beforeCount = 0
    const currentEntryPointMod = require('../../src/engine/analyzer/common/entrypoint/current-entrypoint') as {
      getCurrentEntryPoint: () => { functionName?: string; attribute?: string } | undefined
    }
    const origEpBefore = analyzer.checkerManager.checkAtSymbolInterpretOfEntryPointBefore.bind(analyzer.checkerManager)
    const origEpAfter = analyzer.checkerManager.checkAtSymbolInterpretOfEntryPointAfter.bind(analyzer.checkerManager)
    analyzer.checkerManager.checkAtSymbolInterpretOfEntryPointBefore = (...args: unknown[]) => {
      const ep = currentEntryPointMod.getCurrentEntryPoint()
      curEpKey = `${ep?.attribute ?? 'none'}:${ep?.functionName ?? '<module>'}`
      execCountsByEp[curEpKey] = (execCountsByEp[curEpKey] ?? 0) + 1
      beforeCount = (analyzer.checkerManager.getResultManager().getFindings()[TaintOutputStrategy.outputStrategyId] ?? [])
        .length
      return origEpBefore(...args)
    }
    analyzer.checkerManager.checkAtSymbolInterpretOfEntryPointAfter = (...args: unknown[]) => {
      const res = origEpAfter(...args)
      const afterCount = (
        analyzer.checkerManager.getResultManager().getFindings()[TaintOutputStrategy.outputStrategyId] ?? []
      ).length
      const delta = afterCount - beforeCount
      cumulativeByEp[curEpKey] = (cumulativeByEp[curEpKey] ?? 0) + delta
      if (!firstRoundSeen.has(curEpKey)) {
        firstRoundSeen.add(curEpKey)
        firstRoundByEp[curEpKey] = delta
      }
      return res
    }

    await analyzer.analyzeProject(sourceDir)
    const resultManager = analyzer.checkerManager.getResultManager()
    const findings = resultManager.getFindings()[TaintOutputStrategy.outputStrategyId] ?? []
    console.log(
      `[ep-summary] ${options.label ?? path.basename(sourceDir)} ${JSON.stringify(firstRoundByEp)} [cumulative] ${JSON.stringify(cumulativeByEp)} [exec-counts] ${JSON.stringify(execCountsByEp)}`
    )

    const sarifPath = path.join(reportDir, 'report.sarif')
    new TaintOutputStrategy().outputFindings(resultManager, 'report.sarif', Config, null)
    const sarifExists = fs.existsSync(sarifPath)
    if (options.expectSarifFile || findings.length > 0) {
      assert.strictEqual(sarifExists, true, `Expected SARIF report file at ${sarifPath}`)
    }
    let sarifResults: SarifResultLike[] = []
    if (sarifExists) {
      const parsed = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
        runs?: Array<{ results?: SarifResultLike[] }>
      }
      sarifResults = parsed.runs?.[0]?.results ?? []
    }

    return {
      findings,
      registeredIds: Object.keys(analyzer.checkerManager.registered_checkers),
      sarifResults,
      sarifExists,
      firstRoundByEp,
      cumulativeByEp,
      execCountsByEp,
    }
  } finally {
    Config.maindir = previousMainDir
    Config.maindirPrefix = previousMainDirPrefix
    Config.reportDir = previousReportDir
    Config.language = previousLanguage
    Config.analyzer = previousAnalyzer
    Config.ruleConfigFile = previousRuleConfigFile
    fs.rmSync(reportDir, { recursive: true, force: true })
    if (options.cleanupSourceDir) {
      fs.rmSync(sourceDir, { recursive: true, force: true })
    }
  }
}

describe('Python JWT signature verification checker (CWE-347)', function () {
  this.timeout(120000)

  it('registers standalone pack without modifying default or inner packs', function () {
    const packConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-pack-config.json'), 'utf8')
    ) as Array<{ checkerPackId: string; checkerIds: string[] }>
    const checkerConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-config.json'), 'utf8')
    ) as Array<{ checkerId: string; checkerPath: string }>

    const jwtPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-jwt')
    const defaultPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-default')
    const innerPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-inner')
    const jwtChecker = checkerConfig.find((c) => c.checkerId === 'taint_flow_python_jwt')

    assert.ok(jwtPack, 'Missing standalone taint-flow-python-jwt pack')
    assert.ok(jwtChecker, 'Missing taint_flow_python_jwt in checker-config.json')
    assert.deepStrictEqual(jwtPack?.checkerIds, ['taint_flow_python_jwt', 'callgraph', 'sanitizer'])
    assert.strictEqual(defaultPack?.checkerIds.includes('taint_flow_python_jwt'), false)
    assert.strictEqual(innerPack?.checkerIds.includes('taint_flow_python_jwt'), false)
  })

  it('validates strict finite integer 1-based non-inverted 4-coord locations with sourcefile', function () {
    const ok = PythonJwtTaintChecker.hasStrictFourCoordLoc
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: 10, column: 4 }, end: { line: 10, column: 20 } }), true)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: 1, column: 0 }, end: { line: 2, column: 0 } }), true)
    assert.strictEqual(ok({ sourcefile: '', start: { line: 1, column: 0 }, end: { line: 1, column: 5 } }), false)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: 0, column: 0 }, end: { line: 1, column: 5 } }), false)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: -1, column: 0 }, end: { line: 1, column: 5 } }), false)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: 1, column: -1 }, end: { line: 1, column: 5 } }), false)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: 1.5, column: 0 }, end: { line: 2, column: 0 } }), false)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: 12, column: 4 }, end: { line: 10, column: 20 } }), false)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: 10, column: 20 }, end: { line: 10, column: 4 } }), false)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: NaN, column: 0 }, end: { line: 10, column: 5 } }), false)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: Infinity, column: 0 }, end: { line: 10, column: 5 } }), false)
    assert.strictEqual(ok(undefined), false)
  })

  it('terminates safely on cyclic AST and deeply nested if chains (> MAX_AST_DEPTH)', function () {
    const checker = new PythonJwtTaintChecker({})
    const cyclicNode: Record<string, any> = { type: 'IfStatement', test: { type: 'Identifier', name: 'x' } }
    cyclicNode.consequent = [cyclicNode]
    cyclicNode.alternative = []

    let deepIf: Record<string, any> = { type: 'ReturnStatement', argument: { type: 'Literal', value: 'ok' } }
    for (let i = 0; i < 60; i++) {
      deepIf = { type: 'IfStatement', test: { type: 'Identifier', name: 'c' }, consequent: [deepIf], alternative: [] }
    }

    const fakeAnalyzer = {
      topScope: { context: { files: { 'cyclic.py': 'u1' }, modules: {} } },
      symbolTable: new Map([
        ['u1', { astNode: { type: 'CompileUnit', body: [cyclicNode, deepIf] } }],
      ]),
    }
    assert.doesNotThrow(() => {
      checker.indexFiles(fakeAnalyzer, fakeAnalyzer.topScope.context.files)
    })
  })

  it('unifies logical slot resolution across mixed spreads, empty spreads, non-token kwargs, and duplicate conflicts', function () {
    const resolve = PythonJwtTaintChecker.resolveLogicalCallSlots
    const makeSnap = (opts: {
      strBindings?: Record<string, string>
      objects?: Array<[number, any]>
      varObjIds?: Array<[string, number[]]>
    }) => ({
      imports: {},
      shadowedVars: new Set(),
      boolBindings: new Map(),
      strBindings: new Map(Object.entries(opts.strBindings ?? {})),
      objects: new Map(opts.objects ?? []),
      varObjIds: new Map((opts.varObjIds ?? []).map(([k, v]) => [k, new Set(v)])),
      authlibInstances: new Map(),
    })

    // 1. Preceding known *prefix (len 1) already fills slot 0; trailing positional arg must NOT be treated as token.
    const prefixNode = {
      type: 'CallExpression',
      arguments: [
        { type: 'DereferenceExpression', argument: { type: 'Identifier', name: 'prefix' } },
        { type: 'Identifier', name: 'tainted_key' },
      ],
    }
    const prefixSnap = makeSnap({
      objects: [[1, { kind: 'seq', hasNone: false, elementsKnown: true, elements: [{ kind: 'str', value: 'static-tok' }] }]],
      varObjIds: [['prefix', [1]]],
    })
    const prefixRes = resolve(prefixNode, { callArgs: { args: [{ index: 0, kind: 'spread', value: { id: 'p' } }, { index: 1, kind: 'positional', value: { id: 'tainted_key' } }] } }, ['jwt'], prefixSnap)
    assert.strictEqual(prefixRes.tokenStaticLiteral, true)
    assert.strictEqual(prefixRes.tokenCandidates.length, 0)

    // 2. Empty spread *[] advances 0 slots so following plain positional arg IS slot 0 token.
    const emptyNode = {
      type: 'CallExpression',
      arguments: [
        { type: 'DereferenceExpression', argument: { type: 'Identifier', name: 'empty' } },
        { type: 'Identifier', name: 'tainted_tok' },
      ],
    }
    const emptySnap = makeSnap({
      objects: [[1, { kind: 'seq', hasNone: false, elementsKnown: true, elements: [] }]],
      varObjIds: [['empty', [1]]],
    })
    const emptyRes = resolve(emptyNode, { callArgs: { args: [{ index: 0, kind: 'spread', value: { id: 'empty' } }, { index: 1, kind: 'positional', value: { id: 'tainted_tok' } }] } }, ['jwt'], emptySnap)
    assert.strictEqual(emptyRes.tokenStaticLiteral, false)
    assert.deepStrictEqual(emptyRes.tokenCandidates, [{ id: 'tainted_tok' }])

    // 3. **kwargs with non-literal token member + tainted extra member yields ONLY token member (python-jose).
    const kwNode = {
      type: 'CallExpression',
      arguments: [{ type: 'SpreadElement', argument: { type: 'Identifier', name: 'kw' } }],
    }
    const safeJwtSym = { id: 'safe_jwt' }
    const taintedExtraSym = { id: 'tainted_extra' }
    const kwSnap = makeSnap({
      objects: [[1, { kind: 'dict', entries: new Map([['token', { kind: 'unknown' }], ['extra', { kind: 'unknown' }]]) }]],
      varObjIds: [['kw', [1]]],
    })
    const kwRes = resolve(kwNode, { callArgs: { args: [{ index: 0, kind: 'kwspread', value: { value: { token: safeJwtSym, extra: taintedExtraSym } } }] } }, ['token'], kwSnap)
    assert.deepStrictEqual(kwRes.tokenCandidates, [safeJwtSym])

    // 4. Duplicate explicit keyword conflict sets hasConflict=true.
    const dupNode = {
      type: 'CallExpression',
      arguments: [
        { type: 'Identifier', name: 'tok' },
        { type: 'VariableDeclaration', id: { name: 'options' }, init: { type: 'ObjectExpression', properties: [] } },
        { type: 'VariableDeclaration', id: { name: 'options' }, init: { type: 'ObjectExpression', properties: [] } },
      ],
    }
    assert.strictEqual(resolve(dupNode, { callArgs: { args: [] } }, ['jwt'], makeSnap({})).hasConflict, true)

    // 5. Explicit keyword + **kwargs duplicate conflict sets hasConflict=true.
    const kwDupNode = {
      type: 'CallExpression',
      arguments: [
        { type: 'Identifier', name: 'tok' },
        { type: 'VariableDeclaration', id: { name: 'options' }, init: { type: 'ObjectExpression', properties: [] } },
        { type: 'SpreadElement', argument: { type: 'Identifier', name: 'kw' } },
      ],
    }
    const kwDupSnap = makeSnap({
      objects: [[1, { kind: 'dict', entries: new Map([['options', { kind: 'dict', entries: new Map() }]]) }]],
      varObjIds: [['kw', [1]]],
    })
    assert.strictEqual(resolve(kwDupNode, { callArgs: { args: [] } }, ['jwt'], kwDupSnap).hasConflict, true)

    // 6. Positional slot 3 + explicit options= conflict sets hasConflict=true.
    const posDupNode = {
      type: 'CallExpression',
      arguments: [
        { type: 'Identifier', name: 'tok' },
        { type: 'Identifier', name: 'key' },
        { type: 'Identifier', name: 'algs' },
        { type: 'ObjectExpression', properties: [] },
        { type: 'VariableDeclaration', id: { name: 'options' }, init: { type: 'ObjectExpression', properties: [] } },
      ],
    }
    assert.strictEqual(resolve(posDupNode, { callArgs: { args: [] } }, ['jwt'], makeSnap({})).hasConflict, true)

    // 7. PyJWT positional jwt + extra token='static' must NOT conflict and must NOT suppress real token!
    const pyjwtExtraTokenNode = {
      type: 'CallExpression',
      arguments: [
        { type: 'Identifier', name: 'tainted_jwt' },
        { type: 'VariableDeclaration', id: { name: 'token' }, init: { type: 'Literal', value: 'static-extra' } },
      ],
    }
    const pyjwtExtraRes = resolve(
      pyjwtExtraTokenNode,
      { callArgs: { args: [{ index: 0, kind: 'positional', value: { id: 'tainted_jwt' } }, { index: 1, kind: 'keyword', name: 'token', value: { id: 'extra' } }] } },
      ['jwt'],
      makeSnap({})
    )
    assert.strictEqual(pyjwtExtraRes.hasConflict, false)
    assert.strictEqual(pyjwtExtraRes.tokenStaticLiteral, false)
    assert.deepStrictEqual(pyjwtExtraRes.tokenCandidates, [{ id: 'tainted_jwt' }])

    // 8. PyJWT positional jwt + duplicate jwt= MUST set hasConflict=true.
    const pyjwtDupJwtNode = {
      type: 'CallExpression',
      arguments: [
        { type: 'Identifier', name: 'tok1' },
        { type: 'VariableDeclaration', id: { name: 'jwt' }, init: { type: 'Identifier', name: 'tok2' } },
      ],
    }
    assert.strictEqual(resolve(pyjwtDupJwtNode, { callArgs: { args: [] } }, ['jwt'], makeSnap({})).hasConflict, true)

    // 9. Symmetric slot 1 check: positional key + explicit key= MUST set hasConflict=true.
    const dupKeyNode = {
      type: 'CallExpression',
      arguments: [
        { type: 'Identifier', name: 'tok' },
        { type: 'Identifier', name: 'k1' },
        { type: 'VariableDeclaration', id: { name: 'key' }, init: { type: 'Identifier', name: 'k2' } },
      ],
    }
    assert.strictEqual(resolve(dupKeyNode, { callArgs: { args: [] } }, ['jwt'], makeSnap({})).hasConflict, true)

    // 10. python-jose formal token= keyword is recognized as token slot 0.
    const joseTokenKwNode = {
      type: 'CallExpression',
      arguments: [
        { type: 'VariableDeclaration', id: { name: 'token' }, init: { type: 'Identifier', name: 'tainted_jose' } },
      ],
    }
    const joseTokenRes = resolve(
      joseTokenKwNode,
      { callArgs: { args: [{ index: 0, kind: 'keyword', name: 'token', value: { id: 'tainted_jose' } }] } },
      ['token'],
      makeSnap({})
    )
    assert.strictEqual(joseTokenRes.hasConflict, false)
    assert.deepStrictEqual(joseTokenRes.tokenCandidates, [{ id: 'tainted_jose' }])

    // 11. Reverse key conflict: explicit key= BEFORE *args expanding positional slot 1 MUST set hasConflict=true.
    const revDupKeyNode = {
      type: 'CallExpression',
      arguments: [
        { type: 'VariableDeclaration', id: { name: 'key' }, init: { type: 'Identifier', name: 'k1' } },
        { type: 'DereferenceExpression', argument: { type: 'Identifier', name: 'pair_args' } },
      ],
    }
    const revDupKeySnap = makeSnap({
      objects: [[1, { kind: 'seq', hasNone: false, elementsKnown: true, elements: [{ kind: 'unknown' }, { kind: 'unknown' }] }]],
      varObjIds: [['pair_args', [1]]],
    })
    assert.strictEqual(resolve(revDupKeyNode, { callArgs: { args: [] } }, ['jwt'], revDupKeySnap).hasConflict, true)
  })

  it('tracks conditional sequence alias weak updates, unconditional detach, and subscript recovery via indexFiles', function () {
    const checker = new PythonJwtTaintChecker({})
    const seqLit = (v: string) => ({
      type: 'ObjectExpression',
      properties: [{ key: { type: 'Literal', value: 0 }, value: { type: 'Literal', value: v } }],
    })
    const probeCall = { type: 'CallExpression', callee: { type: 'Identifier', name: 'probe' }, arguments: [] }
    const s3RestoreProbe = { type: 'CallExpression', callee: { type: 'Identifier', name: 'probe3' }, arguments: [] }
    const body = [
      { type: 'AssignmentExpression', left: { type: 'Identifier', name: 's1' }, right: seqLit('HS256') },
      { type: 'AssignmentExpression', left: { type: 'Identifier', name: 's2' }, right: seqLit('HS256') },
      {
        type: 'IfStatement',
        test: { type: 'Identifier', name: 'flag' },
        consequent: [{ type: 'AssignmentExpression', left: { type: 'Identifier', name: 'alias' }, right: { type: 'Identifier', name: 's1' } }],
        alternative: [{ type: 'AssignmentExpression', left: { type: 'Identifier', name: 'alias' }, right: { type: 'Identifier', name: 's2' } }],
      },
      {
        type: 'ExpressionStatement',
        expression: {
          type: 'CallExpression',
          callee: { type: 'MemberAccess', object: { type: 'Identifier', name: 'alias' }, property: { type: 'Identifier', name: 'append' } },
          arguments: [{ type: 'Literal', value: 'none' }],
        },
      },
      // Unconditionally detach alias and mutate it; s1 and s2 must remain unchanged at probeCall.
      { type: 'AssignmentExpression', left: { type: 'Identifier', name: 'alias' }, right: seqLit('RS256') },
      {
        type: 'ExpressionStatement',
        expression: {
          type: 'CallExpression',
          callee: { type: 'MemberAccess', object: { type: 'Identifier', name: 'alias' }, property: { type: 'Identifier', name: 'clear' } },
          arguments: [],
        },
      },
      { type: 'ExpressionStatement', expression: probeCall },
      // Single-alias subscript recovery clears prior risk fact.
      { type: 'AssignmentExpression', left: { type: 'Identifier', name: 's3' }, right: seqLit('none') },
      {
        type: 'AssignmentExpression',
        left: { type: 'MemberAccess', object: { type: 'Identifier', name: 's3' }, property: { type: 'Literal', value: 0 } },
        right: { type: 'Literal', value: 'HS256' },
      },
      { type: 'ExpressionStatement', expression: s3RestoreProbe },
    ]
    const fakeAnalyzer = {
      topScope: { context: { files: { 'seq_alias.py': 'u1' }, modules: {} } },
      symbolTable: new Map([['u1', { astNode: { type: 'CompileUnit', body } }]]),
    }
    checker.indexFiles(fakeAnalyzer, fakeAnalyzer.topScope.context.files)

    const snap = checker.callSnapshots.get(probeCall)
    assert.ok(snap, 'Missing snapshot for probeCall')
    const s1Id = Array.from(snap.varObjIds.get('s1') ?? [])[0] as number
    const s2Id = Array.from(snap.varObjIds.get('s2') ?? [])[0] as number
    const aliasId = Array.from(snap.varObjIds.get('alias') ?? [])[0] as number
    const s1Obj = snap.objects.get(s1Id)
    const s2Obj = snap.objects.get(s2Id)
    const aliasObj = snap.objects.get(aliasId)
    assert.strictEqual(s1Obj.hasNone, true, 's1 must observe weak conditional append')
    assert.strictEqual(s2Obj.hasNone, true, 's2 must observe weak conditional append')
    assert.strictEqual(s1Obj.elementsKnown, false, 'weak update must invalidate s1 elementsKnown')
    assert.strictEqual(s2Obj.elementsKnown, false, 'weak update must invalidate s2 elementsKnown')
    assert.strictEqual(aliasObj.hasNone, false, 'detached cleared alias must stay safe')
    assert.notStrictEqual(aliasId, s1Id)
    assert.notStrictEqual(aliasId, s2Id)

    const snap3 = checker.callSnapshots.get(s3RestoreProbe)
    const s3Id = Array.from(snap3.varObjIds.get('s3') ?? [])[0] as number
    assert.strictEqual(snap3.objects.get(s3Id).hasNone, false, 'subscript overwrite must clear prior none risk')
  })

  it('flags Flask PyJWT options={"verify_signature": False} from Authorization header', async function () {
    const dir = copyDirSingleFile('positive_flask_pyjwt_opts.py')
    const result = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'positive_flask_pyjwt_opts',
    })
    assert.ok(result.registeredIds.includes('taint_flow_python_jwt'))
    assertFirstRoundOnly(result.firstRoundByEp, result.cumulativeByEp, result.execCountsByEp, { 'HTTP:handle_auth_opts': 1 })
    assertSarifResults(result.sarifResults, [
      {
        uriSuffix: 'positive_flask_pyjwt_opts.py',
        line: 12,
        sourceLine: 11,
        sinkRule: 'python.jwt.pyjwt.verify_disabled',
        entrypointName: 'handle_auth_opts',
        descIncludes: "options['verify_signature']=False",
      },
    ])
  })

  it('flags Flask PyJWT legacy 1.x verify=False with version-scoped description', async function () {
    const dir = copyDirSingleFile('positive_flask_pyjwt_legacy.py')
    const result = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'positive_flask_pyjwt_legacy',
    })
    assertFirstRoundOnly(result.firstRoundByEp, result.cumulativeByEp, result.execCountsByEp, { 'HTTP:handle_auth_legacy': 1 })
    assertSarifResults(result.sarifResults, [
      {
        uriSuffix: 'positive_flask_pyjwt_legacy.py',
        line: 11,
        sourceLine: 10,
        sinkRule: 'python.jwt.pyjwt.verify_disabled',
        entrypointName: 'handle_auth_legacy',
        descIncludes: 'legacy PyJWT 1.x verify=False',
      },
    ])
  })

  it('flags Flask PyJWT case-insensitive algorithms=["none"] from cookie', async function () {
    const dir = copyDirSingleFile('positive_flask_pyjwt_alg_none.py')
    const result = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'positive_flask_pyjwt_alg_none',
    })
    assertFirstRoundOnly(result.firstRoundByEp, result.cumulativeByEp, result.execCountsByEp, { 'HTTP:handle_auth_alg_none': 2 })
    assertSarifResults(result.sarifResults, [
      {
        uriSuffix: 'positive_flask_pyjwt_alg_none.py',
        line: 12,
        sourceLine: 11,
        sinkRule: 'python.jwt.pyjwt.alg_none',
        entrypointName: 'handle_auth_alg_none',
        descIncludes: 'static configuration audit',
      },
      {
        uriSuffix: 'positive_flask_pyjwt_alg_none.py',
        line: 13,
        sourceLine: 11,
        sinkRule: 'python.jwt.pyjwt.alg_none',
        entrypointName: 'handle_auth_alg_none',
        descIncludes: 'static configuration audit',
      },
    ])
  })

  it('flags PyJWT binding-time dict/list mutations, spreads, no-key, and pre-fix snapshot', async function () {
    const dir = copyDirSingleFile('positive_pyjwt_mutations.py')
    const result = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'positive_pyjwt_mutations',
    })
    assertFirstRoundOnly(result.firstRoundByEp, result.cumulativeByEp, result.execCountsByEp, {
      'HTTP:handle_dict_var': 1,
      'HTTP:handle_dict_mutation': 1,
      'HTTP:handle_alg_mutation': 1,
      'HTTP:handle_no_key_opts': 1,
      'HTTP:handle_spread_kwargs': 1,
      'HTTP:handle_spread_args': 1,
      'HTTP:handle_snapshot_before_fix': 1,
    })
    assertSarifResults(result.sarifResults, [
      { uriSuffix: 'positive_pyjwt_mutations.py', line: 11, sourceLine: 9, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_dict_var' },
      { uriSuffix: 'positive_pyjwt_mutations.py', line: 19, sourceLine: 16, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_dict_mutation' },
      { uriSuffix: 'positive_pyjwt_mutations.py', line: 27, sourceLine: 24, sinkRule: 'python.jwt.pyjwt.alg_none', entrypointName: 'handle_alg_mutation' },
      { uriSuffix: 'positive_pyjwt_mutations.py', line: 33, sourceLine: 32, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_no_key_opts' },
      { uriSuffix: 'positive_pyjwt_mutations.py', line: 40, sourceLine: 38, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_spread_kwargs' },
      { uriSuffix: 'positive_pyjwt_mutations.py', line: 47, sourceLine: 45, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_spread_args' },
      { uriSuffix: 'positive_pyjwt_mutations.py', line: 54, sourceLine: 52, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_snapshot_before_fix' },
    ])
  })

  it('flags mutations, aliasing, conditional dual-alias, self-rebind, seq subscript, empty spread, and dual rules', async function () {
    const dir = copyDirSingleFile('positive_config_mutations.py')
    const result = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'positive_config_mutations',
    })
    assertFirstRoundOnly(result.firstRoundByEp, result.cumulativeByEp, result.execCountsByEp, {
      'HTTP:handle_mut_update': 1,
      'HTTP:handle_mut_extend': 1,
      'HTTP:handle_mut_insert': 1,
      'HTTP:handle_mut_set_add': 1,
      'HTTP:handle_alias_mutate': 1,
      'HTTP:handle_const_key': 1,
      'HTTP:handle_spread_args_config': 1,
      'HTTP:handle_empty_spread_then_token': 1,
      'HTTP:handle_self_rebind_dict': 1,
      'HTTP:handle_self_rebind_list': 1,
      'HTTP:handle_seq_subscript_write': 1,
      'HTTP:handle_cond_alias_dual': 2,
      'HTTP:handle_both_violations': 2,
      'HTTP:handle_const_alg_var': 1,
      'HTTP:handle_const_alg_append': 1,
    })
    assertSarifResults(result.sarifResults, [
      { uriSuffix: 'positive_config_mutations.py', line: 13, sourceLine: 10, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_mut_update' },
      { uriSuffix: 'positive_config_mutations.py', line: 21, sourceLine: 18, sinkRule: 'python.jwt.pyjwt.alg_none', entrypointName: 'handle_mut_extend' },
      { uriSuffix: 'positive_config_mutations.py', line: 29, sourceLine: 26, sinkRule: 'python.jwt.pyjwt.alg_none', entrypointName: 'handle_mut_insert' },
      { uriSuffix: 'positive_config_mutations.py', line: 37, sourceLine: 34, sinkRule: 'python.jwt.pyjwt.alg_none', entrypointName: 'handle_mut_set_add' },
      { uriSuffix: 'positive_config_mutations.py', line: 46, sourceLine: 42, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_alias_mutate' },
      { uriSuffix: 'positive_config_mutations.py', line: 55, sourceLine: 51, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_const_key' },
      { uriSuffix: 'positive_config_mutations.py', line: 62, sourceLine: 60, sinkRule: 'python.jwt.pyjwt.alg_none', entrypointName: 'handle_spread_args_config' },
      { uriSuffix: 'positive_config_mutations.py', line: 69, sourceLine: 67, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_empty_spread_then_token' },
      { uriSuffix: 'positive_config_mutations.py', line: 77, sourceLine: 74, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_self_rebind_dict' },
      { uriSuffix: 'positive_config_mutations.py', line: 85, sourceLine: 82, sinkRule: 'python.jwt.pyjwt.alg_none', entrypointName: 'handle_self_rebind_list' },
      { uriSuffix: 'positive_config_mutations.py', line: 93, sourceLine: 90, sinkRule: 'python.jwt.pyjwt.alg_none', entrypointName: 'handle_seq_subscript_write' },
      { uriSuffix: 'positive_config_mutations.py', line: 106, sourceLine: 98, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_cond_alias_dual' },
      { uriSuffix: 'positive_config_mutations.py', line: 107, sourceLine: 98, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_cond_alias_dual' },
      { uriSuffix: 'positive_config_mutations.py', line: 113, sourceLine: 112, sinkRule: 'python.jwt.pyjwt.alg_none', entrypointName: 'handle_both_violations' },
      { uriSuffix: 'positive_config_mutations.py', line: 113, sourceLine: 112, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_both_violations' },
      { uriSuffix: 'positive_config_mutations.py', line: 121, sourceLine: 118, sinkRule: 'python.jwt.pyjwt.alg_none', entrypointName: 'handle_const_alg_var' },
      { uriSuffix: 'positive_config_mutations.py', line: 130, sourceLine: 126, sinkRule: 'python.jwt.pyjwt.alg_none', entrypointName: 'handle_const_alg_append' },
    ])
  })

  it('handles single/dual branches, early exit, try/except intermediate state, try/finally, normal isolation, and loops', async function () {
    const dir = copyDirSingleFile('positive_control_flow.py')
    const result = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'positive_control_flow',
    })
    assertFirstRoundOnly(result.firstRoundByEp, result.cumulativeByEp, result.execCountsByEp, {
      'HTTP:handle_cf_single_if': 1,
      'HTTP:handle_cf_dual_if': 1,
      'HTTP:handle_cf_early_exit_safe': 0,
      'HTTP:handle_cf_try_except_intermediate': 1,
      'HTTP:handle_cf_try_finally_only': 1,
      'HTTP:handle_cf_finally_safe': 0,
      'HTTP:handle_cf_finally_normal_isolated': 0,
      'HTTP:handle_cf_loop': 1,
      'HTTP:handle_cf_try_det_recover_finally': 0,
      'HTTP:handle_cf_try_throw_before_recover_finally': 1,
      'HTTP:handle_cf_nested_return_to_finally': 1,
      'HTTP:handle_cf_nested_if_throw_to_finally': 1,
      'HTTP:handle_cf_nested_if_det_recover_finally': 0,
      'HTTP:handle_cf_nested_if_throw_normal_cont': 0,
    })
    assertSarifResults(result.sarifResults, [
      { uriSuffix: 'positive_control_flow.py', line: 14, sourceLine: 10, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_cf_single_if' },
      { uriSuffix: 'positive_control_flow.py', line: 24, sourceLine: 19, sinkRule: 'python.jwt.pyjwt.alg_none', entrypointName: 'handle_cf_dual_if' },
      { uriSuffix: 'positive_control_flow.py', line: 46, sourceLine: 39, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_cf_try_except_intermediate' },
      { uriSuffix: 'positive_control_flow.py', line: 58, sourceLine: 51, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_cf_try_finally_only' },
      { uriSuffix: 'positive_control_flow.py', line: 91, sourceLine: 87, sinkRule: 'python.jwt.pyjwt.alg_none', entrypointName: 'handle_cf_loop' },
      { uriSuffix: 'positive_control_flow.py', line: 112, sourceLine: 106, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_cf_try_throw_before_recover_finally' },
      { uriSuffix: 'positive_control_flow.py', line: 124, sourceLine: 117, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_cf_nested_return_to_finally' },
      { uriSuffix: 'positive_control_flow.py', line: 137, sourceLine: 129, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_cf_nested_if_throw_to_finally' },
    ])
  })

  it('flags python-jose with distinct jose.alg_none and jose.verify_disabled rules including same-line dual hit', async function () {
    const dir = copyDirSingleFile('positive_jose.py')
    const result = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'positive_jose',
    })
    assertFirstRoundOnly(result.firstRoundByEp, result.cumulativeByEp, result.execCountsByEp, {
      'HTTP:handle_jose_unverified': 1,
      'HTTP:handle_jose_verify_disabled': 1,
      'HTTP:handle_jose_alg_none': 1,
      'HTTP:handle_jose_both': 2,
    })
    assertSarifResults(result.sarifResults, [
      { uriSuffix: 'positive_jose.py', line: 11, sourceLine: 10, sinkRule: 'python.jwt.jose.unverified_claims', entrypointName: 'handle_jose_unverified' },
      { uriSuffix: 'positive_jose.py', line: 17, sourceLine: 16, sinkRule: 'python.jwt.jose.verify_disabled', entrypointName: 'handle_jose_verify_disabled' },
      { uriSuffix: 'positive_jose.py', line: 23, sourceLine: 22, sinkRule: 'python.jwt.jose.alg_none', entrypointName: 'handle_jose_alg_none' },
      { uriSuffix: 'positive_jose.py', line: 29, sourceLine: 28, sinkRule: 'python.jwt.jose.alg_none', entrypointName: 'handle_jose_both' },
      { uriSuffix: 'positive_jose.py', line: 29, sourceLine: 28, sinkRule: 'python.jwt.jose.verify_disabled', entrypointName: 'handle_jose_both' },
    ])
  })

  it('flags authlib JsonWebToken(["none"]).decode inline and via instance variable', async function () {
    const dir = copyDirSingleFile('positive_authlib.py')
    const result = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'positive_authlib',
    })
    assertFirstRoundOnly(result.firstRoundByEp, result.cumulativeByEp, result.execCountsByEp, {
      'HTTP:handle_authlib_inline': 1,
      'HTTP:handle_authlib_instance': 1,
    })
    assertSarifResults(result.sarifResults, [
      { uriSuffix: 'positive_authlib.py', line: 10, sourceLine: 9, sinkRule: 'python.jwt.authlib.alg_none', entrypointName: 'handle_authlib_inline' },
      { uriSuffix: 'positive_authlib.py', line: 17, sourceLine: 15, sinkRule: 'python.jwt.authlib.alg_none', entrypointName: 'handle_authlib_instance' },
    ])
  })

  it('handles 3-stage statement-order re-import switching and shadowing', async function () {
    const dir = copyDirSingleFile('positive_reimport.py')
    const result = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'positive_reimport',
    })
    assertFirstRoundOnly(result.firstRoundByEp, result.cumulativeByEp, result.execCountsByEp, { 'HTTP:handle_reimport': 2 })
    assertSarifResults(result.sarifResults, [
      { uriSuffix: 'positive_reimport.py', line: 15, sourceLine: 13, sinkRule: 'python.jwt.jose.verify_disabled', entrypointName: 'handle_reimport' },
      { uriSuffix: 'positive_reimport.py', line: 19, sourceLine: 13, sinkRule: 'python.jwt.pyjwt.verify_disabled', entrypointName: 'handle_reimport' },
    ])
  })

  it('produces zero false positives on safe HS256, cleared mutations, dynamic keys, non-JWT, detach, and static container tokens', async function () {
    const dir = copyDirSingleFile('negative_safe.py')
    const result = await scanDirectory(dir, {
      cleanupSourceDir: true,
      label: 'negative_safe',
    })
    assertFirstRoundOnly(result.firstRoundByEp, result.cumulativeByEp, result.execCountsByEp, {
      'HTTP:handle_safe_hs256': 0,
      'HTTP:handle_safe_reassigned_and_merged': 0,
      'HTTP:handle_safe_mutations_cleared': 0,
      'HTTP:handle_safe_dynamic_key': 0,
      'HTTP:handle_safe_bytes_decode': 0,
      'HTTP:handle_safe_base64_and_custom': 0,
      'HTTP:handle_safe_unverified_header': 0,
      'HTTP:handle_safe_static_and_nontoken_taint': 0,
      'HTTP:handle_safe_alias_detach': 0,
    })
    assert.strictEqual(result.findings.length, 0, `Unexpected findings: ${summarize(result.findings)}`)
  })

  it('produces zero false positives on independent RS256 static-config boundary routes', async function () {
    const dir = copyDirSingleFile('negative_rs256_static.py')
    const result = await scanDirectory(dir, {
      cleanupSourceDir: true,
      label: 'negative_rs256_static',
    })
    assertFirstRoundOnly(result.firstRoundByEp, result.cumulativeByEp, result.execCountsByEp, {
      'HTTP:handle_safe_pyjwt_rs256': 0,
      'HTTP:handle_safe_authlib_rs256': 0,
    })
    assert.strictEqual(result.findings.length, 0, `Unexpected RS256 findings: ${summarize(result.findings)}`)
  })

  it('respects final module-level rebinding after function definition', async function () {
    const dir = copyDirSingleFile('negative_module_rebind.py')
    const result = await scanDirectory(dir, {
      cleanupSourceDir: true,
      label: 'negative_module_rebind',
    })
    assertFirstRoundOnly(result.firstRoundByEp, result.cumulativeByEp, result.execCountsByEp, { 'HTTP:handle_rebound_after_def': 0 })
    assert.strictEqual(result.findings.length, 0, `Unexpected findings after module rebind: ${summarize(result.findings)}`)
  })

  it('suppresses findings when local jwt.py, jose/, or authlib/ shadow third-party packages', async function () {
    const dir = writeTempFiles({
      'jwt.py': 'def decode(token, key=None, algorithms=None, options=None):\n    return {"sub": token}\n',
      'jose/__init__.py': '',
      'jose/jwt.py': 'def get_unverified_claims(token):\n    return {"sub": token}\n',
      'authlib/__init__.py': '',
      'authlib/jose.py': 'class JsonWebToken:\n    def __init__(self, algs): pass\n    def decode(self, t, k): return t\n',
      'app.py': [
        'import jwt',
        'from jose import jwt as jose_jwt',
        'from authlib.jose import JsonWebToken',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '@app.get("/shadowed")',
        'def handle_shadowed(token: str):',
        '    jwt.decode(token, options={"verify_signature": False})',
        '    jose_jwt.get_unverified_claims(token)',
        '    JsonWebToken(["none"]).decode(token, "k")',
        '    return {"ok": True}',
        '',
      ].join('\n'),
    })
    const result = await scanDirectory(dir, {
      cleanupSourceDir: true,
      label: 'local_shadowing',
    })
    assertFirstRoundOnly(result.firstRoundByEp, result.cumulativeByEp, result.execCountsByEp, { 'HTTP:handle_shadowed': 0 })
    assert.strictEqual(result.findings.length, 0, `Unexpected findings on shadowed modules: ${summarize(result.findings)}`)
  })

  it('resets all internal state cleanly when triggerAtStartOfAnalyze runs twice on the same checker instance', async function () {
    const dir = copyDirSingleFile('positive_flask_pyjwt_opts.py')
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-jwt-reinit-'))
    const prev = {
      maindir: Config.maindir,
      maindirPrefix: Config.maindirPrefix,
      reportDir: Config.reportDir,
      language: Config.language,
      analyzer: Config.analyzer,
      ruleConfigFile: Config.ruleConfigFile,
    }
    try {
      Config.maindir = dir
      Config.maindirPrefix = `${dir}/`
      Config.reportDir = reportDir
      Config.language = 'python'
      Config.analyzer = 'PythonAnalyzer'
      Config.ruleConfigFile = ''

      const analyzer = new PythonAnalyzer({
        checkerIds: [],
        checkerPackIds: ['taint-flow-python-jwt'],
        printers: [],
        language: 'python',
        uastSDKPath: UAST4PY_PATH,
        maindir: dir,
        reportDir,
        ruleConfigFile: '',
      }) as unknown as AnalyzerHarness

      await analyzer.analyzeProject(dir)
      const checker = analyzer.checkerManager.registered_checkers.taint_flow_python_jwt
      assert.ok(checker, 'Checker instance missing')
      const firstEpCount = checker.entryPoints.length
      const firstHostEpCount = analyzer.entryPoints.length
      assert.ok(firstEpCount > 0, 'Expected non-empty entrypoints after first analyze')
      assert.ok(Object.keys(analyzer.topScope.context.files).length > 0, 'Expected non-empty files context')

      // Inject observable stale state into the exact same checker instance.
      checker.reportedSites.add('STALE_SITE_KEY')
      checker.currentCtx.shadowedTop.add('jwt')
      checker.checkerRuleConfigContent.__stale_marker__ = true
      checker.sourceScope.value.push({ stale: true })

      checker.triggerAtStartOfAnalyze(analyzer)

      assert.strictEqual(checker.reportedSites.size, 0, 'reportedSites must be cleared on re-init')
      assert.strictEqual(checker.currentCtx.shadowedTop.has('jwt'), false, 'shadowedTop must be reset on re-init')
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(checker.checkerRuleConfigContent, '__stale_marker__'),
        false,
        'checkerRuleConfigContent must be recloned on re-init'
      )
      assert.strictEqual(
        checker.sourceScope.value.some((item: any) => item?.stale === true),
        false,
        'stale sourceScope entry must be cleared on re-init'
      )
      assert.strictEqual(checker.entryPoints.length, firstEpCount, 'entryPoints count must not grow on re-init')
      assert.strictEqual(analyzer.entryPoints.length, firstHostEpCount, 'host analyzer.entryPoints must deduplicate on re-init')
    } finally {
      Config.maindir = prev.maindir
      Config.maindirPrefix = prev.maindirPrefix
      Config.reportDir = prev.reportDir
      Config.language = prev.language
      Config.analyzer = prev.analyzer
      Config.ruleConfigFile = prev.ruleConfigFile
      fs.rmSync(reportDir, { recursive: true, force: true })
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})
