import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { parseSingleFile } = require('../../src/engine/parser/python/python-ast-builder') as {
  parseSingleFile: (code: string, options: { uastSDKPath: string }) => Record<string, unknown>
}
const { findPyramidEntryPointAndSource } =
  require('../../src/engine/analyzer/python/pyramid/entrypoint-collector/pyramid-entrypoint') as {
    findPyramidEntryPointAndSource: (
      files: Record<string, unknown>,
      dir: string
    ) => {
      pyramidEntryPointArray: Array<{
        filePath?: string
        functionName?: string
        attribute?: string
        funcLocStart?: number
        funcLocEnd?: number
        funcColStart?: number
        funcColEnd?: number
        funcReceiverType?: string
      }>
      pyramidEntryPointSourceArray: Array<{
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
      pyramidRoutes: string[]
    }
  }
const {
  PYRAMID_REQUEST_SOURCE_ATTR,
  getDottedReceiverPath,
  getPyramidDictCallReceiver,
  getPyramidRequestAttrReceiver,
  getPyramidRequestSubscriptReceiver,
  matchesEntryPointLoc,
  matchesScopedPyramidSource,
} = require('../../src/checker/taint/python/pyramid-util') as {
  PYRAMID_REQUEST_SOURCE_ATTR: string
  getDottedReceiverPath: (node: unknown) => string | null
  getPyramidDictCallReceiver: (node: unknown) => string | null
  getPyramidRequestAttrReceiver: (node: unknown) => string | null
  getPyramidRequestSubscriptReceiver: (node: unknown) => string | null
  matchesEntryPointLoc: (fclos: unknown, entryPoint: unknown) => boolean
  matchesScopedPyramidSource: (
    nodeLoc: unknown,
    receiverPath: string,
    rule: Record<string, unknown>,
    expectedAttr: string,
    baseDir: string,
    context: unknown
  ) => boolean
}
const PyramidTaintChecker = require('../../src/checker/taint/python/pyramid-taint-checker') as new (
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
const PYRAMID_RULE_CONFIG = path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_python_pyramid.json')
const PYRAMID_FIXTURE_DIR = path.join(REPO_ROOT, 'test/python/fixtures/pyramid')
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

function parseFixtureFiles(relPaths: string[], rootDir: string = PYRAMID_FIXTURE_DIR): Record<string, unknown> {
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

function assertExecutedEntrypoints(
  actual: ExecutedEntrypointInfo[],
  expected: Record<string, number>
): void {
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
  const actualSorted = Object.keys(actualMap).sort()
  const expectedSorted = Object.keys(expected).sort()
  assert.deepStrictEqual(
    actualSorted,
    expectedSorted,
    `Executed entrypoint set mismatch.\nActual: ${JSON.stringify(actual)}\nExpected: ${JSON.stringify(expected)}`
  )
  for (const key of expectedSorted) {
    assert.strictEqual(
      actualMap[key],
      expected[key],
      `Finding count mismatch for entrypoint ${key}: got ${actualMap[key]}, expected ${expected[key]}`
    )
  }
}

function withTempFixtureDir(relFile: string, fn: (tempDir: string) => Promise<void>): Promise<void> {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-pyramid-src-'))
  const target = path.join(tempDir, path.basename(relFile))
  fs.copyFileSync(path.join(PYRAMID_FIXTURE_DIR, relFile), target)
  return fn(tempDir).finally(() => {
    fs.rmSync(tempDir, { recursive: true, force: true })
  })
}

async function runPyramidPackOnDir(
  sourceDir: string,
  ruleConfigFile: string = PYRAMID_RULE_CONFIG
): Promise<{ results: SarifResult[]; executedEntrypoints: ExecutedEntrypointInfo[] }> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-pyramid-report-'))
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
        'taint-flow-python-pyramid',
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
      return { results: [], executedEntrypoints }
    }
    const raw = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
      runs?: Array<{ results?: SarifResult[] }>
    }
    assert.ok(Array.isArray(raw.runs) && raw.runs.length > 0, 'Expected non-empty SARIF runs array')
    assert.ok(Array.isArray(raw.runs[0].results), 'Expected SARIF runs[0].results array')
    return { results: raw.runs[0].results ?? [], executedEntrypoints }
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
  lastUri: string
  firstSnippet: string
  lastSnippet: string
} {
  const locs = r.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  if (locs.length === 0) return { firstUri: '', lastUri: '', firstSnippet: '', lastSnippet: '' }
  const first = locs[0]?.location
  const last = locs[locs.length - 1]?.location
  return {
    firstLine: first?.physicalLocation?.region?.startLine,
    lastLine: last?.physicalLocation?.region?.startLine,
    firstUri: (first?.physicalLocation?.artifactLocation?.uri ?? '').replace(/\\/g, '/'),
    lastUri: (last?.physicalLocation?.artifactLocation?.uri ?? '').replace(/\\/g, '/'),
    firstSnippet: first?.physicalLocation?.region?.snippet?.text ?? '',
    lastSnippet: last?.physicalLocation?.region?.snippet?.text ?? '',
  }
}

function assertExactFindings(actual: SarifResult[], expected: ExpectedFinding[]): void {
  const summary = actual.map((r) => {
    const info = getSinkInfo(r)
    const flow = getFlowMeta(r)
    return `${r.entrypoint?.functionName}@${flow.firstUri}:${flow.firstLine}[${flow.firstSnippet}]->${flow.lastUri}:${flow.lastLine}[${flow.lastSnippet}] (${info.sinkRule}/${normalizeAttr(info.sinkAttribute)})`
  })
  assert.strictEqual(
    actual.length,
    expected.length,
    `Expected ${expected.length} findings, got ${actual.length}:\n${summary.join('\n')}`
  )
  const usedIndices = new Set<number>()
  for (const exp of expected) {
    const sourceSuffix = exp.sourceUriSuffix ?? exp.uriSuffix
    const matchIndex = actual.findIndex((r, idx) => {
      if (usedIndices.has(idx)) return false
      const info = getSinkInfo(r)
      const flow = getFlowMeta(r)
      const resultUri = (r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '').replace(/\\/g, '/')
      const resultLine = r.locations?.[0]?.physicalLocation?.region?.startLine
      const sourceMarkerOk = flow.firstSnippet.includes('SOURCE:')
      const sinkMarkerOk = flow.lastSnippet.includes('SINK:')
      return (
        r.entrypoint?.functionName === exp.entrypoint &&
        info.sinkRule === exp.sinkRule &&
        normalizeAttr(info.sinkAttribute) === exp.sinkAttribute &&
        resultUri.endsWith(exp.uriSuffix) &&
        resultLine === exp.startLine &&
        flow.firstUri.endsWith(sourceSuffix) &&
        flow.firstLine === exp.sourceLine &&
        flow.lastUri.endsWith(exp.uriSuffix) &&
        flow.lastLine === exp.startLine &&
        sourceMarkerOk &&
        sinkMarkerOk
      )
    })
    assert.ok(
      matchIndex !== -1,
      `Missing expected finding ${JSON.stringify(exp)}.\nActual:\n${summary.join('\n')}`
    )
    usedIndices.add(matchIndex)
  }
}

describe('Python Pyramid Web Framework Taint Analysis', function () {
  this.timeout(120000)

  it('registers checker only in standalone taint-flow-python-pyramid pack', () => {
    const packs = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8')) as Array<{
      checkerPackId: string
      checkerIds: string[]
    }>
    const checkers = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8')) as Array<{
      checkerId: string
      checkerPath: string
    }>
    const checkerEntry = checkers.find((c) => c.checkerId === 'taint_flow_python_pyramid_input')
    assert.ok(checkerEntry, 'Expected taint_flow_python_pyramid_input in checker-config.json')
    assert.strictEqual(checkerEntry.checkerPath, 'checker/taint/python/pyramid-taint-checker.ts')

    const pyramidPack = packs.find((p) => p.checkerPackId === 'taint-flow-python-pyramid')
    assert.ok(pyramidPack, 'Expected standalone taint-flow-python-pyramid pack')
    assert.ok(pyramidPack.checkerIds.includes('taint_flow_python_pyramid_input'))

    const defaultPack = packs.find((p) => p.checkerPackId === 'taint-flow-python-default')
    const innerPack = packs.find((p) => p.checkerPackId === 'taint-flow-python-inner')
    assert.ok(defaultPack && !defaultPack.checkerIds.includes('taint_flow_python_pyramid_input'))
    assert.ok(innerPack && !innerPack.checkerIds.includes('taint_flow_python_pyramid_input'))
  })

  it('enforces fail-closed 4-coordinate matching, shadowing, and cycle guards in pyramid-util', () => {
    const baseDir = path.resolve(REPO_ROOT, 'test/python/fixtures/pyramid')
    const filePath = path.join(baseDir, 'function_views.py')
    const rule = {
      attribute: PYRAMID_REQUEST_SOURCE_ATTR,
      kind: 'PYTHON_INPUT',
      path: 'request',
      scopeFunc: 'params_view',
      scopeFile: 'function_views.py',
      locStart: 8,
      locEnd: 12,
      locColumnStart: 0,
      locColumnEnd: 25,
    }
    const validLoc = { sourcefile: filePath, start: { line: 10, column: 10 }, end: { line: 10, column: 24 } }
    const validCtx = {
      enclosingFuncName: 'params_view',
      enclosingFuncLoc: { sourcefile: filePath, start: { line: 8, column: 0 }, end: { line: 12, column: 25 } },
      insideNestedClass: false,
      shadowedReceivers: new Set<string>(),
    }
    assert.strictEqual(
      matchesScopedPyramidSource(validLoc, 'request', rule, PYRAMID_REQUEST_SOURCE_ATTR, baseDir, validCtx),
      true
    )
    assert.strictEqual(
      matchesScopedPyramidSource(
        { sourcefile: filePath, start: { line: 10 }, end: { line: 10 } },
        'request',
        rule,
        PYRAMID_REQUEST_SOURCE_ATTR,
        baseDir,
        validCtx
      ),
      false
    )
    assert.strictEqual(
      matchesScopedPyramidSource(validLoc, 'request', rule, PYRAMID_REQUEST_SOURCE_ATTR, baseDir, {
        ...validCtx,
        shadowedReceivers: new Set(['request']),
      }),
      false
    )
    assert.strictEqual(
      matchesEntryPointLoc(
        { ast: { node: { loc: { start: { line: 8, column: 0 }, end: { line: 12 } } } } },
        { funcLocStart: 8, funcLocEnd: 12, funcColStart: 0, funcColEnd: 25 }
      ),
      false
    )

    const cyclicNode: Record<string, unknown> = {
      type: 'MemberAccess',
      computed: false,
      property: { type: 'Identifier', name: 'a' },
    }
    cyclicNode.object = cyclicNode
    assert.strictEqual(getDottedReceiverPath(cyclicNode), null)

    const subscriptNode = {
      type: 'MemberAccess',
      computed: false,
      property: { type: 'Literal', value: 'id' },
      object: {
        type: 'MemberAccess',
        computed: false,
        object: { type: 'Identifier', name: 'request' },
        property: { type: 'Identifier', name: 'matchdict' },
      },
    }
    assert.strictEqual(getPyramidRequestSubscriptReceiver(subscriptNode), 'request')
    assert.strictEqual(getPyramidRequestAttrReceiver(subscriptNode.object), 'request')

    const dictCall = {
      type: 'CallExpression',
      callee: {
        type: 'MemberAccess',
        computed: false,
        property: { type: 'Identifier', name: 'get' },
        object: {
          type: 'MemberAccess',
          computed: false,
          property: { type: 'Identifier', name: 'GET' },
          object: {
            type: 'MemberAccess',
            computed: false,
            property: { type: 'Identifier', name: 'request' },
            object: { type: 'Identifier', name: 'self' },
          },
        },
      },
    }
    assert.strictEqual(getPyramidDictCallReceiver(dictCall), 'self.request')
  })

  it('collects declarative, class-based, imperative, and cross-file Pyramid entrypoints accurately', () => {
    const fnFiles = parseFixtureFiles(['function_views.py'])
    const fnRes = findPyramidEntryPointAndSource(fnFiles, PYRAMID_FIXTURE_DIR)
    assert.deepStrictEqual(
      fnRes.pyramidEntryPointArray.map((e) => e.functionName).sort(),
      [
        'body_view',
        'cookie_view',
        'ctx_matchdict_view',
        'default_opt_view',
        'get_view',
        'headers_cookies_view',
        'json_body_view',
        'meta_view',
        'params_view',
        'post_view',
        'text_view',
      ]
    )

    const clsFiles = parseFixtureFiles(['class_views.py'])
    const clsRes = findPyramidEntryPointAndSource(clsFiles, PYRAMID_FIXTURE_DIR)
    assert.deepStrictEqual(
      clsRes.pyramidEntryPointArray.map((e) => `${e.funcReceiverType}.${e.functionName}`).sort(),
      [
        'ClassAttrViews.detail',
        'CustomAttrViews.update',
        'ItemViews.create',
        'ItemViews.show',
        'ItemViews.with_default_param',
      ]
    )

    const impFiles = parseFixtureFiles(['imperative_views.py'])
    const impRes = findPyramidEntryPointAndSource(impFiles, PYRAMID_FIXTURE_DIR)
    assert.deepStrictEqual(
      impRes.pyramidEntryPointArray.map((e) => e.functionName).sort(),
      ['imperative_func', 'imperative_kw_func', 'show']
    )
    assert.deepStrictEqual(impRes.pyramidRoutes.sort(), ['alias_route', 'imp_cls', 'imp_func', 'imp_kw'])

    const crossDir = path.join(PYRAMID_FIXTURE_DIR, 'cross_file')
    const crossFiles = parseFixtureFiles(['app.py', 'views.py'], crossDir)
    const crossRes = findPyramidEntryPointAndSource(crossFiles, crossDir)
    assert.deepStrictEqual(
      crossRes.pyramidEntryPointArray.map((e) => e.functionName).sort(),
      ['detail', 'edit']
    )

    const negFiles = parseFixtureFiles(['safe_and_negative.py'])
    const negRes = findPyramidEntryPointAndSource(negFiles, PYRAMID_FIXTURE_DIR)
    assert.deepStrictEqual(
      negRes.pyramidEntryPointArray.map((e) => e.functionName).sort(),
      ['rebound_request_view', 'safe_literal_view']
    )

    const nonPyrFiles = parseFixtureFiles(['non_pyramid.py'])
    const nonPyrRes = findPyramidEntryPointAndSource(nonPyrFiles, PYRAMID_FIXTURE_DIR)
    assert.strictEqual(nonPyrRes.pyramidEntryPointArray.length, 0)
    assert.strictEqual(nonPyrRes.pyramidEntryPointSourceArray.length, 0)
  })

  it('converges cross-file Configurator exports regardless of file order and terminates on circular imports', () => {
    const cfgDir = path.join(PYRAMID_FIXTURE_DIR, 'cross_file_config')
    const fwdFiles = parseFixtureFiles(['a_routes.py', 'b_config.py', 'c_views.py'], cfgDir)
    const revEntries = Object.entries(fwdFiles).reverse()
    const revFiles = Object.fromEntries(revEntries)
    const fwdRes = findPyramidEntryPointAndSource(fwdFiles, cfgDir)
    const revRes = findPyramidEntryPointAndSource(revFiles, cfgDir)
    assert.deepStrictEqual(
      fwdRes.pyramidEntryPointArray.map((e) => e.functionName).sort(),
      ['cross_cfg_view']
    )
    assert.deepStrictEqual(
      revRes.pyramidEntryPointArray.map((e) => e.functionName).sort(),
      ['cross_cfg_view']
    )
    assert.deepStrictEqual(fwdRes.pyramidRoutes, ['cross_cfg'])
    assert.deepStrictEqual(revRes.pyramidRoutes, ['cross_cfg'])

    const circDir = path.join(PYRAMID_FIXTURE_DIR, 'circular_imports')
    const circFiles = parseFixtureFiles(['mod_a.py', 'mod_b.py'], circDir)
    const circRes = findPyramidEntryPointAndSource(circFiles, circDir)
    assert.strictEqual(circRes.pyramidEntryPointArray.length, 0)
    assert.strictEqual(circRes.pyramidEntryPointSourceArray.length, 0)

    const deepDir = path.join(PYRAMID_FIXTURE_DIR, 'deep_config_chain')
    const deepFileNames = [
      'chain_00.py',
      'chain_01.py',
      'chain_02.py',
      'chain_03.py',
      'chain_04.py',
      'chain_05.py',
      'chain_06.py',
      'chain_07.py',
      'chain_08.py',
      'chain_09.py',
      'chain_10.py',
      'routes.py',
      'views.py',
    ]
    const deepFwdFiles = parseFixtureFiles(deepFileNames, deepDir)
    const deepRevFiles = Object.fromEntries(Object.entries(deepFwdFiles).reverse())
    const deepFwdRes = findPyramidEntryPointAndSource(deepFwdFiles, deepDir)
    const deepRevRes = findPyramidEntryPointAndSource(deepRevFiles, deepDir)
    assert.deepStrictEqual(
      deepFwdRes.pyramidEntryPointArray.map((e) => e.functionName).sort(),
      ['deep_chain_view']
    )
    assert.deepStrictEqual(
      deepRevRes.pyramidEntryPointArray.map((e) => e.functionName).sort(),
      ['deep_chain_view']
    )
    assert.deepStrictEqual(deepFwdRes.pyramidRoutes, ['deep_chain'])
    assert.deepStrictEqual(deepRevRes.pyramidRoutes, ['deep_chain'])
  })

  it('resolves module-global view bindings inside factory functions after top-level initialization', async () => {
    const lateFiles = parseFixtureFiles(['late_factory_globals.py'])
    const lateRes = findPyramidEntryPointAndSource(lateFiles, PYRAMID_FIXTURE_DIR)
    assert.deepStrictEqual(
      lateRes.pyramidEntryPointArray.map((e) => e.functionName).sort(),
      ['new_view']
    )
    await withTempFixtureDir('late_factory_globals.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runPyramidPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'late_factory_globals.new_view': 1,
      })
      assertExactFindings(results, [
        {
          entrypoint: 'new_view',
          uriSuffix: 'late_factory_globals.py',
          sourceLine: 11,
          startLine: 11,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
      ])
    })
  })

  it('handles sequential re-imports, aliases, class-body shadowing, frozen superclasses, and init invalidation', () => {
    const edgeFiles = parseFixtureFiles(['edge_semantics.py'])
    const edgeRes = findPyramidEntryPointAndSource(edgeFiles, PYRAMID_FIXTURE_DIR)
    assert.deepStrictEqual(
      edgeRes.pyramidEntryPointArray.map((e) => e.functionName).sort(),
      [
        'aliased_detail',
        'before_shadow',
        'inherited_action',
        'local_cfg_target',
        'restored_view',
        'run',
        'run_param',
        'show_alias',
      ]
    )
    const runSources = edgeRes.pyramidEntryPointSourceArray.filter(
      (s) => s.scopeFunc === 'run' || s.scopeFunc === 'run_param'
    )
    assert.strictEqual(runSources.length, 0, 'Expected overwritten __init__ request attrs to yield 0 sources')
  })

  it('keeps PyramidTaintChecker.triggerAtStartOfAnalyze idempotent across repeated invocations', () => {
    const checker = new PyramidTaintChecker({ addResult: () => {} })
    const savedMaindir = Config.maindir
    const savedMode = Config.entryPointMode
    try {
      Config.maindir = PYRAMID_FIXTURE_DIR
      Config.entryPointMode = 'BOTH'
      const astMap = parseFixtureFiles(['function_views.py'])
      const files: Record<string, { astNode: unknown }> = {}
      for (const [k, v] of Object.entries(astMap)) {
        files[k] = { astNode: v }
      }
      const analyzer = {
        entryPoints: [],
        topScope: { context: { files, modules: null } },
      }
      checker.triggerAtStartOfAnalyze(analyzer)
      const countAfterFirst = checker.sourceScope.value.filter(
        (r) => r.attribute === PYRAMID_REQUEST_SOURCE_ATTR
      ).length
      checker.triggerAtStartOfAnalyze(analyzer)
      const countAfterSecond = checker.sourceScope.value.filter(
        (r) => r.attribute === PYRAMID_REQUEST_SOURCE_ATTR
      ).length
      assert.strictEqual(countAfterFirst, 11)
      assert.strictEqual(countAfterSecond, 11)
    } finally {
      Config.maindir = savedMaindir
      Config.entryPointMode = savedMode
    }
  })

  it('detects taint flows in @view_config function views across request sources', async () => {
    await withTempFixtureDir('function_views.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runPyramidPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'function_views.params_view': 1,
        'function_views.get_view': 1,
        'function_views.post_view': 1,
        'function_views.json_body_view': 1,
        'function_views.ctx_matchdict_view': 1,
        'function_views.headers_cookies_view': 1,
        'function_views.body_view': 1,
        'function_views.text_view': 1,
        'function_views.cookie_view': 1,
        'function_views.meta_view': 1,
        'function_views.default_opt_view': 1,
      })
      assertExactFindings(results, [
        {
          entrypoint: 'params_view',
          uriSuffix: 'function_views.py',
          sourceLine: 10,
          startLine: 11,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'get_view',
          uriSuffix: 'function_views.py',
          sourceLine: 17,
          startLine: 18,
          sinkRule: 'eval',
          sinkAttribute: 'PythonCodeExec',
        },
        {
          entrypoint: 'post_view',
          uriSuffix: 'function_views.py',
          sourceLine: 24,
          startLine: 25,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'json_body_view',
          uriSuffix: 'function_views.py',
          sourceLine: 31,
          startLine: 32,
          sinkRule: 'requests.get',
          sinkAttribute: 'PythonSSRF',
        },
        {
          entrypoint: 'ctx_matchdict_view',
          uriSuffix: 'function_views.py',
          sourceLine: 38,
          startLine: 39,
          sinkRule: 'open',
          sinkAttribute: 'PythonPathTraversal',
        },
        {
          entrypoint: 'headers_cookies_view',
          uriSuffix: 'function_views.py',
          sourceLine: 44,
          startLine: 45,
          sinkRule: 'os.popen',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'body_view',
          uriSuffix: 'function_views.py',
          sourceLine: 51,
          startLine: 52,
          sinkRule: 'pickle.loads',
          sinkAttribute: 'PythonDeserialization',
        },
        {
          entrypoint: 'text_view',
          uriSuffix: 'function_views.py',
          sourceLine: 58,
          startLine: 59,
          sinkRule: 'exec',
          sinkAttribute: 'PythonCodeExec',
        },
        {
          entrypoint: 'cookie_view',
          uriSuffix: 'function_views.py',
          sourceLine: 65,
          startLine: 66,
          sinkRule: 'requests.post',
          sinkAttribute: 'PythonSSRF',
        },
        {
          entrypoint: 'meta_view',
          uriSuffix: 'function_views.py',
          sourceLine: 72,
          startLine: 73,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'default_opt_view',
          uriSuffix: 'function_views.py',
          sourceLine: 79,
          startLine: 80,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
      ])
    })
  })

  it('detects taint flows in @view_defaults and class-based Pyramid views without tainting extra params', async () => {
    await withTempFixtureDir('class_views.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runPyramidPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'class_views.show': 1,
        'class_views.create': 1,
        'class_views.with_default_param': 0,
        'class_views.update': 1,
        'class_views.detail': 1,
      })
      assertExactFindings(results, [
        {
          entrypoint: 'show',
          uriSuffix: 'class_views.py',
          sourceLine: 13,
          startLine: 14,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'create',
          uriSuffix: 'class_views.py',
          sourceLine: 19,
          startLine: 20,
          sinkRule: 'requests.post',
          sinkAttribute: 'PythonSSRF',
        },
        {
          entrypoint: 'update',
          uriSuffix: 'class_views.py',
          sourceLine: 37,
          startLine: 38,
          sinkRule: 'eval',
          sinkAttribute: 'PythonCodeExec',
        },
        {
          entrypoint: 'detail',
          uriSuffix: 'class_views.py',
          sourceLine: 48,
          startLine: 49,
          sinkRule: 'open',
          sinkAttribute: 'PythonPathTraversal',
        },
      ])
    })
  })

  it('detects taint flows in imperative Configurator.add_view and cross-file Configurator exports', async () => {
    await withTempFixtureDir('imperative_views.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runPyramidPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'imperative_views.imperative_func': 1,
        'imperative_views.imperative_kw_func': 1,
        'imperative_views.show': 1,
      })
      assertExactFindings(results, [
        {
          entrypoint: 'imperative_func',
          uriSuffix: 'imperative_views.py',
          sourceLine: 8,
          startLine: 9,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'imperative_kw_func',
          uriSuffix: 'imperative_views.py',
          sourceLine: 14,
          startLine: 15,
          sinkRule: 'requests.get',
          sinkAttribute: 'PythonSSRF',
        },
        {
          entrypoint: 'show',
          uriSuffix: 'imperative_views.py',
          sourceLine: 24,
          startLine: 25,
          sinkRule: 'eval',
          sinkAttribute: 'PythonCodeExec',
        },
      ])
    })

    const crossDir = path.join(PYRAMID_FIXTURE_DIR, 'cross_file')
    const crossRun = await runPyramidPackOnDir(crossDir)
    assertExecutedEntrypoints(crossRun.executedEntrypoints, {
      'views.detail': 1,
      'views.edit': 1,
    })
    assertExactFindings(crossRun.results, [
      {
        entrypoint: 'detail',
        uriSuffix: 'views.py',
        sourceLine: 6,
        startLine: 7,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'edit',
        uriSuffix: 'views.py',
        sourceLine: 16,
        startLine: 17,
        sinkRule: 'requests.get',
        sinkAttribute: 'PythonSSRF',
      },
    ])

    const crossCfgDir = path.join(PYRAMID_FIXTURE_DIR, 'cross_file_config')
    const crossCfgRun = await runPyramidPackOnDir(crossCfgDir)
    assertExecutedEntrypoints(crossCfgRun.executedEntrypoints, {
      'c_views.cross_cfg_view': 1,
    })
    assertExactFindings(crossCfgRun.results, [
      {
        entrypoint: 'cross_cfg_view',
        uriSuffix: 'c_views.py',
        sourceLine: 5,
        startLine: 6,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
    ])
  })

  it('enforces edge binding, shadowing, frozen superclass, and init invalidation semantics end-to-end', async () => {
    await withTempFixtureDir('edge_semantics.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runPyramidPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'edge_semantics.restored_view': 1,
        'edge_semantics.local_cfg_target': 1,
        'edge_semantics.aliased_detail': 1,
        'edge_semantics.show_alias': 1,
        'edge_semantics.before_shadow': 1,
        'edge_semantics.inherited_action': 1,
        'edge_semantics.run': 0,
        'edge_semantics.run_param': 0,
      })
      assertExactFindings(results, [
        {
          entrypoint: 'restored_view',
          uriSuffix: 'edge_semantics.py',
          sourceLine: 38,
          startLine: 38,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'local_cfg_target',
          uriSuffix: 'edge_semantics.py',
          sourceLine: 52,
          startLine: 52,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'aliased_detail',
          uriSuffix: 'edge_semantics.py',
          sourceLine: 70,
          startLine: 70,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'show_alias',
          uriSuffix: 'edge_semantics.py',
          sourceLine: 93,
          startLine: 93,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'before_shadow',
          uriSuffix: 'edge_semantics.py',
          sourceLine: 119,
          startLine: 119,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'inherited_action',
          uriSuffix: 'edge_semantics.py',
          sourceLine: 135,
          startLine: 135,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
      ])
    })
  })

  it('executes negative/safe Pyramid views and reports 0 findings per entrypoint', async () => {
    await withTempFixtureDir('safe_and_negative.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runPyramidPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'safe_and_negative.safe_literal_view': 0,
        'safe_and_negative.rebound_request_view': 0,
      })
      assert.strictEqual(results.length, 0)
    })

    await withTempFixtureDir('non_pyramid.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runPyramidPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {})
      assert.strictEqual(results.length, 0)
    })
  })
})
