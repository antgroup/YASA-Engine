import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { parseSingleFile } = require('../../src/engine/parser/python/python-ast-builder') as {
  parseSingleFile: (code: string, options: { uastSDKPath: string }) => Record<string, unknown>
}
const { findCherryPyEntryPointAndSource } =
  require('../../src/engine/analyzer/python/cherrypy/entrypoint-collector/cherrypy-entrypoint') as {
    findCherryPyEntryPointAndSource: (
      files: Record<string, unknown>,
      dir: string
    ) => {
      cherryPyEntryPointArray: Array<{
        filePath?: string
        functionName?: string
        attribute?: string
        funcLocStart?: number
        funcLocEnd?: number
        funcColStart?: number
        funcColEnd?: number
        funcReceiverType?: string
      }>
      cherryPyEntryPointSourceArray: Array<{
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
      cherryPyMounts: string[]
    }
  }
const {
  CHERRYPY_PARAM_SOURCE_ATTR,
  CHERRYPY_REQUEST_SOURCE_ATTR,
  getCherryPyCookieValueReceiver,
  getCherryPyRequestAttrReceiver,
  getCherryPyRequestCallReceiver,
  getCherryPyRequestSubscriptReceiver,
  getDottedReceiverPath,
  matchesEntryPointLoc,
  matchesScopedCherryPySource,
} = require('../../src/checker/taint/python/cherrypy-util') as {
  CHERRYPY_PARAM_SOURCE_ATTR: string
  CHERRYPY_REQUEST_SOURCE_ATTR: string
  getCherryPyCookieValueReceiver: (node: unknown) => string | null
  getCherryPyRequestAttrReceiver: (node: unknown) => string | null
  getCherryPyRequestCallReceiver: (node: unknown) => string | null
  getCherryPyRequestSubscriptReceiver: (node: unknown) => string | null
  getDottedReceiverPath: (node: unknown) => string | null
  matchesEntryPointLoc: (fclos: unknown, entryPoint: unknown) => boolean
  matchesScopedCherryPySource: (
    nodeLoc: unknown,
    sourcePath: string,
    rule: Record<string, unknown>,
    expectedAttr: string,
    baseDir: string,
    context: unknown
  ) => boolean
}
const CherryPyTaintChecker = require('../../src/checker/taint/python/cherrypy-taint-checker') as new (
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
const CHERRYPY_RULE_CONFIG = path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_python_cherrypy.json')
const CHERRYPY_FIXTURE_DIR = path.join(REPO_ROOT, 'test/python/fixtures/cherrypy')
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

function parseFixtureFiles(relPaths: string[], rootDir: string = CHERRYPY_FIXTURE_DIR): Record<string, unknown> {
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
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-cherrypy-src-'))
  const target = path.join(tempDir, path.basename(relFile))
  fs.copyFileSync(path.join(CHERRYPY_FIXTURE_DIR, relFile), target)
  return fn(tempDir).finally(() => {
    fs.rmSync(tempDir, { recursive: true, force: true })
  })
}

async function runCherryPyPackOnDir(
  sourceDir: string,
  ruleConfigFile: string = CHERRYPY_RULE_CONFIG
): Promise<{ results: SarifResult[]; executedEntrypoints: ExecutedEntrypointInfo[] }> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-cherrypy-report-'))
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
        'taint-flow-python-cherrypy',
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

describe('Python CherryPy Web Framework Taint Analysis', function () {
  this.timeout(120000)

  it('registers checker only in standalone taint-flow-python-cherrypy pack', () => {
    const packs = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8')) as Array<{
      checkerPackId: string
      checkerIds: string[]
    }>
    const checkers = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8')) as Array<{
      checkerId: string
      checkerPath: string
    }>
    const checkerEntry = checkers.find((c) => c.checkerId === 'taint_flow_python_cherrypy_input')
    assert.ok(checkerEntry, 'Expected taint_flow_python_cherrypy_input in checker-config.json')
    assert.strictEqual(checkerEntry.checkerPath, 'checker/taint/python/cherrypy-taint-checker.ts')

    const cherryPyPack = packs.find((p) => p.checkerPackId === 'taint-flow-python-cherrypy')
    assert.ok(cherryPyPack, 'Expected standalone taint-flow-python-cherrypy pack')
    assert.ok(cherryPyPack.checkerIds.includes('taint_flow_python_cherrypy_input'))

    const defaultPack = packs.find((p) => p.checkerPackId === 'taint-flow-python-default')
    const innerPack = packs.find((p) => p.checkerPackId === 'taint-flow-python-inner')
    assert.ok(defaultPack && !defaultPack.checkerIds.includes('taint_flow_python_cherrypy_input'))
    assert.ok(innerPack && !innerPack.checkerIds.includes('taint_flow_python_cherrypy_input'))
  })

  it('enforces fail-closed 4-coordinate matching, shadowing, and cycle guards in cherrypy-util', () => {
    const baseDir = path.resolve(REPO_ROOT, 'test/python/fixtures/cherrypy')
    const filePath = path.join(baseDir, 'controller_methods.py')
    const rule = {
      attribute: CHERRYPY_REQUEST_SOURCE_ATTR,
      kind: 'PYTHON_INPUT',
      path: 'cherrypy.request',
      scopeFunc: 'params_sub',
      scopeFile: 'controller_methods.py',
      locStart: 15,
      locEnd: 19,
      locColumnStart: 4,
      locColumnEnd: 20,
    }
    const validLoc = { sourcefile: filePath, start: { line: 17, column: 14 }, end: { line: 17, column: 38 } }
    const validCtx = {
      enclosingFuncName: 'params_sub',
      enclosingFuncLoc: { sourcefile: filePath, start: { line: 15, column: 4 }, end: { line: 19, column: 20 } },
      insideNestedClass: false,
      shadowedReceivers: new Set<string>(),
    }
    assert.strictEqual(
      matchesScopedCherryPySource(validLoc, 'cherrypy.request', rule, CHERRYPY_REQUEST_SOURCE_ATTR, baseDir, validCtx),
      true
    )
    assert.strictEqual(
      matchesScopedCherryPySource(
        { sourcefile: filePath, start: { line: 17 }, end: { line: 17 } },
        'cherrypy.request',
        rule,
        CHERRYPY_REQUEST_SOURCE_ATTR,
        baseDir,
        validCtx
      ),
      false
    )
    assert.strictEqual(
      matchesScopedCherryPySource(validLoc, 'cherrypy.request', rule, CHERRYPY_REQUEST_SOURCE_ATTR, baseDir, {
        ...validCtx,
        shadowedReceivers: new Set(['cherrypy']),
      }),
      false
    )
    assert.strictEqual(
      matchesEntryPointLoc(
        { ast: { node: { loc: { start: { line: 15, column: 4 }, end: { line: 19 } } } } },
        { funcLocStart: 15, funcLocEnd: 19, funcColStart: 4, funcColEnd: 20 }
      ),
      false
    )
    assert.strictEqual(
      matchesEntryPointLoc(
        { ast: { node: { loc: { start: { line: 15, column: 4 }, end: { line: 19, column: 20 } } } } },
        { funcLocStart: Number.NaN, funcLocEnd: 19, funcColStart: 4, funcColEnd: 20 }
      ),
      false
    )
    assert.strictEqual(
      matchesEntryPointLoc(
        { ast: { node: { loc: { start: { line: 15, column: 4 }, end: { line: 19, column: 20 } } } } },
        { funcLocStart: 20, funcLocEnd: 19, funcColStart: 4, funcColEnd: 20 }
      ),
      false
    )
    assert.strictEqual(
      matchesScopedCherryPySource(
        { sourcefile: filePath, start: { line: 17, column: 14 }, end: { line: 17, column: 10 } },
        'cherrypy.request',
        rule,
        CHERRYPY_REQUEST_SOURCE_ATTR,
        baseDir,
        validCtx
      ),
      false
    )
    assert.strictEqual(
      matchesScopedCherryPySource(
        { sourcefile: filePath, start: { line: Number.POSITIVE_INFINITY, column: 14 }, end: { line: 17, column: 38 } },
        'cherrypy.request',
        rule,
        CHERRYPY_REQUEST_SOURCE_ATTR,
        baseDir,
        validCtx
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

    const paramsSubNode = {
      type: 'MemberAccess',
      computed: false,
      property: { type: 'Literal', value: 'k' },
      object: {
        type: 'MemberAccess',
        computed: false,
        object: {
          type: 'MemberAccess',
          computed: false,
          object: { type: 'Identifier', name: 'cherrypy' },
          property: { type: 'Identifier', name: 'request' },
        },
        property: { type: 'Identifier', name: 'params' },
      },
    }
    assert.strictEqual(getCherryPyRequestSubscriptReceiver(paramsSubNode), 'cherrypy.request')
    assert.strictEqual(getCherryPyRequestAttrReceiver(paramsSubNode.object), 'cherrypy.request')

    const cookieValueNode = {
      type: 'MemberAccess',
      computed: false,
      property: { type: 'Identifier', name: 'value' },
      object: {
        type: 'MemberAccess',
        computed: false,
        property: { type: 'Literal', value: 'sid' },
        object: {
          type: 'MemberAccess',
          computed: false,
          property: { type: 'Identifier', name: 'cookie' },
          object: { type: 'Identifier', name: 'request' },
        },
      },
    }
    assert.strictEqual(getCherryPyCookieValueReceiver(cookieValueNode), 'request')

    const bodyReadCall = {
      type: 'CallExpression',
      callee: {
        type: 'MemberAccess',
        computed: false,
        property: { type: 'Identifier', name: 'read' },
        object: {
          type: 'MemberAccess',
          computed: false,
          property: { type: 'Identifier', name: 'body' },
          object: {
            type: 'MemberAccess',
            computed: false,
            property: { type: 'Identifier', name: 'request' },
            object: { type: 'Identifier', name: 'cp' },
          },
        },
      },
    }
    assert.strictEqual(getCherryPyRequestCallReceiver(bodyReadCall), 'cp.request')

    const remoteIpNode = {
      type: 'MemberAccess',
      computed: false,
      property: { type: 'Identifier', name: 'ip' },
      object: {
        type: 'MemberAccess',
        computed: false,
        property: { type: 'Identifier', name: 'remote' },
        object: { type: 'Identifier', name: 'request' },
      },
    }
    assert.strictEqual(getCherryPyRequestAttrReceiver(remoteIpNode), 'request')
    assert.strictEqual(CHERRYPY_PARAM_SOURCE_ATTR, 'cherrypy_param')
  })

  it('collects exposed methods, MethodDispatcher, exposed=True, and cross-file mounts accurately', () => {
    const ctrlFiles = parseFixtureFiles(['controller_methods.py'])
    const ctrlRes = findCherryPyEntryPointAndSource(ctrlFiles, CHERRYPY_FIXTURE_DIR)
    assert.deepStrictEqual(
      ctrlRes.cherryPyEntryPointArray.map((e) => e.functionName).sort(),
      [
        'body_view',
        'cookie_view',
        'headers_view',
        'json_view',
        'params_get',
        'params_sub',
        'path_view',
        'query_view',
        'remote_ip_view',
        'request_line_view',
        'search',
      ]
    )
    assert.deepStrictEqual(ctrlRes.cherryPyMounts, ['/app'])

    const mdFiles = parseFixtureFiles(['method_dispatcher.py'])
    const mdRes = findCherryPyEntryPointAndSource(mdFiles, CHERRYPY_FIXTURE_DIR)
    assert.deepStrictEqual(
      mdRes.cherryPyEntryPointArray.map((e) => e.functionName).sort(),
      ['DELETE', 'GET', 'HEAD', 'OPTIONS', 'PATCH', 'POST', 'PUT']
    )

    const expFiles = parseFixtureFiles(['exposed_attr.py'])
    const expRes = findCherryPyEntryPointAndSource(expFiles, CHERRYPY_FIXTURE_DIR)
    assert.deepStrictEqual(
      expRes.cherryPyEntryPointArray.map((e) => e.functionName).sort(),
      ['GET', 'dynamic', 'external', 'fn_handler']
    )

    const nonCpFiles = parseFixtureFiles(['non_cherrypy.py'])
    const nonCpRes = findCherryPyEntryPointAndSource(nonCpFiles, CHERRYPY_FIXTURE_DIR)
    assert.strictEqual(nonCpRes.cherryPyEntryPointArray.length, 0)
    assert.strictEqual(nonCpRes.cherryPyEntryPointSourceArray.length, 0)
  })

  it('converges cross-file mounts regardless of file order and terminates on circular imports', () => {
    const crossDir = path.join(CHERRYPY_FIXTURE_DIR, 'cross_file')
    const fwdFiles = parseFixtureFiles(['app.py', 'reexport.py', 'controllers.py'], crossDir)
    const revFiles = Object.fromEntries(Object.entries(fwdFiles).reverse())
    const fwdRes = findCherryPyEntryPointAndSource(fwdFiles, crossDir)
    const revRes = findCherryPyEntryPointAndSource(revFiles, crossDir)
    assert.deepStrictEqual(
      fwdRes.cherryPyEntryPointArray.map((e) => e.functionName).sort(),
      ['GET', 'run']
    )
    assert.deepStrictEqual(
      revRes.cherryPyEntryPointArray.map((e) => e.functionName).sort(),
      ['GET', 'run']
    )

    const circDir = path.join(CHERRYPY_FIXTURE_DIR, 'circular_imports')
    const circFiles = parseFixtureFiles(['mod_a.py', 'mod_b.py'], circDir)
    const circRes = findCherryPyEntryPointAndSource(circFiles, circDir)
    assert.strictEqual(circRes.cherryPyEntryPointArray.length, 0)
    assert.strictEqual(circRes.cherryPyEntryPointSourceArray.length, 0)

    const deepDir = path.join(CHERRYPY_FIXTURE_DIR, 'deep_mount_chain')
    const deepFileNames = [
      'app.py',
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
      'controller.py',
    ]
    const deepFwdFiles = parseFixtureFiles(deepFileNames, deepDir)
    const deepRevFiles = Object.fromEntries(Object.entries(deepFwdFiles).reverse())
    const deepFwdRes = findCherryPyEntryPointAndSource(deepFwdFiles, deepDir)
    const deepRevRes = findCherryPyEntryPointAndSource(deepRevFiles, deepDir)
    assert.deepStrictEqual(
      deepFwdRes.cherryPyEntryPointArray.map((e) => e.functionName).sort(),
      ['GET']
    )
    assert.deepStrictEqual(
      deepRevRes.cherryPyEntryPointArray.map((e) => e.functionName).sort(),
      ['GET']
    )
    assert.deepStrictEqual(deepFwdRes.cherryPyMounts, ['/deep'])
    assert.deepStrictEqual(deepRevRes.cherryPyMounts, ['/deep'])
  })

  it('keeps CherryPyTaintChecker.triggerAtStartOfAnalyze idempotent with real entrypoint dedup', () => {
    const checker = new CherryPyTaintChecker({ addResult: () => {} })
    const savedMaindir = Config.maindir
    const savedMode = Config.entryPointMode
    try {
      Config.maindir = CHERRYPY_FIXTURE_DIR
      Config.entryPointMode = 'BOTH'
      const astMap = parseFixtureFiles(['controller_methods.py'])
      const files: Record<string, { astNode: unknown }> = {}
      const fclosList: Array<Record<string, unknown>> = []
      const collectFuncs = (node: unknown): void => {
        if (!node || typeof node !== 'object') return
        if (Array.isArray(node)) {
          node.forEach(collectFuncs)
          return
        }
        const n = node as Record<string, unknown>
        if (n.type === 'FunctionDefinition') {
          fclosList.push({
            vtype: 'fclos',
            parent: null,
            ast: { node: n, fdef: n },
          })
        }
        for (const [k, v] of Object.entries(n)) {
          if (k === 'loc' || k === '_meta' || k === 'parent') continue
          if (v && typeof v === 'object') collectFuncs(v)
        }
      }
      for (const [k, v] of Object.entries(astMap)) {
        files[k] = { astNode: v }
        collectFuncs(v)
      }
      const modules = { _field: Object.fromEntries(fclosList.map((f, i) => [`f${i}`, f])) }
      const analyzer = {
        entryPoints: [] as unknown[],
        topScope: { context: { files, modules } },
      }
      checker.triggerAtStartOfAnalyze(analyzer)
      const epCountFirst = analyzer.entryPoints.length
      const ruleCountFirst = checker.sourceScope.value.filter(
        (r) => r.attribute === CHERRYPY_REQUEST_SOURCE_ATTR || r.attribute === CHERRYPY_PARAM_SOURCE_ATTR
      ).length
      checker.triggerAtStartOfAnalyze(analyzer)
      const epCountSecond = analyzer.entryPoints.length
      const ruleCountSecond = checker.sourceScope.value.filter(
        (r) => r.attribute === CHERRYPY_REQUEST_SOURCE_ATTR || r.attribute === CHERRYPY_PARAM_SOURCE_ATTR
      ).length
      assert.strictEqual(epCountFirst, 11)
      assert.strictEqual(epCountSecond, 11)
      assert.ok(ruleCountFirst > 0)
      assert.strictEqual(ruleCountFirst, ruleCountSecond)

      const emptyAnalyzer = {
        entryPoints: [] as unknown[],
        topScope: { context: { files: {}, modules: { _field: {} } } },
      }
      checker.triggerAtStartOfAnalyze(emptyAnalyzer)
      const ruleCountAfterReset = checker.sourceScope.value.filter(
        (r) => r.attribute === CHERRYPY_REQUEST_SOURCE_ATTR || r.attribute === CHERRYPY_PARAM_SOURCE_ATTR
      ).length
      assert.strictEqual(ruleCountAfterReset, 0)
      assert.strictEqual(emptyAnalyzer.entryPoints.length, 0)
    } finally {
      Config.maindir = savedMaindir
      Config.entryPointMode = savedMode
    }
  })

  it('deduplicates overloaded AstRefList entrypoints across repeated triggerAtStartOfAnalyze runs', () => {
    const checker = new CherryPyTaintChecker({ addResult: () => {} })
    const savedMaindir = Config.maindir
    const savedMode = Config.entryPointMode
    try {
      Config.maindir = CHERRYPY_FIXTURE_DIR
      Config.entryPointMode = 'BOTH'
      const astMap = parseFixtureFiles(['exposed_revocation.py'])
      const files: Record<string, { astNode: unknown }> = {}
      const getNodes: Array<Record<string, unknown>> = []
      const otherFclos: Array<Record<string, unknown>> = []
      const walkAst = (node: unknown, ownerClass?: string): void => {
        if (!node || typeof node !== 'object') return
        if (Array.isArray(node)) {
          node.forEach((child) => walkAst(child, ownerClass))
          return
        }
        const n = node as Record<string, unknown>
        if (n.type === 'ClassDefinition') {
          const clsName = (n.id as { name?: string } | undefined)?.name
          walkAst(n.body, clsName)
          return
        }
        if (n.type === 'FunctionDefinition') {
          const fnName = (n.id as { name?: string } | undefined)?.name
          if (ownerClass === 'RedefinedVerbResource' && fnName === 'GET') {
            getNodes.push(n)
          } else {
            otherFclos.push({ vtype: 'fclos', parent: null, ast: { node: n, fdef: n } })
          }
        }
        for (const [k, v] of Object.entries(n)) {
          if (k === 'loc' || k === '_meta' || k === 'parent') continue
          if (v && typeof v === 'object') walkAst(v, ownerClass)
        }
      }
      for (const [k, v] of Object.entries(astMap)) {
        files[k] = { astNode: v }
        walkAst(v)
      }
      assert.strictEqual(getNodes.length, 2)
      const overloadedList = {
        length: 1,
        [Symbol.iterator]: function* iter() {
          yield getNodes[1]
        },
      }
      const baseGetFclos = {
        vtype: 'fclos',
        parent: null,
        ast: { node: getNodes[0], fdef: getNodes[0] },
        overloaded: overloadedList,
      }
      const allFclos = [...otherFclos, baseGetFclos]
      const modules = { _field: Object.fromEntries(allFclos.map((f, i) => [`f${i}`, f])) }
      const analyzer = {
        entryPoints: [] as unknown[],
        topScope: { context: { files, modules } },
      }
      checker.triggerAtStartOfAnalyze(analyzer)
      const firstCount = analyzer.entryPoints.length
      checker.triggerAtStartOfAnalyze(analyzer)
      const secondCount = analyzer.entryPoints.length
      assert.strictEqual(firstCount, 4)
      assert.strictEqual(secondCount, 4)
    } finally {
      Config.maindir = savedMaindir
      Config.entryPointMode = savedMode
    }
  })

  it('detects taint flows in @cherrypy.expose methods across parameters and cherrypy.request attributes', async () => {
    await withTempFixtureDir('controller_methods.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runCherryPyPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'controller_methods.search': 1,
        'controller_methods.params_sub': 1,
        'controller_methods.params_get': 1,
        'controller_methods.headers_view': 1,
        'controller_methods.cookie_view': 1,
        'controller_methods.json_view': 1,
        'controller_methods.body_view': 1,
        'controller_methods.query_view': 1,
        'controller_methods.path_view': 1,
        'controller_methods.request_line_view': 1,
        'controller_methods.remote_ip_view': 1,
      })
      assertExactFindings(results, [
        {
          entrypoint: 'search',
          uriSuffix: 'controller_methods.py',
          sourceLine: 12,
          startLine: 12,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'params_sub',
          uriSuffix: 'controller_methods.py',
          sourceLine: 17,
          startLine: 18,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'params_get',
          uriSuffix: 'controller_methods.py',
          sourceLine: 23,
          startLine: 24,
          sinkRule: 'os.popen',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'headers_view',
          uriSuffix: 'controller_methods.py',
          sourceLine: 29,
          startLine: 30,
          sinkRule: 'eval',
          sinkAttribute: 'PythonCodeExec',
        },
        {
          entrypoint: 'cookie_view',
          uriSuffix: 'controller_methods.py',
          sourceLine: 35,
          startLine: 36,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'json_view',
          uriSuffix: 'controller_methods.py',
          sourceLine: 42,
          startLine: 43,
          sinkRule: 'requests.post',
          sinkAttribute: 'PythonSSRF',
        },
        {
          entrypoint: 'body_view',
          uriSuffix: 'controller_methods.py',
          sourceLine: 49,
          startLine: 50,
          sinkRule: 'pickle.loads',
          sinkAttribute: 'PythonDeserialization',
        },
        {
          entrypoint: 'query_view',
          uriSuffix: 'controller_methods.py',
          sourceLine: 55,
          startLine: 56,
          sinkRule: 'os.popen',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'path_view',
          uriSuffix: 'controller_methods.py',
          sourceLine: 61,
          startLine: 62,
          sinkRule: 'open',
          sinkAttribute: 'PythonPathTraversal',
        },
        {
          entrypoint: 'request_line_view',
          uriSuffix: 'controller_methods.py',
          sourceLine: 68,
          startLine: 69,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'remote_ip_view',
          uriSuffix: 'controller_methods.py',
          sourceLine: 74,
          startLine: 75,
          sinkRule: 'subprocess.run',
          sinkAttribute: 'PythonCommandInjection',
        },
      ])
    })
  })

  it('detects taint flows in MethodDispatcher HTTP verbs, exposed=True, and cross-file mounts', async () => {
    await withTempFixtureDir('method_dispatcher.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runCherryPyPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'method_dispatcher.GET': 1,
        'method_dispatcher.POST': 1,
        'method_dispatcher.PUT': 1,
        'method_dispatcher.DELETE': 1,
        'method_dispatcher.PATCH': 1,
        'method_dispatcher.HEAD': 1,
        'method_dispatcher.OPTIONS': 0,
      })
      assertExactFindings(results, [
        {
          entrypoint: 'GET',
          uriSuffix: 'method_dispatcher.py',
          sourceLine: 10,
          startLine: 10,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'POST',
          uriSuffix: 'method_dispatcher.py',
          sourceLine: 15,
          startLine: 16,
          sinkRule: 'requests.post',
          sinkAttribute: 'PythonSSRF',
        },
        {
          entrypoint: 'PUT',
          uriSuffix: 'method_dispatcher.py',
          sourceLine: 20,
          startLine: 20,
          sinkRule: 'open',
          sinkAttribute: 'PythonPathTraversal',
        },
        {
          entrypoint: 'DELETE',
          uriSuffix: 'method_dispatcher.py',
          sourceLine: 24,
          startLine: 24,
          sinkRule: 'os.popen',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'PATCH',
          uriSuffix: 'method_dispatcher.py',
          sourceLine: 28,
          startLine: 29,
          sinkRule: 'eval',
          sinkAttribute: 'PythonCodeExec',
        },
        {
          entrypoint: 'HEAD',
          uriSuffix: 'method_dispatcher.py',
          sourceLine: 33,
          startLine: 33,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
      ])
    })

    await withTempFixtureDir('exposed_attr.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runCherryPyPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'exposed_attr.dynamic': 1,
        'exposed_attr.external': 1,
        'exposed_attr.GET': 1,
        'exposed_attr.fn_handler': 1,
      })
      assertExactFindings(results, [
        {
          entrypoint: 'dynamic',
          uriSuffix: 'exposed_attr.py',
          sourceLine: 8,
          startLine: 8,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'external',
          uriSuffix: 'exposed_attr.py',
          sourceLine: 14,
          startLine: 14,
          sinkRule: 'open',
          sinkAttribute: 'PythonPathTraversal',
        },
        {
          entrypoint: 'GET',
          uriSuffix: 'exposed_attr.py',
          sourceLine: 28,
          startLine: 28,
          sinkRule: 'os.popen',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'fn_handler',
          uriSuffix: 'exposed_attr.py',
          sourceLine: 44,
          startLine: 44,
          sinkRule: 'eval',
          sinkAttribute: 'PythonCodeExec',
        },
      ])
    })

    const crossDir = path.join(CHERRYPY_FIXTURE_DIR, 'cross_file')
    const crossRun = await runCherryPyPackOnDir(crossDir)
    assertExecutedEntrypoints(crossRun.executedEntrypoints, {
      'controllers.run': 1,
      'controllers.GET': 1,
    })
    assertExactFindings(crossRun.results, [
      {
        entrypoint: 'run',
        uriSuffix: 'controllers.py',
        sourceLine: 9,
        startLine: 9,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'GET',
        uriSuffix: 'controllers.py',
        sourceLine: 16,
        startLine: 16,
        sinkRule: 'open',
        sinkAttribute: 'PythonPathTraversal',
      },
    ])
  })

  it('enforces joint MethodDispatcher + exposed matrix, config vars/aliases/branch joins, revocation, and overrides', async () => {
    const matrixFiles = parseFixtureFiles(['dispatcher_matrix.py'])
    const matrixRes = findCherryPyEntryPointAndSource(matrixFiles, CHERRYPY_FIXTURE_DIR)
    assert.deepStrictEqual(
      matrixRes.cherryPyEntryPointArray.map((e) => `${e.funcReceiverType}.${e.functionName}`).sort(),
      [
        'BothEnabledCfgResource.GET',
        'BothExposedAndDispatcher.GET',
        'CfgAliasResource.GET',
        'ElseBranchResource.GET',
        'OneEnabledCfgResource.GET',
      ]
    )

    await withTempFixtureDir('dispatcher_matrix.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runCherryPyPackOnDir(tempDir)
      assert.strictEqual(executedEntrypoints.length, 5)
      assert.strictEqual(
        executedEntrypoints.every((e) => e.name === 'dispatcher_matrix.GET' && e.findings === 1),
        true
      )
      assertExactFindings(results, [
        {
          entrypoint: 'GET',
          uriSuffix: 'dispatcher_matrix.py',
          sourceLine: 9,
          startLine: 9,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'GET',
          uriSuffix: 'dispatcher_matrix.py',
          sourceLine: 49,
          startLine: 49,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'GET',
          uriSuffix: 'dispatcher_matrix.py',
          sourceLine: 56,
          startLine: 56,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'GET',
          uriSuffix: 'dispatcher_matrix.py',
          sourceLine: 70,
          startLine: 70,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'GET',
          uriSuffix: 'dispatcher_matrix.py',
          sourceLine: 77,
          startLine: 77,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
      ])
    })

    const revFiles = parseFixtureFiles(['exposed_revocation.py'])
    const revRes = findCherryPyEntryPointAndSource(revFiles, CHERRYPY_FIXTURE_DIR)
    assert.deepStrictEqual(
      revRes.cherryPyEntryPointArray.map((e) => `${e.funcReceiverType}.${e.functionName}`).sort(),
      [
        'RedefinedVerbResource.GET',
        'RevocationController.redef_dec_after_false',
        'RevocationController.toggled_on',
        'SubMethodExposedFalseVerb.GET',
      ]
    )

    await withTempFixtureDir('exposed_revocation.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runCherryPyPackOnDir(tempDir)
      assert.strictEqual(executedEntrypoints.length, 4)
      assertExactFindings(results, [
        {
          entrypoint: 'GET',
          uriSuffix: 'exposed_revocation.py',
          sourceLine: 8,
          startLine: 8,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'toggled_on',
          uriSuffix: 'exposed_revocation.py',
          sourceLine: 36,
          startLine: 36,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'redef_dec_after_false',
          uriSuffix: 'exposed_revocation.py',
          sourceLine: 69,
          startLine: 69,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'GET',
          uriSuffix: 'exposed_revocation.py',
          sourceLine: 80,
          startLine: 80,
          sinkRule: 'open',
          sinkAttribute: 'PythonPathTraversal',
        },
      ])
    })
  })

  it('handles variadic params, local/late/rebound request proxies, static local bindings, and branch overwrites', async () => {
    await withTempFixtureDir('proxy_and_params.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runCherryPyPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'proxy_and_params.varargs_view': 1,
        'proxy_and_params.varkw_view': 1,
        'proxy_and_params.class_attr_no_shadow': 1,
        'proxy_and_params.local_import_view': 1,
        'proxy_and_params.late_module_import_view': 1,
        'proxy_and_params.rebound_module_proxy_view': 0,
        'proxy_and_params.both_branch_safe': 0,
        'proxy_and_params.single_branch_overwrite': 1,
        'proxy_and_params.static_local_assign_before_read': 0,
        'proxy_and_params.static_local_import_before_read': 0,
        'proxy_and_params.static_local_def_before_read': 0,
      })
      assertExactFindings(results, [
        {
          entrypoint: 'varargs_view',
          uriSuffix: 'proxy_and_params.py',
          sourceLine: 28,
          startLine: 28,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'varkw_view',
          uriSuffix: 'proxy_and_params.py',
          sourceLine: 33,
          startLine: 33,
          sinkRule: 'os.popen',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'class_attr_no_shadow',
          uriSuffix: 'proxy_and_params.py',
          sourceLine: 38,
          startLine: 39,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'local_import_view',
          uriSuffix: 'proxy_and_params.py',
          sourceLine: 46,
          startLine: 47,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'late_module_import_view',
          uriSuffix: 'proxy_and_params.py',
          sourceLine: 52,
          startLine: 53,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'single_branch_overwrite',
          uriSuffix: 'proxy_and_params.py',
          sourceLine: 75,
          startLine: 75,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
      ])
    })
  })

  it('ignores local same-name cherrypy.py module shadowing', async () => {
    const shadowDir = path.join(CHERRYPY_FIXTURE_DIR, 'local_shadow_pkg')
    const shadowFiles = parseFixtureFiles(['app.py', 'cherrypy.py'], shadowDir)
    const shadowRes = findCherryPyEntryPointAndSource(shadowFiles, shadowDir)
    assert.strictEqual(shadowRes.cherryPyEntryPointArray.length, 0)
    assert.strictEqual(shadowRes.cherryPyEntryPointSourceArray.length, 0)

    const shadowRun = await runCherryPyPackOnDir(shadowDir)
    assertExecutedEntrypoints(shadowRun.executedEntrypoints, {})
    assert.strictEqual(shadowRun.results.length, 0)
  })

  it('enforces aliasing, sequential re-imports, class-body shadowing, and frozen superclass semantics', async () => {
    await withTempFixtureDir('edge_semantics.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runCherryPyPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'edge_semantics.GET': 1,
        'edge_semantics.before_shadow': 1,
        'edge_semantics.restored_view': 1,
        'edge_semantics.shadowed_param_call': 0,
        'edge_semantics.transformed_param': 1,
      })
      assertExactFindings(results, [
        {
          entrypoint: 'GET',
          uriSuffix: 'edge_semantics.py',
          sourceLine: 18,
          startLine: 18,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'before_shadow',
          uriSuffix: 'edge_semantics.py',
          sourceLine: 35,
          startLine: 36,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'restored_view',
          uriSuffix: 'edge_semantics.py',
          sourceLine: 64,
          startLine: 64,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
        {
          entrypoint: 'transformed_param',
          uriSuffix: 'edge_semantics.py',
          sourceLine: 75,
          startLine: 76,
          sinkRule: 'os.system',
          sinkAttribute: 'PythonCommandInjection',
        },
      ])
    })
  })

  it('executes safe/negative CherryPy views with 0 findings and ignores non-CherryPy code', async () => {
    await withTempFixtureDir('safe_and_negative.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runCherryPyPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {
        'safe_and_negative.safe_literal': 0,
        'safe_and_negative.rebound_param': 0,
        'safe_and_negative.rebound_request': 0,
      })
      assert.strictEqual(results.length, 0)
    })

    await withTempFixtureDir('non_cherrypy.py', async (tempDir) => {
      const { results, executedEntrypoints } = await runCherryPyPackOnDir(tempDir)
      assertExecutedEntrypoints(executedEntrypoints, {})
      assert.strictEqual(results.length, 0)
    })
  })
})
