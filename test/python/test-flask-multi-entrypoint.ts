import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { execute } = require('../../src/interface/starter') as {
  execute: (context: unknown, args: string[], printer: (...args: unknown[]) => void) => Promise<unknown>
}
const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer') as {
  prototype: {
    executeCallEntryPoint: (entryPoint: { functionName?: string }, ast: unknown, state: unknown) => unknown
  }
}
const { addSrcLineInfo, setGlobalAnalyzer, getGlobalAnalyzer } = require('../../src/engine/analyzer/common/source-line') as {
  addSrcLineInfo: (val: unknown, node: unknown, sourcefile: string, tag: string, affectedNodeName: string) => unknown
  setGlobalAnalyzer: (analyzer: unknown) => void
  getGlobalAnalyzer: () => unknown
}
const { resetCrossCallVisited } = require('../../src/engine/analyzer/common/cross-call-visited') as {
  resetCrossCallVisited: () => void
}
const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager') as new () => {
  register: (unit: unknown) => string | null
  get: (uuid: string) => unknown
  has: (uuid: string) => boolean
  calculateUUID: (unit: unknown, tag?: string) => string | null
  clear: () => void
}
const { setGlobalSymbolTable, getGlobalSymbolTable } = require('../../src/util/global-registry') as {
  setGlobalSymbolTable: (symbolTable: unknown) => void
  getGlobalSymbolTable: () => unknown
}
const { ValueUtil } = require('../../src/engine/util/value-util') as {
  ValueUtil: {
    SymbolValue: new (upperQid: string, opts: Record<string, unknown>) => MockEntityUnit
  }
}

type TraceStep = {
  file?: string
  line?: number | number[]
  tag?: string
  affectedNodeName?: string
}

type MockEntityUnit = {
  vtype: string
  qid: string
  _qid: string
  sid: string
  uuid: string | null
  value: Record<string, unknown>
  members: {
    get: (key: string) => unknown
    set: (key: string, value: unknown) => void
    _map: Map<string, { uuid: string }>
  }
  object?: MockEntityUnit
  taint: {
    isTaintedRec: boolean
    hasTags: () => boolean
    addTag: (tag: string) => void
    getTrace: (tag: string) => TraceStep[] | null
    addTraceToAllTags: (item: unknown) => void
  }
}

type OverlayTable = {
  register: (u: unknown) => string | null
  get: (uuid: string) => unknown
  has: (uuid: string) => boolean
  calculateUUID: (u: unknown, tag?: string) => string | null
  clearLocal: () => void
}

type SarifFlowLocation = {
  location?: {
    physicalLocation?: {
      region?: { startLine?: number; snippet?: { text?: string } }
    }
  }
}

type SarifResult = {
  entrypoint?: {
    filePath?: string
    functionName?: string
    attribute?: string
    type?: string
  }
  sinkInfo?: {
    sinkRule?: string
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number; snippet?: { text?: string } }
    }
  }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: SarifFlowLocation[]
    }>
  }>
}

const REPO_ROOT = path.resolve(__dirname, '../..')
const FIXTURE_DIR = path.join(__dirname, 'fixtures/flask-multi-entrypoint')
const DEFAULT_RULE_CONFIG = path.join(REPO_ROOT, 'resource/python/python-default-rule.json')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

/**
 * Execute YASA Python scan on the Flask multi-entrypoint fixture and capture executed entrypoint names.
 *
 * @param checkerId - Checker ID to execute
 * @returns Parsed SARIF results and the list of executed entrypoint function names
 */
async function runScanAsync(checkerId: string): Promise<{ results: SarifResult[]; executedFunctions: string[] }> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), `yasa-flask-multiep-${checkerId}-`))
  const executedFunctions: string[] = []
  const originalExec = PythonAnalyzer.prototype.executeCallEntryPoint
  PythonAnalyzer.prototype.executeCallEntryPoint = function patchedExecuteCallEntryPoint(
    entryPoint: { functionName?: string },
    ast: unknown,
    state: unknown
  ): unknown {
    if (entryPoint?.functionName) {
      executedFunctions.push(entryPoint.functionName)
    }
    return originalExec.call(this, entryPoint, ast, state)
  }
  try {
    await execute(
      null,
      [
        FIXTURE_DIR,
        '--ruleConfigFile', DEFAULT_RULE_CONFIG,
        '--report', reportDir,
        '--analyzer', 'PythonAnalyzer',
        '--checkerIds', checkerId,
        '--uastSDKPath', UAST4PY_PATH,
      ],
      () => {}
    )
    const sarifPath = path.join(reportDir, 'report.sarif')
    assert.strictEqual(fs.existsSync(sarifPath), true, `expected SARIF report for ${checkerId}`)
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as { runs?: Array<{ results?: SarifResult[] }> }
    const results = sarif.runs?.flatMap((run) => run.results ?? []) ?? []
    return { results, executedFunctions }
  } finally {
    PythonAnalyzer.prototype.executeCallEntryPoint = originalExec
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

/**
 * Normalize SARIF results for exact comparison.
 *
 * @param results - Raw SARIF result array
 * @param attribute - Optional entrypoint attribute filter
 * @returns Sorted summary records
 */
function summarizeResults(
  results: SarifResult[],
  attribute?: string
): Array<{ func: string; file: string; line: number; snippet: string; sinkRule: string }> {
  return results
    .filter((r) => (attribute ? r.entrypoint?.attribute === attribute : true))
    .map((r) => {
      const loc = r.locations?.[0]?.physicalLocation
      const uri = loc?.artifactLocation?.uri ?? ''
      return {
        func: r.entrypoint?.functionName ?? '',
        file: path.basename(uri),
        line: loc?.region?.startLine ?? -1,
        snippet: (loc?.region?.snippet?.text ?? '').trim(),
        sinkRule: r.sinkInfo?.sinkRule ?? '',
      }
    })
    .sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.func.localeCompare(b.func))
}

/**
 * Verify source and sink line numbers inside a finding's SARIF codeFlow.
 *
 * @param result - Single SARIF result
 * @param expectedSourceLine - Expected SOURCE step line number
 * @param expectedSinkLine - Expected SINK step line number
 */
function assertFlowLines(result: SarifResult, expectedSourceLine: number, expectedSinkLine: number): void {
  const steps = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  assert.ok(steps.length >= 2, `expected at least 2 codeFlow steps for ${result.entrypoint?.functionName}`)
  const firstStep = steps[0]?.location?.physicalLocation?.region
  const lastStep = steps[steps.length - 1]?.location?.physicalLocation?.region
  assert.strictEqual(firstStep?.startLine, expectedSourceLine, 'unexpected SOURCE line in codeFlows')
  assert.ok(firstStep?.snippet?.text?.includes('SOURCE:'), 'first codeFlow step should be SOURCE')
  assert.strictEqual(lastStep?.startLine, expectedSinkLine, 'unexpected SINK line in codeFlows')
  assert.ok(lastStep?.snippet?.text?.includes('SINK:'), 'last codeFlow step should be SINK')
}

const EXPECTED_HTTP_FINDINGS = [
  { func: 'route_data_one', file: 'app.py', line: 11, snippet: 'os.system(data)', sinkRule: 'os.system' },
  { func: 'route_data_two', file: 'app.py', line: 18, snippet: 'os.system(data)', sinkRule: 'os.system' },
  { func: 'route_data_three', file: 'app.py', line: 25, snippet: 'os.system(data)', sinkRule: 'os.system' },
  { func: 'route_args', file: 'app.py', line: 32, snippet: 'os.system(cmd)', sinkRule: 'os.system' },
  { func: 'route_form', file: 'app.py', line: 39, snippet: 'os.system(cmd)', sinkRule: 'os.system' },
  { func: 'route_json', file: 'app.py', line: 46, snippet: 'os.system(payload)', sinkRule: 'os.system' },
]

const EXPECTED_DATA_FLOWS: Array<{ func: string; sourceLine: number; sinkLine: number }> = [
  { func: 'route_data_one', sourceLine: 10, sinkLine: 11 },
  { func: 'route_data_two', sourceLine: 17, sinkLine: 18 },
  { func: 'route_data_three', sourceLine: 24, sinkLine: 25 },
]

describe('Flask multi-entrypoint taint preservation', function () {
  it('preserves request taint across all Flask routes under taint_flow_python_input with zero false positives', async function () {
    this.timeout(60000)
    const { results, executedFunctions } = await runScanAsync('taint_flow_python_input')
    assert.strictEqual(results.length, 12, 'expected 12 total SARIF results (6 HTTP + 6 fullCallGraphMade)')

    const httpFindings = summarizeResults(results, 'HTTP')
    assert.deepStrictEqual(httpFindings, EXPECTED_HTTP_FINDINGS)

    for (const expectedFlow of EXPECTED_DATA_FLOWS) {
      const matched = results.find(
        (r) => r.entrypoint?.attribute === 'HTTP' && r.entrypoint?.functionName === expectedFlow.func
      )
      assert.ok(matched, `missing HTTP SARIF finding for ${expectedFlow.func}`)
      assertFlowLines(matched, expectedFlow.sourceLine, expectedFlow.sinkLine)
    }

    assert.ok(executedFunctions.includes('route_safe_constant'), 'route_safe_constant must have executed')
    assert.ok(executedFunctions.includes('route_safe_local'), 'route_safe_local must have executed')

    const safeFindings = results.filter((r) => {
      const fn = r.entrypoint?.functionName ?? ''
      return fn === 'route_safe_constant' || fn === 'route_safe_local'
    })
    assert.strictEqual(safeFindings.length, 0, 'safe routes must produce zero findings')

    const allCallGraphFindings = summarizeResults(results, 'fullCallGraphMade')
    assert.strictEqual(
      allCallGraphFindings.length,
      EXPECTED_HTTP_FINDINGS.length,
      'fullCallGraphMade entrypoints must also preserve taint across every Flask route'
    )
    assert.deepStrictEqual(allCallGraphFindings, EXPECTED_HTTP_FINDINGS)
  })

  it('keeps taint_flow_python_input_inner consistent across all Flask routes', async function () {
    this.timeout(60000)
    const { results, executedFunctions } = await runScanAsync('taint_flow_python_input_inner')
    assert.strictEqual(results.length, 6, 'expected 6 total SARIF results for inner checker')

    const httpFindings = summarizeResults(results, 'HTTP')
    assert.strictEqual(httpFindings.length, EXPECTED_HTTP_FINDINGS.length)
    assert.deepStrictEqual(httpFindings, EXPECTED_HTTP_FINDINGS)

    for (const expectedFlow of EXPECTED_DATA_FLOWS) {
      const matched = results.find(
        (r) => r.entrypoint?.attribute === 'HTTP' && r.entrypoint?.functionName === expectedFlow.func
      )
      assert.ok(matched, `missing inner HTTP SARIF finding for ${expectedFlow.func}`)
      assertFlowLines(matched, expectedFlow.sourceLine, expectedFlow.sinkLine)
    }

    assert.ok(executedFunctions.includes('route_safe_constant'), 'route_safe_constant must have executed')
    assert.ok(executedFunctions.includes('route_safe_local'), 'route_safe_local must have executed')
  })
})

describe('source-line COW member isolation for nested tainted containers', function () {
  /**
   * Run a test callback with an isolated base + local overlay symbol table.
   *
   * @param enableIsolation - Whether enableNestedSourceLineIsolation is enabled
   * @param fn - Callback receiving the overlay table
   */
  function withIsolatedSymbolTable(
    enableIsolation: boolean,
    fn: (overlayTable: OverlayTable) => void
  ): void {
    const prevGlobalSt = getGlobalSymbolTable()
    const prevAnalyzer = getGlobalAnalyzer()
    const baseTable = new SymbolTableManager()
    const localTable = new SymbolTableManager()
    const overlayTable: OverlayTable = {
      calculateUUID: (u: unknown, tag?: string): string | null => localTable.calculateUUID(u, tag),
      register: (u: unknown): string | null => localTable.register(u),
      get: (uuid: string): unknown => localTable.get(uuid) ?? baseTable.get(uuid),
      has: (uuid: string): boolean => localTable.has(uuid) || baseTable.has(uuid),
      clearLocal: (): void => localTable.clear(),
    }
    try {
      setGlobalSymbolTable(baseTable)
      const analyzer = {
        enableNestedSourceLineIsolation: enableIsolation,
        sourceCodeCache: new Map<string, string[]>(),
        symbolTable: overlayTable,
      }
      setGlobalAnalyzer(analyzer)
      fn(overlayTable)
    } finally {
      setGlobalSymbolTable(prevGlobalSt)
      setGlobalAnalyzer(prevAnalyzer)
    }
  }

  /**
   * Construct a request <-> request.data cyclic symbol pair registered in the current base symbol table.
   *
   * @param tagRequestDirectly - Whether to put PYTHON_INPUT directly on request in addition to request.data
   * @returns Request unit, data unit, and original base UUID for data
   */
  function makeCyclicRequestPair(tagRequestDirectly: boolean): {
    requestObj: MockEntityUnit
    dataObj: MockEntityUnit
    originalDataUuid: string
  } {
    const requestObj = new ValueUtil.SymbolValue('<global>.flask', { sid: 'request', name: 'request' })
    const dataObj = new ValueUtil.SymbolValue('<global>.flask.request', { sid: 'data', name: 'data' })
    dataObj.object = requestObj
    dataObj.taint.addTag('PYTHON_INPUT')
    requestObj.members.set('data', dataObj)
    if (tagRequestDirectly) {
      requestObj.taint.addTag('PYTHON_INPUT')
    }
    assert.strictEqual(requestObj.taint.isTaintedRec, true)
    const originalDataUuid = dataObj.uuid!
    assert.ok(originalDataUuid)
    return { requestObj, dataObj, originalDataUuid }
  }

  /**
   * Build a minimal AST location node for addSrcLineInfo unit tests.
   *
   * @param line - Source line number
   * @returns Location-bearing AST node
   */
  function makeNode(line: number): { loc: { sourcefile: string; start: { line: number; column: number }; end: { line: number; column: number } } } {
    return {
      loc: {
        sourcefile: '/mock/app.py',
        start: { line, column: 4 },
        end: { line, column: 20 },
      },
    }
  }

  /**
   * Count trace steps matching a specific (line, tag) pair.
   *
   * @param unit - Target symbol unit
   * @param line - Expected line number
   * @param tag - Expected trace tag
   * @returns Number of matching steps
   */
  function countSteps(unit: MockEntityUnit, line: number, tag: string): number {
    const steps = unit.taint.getTrace('PYTHON_INPUT') ?? []
    return steps.filter((s) => s.file === '/mock/app.py' && s.line === line && s.tag === tag).length
  }

  it('does not leak EP-local nested UUID into shared request.members when request only has child taint', function () {
    withIsolatedSymbolTable(true, (overlayTable) => {
      const { requestObj, originalDataUuid } = makeCyclicRequestPair(false)
      setGlobalSymbolTable(overlayTable)

      const first = addSrcLineInfo(
        requestObj.members.get('data'),
        makeNode(10),
        '/mock/app.py',
        'Var Pass: ',
        'data'
      ) as MockEntityUnit
      assert.ok(first.taint.hasTags())
      assert.strictEqual(
        requestObj.members._map.get('data')?.uuid,
        originalDataUuid,
        'base request.members.data must keep its base UUID'
      )

      overlayTable.clearLocal()
      const resolvedAfterReset = requestObj.members.get('data') as MockEntityUnit
      assert.strictEqual(typeof resolvedAfterReset, 'object', 'must not degrade to a dangling UUID string')
      assert.strictEqual(resolvedAfterReset.uuid, originalDataUuid)
      assert.strictEqual(resolvedAfterReset.taint.hasTags(), true)
    })
  })

  it('isolates root COW _members when enabled and preserves legacy aliasing when disabled', function () {
    withIsolatedSymbolTable(true, (overlayTable) => {
      const requestObj = new ValueUtil.SymbolValue('<global>.flask', { sid: 'request', name: 'request' })
      const leaf = new ValueUtil.SymbolValue('<global>.flask.request', { sid: 'data', name: 'data' })
      leaf.taint.addTag('PYTHON_INPUT')
      requestObj.taint.addTag('PYTHON_INPUT')
      requestObj.members.set('data', leaf)
      const originalDataUuid = leaf.uuid!
      setGlobalSymbolTable(overlayTable)

      const isolatedRoot = addSrcLineInfo(requestObj, makeNode(11), '/mock/app.py', 'Var Pass: ', 'request') as MockEntityUnit
      assert.notStrictEqual(isolatedRoot.members, requestObj.members, 'enabled isolation must preserve separate COW members')
      assert.strictEqual(requestObj.members._map.get('data')?.uuid, originalDataUuid)
    })

    withIsolatedSymbolTable(false, (overlayTable) => {
      const requestObj = new ValueUtil.SymbolValue('<global>.flask', { sid: 'request', name: 'request' })
      const leaf = new ValueUtil.SymbolValue('<global>.flask.request', { sid: 'data', name: 'data' })
      leaf.taint.addTag('PYTHON_INPUT')
      requestObj.taint.addTag('PYTHON_INPUT')
      requestObj.members.set('data', leaf)
      setGlobalSymbolTable(overlayTable)

      const aliasedRoot = addSrcLineInfo(requestObj, makeNode(11), '/mock/app.py', 'Var Pass: ', 'request') as MockEntityUnit
      assert.strictEqual(aliasedRoot.members, requestObj.members, 'disabled isolation must preserve legacy root member aliasing')
    })
  })

  it('does not clobber COW-cloned _members when container is directly tagged', function () {
    withIsolatedSymbolTable(true, (overlayTable) => {
      const { requestObj, originalDataUuid } = makeCyclicRequestPair(true)
      setGlobalSymbolTable(overlayTable)

      addSrcLineInfo(requestObj.members.get('data'), makeNode(10), '/mock/app.py', 'Var Pass: ', 'data')
      assert.strictEqual(
        requestObj.members._map.get('data')?.uuid,
        originalDataUuid,
        'base request.members.data must remain untouched when request itself has a direct tag'
      )

      overlayTable.clearLocal()
      const resolvedAfterReset = requestObj.members.get('data') as MockEntityUnit
      assert.strictEqual(typeof resolvedAfterReset, 'object')
      assert.strictEqual(resolvedAfterReset.uuid, originalDataUuid)
    })
  })

  it('isolates cyclic request <-> request.data once per call with valid identity and reference integrity', function () {
    withIsolatedSymbolTable(true, (overlayTable) => {
      const { requestObj, dataObj, originalDataUuid } = makeCyclicRequestPair(false)
      let registerCount = 0
      const origRegister = overlayTable.register
      overlayTable.register = (u: unknown): string | null => {
        const qid = (u as { _qid?: string })?._qid ?? ''
        if (qid.includes('<nested_')) {
          registerCount++
        }
        return origRegister(u)
      }
      setGlobalSymbolTable(overlayTable)

      const first = addSrcLineInfo(
        requestObj.members.get('data'),
        makeNode(10),
        '/mock/app.py',
        'Var Pass: ',
        'data'
      ) as MockEntityUnit
      assert.ok(
        registerCount >= 1 && registerCount <= 4,
        `expected between 1 and 4 nested isolations for cyclic pair, got ${registerCount}`
      )
      const isolatedReq = first.object
      assert.ok(isolatedReq, 'isolated data must retain object link')
      assert.notStrictEqual(isolatedReq, requestObj, 'request object must be cloned')
      assert.notStrictEqual(isolatedReq!.members, requestObj.members, 'request members must remain COW-isolated')
      assert.strictEqual(requestObj.members._map.get('data')?.uuid, originalDataUuid)

      const isolatedCycleData = isolatedReq!.members.get('data') as MockEntityUnit
      assert.strictEqual(typeof isolatedCycleData, 'object', 'cyclic member must resolve to an object')
      assert.notStrictEqual(isolatedCycleData, dataObj, 'cyclic member must point to an isolated clone')
      assert.strictEqual(isolatedCycleData.object, isolatedReq, 'cyclic back-reference must close onto the isolated request')
    })
  })

  it('reuses the same isolated copy for sibling fields referencing the same tainted child', function () {
    withIsolatedSymbolTable(true, (overlayTable) => {
      const container = new ValueUtil.SymbolValue('<global>.app', { sid: 'container', name: 'container' })
      const sharedChild = new ValueUtil.SymbolValue('<global>.app', { sid: 'shared', name: 'shared' })
      sharedChild.taint.addTag('PYTHON_INPUT')
      container.members.set('a', sharedChild)
      container.members.set('b', sharedChild)
      setGlobalSymbolTable(overlayTable)

      const result = addSrcLineInfo(container, makeNode(15), '/mock/app.py', 'Var Pass: ', 'container') as MockEntityUnit
      const isolatedA = result.members.get('a') as MockEntityUnit
      const isolatedB = result.members.get('b') as MockEntityUnit
      assert.strictEqual(isolatedA, isolatedB, 'sibling references should reuse the same isolated copy within one call')
      assert.notStrictEqual(isolatedA, sharedChild, 'original shared child must not be mutated in place')
      assert.strictEqual(countSteps(isolatedA, 15, 'Var Pass: '), 1, 'isolated copy must receive exactly one trace step')
      assert.strictEqual(countSteps(sharedChild, 15, 'Var Pass: '), 0, 'original shared child must remain untouched')
    })
  })

  it('produces consistent trace results regardless of shallow-first or deep-first traversal order', function () {
    /**
     * Build a container where the same tainted child is reachable at depth 1 and depth 3.
     *
     * @param deepFirst - Whether to register the deep path before the shallow path
     * @returns Container root and the original shared child
     */
    function buildDepthDiamond(deepFirst: boolean): { root: MockEntityUnit; shared: MockEntityUnit } {
      const root = new ValueUtil.SymbolValue('<global>.app', { sid: 'root', name: 'root' })
      const mid1 = new ValueUtil.SymbolValue('<global>.app', { sid: 'mid1', name: 'mid1' })
      const mid2 = new ValueUtil.SymbolValue('<global>.app', { sid: 'mid2', name: 'mid2' })
      const shared = new ValueUtil.SymbolValue('<global>.app', { sid: 'shared', name: 'shared' })
      shared.taint.addTag('PYTHON_INPUT')
      mid2.members.set('leaf', shared)
      mid1.members.set('next', mid2)
      if (deepFirst) {
        root.members.set('deep', mid1)
        root.members.set('shallow', shared)
      } else {
        root.members.set('shallow', shared)
        root.members.set('deep', mid1)
      }
      return { root, shared }
    }

    let shallowFirstCount = -1
    let deepFirstCount = -1
    let shallowFirstStringValueOf = -1
    let deepFirstStringValueOf = -1

    withIsolatedSymbolTable(true, (overlayTable) => {
      const { root, shared } = buildDepthDiamond(false)
      setGlobalSymbolTable(overlayTable)
      const res = addSrcLineInfo(root, makeNode(20), '/mock/app.py', 'Var Pass: ', 'root') as MockEntityUnit
      shallowFirstCount = countSteps(res.members.get('shallow') as MockEntityUnit, 20, 'Var Pass: ')
      assert.strictEqual(countSteps(shared, 20, 'Var Pass: '), 0)
    })

    withIsolatedSymbolTable(true, (overlayTable) => {
      const { root, shared } = buildDepthDiamond(true)
      setGlobalSymbolTable(overlayTable)
      const res = addSrcLineInfo(root, makeNode(20), '/mock/app.py', 'Var Pass: ', 'root') as MockEntityUnit
      deepFirstCount = countSteps(res.members.get('shallow') as MockEntityUnit, 20, 'Var Pass: ')
      assert.strictEqual(countSteps(shared, 20, 'Var Pass: '), 0)
    })

    assert.strictEqual(shallowFirstCount, 1)
    assert.strictEqual(deepFirstCount, 1)

    const stringValueOfNode = {
      type: 'CallExpression',
      callee: {
        type: 'MemberAccess',
        object: { type: 'Identifier', name: 'String' },
        property: { type: 'Identifier', name: 'valueOf' },
      },
      arguments: [],
      loc: makeNode(21).loc,
    }

    withIsolatedSymbolTable(true, (overlayTable) => {
      const { root } = buildDepthDiamond(false)
      setGlobalSymbolTable(overlayTable)
      const res = addSrcLineInfo(root, stringValueOfNode, '/mock/app.py', 'Var Pass: ', 'String') as MockEntityUnit
      shallowFirstStringValueOf = countSteps(res.members.get('shallow') as MockEntityUnit, 21, 'Var Pass: ')
    })

    withIsolatedSymbolTable(true, (overlayTable) => {
      const { root } = buildDepthDiamond(true)
      setGlobalSymbolTable(overlayTable)
      const res = addSrcLineInfo(root, stringValueOfNode, '/mock/app.py', 'Var Pass: ', 'String') as MockEntityUnit
      deepFirstStringValueOf = countSteps(res.members.get('shallow') as MockEntityUnit, 21, 'Var Pass: ')
    })

    assert.strictEqual(shallowFirstStringValueOf, 1, 'shallow-first String.valueOf must propagate once')
    assert.strictEqual(deepFirstStringValueOf, 1, 'deep-first String.valueOf must propagate once')
  })

  it('expands descendants of a shared container via shallow path after deep path hits stack limit 20', function () {
    /**
     * Build a container where an untagged sharedContainer (child-tainted only) is reachable
     * at depth 20 and depth 1, with crossCallVisitedEnabled turned on like PythonAnalyzer.
     *
     * @param deepFirst - Whether to register the depth-20 chain before the depth-1 edge
     * @returns Root unit, original sharedContainer, and original tainted leaf
     */
    function buildDepth20Graph(deepFirst: boolean): {
      root: MockEntityUnit
      sharedContainer: MockEntityUnit
      leaf: MockEntityUnit
    } {
      const root = new ValueUtil.SymbolValue('<global>.app', { sid: 'root20', name: 'root20' })
      const sharedContainer = new ValueUtil.SymbolValue('<global>.app', { sid: 'sharedContainer', name: 'sharedContainer' })
      const leaf = new ValueUtil.SymbolValue('<global>.app', { sid: 'leaf', name: 'leaf' })
      leaf.taint.addTag('PYTHON_INPUT')
      sharedContainer.members.set('leaf', leaf)
      assert.strictEqual(sharedContainer.taint.hasTags(), false)
      assert.strictEqual(sharedContainer.taint.isTaintedRec, true)

      let deepHead = sharedContainer
      for (let i = 19; i >= 1; i--) {
        const hop = new ValueUtil.SymbolValue('<global>.app', { sid: `hop${i}`, name: `hop${i}` })
        hop.members.set('next', deepHead)
        deepHead = hop
      }
      if (deepFirst) {
        root.members.set('deep', deepHead)
        root.members.set('shallow', sharedContainer)
      } else {
        root.members.set('shallow', sharedContainer)
        root.members.set('deep', deepHead)
      }
      return { root, sharedContainer, leaf }
    }

    /**
     * Run one propagation pass with crossCallVisitedEnabled=true.
     *
     * @param deepFirst - Traversal order toggle
     * @returns Trace step count on the isolated leaf reachable via the shallow path
     */
    function runPass(deepFirst: boolean): number {
      let leafStepCount = -1
      withIsolatedSymbolTable(true, (overlayTable) => {
        const currentAnalyzer = getGlobalAnalyzer() as Record<string, unknown>
        currentAnalyzer.crossCallVisitedEnabled = true
        resetCrossCallVisited()
        const { root, sharedContainer, leaf } = buildDepth20Graph(deepFirst)
        setGlobalSymbolTable(overlayTable)

        const result = addSrcLineInfo(root, makeNode(30), '/mock/app.py', 'Var Pass: ', 'root20') as MockEntityUnit
        const isolatedContainer = result.members.get('shallow') as MockEntityUnit
        assert.notStrictEqual(isolatedContainer, sharedContainer, 'sharedContainer must be isolated')
        const isolatedLeaf = isolatedContainer.members.get('leaf') as MockEntityUnit
        assert.notStrictEqual(isolatedLeaf, leaf, 'tainted leaf must be isolated')
        assert.strictEqual(countSteps(leaf, 30, 'Var Pass: '), 0, 'original tainted leaf must stay untouched')
        leafStepCount = countSteps(isolatedLeaf, 30, 'Var Pass: ')
      })
      resetCrossCallVisited()
      return leafStepCount
    }

    const shallowFirstLeafCount = runPass(false)
    const deepFirstLeafCount = runPass(true)
    assert.strictEqual(shallowFirstLeafCount, 1, 'shallow-first traversal must propagate to leaf once')
    assert.strictEqual(deepFirstLeafCount, 1, 'deep-first traversal hitting stack 20 must still let shallow path propagate to leaf once')
  })

  it('does not retroactively pollute the first result when addSrcLineInfo runs again with a different traceItem', function () {
    withIsolatedSymbolTable(true, (overlayTable) => {
      const { requestObj } = makeCyclicRequestPair(false)
      setGlobalSymbolTable(overlayTable)

      const first = addSrcLineInfo(
        requestObj.members.get('data'),
        makeNode(10),
        '/mock/app.py',
        'Var Pass: ',
        'data'
      ) as MockEntityUnit
      const second = addSrcLineInfo(
        requestObj.members.get('data'),
        makeNode(20),
        '/mock/app.py',
        'CALL: ',
        'sink_call'
      ) as MockEntityUnit

      assert.strictEqual(countSteps(first, 10, 'Var Pass: '), 1)
      assert.strictEqual(countSteps(first, 20, 'CALL: '), 0, 'first result must not gain steps from second call')
      assert.strictEqual(countSteps(second, 20, 'CALL: '), 1)
      const firstIsolatedChild = first.object!.members.get('data') as MockEntityUnit
      assert.strictEqual(
        countSteps(firstIsolatedChild, 20, 'CALL: '),
        0,
        'first isolated child must not be polluted by second call'
      )
    })
  })
})
