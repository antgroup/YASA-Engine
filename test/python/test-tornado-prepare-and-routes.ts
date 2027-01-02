import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { beforeEach, describe, it } from 'mocha'

const Config = require('../../src/config') as {
  maindir: string
  maindirPrefix: string
  ruleConfigFile: string
}
const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer') as {
  prototype: {
    executeCallEntryPoint: (entryPoint: ExecutedEntryPoint, fdefNode: AstNode | undefined, state: unknown) => unknown
  }
}
const { execute } = require('../../src/interface/starter') as {
  execute: (context: unknown, args: string[], printer: (...args: unknown[]) => void) => Promise<unknown>
}
const { recordFindingStr } = require('../test-utils') as {
  recordFindingStr: () => { clearResult: () => void; printAndAppend: (...args: unknown[]) => void }
}
const { parseSingleFile: parseSingleFilePython } = require('../../src/engine/parser/python/python-ast-builder') as {
  parseSingleFile: (code: string, options: { uastSDKPath: string }) => AstNode
}
const TornadoEntryPoint = require('../../src/engine/analyzer/python/tornado/entrypoint-collector/tornado-entrypoint') as {
  findTornadoEntryPointAndSource: (
    files: Record<string, AstNode>,
    dir: string,
  ) => { tornadoEntryPointArray: ExecutedEntryPoint[] }
  _testOnly: {
    registerPreparedBodyAttributeReads: (classNode: AstNode) => void
  }
}
const TornadoTaintChecker = require('../../src/checker/taint/python/tornado-taint-checker') as new (
  resultManager: unknown,
) => {
  triggerAtFunctionCallBefore: (analyzer: unknown, scope: unknown, node: unknown, state: unknown, info: unknown) => void
  triggerAtFunctionCallAfter: (analyzer: unknown, scope: unknown, node: unknown, state: unknown, info: unknown) => void
  registerRoutesFromValue: (analyzer: unknown, scope: unknown, state: unknown, val: unknown) => void
}
const {
  getUniqueTornadoHandlerApplication,
  isPreparedBodyRead,
  resetTornadoHandlerApplications,
} = require('../../src/checker/taint/python/tornado-util') as {
  getUniqueTornadoHandlerApplication: (handler: unknown) => unknown
  isPreparedBodyRead: (node: unknown) => boolean
  resetTornadoHandlerApplications: () => void
}

const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(__dirname, '../../deps/uast4py/uast4py')
const FIXTURE_DIR = path.join(__dirname, 'fixtures/tornado-fix')

type AstNode = {
  type: string
  name?: string
  object?: AstNode
  property?: AstNode
  callee?: AstNode
  arguments?: AstNode[]
  argument?: AstNode
  left?: AstNode
  right?: AstNode
  operator?: string
  id?: AstNode
  body?: AstNode[]
  test?: AstNode
  consequent?: AstNode
  alternate?: AstNode
  expression?: AstNode
}

type SarifThreadLocation = {
  location?: {
    message?: { text?: string }
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number; snippet?: { text?: string } }
    }
  }
}

type SarifResult = {
  ruleId?: string
  entrypoint?: {
    filePath?: string
    functionName?: string
    attribute?: string
  }
  sinkInfo?: {
    sinkRule?: string
    sinkAttribute?: string
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number; snippet?: { text?: string } }
    }
  }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: SarifThreadLocation[]
    }>
  }>
}

type EntrypointRunRecord = {
  label: string
  findings: number
}

type ExecutedEntryPoint = {
  functionName?: string
  attribute?: string
  funcLocStart?: number
  funcLocEnd?: number
  filePath?: string
}

type ScanOutput = {
  results: SarifResult[]
  logText: string
  hasSarif: boolean
  completedSymbolInterpret: boolean
  noEntryPointsFound: boolean
  entrypoints: EntrypointRunRecord[]
  executedEntryPoints: ExecutedEntryPoint[]
}

function selfAttr(name: string): AstNode {
  return {
    type: 'MemberAccess',
    object: { type: 'Identifier', name: 'self' },
    property: { type: 'Identifier', name },
  }
}

function requestAttr(name: string): AstNode {
  return {
    type: 'MemberAccess',
    object: selfAttr('request'),
    property: { type: 'Identifier', name },
  }
}

function call(callee: AstNode, ...args: AstNode[]): AstNode {
  return { type: 'CallExpression', callee, arguments: args }
}

function assign(left: AstNode, right: AstNode): AstNode {
  return { type: 'AssignmentExpression', operator: '=', left, right }
}

function exprStmt(expression: AstNode): AstNode {
  return { type: 'ExpressionStatement', expression }
}

function method(name: string, body: AstNode[]): AstNode {
  return { type: 'FunctionDefinition', id: { type: 'Identifier', name }, body }
}

function scoped(body: AstNode[]): AstNode {
  return { type: 'ScopedStatement', body }
}

function classDef(body: AstNode[]): AstNode {
  return { type: 'ClassDefinition', body }
}

function copyFixtureToTemp(fileName: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-tornado-fix-'))
  fs.copyFileSync(path.join(FIXTURE_DIR, fileName), path.join(dir, fileName))
  return dir
}

function parseEntrypoints(logText: string): EntrypointRunRecord[] {
  const lines = logText.split(/\r?\n/)
  const records: EntrypointRunRecord[] = []
  let currentLabel: string | null = null
  for (const line of lines) {
    const startMatch = line.match(/Execute entrypoint \(\d+\/\d+\): (.+?) \.\.\./)
    if (startMatch) {
      currentLabel = startMatch[1]
      continue
    }
    const doneMatch = line.match(/Find (\d+) findings/)
    if (doneMatch && currentLabel !== null) {
      records.push({ label: currentLabel, findings: Number(doneMatch[1]) })
      currentLabel = null
    }
  }
  return records
}

async function scanFixture(
  fileName: string,
  checkerIds: string,
  options: { expectNoEntryPoints?: boolean; expectZeroFindings?: boolean } = {},
): Promise<ScanOutput> {
  const targetDir = copyFixtureToTemp(fileName)
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-tornado-report-'))
  const ruleFile = path.join(targetDir, 'rule.json')
  const ruleConfig = [
    {
      checkerIds: checkerIds.split(','),
      sinks: {
        FuncCallTaintSink: [
          { fsig: 'os.system', args: [0] },
        ],
      },
    },
  ]
  fs.writeFileSync(ruleFile, JSON.stringify(ruleConfig, null, 2))
  const recorder = recordFindingStr()
  recorder.clearResult()

  const captured: string[] = []
  const executedEntryPoints: ExecutedEntryPoint[] = []
  const origExecuteCallEntryPoint = PythonAnalyzer.prototype.executeCallEntryPoint
  PythonAnalyzer.prototype.executeCallEntryPoint = function (
    ep: ExecutedEntryPoint,
    fdefNode: AstNode | undefined,
    state: unknown,
  ): unknown {
    const locNode = fdefNode as { loc?: { start?: { line?: number }; end?: { line?: number } } } | undefined
    if (ep) {
      executedEntryPoints.push({
        functionName: ep.functionName,
        attribute: ep.attribute,
        funcLocStart: locNode?.loc?.start?.line ?? ep.funcLocStart,
        funcLocEnd: locNode?.loc?.end?.line ?? ep.funcLocEnd,
        filePath: ep.filePath,
      })
    }
    return origExecuteCallEntryPoint.call(this, ep, fdefNode, state)
  }
  const origStdoutWrite = process.stdout.write.bind(process.stdout)
  const origConsoleLog = console.log
  const origConsoleInfo = console.info
  const captureChunk = (chunk: string | Uint8Array): void => {
    captured.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'))
  }
  const patchedWrite = ((chunk: string | Uint8Array, ...rest: unknown[]): boolean => {
    captureChunk(chunk)
    return origStdoutWrite(chunk, ...(rest as [BufferEncoding?, ((err?: Error | null) => void)?]))
  }) as typeof process.stdout.write
  process.stdout.write = patchedWrite
  console.log = (...args: unknown[]): void => {
    captured.push(`${args.map((arg) => String(arg)).join(' ')}\n`)
    origConsoleLog(...args)
  }
  console.info = (...args: unknown[]): void => {
    captured.push(`${args.map((arg) => String(arg)).join(' ')}\n`)
    origConsoleInfo(...args)
  }

  const previousMainDir = Config.maindir
  const previousMainDirPrefix = Config.maindirPrefix
  const previousRuleConfigFile = Config.ruleConfigFile
  try {
    await execute(
      null,
      [
        targetDir,
        '--ruleConfigFile', ruleFile,
        '--report', reportDir,
        '--analyzer', 'PythonAnalyzer',
        '--checkerIds', checkerIds,
        '--uastSDKPath', UAST4PY_PATH,
      ],
      recorder.printAndAppend,
    )
    const logText = captured.join('')
    const completedSymbolInterpret = logText.includes('Completed symbolInterpret')
    const noEntryPointsFound = logText.includes('EntryPoints are not found')
    const entrypoints = parseEntrypoints(logText)
    const sarifPath = path.join(reportDir, 'report.sarif')
    const hasSarif = fs.existsSync(sarifPath)

    assert.strictEqual(completedSymbolInterpret, true, `Expected Completed symbolInterpret for ${fileName}`)
    let results: SarifResult[] = []
    if (hasSarif) {
      const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as { runs?: Array<{ results?: SarifResult[] }> }
      assert.strictEqual(Array.isArray(sarif.runs) && sarif.runs.length > 0, true, `Expected non-empty sarif.runs for ${fileName}`)
      assert.strictEqual(Array.isArray(sarif.runs?.[0]?.results), true, `Expected sarif.runs[0].results array for ${fileName}`)
      results = sarif.runs?.flatMap((run) => run.results ?? []) ?? []
    } else if (!options.expectNoEntryPoints && !options.expectZeroFindings) {
      assert.fail(`Expected report.sarif to be written for ${fileName}`)
    } else if (options.expectZeroFindings) {
      assert.strictEqual(entrypoints.length > 0, true, `Expected entrypoints to execute for ${fileName}`)
      assert.strictEqual(entrypoints.every((ep) => ep.findings === 0), true, `Expected 0 findings per entrypoint for ${fileName}`)
      assert.strictEqual(/Total-findings\s*:\s*[1-9]/.test(logText), false, `Unexpected non-zero findings log for ${fileName}`)
    }
    return { results, logText, hasSarif, completedSymbolInterpret, noEntryPointsFound, entrypoints, executedEntryPoints }
  } finally {
    PythonAnalyzer.prototype.executeCallEntryPoint = origExecuteCallEntryPoint
    process.stdout.write = origStdoutWrite
    console.log = origConsoleLog
    console.info = origConsoleInfo
    Config.maindir = previousMainDir
    Config.maindirPrefix = previousMainDirPrefix
    Config.ruleConfigFile = previousRuleConfigFile
    fs.rmSync(targetDir, { recursive: true, force: true })
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

function assertSarifFlow(
  result: SarifResult,
  expectedFile: string,
  expectedSourceLine: number,
  expectedSinkLine: number,
  expectedMethod: string,
  expectedSinkSnippet: string,
): void {
  assert.strictEqual(result.sinkInfo?.sinkRule, 'os.system')
  assert.strictEqual(result.entrypoint?.functionName, expectedMethod)
  assert.strictEqual(
    result.locations?.[0]?.physicalLocation?.artifactLocation?.uri?.endsWith(expectedFile),
    true,
    `Expected sink URI ending with ${expectedFile}`,
  )
  assert.strictEqual(result.locations?.[0]?.physicalLocation?.region?.startLine, expectedSinkLine)
  const flowLocs = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  assert.ok(flowLocs.length >= 2, `Expected at least source and sink in codeFlows, got ${flowLocs.length}`)
  const firstLoc = flowLocs[0].location
  const lastLoc = flowLocs[flowLocs.length - 1].location
  assert.strictEqual(
    firstLoc?.physicalLocation?.artifactLocation?.uri?.endsWith(expectedFile),
    true,
    `Expected source URI ending with ${expectedFile}`,
  )
  assert.strictEqual(
    firstLoc?.message?.text,
    'Step 0',
    `Expected Step 0 marker on source location in codeFlows[0], got ${firstLoc?.message?.text}`,
  )
  assert.strictEqual(
    firstLoc?.physicalLocation?.region?.startLine,
    expectedSourceLine,
    `Expected source startLine ${expectedSourceLine}, got ${firstLoc?.physicalLocation?.region?.startLine}`,
  )
  assert.strictEqual(
    lastLoc?.message?.text,
    `Step ${flowLocs.length - 1}`,
    `Expected Step ${flowLocs.length - 1} marker on final sink location, got ${lastLoc?.message?.text}`,
  )
  assert.strictEqual(
    lastLoc?.physicalLocation?.artifactLocation?.uri?.endsWith(expectedFile),
    true,
    `Expected final sink URI ending with ${expectedFile}`,
  )
  assert.strictEqual(lastLoc?.physicalLocation?.region?.startLine, expectedSinkLine)
  assert.ok(
    lastLoc?.physicalLocation?.region?.snippet?.text?.includes(expectedSinkSnippet),
    `Expected sink snippet to include ${expectedSinkSnippet}, got ${lastLoc?.physicalLocation?.region?.snippet?.text}`,
  )
}

function makeCallNode(calleeName: string, objectName?: string): Record<string, unknown> {
  if (objectName) {
    return {
      type: 'CallExpression',
      callee: {
        type: 'MemberAccess',
        object: { type: 'Identifier', name: objectName },
        property: { type: 'Identifier', name: calleeName },
      },
    }
  }
  return {
    type: 'CallExpression',
    callee: { type: 'Identifier', name: calleeName },
  }
}

describe('Tornado prepare() request source propagation', () => {
  it('registers request attributes and Tornado source API calls while enforcing overwrite and scope order', () => {
    const userRead = selfAttr('user')
    const tokenRead = selfAttr('token')
    const jsonRead = selfAttr('json_body')
    const queryRead = selfAttr('query')
    const subscriptQueryRead = selfAttr('query_item')
    const prepareRead = selfAttr('user')
    const nestedRead = selfAttr('user')
    const readBeforeOverwrite = selfAttr('seq_attr')
    const overwrittenTarget = selfAttr('seq_attr')
    const readAfterOverwrite = selfAttr('seq_attr')
    const readAfterNestedOverwrite = selfAttr('nested_safe')
    const readInsideIfAfterOverwrite = selfAttr('branch_attr')
    const readInElse = selfAttr('branch_attr')
    const readAfterIf = selfAttr('branch_attr')
    const readAfterBothOverwrite = selfAttr('both_branch_attr')
    const readAfterElifAllOverwrite = selfAttr('elif_all_attr')
    const readAfterElifPartialOverwrite = selfAttr('elif_partial_attr')
    const readAfterNoElseOverwrite = selfAttr('no_else_attr')
    const readAfterSelfRebind = selfAttr('rebind_attr')
    const overwrittenInPrepareRead = selfAttr('overwritten')
    const nonSourceRead = selfAttr('safe_val')

    const handler = classDef([
      method('prepare', [
        assign(selfAttr('user'), call(selfAttr('get_argument'), { type: 'Literal', name: 'user' })),
        prepareRead,
        assign(selfAttr('token'), call({ type: 'MemberAccess', object: requestAttr('headers'), property: { type: 'Identifier', name: 'get' } })),
        assign(selfAttr('json_body'), { type: 'AwaitExpression', argument: call(selfAttr('get_json_body')) }),
        assign(selfAttr('query'), requestAttr('query_arguments')),
        assign(selfAttr('query_item'), {
          type: 'MemberAccess',
          object: {
            type: 'MemberAccess',
            object: requestAttr('query_arguments'),
            property: { type: 'Literal', name: 'k' },
          },
          property: { type: 'Literal', name: '0' },
        }),
        assign(selfAttr('seq_attr'), call(selfAttr('get_argument'))),
        assign(selfAttr('nested_safe'), call(selfAttr('get_argument'))),
        assign(selfAttr('branch_attr'), call(selfAttr('get_argument'))),
        assign(selfAttr('both_branch_attr'), call(selfAttr('get_argument'))),
        assign(selfAttr('elif_all_attr'), call(selfAttr('get_argument'))),
        assign(selfAttr('elif_partial_attr'), call(selfAttr('get_argument'))),
        assign(selfAttr('no_else_attr'), call(selfAttr('get_argument'))),
        assign(selfAttr('rebind_attr'), call(selfAttr('get_argument'))),
        assign(selfAttr('overwritten'), call(selfAttr('get_argument'))),
        assign(selfAttr('overwritten'), { type: 'Literal', name: 'safe' }),
        assign(selfAttr('safe_val'), call(selfAttr('get_value'))),
      ]),
      method('post', [
        userRead,
        tokenRead,
        jsonRead,
        queryRead,
        subscriptQueryRead,
        overwrittenInPrepareRead,
        nonSourceRead,
        readBeforeOverwrite,
        exprStmt(assign(overwrittenTarget, { type: 'Literal', name: 'safe' })),
        readAfterOverwrite,
        {
          type: 'FunctionDefinition',
          id: { type: 'Identifier', name: 'helper' },
          body: [
            assign(selfAttr('nested_safe'), { type: 'Literal', name: 'safe' }),
            nestedRead,
          ],
        },
        readAfterNestedOverwrite,
        {
          type: 'IfStatement',
          test: { type: 'Identifier', name: 'flag' },
          consequent: scoped([
            assign(selfAttr('branch_attr'), { type: 'Literal', name: 'safe' }),
            readInsideIfAfterOverwrite,
          ]),
          alternate: scoped([readInElse]),
        },
        readAfterIf,
        {
          type: 'IfStatement',
          test: { type: 'Identifier', name: 'flag' },
          consequent: scoped([assign(selfAttr('both_branch_attr'), { type: 'Literal', name: 'safe_a' })]),
          alternate: scoped([assign(selfAttr('both_branch_attr'), { type: 'Literal', name: 'safe_b' })]),
        },
        readAfterBothOverwrite,
        // uast4py shape: `alternative` wrapping nested `IfStatement` for elif
        {
          type: 'IfStatement',
          test: { type: 'Identifier', name: 'c1' },
          consequent: scoped([assign(selfAttr('elif_all_attr'), { type: 'Literal', name: 'a' })]),
          alternative: scoped([
            {
              type: 'IfStatement',
              test: { type: 'Identifier', name: 'c2' },
              consequent: scoped([assign(selfAttr('elif_all_attr'), { type: 'Literal', name: 'b' })]),
              alternative: scoped([assign(selfAttr('elif_all_attr'), { type: 'Literal', name: 'c' })]),
            } as unknown as AstNode,
          ]),
        } as unknown as AstNode,
        readAfterElifAllOverwrite,
        {
          type: 'IfStatement',
          test: { type: 'Identifier', name: 'c1' },
          consequent: scoped([assign(selfAttr('elif_partial_attr'), { type: 'Literal', name: 'a' })]),
          alternative: scoped([
            {
              type: 'IfStatement',
              test: { type: 'Identifier', name: 'c2' },
              consequent: scoped([{ type: 'PassStatement' }]),
              alternative: scoped([assign(selfAttr('elif_partial_attr'), { type: 'Literal', name: 'c' })]),
            } as unknown as AstNode,
          ]),
        } as unknown as AstNode,
        readAfterElifPartialOverwrite,
        {
          type: 'IfStatement',
          test: { type: 'Identifier', name: 'flag' },
          consequent: scoped([assign(selfAttr('no_else_attr'), { type: 'Literal', name: 'safe' })]),
        },
        readAfterNoElseOverwrite,
        assign({ type: 'Identifier', name: 'self' }, { type: 'Identifier', name: 'other' }),
        readAfterSelfRebind,
      ]),
    ])

    TornadoEntryPoint._testOnly.registerPreparedBodyAttributeReads(handler)

    assert.strictEqual(isPreparedBodyRead(userRead), true)
    assert.strictEqual(isPreparedBodyRead(tokenRead), true)
    assert.strictEqual(isPreparedBodyRead(jsonRead), true)
    assert.strictEqual(isPreparedBodyRead(queryRead), true)
    assert.strictEqual(isPreparedBodyRead(subscriptQueryRead), true)
    assert.strictEqual(isPreparedBodyRead(prepareRead), false)
    assert.strictEqual(isPreparedBodyRead(nestedRead), false)
    assert.strictEqual(isPreparedBodyRead(readBeforeOverwrite), true)
    assert.strictEqual(isPreparedBodyRead(overwrittenTarget), false)
    assert.strictEqual(isPreparedBodyRead(readAfterOverwrite), false)
    assert.strictEqual(isPreparedBodyRead(readAfterNestedOverwrite), true)
    assert.strictEqual(isPreparedBodyRead(readInsideIfAfterOverwrite), false)
    assert.strictEqual(isPreparedBodyRead(readInElse), true)
    assert.strictEqual(isPreparedBodyRead(readAfterIf), true)
    assert.strictEqual(isPreparedBodyRead(readAfterBothOverwrite), false)
    assert.strictEqual(isPreparedBodyRead(readAfterElifAllOverwrite), false)
    assert.strictEqual(isPreparedBodyRead(readAfterElifPartialOverwrite), true)
    assert.strictEqual(isPreparedBodyRead(readAfterNoElseOverwrite), true)
    assert.strictEqual(isPreparedBodyRead(readAfterSelfRebind), false)
    assert.strictEqual(isPreparedBodyRead(overwrittenInPrepareRead), false)
    assert.strictEqual(isPreparedBodyRead(nonSourceRead), false)
  })

  it('reports exact raw SARIF flows from prepare() request sources across HTTP and fullCallGraphMade rounds', async function () {
    this.timeout(60000)
    resetTornadoHandlerApplications()
    const scan = await scanFixture('prepare_positive.py', 'taint_flow_python_input,taint_flow_python_tornado_input')

    const expectedHttp: Array<{ sourceLine: number; line: number; method: string; snippet: string }> = [
      { sourceLine: 10, line: 10, method: 'get', snippet: 'os.system(self.user)' },
      { sourceLine: 18, line: 18, method: 'get', snippet: 'os.system(self.token)' },
      { sourceLine: 26, line: 27, method: 'get', snippet: 'os.system(cmd)' },
      { sourceLine: 35, line: 36, method: 'post', snippet: 'os.system(cmd)' },
      { sourceLine: 44, line: 44, method: 'get', snippet: 'os.system(self.uri)' },
    ]
    // In the second fullCallGraphMade round, subscripted dict reads (lines 27 and 36) hit
    // the pre-existing TaintRecord._epOwner cross-EP visibility limit on shared SymbolValues.
    const expectedCg: Array<{ sourceLine: number; line: number; method: string; snippet: string }> = [
      { sourceLine: 10, line: 10, method: 'get', snippet: 'os.system(self.user)' },
      { sourceLine: 18, line: 18, method: 'get', snippet: 'os.system(self.token)' },
      { sourceLine: 44, line: 44, method: 'get', snippet: 'os.system(self.uri)' },
    ]
    const httpResults = scan.results.filter((r) => r.entrypoint?.attribute === 'HTTP')
    const cgResults = scan.results.filter((r) => r.entrypoint?.attribute === 'fullCallGraphMade')
    assert.strictEqual(scan.results.length, 8, `Expected 8 raw SARIF results (5 HTTP + 3 fullCallGraphMade), got ${scan.results.length}`)
    assert.strictEqual(scan.logText.includes('SOURCE:'), true)
    assert.strictEqual(scan.logText.includes('SINK:'), true)
    assert.strictEqual(httpResults.length, 5)
    assert.strictEqual(cgResults.length, 3)

    for (const [group, expected] of [[httpResults, expectedHttp], [cgResults, expectedCg]] as const) {
      const remaining = [...expected]
      for (const result of group) {
        const line = result.locations?.[0]?.physicalLocation?.region?.startLine
        const idx = remaining.findIndex((item) => item.line === line)
        assert.ok(idx !== -1, `Unexpected finding line ${line} in ${JSON.stringify(result.entrypoint)}`)
        const spec = remaining.splice(idx, 1)[0]
        assertSarifFlow(result, 'prepare_positive.py', spec.sourceLine, spec.line, spec.method, spec.snippet)
      }
      assert.strictEqual(remaining.length, 0, `Unmatched expected findings: ${JSON.stringify(remaining)}`)
    }
  })

  it('executes negative handler entrypoints by exact location and reports zero findings', async function () {
    this.timeout(60000)
    resetTornadoHandlerApplications()
    const scan = await scanFixture('prepare_negative.py', 'taint_flow_python_input,taint_flow_python_tornado_input', { expectZeroFindings: true })

    // 1. Verify Tornado entrypoint collector ONLY collects the 5 RequestHandler subclasses,
    // strictly excluding PlainClass.get(56), and does NOT register PlainClass's self.user read.
    const negPath = path.join(FIXTURE_DIR, 'prepare_negative.py')
    const negAst = parseSingleFilePython(fs.readFileSync(negPath, 'utf8'), { uastSDKPath: UAST4PY_PATH })
    const collected = TornadoEntryPoint.findTornadoEntryPointAndSource({ [negPath]: negAst }, FIXTURE_DIR).tornadoEntryPointArray
    const collectedGetLines = collected
      .filter((ep) => ep.functionName === 'get')
      .map((ep) => ep.funcLocStart)
      .sort((a, b) => (a ?? 0) - (b ?? 0))
    assert.deepStrictEqual(collectedGetLines, [9, 18, 26, 38, 45])
    const plainClass = (negAst.body ?? []).find((node) => node.type === 'ClassDefinition' && node.id?.name === 'PlainClass')
    const plainGet = (plainClass?.body ?? []).find((node) => node.type === 'FunctionDefinition' && node.id?.name === 'get')
    const plainSelfUserReads: AstNode[] = []
    const findSelfUser = (node: unknown): void => {
      if (!node || typeof node !== 'object') return
      const ast = node as AstNode
      if (ast.type === 'MemberAccess' && ast.object?.name === 'self' && ast.property?.name === 'user') {
        plainSelfUserReads.push(ast)
      }
      for (const [key, value] of Object.entries(ast)) {
        if (key === 'parent' || key === 'loc' || key === '_meta') continue
        if (Array.isArray(value)) value.forEach(findSelfUser)
        else findSelfUser(value)
      }
    }
    findSelfUser(plainGet?.body)
    assert.strictEqual(plainSelfUserReads.length, 1)
    assert.strictEqual(isPreparedBodyRead(plainSelfUserReads[0]), false, 'PlainClass must not receive prepared-body taint mark')

    // 2. Verify all 5 Tornado RequestHandler.get entrypoints actually executed with 0 findings.
    // Note: python-analyzer's getOverloadedEntryPoints also dispatches same-name PlainClass.get(56)
    // during HTTP overload resolution, which also reports 0 findings.
    const httpGetLines = new Set(
      scan.executedEntryPoints
        .filter((ep) => ep.attribute === 'HTTP' && ep.functionName === 'get')
        .map((ep) => ep.funcLocStart),
    )
    for (const line of [9, 18, 26, 38, 45]) {
      assert.strictEqual(httpGetLines.has(line), true, `Expected Tornado HTTP get() at line ${line} to execute`)
    }
    assert.strictEqual(scan.entrypoints.every((ep) => ep.findings === 0), true, `Expected 0 findings per entrypoint: ${JSON.stringify(scan.entrypoints)}`)
    assert.strictEqual(scan.results.length, 0)
  })
})

describe('Tornado keyword route registration and cycle guard', () => {
  beforeEach(() => {
    resetTornadoHandlerApplications()
  })

  it('discovers real RequestHandler routes passed via Application(debug=True, handlers=[...])', async function () {
    this.timeout(60000)
    const scan = await scanFixture('app_kwarg_routes.py', 'taint_flow_python_tornado_input')

    assert.strictEqual(scan.entrypoints.length, 1, `Expected 1 executed entrypoint, got ${JSON.stringify(scan.entrypoints)}`)
    assert.strictEqual(scan.entrypoints[0].findings, 1)
    assert.strictEqual(scan.results.length, 1)
    assert.strictEqual(scan.logText.includes('SOURCE:'), true)
    assert.strictEqual(scan.logText.includes('SINK:'), true)
    assertSarifFlow(scan.results[0], 'app_kwarg_routes.py', 7, 7, 'get', 'os.system(self.get_argument("cmd"))')
  })

  it('discovers real RequestHandler routes passed via valid RuleRouter(rules=[Rule(PathMatches(...), app)])', async function () {
    this.timeout(60000)
    const proto = (TornadoTaintChecker as unknown as {
      prototype: {
        triggerAtFunctionCallBefore: (...args: unknown[]) => void
        registerRoutesFromValue: (...args: unknown[]) => void
      }
    }).prototype
    const origBefore = proto.triggerAtFunctionCallBefore
    const origRegister = proto.registerRoutesFromValue
    const callRoutes: Array<{ callee: string; val: unknown }> = []
    let activeCallee = ''
    proto.triggerAtFunctionCallBefore = function (...args: unknown[]): void {
      const node = args[2] as { callee?: { property?: { name?: string }; name?: string } } | undefined
      const prev = activeCallee
      activeCallee = node?.callee?.property?.name || node?.callee?.name || ''
      try {
        return origBefore.apply(this, args)
      } finally {
        activeCallee = prev
      }
    }
    proto.registerRoutesFromValue = function (...args: unknown[]): void {
      if (args.length < 5 || args[4] === undefined) {
        callRoutes.push({ callee: activeCallee, val: args[3] })
      }
      return origRegister.apply(this, args)
    }
    let scan: ScanOutput
    try {
      scan = await scanFixture('router_kwarg_routes.py', 'taint_flow_python_tornado_input')
    } finally {
      proto.triggerAtFunctionCallBefore = origBefore
      proto.registerRoutesFromValue = origRegister
    }

    // Verify both Application(handlers=...) and RuleRouter(rules=...) triggered distinct top-level traversals
    const appCalls = callRoutes.filter((entry) => entry.callee === 'Application')
    const routerCalls = callRoutes.filter((entry) => entry.callee === 'RuleRouter')
    assert.strictEqual(appCalls.length >= 1, true, `Expected Application top-level registerRoutesFromValue call, got ${JSON.stringify(callRoutes.map((c) => c.callee))}`)
    assert.strictEqual(routerCalls.length >= 1, true, `Expected RuleRouter top-level registerRoutesFromValue call, got ${JSON.stringify(callRoutes.map((c) => c.callee))}`)
    assert.notStrictEqual(
      appCalls[0].val,
      routerCalls[0].val,
      'Expected RuleRouter rules collection to be distinct from inner Application handlers collection',
    )
    assert.strictEqual(scan.entrypoints.length, 1, `Expected 1 executed entrypoint, got ${JSON.stringify(scan.entrypoints)}`)
    assert.strictEqual(scan.entrypoints[0].findings, 1)
    assert.strictEqual(scan.results.length, 1)
    assert.strictEqual(scan.logText.includes('SOURCE:'), true)
    assert.strictEqual(scan.logText.includes('SINK:'), true)
    assertSarifFlow(scan.results[0], 'router_kwarg_routes.py', 8, 8, 'get', 'os.system(self.get_argument("cmd"))')
  })

  it('proves RuleRouter(rules=...) independently traverses Rule -> inner_app -> handler without prior Application registration', () => {
    const checker = new TornadoTaintChecker({})
    const handler = {
      vtype: 'class',
      qid: 'app.NestedRouterHandler',
      ast: { node: { type: 'ClassDefinition' } },
      value: {
        get: {
          vtype: 'fclos',
          ast: { node: { type: 'FunctionDefinition', id: { name: 'get' }, parameters: [{ id: { name: 'self' } }], loc: { sourcefile: 'app.py', start: { line: 1 }, end: { line: 2 } } } },
        },
      },
    }
    const innerApp = { qid: 'app.inner_app' }
    const innerRoutes = {
      vtype: 'object',
      value: { '0': { vtype: 'object', value: { '0': { value: '/rr' }, '1': handler } } },
    }
    // Only record innerApp's routes in the After phase; do NOT call Before to register handler yet.
    checker.triggerAtFunctionCallAfter(
      { entryPoints: [] },
      {},
      makeCallNode('Application', 'web'),
      {},
      {
        fclos: { node_module: true, qid: 'tornado.web.Application' },
        ret: innerApp,
        callInfo: { callArgs: { args: [{ index: 0, kind: 'keyword', name: 'handlers', value: innerRoutes }] } },
      },
    )
    const ruleObj = { qid: 'app.rule_rr' }
    checker.triggerAtFunctionCallAfter(
      { entryPoints: [] },
      {},
      makeCallNode('Rule', 'routing'),
      {},
      {
        fclos: { node_module: true, qid: 'tornado.routing.Rule' },
        ret: ruleObj,
        callInfo: { callArgs: { args: [{ index: 0, kind: 'positional', value: { value: '/rr' } }, { index: 1, kind: 'positional', value: innerApp }] } },
      },
    )
    const freshAnalyzer = { entryPoints: [] as Array<{ functionName?: string; funcReceiverType?: string }> }
    const routerRules = { vtype: 'object', value: { '0': ruleObj } }
    checker.triggerAtFunctionCallBefore(
      freshAnalyzer,
      {},
      makeCallNode('RuleRouter', 'routing'),
      {},
      {
        fclos: { node_module: true, qid: 'tornado.routing.RuleRouter' },
        callInfo: { callArgs: { args: [{ index: 0, kind: 'keyword', name: 'rules', value: routerRules }] } },
      },
    )
    assert.strictEqual(freshAnalyzer.entryPoints.length, 1)
    assert.strictEqual(freshAnalyzer.entryPoints[0].functionName, 'get')
  })

  it('discovers zero entrypoints for Application(debug=True) and same-name local Application(handlers=[...])', async function () {
    this.timeout(60000)
    const scan = await scanFixture('routes_negative.py', 'taint_flow_python_tornado_input', { expectNoEntryPoints: true })

    assert.strictEqual(scan.noEntryPointsFound, true, `Expected EntryPoints are not found, got ${JSON.stringify(scan.entrypoints)}`)
    assert.strictEqual(scan.entrypoints.length, 0)
    assert.strictEqual(scan.results.length, 0)
  })

  it('resolves Application, RuleRouter, add_handlers, and rejects generic __init__ host_handlers across CallInfo matrix', () => {
    const checker = new TornadoTaintChecker({})
    const makeHandler = (name: string) => ({
      vtype: 'class',
      qid: `app.${name}`,
      ast: { node: { type: 'ClassDefinition' } },
      value: {
        get: {
          vtype: 'fclos',
          ast: { node: { type: 'FunctionDefinition', id: { name: 'get' }, parameters: [{ id: { name: 'self' } }], loc: { sourcefile: 'app.py', start: { line: 1 }, end: { line: 2 } } } },
        },
      },
    })
    const makeRoutes = (name: string) => {
      const handler = makeHandler(name)
      const routes = {
        vtype: 'object',
        value: { '0': { vtype: 'object', value: { '0': { value: `/${name}` }, '1': handler } } },
      }
      return { handler, routes }
    }

    const appFclos = { node_module: true, qid: 'tornado.web.Application' }
    const routerFclos = { node_module: true, qid: 'tornado.routing.RuleRouter' }
    const cases: Array<{
      label: string
      node: Record<string, unknown>
      fclos: Record<string, unknown>
      args: Array<{ index: number; kind: string; name?: string; value: unknown }>
      routeName: string
      expectRegistered: boolean
    }> = [
      (() => { const r = makeRoutes('app_pos'); return { label: 'Application(routes)', node: makeCallNode('Application', 'web'), fclos: appFclos, args: [{ index: 0, kind: 'positional', value: r.routes }], routeName: 'app_pos', expectRegistered: true } })(),
      (() => { const r = makeRoutes('app_kw0'); return { label: 'Application(handlers=routes)', node: makeCallNode('Application', 'web'), fclos: appFclos, args: [{ index: 0, kind: 'keyword', name: 'handlers', value: r.routes }], routeName: 'app_kw0', expectRegistered: true } })(),
      (() => { const r = makeRoutes('app_kw1'); return { label: 'Application(debug=True, handlers=routes)', node: makeCallNode('Application', 'web'), fclos: appFclos, args: [{ index: 0, kind: 'keyword', name: 'debug', value: { value: true } }, { index: 1, kind: 'keyword', name: 'handlers', value: r.routes }], routeName: 'app_kw1', expectRegistered: true } })(),
      (() => { const r = makeRoutes('app_mix'); return { label: 'Application(routes, debug=True)', node: makeCallNode('Application', 'web'), fclos: appFclos, args: [{ index: 0, kind: 'positional', value: r.routes }, { index: 1, kind: 'keyword', name: 'debug', value: { value: true } }], routeName: 'app_mix', expectRegistered: true } })(),
      { label: 'Application(debug=True)', node: makeCallNode('Application', 'web'), fclos: appFclos, args: [{ index: 0, kind: 'keyword', name: 'debug', value: { value: true } }], routeName: 'app_none', expectRegistered: false },
      (() => { const r = makeRoutes('app_rules'); return { label: 'Application(rules=routes)', node: makeCallNode('Application', 'web'), fclos: appFclos, args: [{ index: 0, kind: 'keyword', name: 'rules', value: r.routes }], routeName: 'app_rules', expectRegistered: false } })(),
      (() => { const r = makeRoutes('app_unk'); return { label: 'Application(unknown=routes)', node: makeCallNode('Application', 'web'), fclos: appFclos, args: [{ index: 0, kind: 'keyword', name: 'unknown', value: r.routes }], routeName: 'app_unk', expectRegistered: false } })(),
      (() => { const r = makeRoutes('app_local'); return { label: 'LocalApplication(handlers=routes)', node: makeCallNode('Application'), fclos: { qid: 'app.Application', ast: { node: { type: 'ClassDefinition' } } }, args: [{ index: 0, kind: 'keyword', name: 'handlers', value: r.routes }], routeName: 'app_local', expectRegistered: false } })(),
      (() => { const r = makeRoutes('rr_kw'); return { label: 'RuleRouter(rules=routes)', node: makeCallNode('RuleRouter', 'routing'), fclos: routerFclos, args: [{ index: 0, kind: 'keyword', name: 'rules', value: r.routes }], routeName: 'rr_kw', expectRegistered: true } })(),
      (() => { const r = makeRoutes('rr_wrong'); return { label: 'RuleRouter(handlers=routes)', node: makeCallNode('RuleRouter', 'routing'), fclos: routerFclos, args: [{ index: 0, kind: 'keyword', name: 'handlers', value: r.routes }], routeName: 'rr_wrong', expectRegistered: false } })(),
      (() => { const r = makeRoutes('add_pos'); return { label: 'add_handlers(pattern, routes)', node: makeCallNode('add_handlers', 'app'), fclos: { qid: 'tornado.web.Application.add_handlers' }, args: [{ index: 0, kind: 'positional', value: { value: '.*' } }, { index: 1, kind: 'positional', value: r.routes }], routeName: 'add_pos', expectRegistered: true } })(),
      (() => { const r = makeRoutes('add_mix'); return { label: 'add_handlers(pattern, host_handlers=routes)', node: makeCallNode('add_handlers', 'app'), fclos: { qid: 'tornado.web.Application.add_handlers' }, args: [{ index: 0, kind: 'positional', value: { value: '.*' } }, { index: 1, kind: 'keyword', name: 'host_handlers', value: r.routes }], routeName: 'add_mix', expectRegistered: true } })(),
      (() => { const r = makeRoutes('add_kw'); return { label: 'add_handlers(host_pattern=..., host_handlers=routes)', node: makeCallNode('add_handlers', 'app'), fclos: { qid: 'tornado.web.Application.add_handlers' }, args: [{ index: 0, kind: 'keyword', name: 'host_pattern', value: { value: '.*' } }, { index: 1, kind: 'keyword', name: 'host_handlers', value: r.routes }], routeName: 'add_kw', expectRegistered: true } })(),
    ]

    for (const testCase of cases) {
      resetTornadoHandlerApplications()
      const analyzer = { entryPoints: [] as Array<{ funcReceiverType?: string }> }
      checker.triggerAtFunctionCallBefore(analyzer, {}, testCase.node, {}, { fclos: testCase.fclos, callInfo: { callArgs: { args: testCase.args } } })
      const registeredCount = analyzer.entryPoints.length
      assert.strictEqual(
        registeredCount,
        testCase.expectRegistered ? 1 : 0,
        `${testCase.label}: expected ${testCase.expectRegistered ? 1 : 0} entrypoint, got ${registeredCount}`,
      )
      if (testCase.fclos === appFclos && testCase.expectRegistered) {
        const ret = { qid: `ret.${testCase.routeName}` }
        checker.triggerAtFunctionCallAfter({}, {}, testCase.node, {}, { fclos: testCase.fclos, ret, callInfo: { callArgs: { args: testCase.args } } })
        const routesArg = testCase.args.find((a) => a.name === 'handlers' || a.kind === 'positional')?.value as { value: Record<string, { value: Record<string, unknown> }> }
        const handler = routesArg.value['0'].value['1']
        assert.strictEqual(getUniqueTornadoHandlerApplication(handler), ret, `${testCase.label}: expected handler app registration`)
      }
    }

    // Generic non-Tornado __init__ must NOT cache host_handlers= at argvalues[1],
    // even when otherSelf is later consumed through a real Application nested route (finishRoute).
    const otherSelf = { qid: 'other.instance' }
    const otherRoutes = makeRoutes('other_init')
    const otherAnalyzer = { entryPoints: [] as unknown[] }
    checker.triggerAtFunctionCallAfter(
      otherAnalyzer,
      {},
      makeCallNode('__init__', 'OtherClass'),
      {},
      {
        fclos: { qid: 'other.OtherClass.__init__' },
        ret: otherSelf,
        callInfo: {
          callArgs: {
            args: [
              { index: 0, kind: 'positional', value: otherSelf },
              { index: 1, kind: 'keyword', name: 'host_handlers', value: otherRoutes.routes },
            ],
          },
        },
      },
    )
    const otherWrapperRoutes = { vtype: 'object', value: { '0': { vtype: 'object', value: { '0': { value: '/other' }, '1': otherSelf } } } }
    checker.triggerAtFunctionCallBefore(
      otherAnalyzer,
      {},
      makeCallNode('Application', 'web'),
      {},
      { fclos: appFclos, callInfo: { callArgs: { args: [{ index: 0, kind: 'keyword', name: 'handlers', value: otherWrapperRoutes }] } } },
    )
    assert.strictEqual(otherAnalyzer.entryPoints.length, 0)

    // Explicit local same-name Application.__init__(obj, handlers=routes) must NOT register
    // entrypoints in Before or populate tornadoRoutesMap in After.
    const fakeInitObj = { qid: 'local.fake_init_obj' }
    const fakeInitRoutes = makeRoutes('fake_local_init')
    const fakeInitNode = makeCallNode('__init__', 'Application')
    const fakeInitFclos = {
      qid: 'app.Application.__init__',
      _this: { qid: 'app.Application', ast: { node: { type: 'ClassDefinition' } } },
    }
    const fakeInitCallInfo = {
      callArgs: {
        args: [
          { index: 0, kind: 'positional', value: fakeInitObj },
          { index: 1, kind: 'keyword', name: 'handlers', value: fakeInitRoutes.routes },
        ],
      },
    }
    const fakeInitAnalyzer = { entryPoints: [] as unknown[] }
    checker.triggerAtFunctionCallBefore(fakeInitAnalyzer, {}, fakeInitNode, {}, { fclos: fakeInitFclos, callInfo: fakeInitCallInfo })
    checker.triggerAtFunctionCallAfter(fakeInitAnalyzer, {}, fakeInitNode, {}, { fclos: fakeInitFclos, ret: fakeInitObj, callInfo: fakeInitCallInfo })
    const fakeInitWrapperRoutes = { vtype: 'object', value: { '0': { vtype: 'object', value: { '0': { value: '/fake_init' }, '1': fakeInitObj } } } }
    checker.triggerAtFunctionCallBefore(
      fakeInitAnalyzer,
      {},
      makeCallNode('Application', 'web'),
      {},
      { fclos: appFclos, callInfo: { callArgs: { args: [{ index: 0, kind: 'keyword', name: 'handlers', value: fakeInitWrapperRoutes }] } } },
    )
    assert.strictEqual(fakeInitAnalyzer.entryPoints.length, 0)

    // Real Tornado Application.__init__(obj, handlers=routes) MUST still register and cache routes.
    const realInitObj = { qid: 'real.init_obj' }
    const realInitRoutes = makeRoutes('real_init')
    const realInitFclos = { node_module: true, qid: 'tornado.web.Application.__init__' }
    const realInitCallInfo = {
      callArgs: {
        args: [
          { index: 0, kind: 'positional', value: realInitObj },
          { index: 1, kind: 'keyword', name: 'handlers', value: realInitRoutes.routes },
        ],
      },
    }
    const realInitBeforeAnalyzer = { entryPoints: [] as unknown[] }
    checker.triggerAtFunctionCallBefore(realInitBeforeAnalyzer, {}, fakeInitNode, {}, { fclos: realInitFclos, callInfo: realInitCallInfo })
    assert.strictEqual(realInitBeforeAnalyzer.entryPoints.length, 1)
    checker.triggerAtFunctionCallAfter({}, {}, fakeInitNode, {}, { fclos: realInitFclos, ret: realInitObj, callInfo: realInitCallInfo })
    const realInitNestedAnalyzer = { entryPoints: [] as unknown[] }
    const realInitWrapperRoutes = { vtype: 'object', value: { '0': { vtype: 'object', value: { '0': { value: '/real_init' }, '1': realInitObj } } } }
    checker.triggerAtFunctionCallBefore(
      realInitNestedAnalyzer,
      {},
      makeCallNode('Application', 'web'),
      {},
      { fclos: appFclos, callInfo: { callArgs: { args: [{ index: 0, kind: 'keyword', name: 'handlers', value: realInitWrapperRoutes }] } } },
    )
    assert.strictEqual(realInitNestedAnalyzer.entryPoints.length, 1)

    // Local same-name non-Tornado Application must NOT populate tornadoRoutesMap in After phase
    const fakeApp = { qid: 'local.fake_app' }
    const fakeRoutes = makeRoutes('fake_local_app')
    const fakeNode = makeCallNode('Application')
    const fakeFclos = { qid: 'app.Application', ast: { node: { type: 'ClassDefinition' } } }
    const fakeCallInfo = { callArgs: { args: [{ index: 0, kind: 'keyword', name: 'handlers', value: fakeRoutes.routes }] } }
    const fakeAnalyzer = { entryPoints: [] as unknown[] }
    checker.triggerAtFunctionCallBefore(fakeAnalyzer, {}, fakeNode, {}, { fclos: fakeFclos, callInfo: fakeCallInfo })
    checker.triggerAtFunctionCallAfter(fakeAnalyzer, {}, fakeNode, {}, { fclos: fakeFclos, ret: fakeApp, callInfo: fakeCallInfo })
    // Even if later nested inside a real Tornado Application route, fakeApp must stay empty
    const realWrapperRoutes = { vtype: 'object', value: { '0': { vtype: 'object', value: { '0': { value: '/nested' }, '1': fakeApp } } } }
    checker.triggerAtFunctionCallBefore(
      fakeAnalyzer,
      {},
      makeCallNode('Application', 'web'),
      {},
      { fclos: appFclos, callInfo: { callArgs: { args: [{ index: 0, kind: 'keyword', name: 'handlers', value: realWrapperRoutes }] } } },
    )
    assert.strictEqual(fakeAnalyzer.entryPoints.length, 0)
  })

  it('terminates on self-cycles and mutual cycles while still registering valid handlers', () => {
    const checker = new TornadoTaintChecker({})
    const validHandler = {
      vtype: 'class',
      qid: 'app.ValidHandler',
      ast: { node: { type: 'ClassDefinition' } },
      value: {
        get: {
          vtype: 'fclos',
          ast: { node: { type: 'FunctionDefinition', id: { name: 'get' }, parameters: [{ id: { name: 'self' } }], loc: { sourcefile: 'app.py', start: { line: 1 }, end: { line: 2 } } } },
        },
      },
    }

    // 1. Self-referential collection containing a valid route entry
    const selfCycle: { vtype: string; value: Record<string, unknown> } = { vtype: 'object', value: {} }
    selfCycle.value['0'] = selfCycle
    selfCycle.value['1'] = { vtype: 'object', value: { '0': { value: '/ok' }, '1': validHandler } }
    const selfAnalyzer = { entryPoints: [] as Array<{ functionName?: string; funcReceiverType?: string }> }
    assert.doesNotThrow(() => {
      checker.registerRoutesFromValue(selfAnalyzer, {}, {}, selfCycle)
    })
    assert.strictEqual(selfAnalyzer.entryPoints.length, 1)
    assert.strictEqual(selfAnalyzer.entryPoints[0].functionName, 'get')

    // 2. Mutual cycle between two route collections
    const cycleA: { vtype: string; value: Record<string, unknown> } = { vtype: 'object', value: {} }
    const cycleB: { vtype: string; value: Record<string, unknown> } = { vtype: 'object', value: {} }
    cycleA.value['0'] = cycleB
    cycleB.value['0'] = cycleA
    const mutualAnalyzer = { entryPoints: [] as unknown[] }
    assert.doesNotThrow(() => {
      checker.registerRoutesFromValue(mutualAnalyzer, {}, {}, cycleA)
    })
    assert.strictEqual(mutualAnalyzer.entryPoints.length, 0)
  })
})
