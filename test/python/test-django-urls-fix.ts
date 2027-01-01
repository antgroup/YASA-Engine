import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { ValueUtil: { SymbolValue } } = require('../../src/engine/util/value-util') as {
  ValueUtil: { SymbolValue: new (qidPrefix: string, opts: Record<string, unknown>) => AstNode }
}
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler') as {
  getPreprocessReady: () => boolean
  setPreprocessReady: (ready: boolean) => void
}
const Config = require('../../src/config') as { maindir?: string }
const DjangoTaintChecker = require('../../src/checker/taint/python/django-taint-checker')
const { execute } = require('../../src/interface/starter') as {
  execute: (context: unknown, args: string[], printer: (...args: unknown[]) => void) => Promise<unknown>
}
const { recordFindingStr } = require('../test-utils') as {
  recordFindingStr: () => { clearResult: () => void; printAndAppend: (...args: unknown[]) => void }
}
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(__dirname, '../../deps')

type SarifThreadFlowLocation = {
  location?: {
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number; snippet?: { text?: string } }
    }
    message?: { text?: string }
  }
}

type SarifResult = {
  entrypoint?: {
    filePath?: string
    functionName?: string
    type?: string
  }
  sinkInfo?: {
    sinkRule?: string
    sinkAttribute?: string[]
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number; snippet?: { text?: string } }
    }
  }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: SarifThreadFlowLocation[]
    }>
  }>
}

type AstNode = Record<string, any>

type ScanOutput = {
  results: SarifResult[]
  executedEntrypoints: Map<string, number>
}

function importStatement(source: string): AstNode {
  return {
    type: 'VariableDeclaration',
    id: { type: 'Identifier', name: 'path' },
    init: {
      type: 'ImportExpression',
      from: { type: 'Literal', value: source },
      imported: { type: 'Identifier', name: 'path' },
      local: { type: 'Identifier', name: 'path' },
    },
  }
}

function bareAnnotation(name: string): AstNode {
  return {
    type: 'VariableDeclaration',
    id: { type: 'Identifier', name },
    init: null,
  }
}

function makeFnDef(
  name: string,
  sourcefile: string,
  startLine: number,
  startCol: number,
  endLine: number,
  endCol: number,
): AstNode {
  return {
    type: 'FunctionDefinition',
    id: { type: 'Identifier', name },
    parameters: [],
    loc: {
      sourcefile,
      start: { line: startLine, column: startCol },
      end: { line: endLine, column: endCol },
    },
  }
}

function makeSelfAttrAccess(
  attr: string,
  sourcefile: string,
  parent?: AstNode,
): AstNode {
  return {
    type: 'MemberAccess',
    object: { type: 'Identifier', name: 'self' },
    property: { type: 'Identifier', name: attr },
    loc: {
      sourcefile,
      start: { line: 10, column: 9 },
      end: { line: 10, column: 20 },
    },
    parent,
  }
}

function makeCbvState(rootFnDef: AstNode): AstNode {
  return { callstack: [{ ast: { fdef: rootFnDef } }] }
}

function assertStrictFinding(
  result: SarifResult | undefined,
  expected: {
    entrypoint: string
    fileSuffix: string
    sourceLine: number
    sinkLine: number
    flowLength: number
    sourceSnippetContains: string
    sinkSnippetContains: string
  },
): void {
  assert.ok(result, `missing finding for entrypoint ${expected.entrypoint}`)
  assert.strictEqual(result.entrypoint?.functionName, expected.entrypoint)
  assert.strictEqual(result.sinkInfo?.sinkRule, 'os.system')
  assert.ok(
    Array.isArray(result.sinkInfo?.sinkAttribute) &&
      result.sinkInfo.sinkAttribute.includes('PythonCommandInjection'),
    `unexpected sinkAttribute for ${expected.entrypoint}: ${JSON.stringify(result.sinkInfo)}`,
  )
  const sinkLoc = result.locations?.[0]?.physicalLocation
  assert.strictEqual(
    sinkLoc?.artifactLocation?.uri?.replace(/\\/g, '/').endsWith(expected.fileSuffix),
    true,
    `unexpected sink URI for ${expected.entrypoint}: ${sinkLoc?.artifactLocation?.uri}`,
  )
  assert.strictEqual(sinkLoc?.region?.startLine, expected.sinkLine, `sinkLine mismatch for ${expected.entrypoint}`)

  const threadLocations = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  assert.strictEqual(threadLocations.length, expected.flowLength, `flowLength mismatch for ${expected.entrypoint}`)
  const firstLoc = threadLocations[0]?.location?.physicalLocation
  const lastLoc = threadLocations[threadLocations.length - 1]?.location?.physicalLocation
  const flowFileSuffix = expected.fileSuffix.split('/').slice(1).join('/')
  assert.strictEqual(
    firstLoc?.artifactLocation?.uri?.replace(/\\/g, '/').endsWith(flowFileSuffix),
    true,
    `unexpected codeFlow source URI for ${expected.entrypoint}: ${firstLoc?.artifactLocation?.uri}`,
  )
  assert.strictEqual(
    lastLoc?.artifactLocation?.uri?.replace(/\\/g, '/').endsWith(flowFileSuffix),
    true,
    `unexpected codeFlow sink URI for ${expected.entrypoint}: ${lastLoc?.artifactLocation?.uri}`,
  )
  assert.strictEqual(firstLoc?.region?.startLine, expected.sourceLine, `sourceLine mismatch for ${expected.entrypoint}`)
  assert.strictEqual(lastLoc?.region?.startLine, expected.sinkLine, `flow sinkLine mismatch for ${expected.entrypoint}`)
  const firstSnippet = firstLoc?.region?.snippet?.text ?? ''
  const lastSnippet = lastLoc?.region?.snippet?.text ?? ''
  assert.ok(firstSnippet.includes('SOURCE:'), `missing SOURCE marker for ${expected.entrypoint}: ${firstSnippet}`)
  assert.ok(
    firstSnippet.includes(expected.sourceSnippetContains),
    `source snippet mismatch for ${expected.entrypoint}: ${firstSnippet}`,
  )
  assert.ok(lastSnippet.includes('SINK:'), `missing SINK marker for ${expected.entrypoint}: ${lastSnippet}`)
  assert.ok(
    lastSnippet.includes(expected.sinkSnippetContains),
    `sink snippet mismatch for ${expected.entrypoint}: ${lastSnippet}`,
  )
}

function assertExecutedExactlyOnce(executed: Map<string, number>, expectedNames: string[]): void {
  const actualNames = Array.from(executed.keys()).sort()
  assert.deepStrictEqual(actualNames, [...expectedNames].sort(), `executed entrypoints mismatch`)
  for (const name of expectedNames) {
    assert.strictEqual(executed.get(name), 1, `entrypoint ${name} expected execution count 1`)
  }
}

async function runDjangoScan(fixtureDir: string): Promise<ScanOutput> {
  const ruleConfigFile = path.join(__dirname, 'fixtures/django-fix/rule_config_django.json')
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-django-fix-'))
  const recorder = recordFindingStr()
  recorder.clearResult()
  const executedEntrypoints = new Map<string, number>()
  const origWrite = process.stdout.write.bind(process.stdout)
  let captured = ''
  process.stdout.write = ((chunk: unknown, ...rest: unknown[]): boolean => {
    captured += String(chunk)
    return (origWrite as (...args: unknown[]) => boolean)(chunk, ...rest)
  }) as typeof process.stdout.write
  try {
    await execute(null, [
      fixtureDir,
      '--ruleConfigFile', ruleConfigFile,
      '--report', reportDir,
      '--analyzer', 'PythonAnalyzer',
      '--checkerIds', 'taint_flow_python_django_input',
      '--uastSDKPath', UAST4PY_PATH,
    ], recorder.printAndAppend)
    const epRegex = /\[YASA\]\[symbolInterpret\] Execute entrypoint \(\d+\/\d+\): .*?\.([A-Za-z_][A-Za-z0-9_]*)\s+\.\.\./g
    let match: RegExpExecArray | null
    while ((match = epRegex.exec(captured)) !== null) {
      const name = match[1]
      executedEntrypoints.set(name, (executedEntrypoints.get(name) ?? 0) + 1)
    }
    const sarifPath = path.join(reportDir, 'report.sarif')
    assert.strictEqual(fs.existsSync(sarifPath), true, `expected report.sarif at ${sarifPath}`)
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
      runs?: Array<{ results?: SarifResult[] }>
    }
    assert.ok(Array.isArray(sarif.runs) && sarif.runs.length > 0, 'expected non-empty SARIF runs')
    return {
      results: sarif.runs.flatMap((run) => run.results ?? []),
      executedEntrypoints,
    }
  } finally {
    process.stdout.write = origWrite
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

describe('DjangoTaintChecker urls.py, lifecycle, and CBV scoping fixes', () => {
  it('handles bare VariableDeclaration with init: null in triggerAtCompileUnit without crashing', () => {
    const checker = new DjangoTaintChecker({})
    let collected = 0
    checker.collectDjangoEntrypointAndSource = (): void => {
      collected++
    }

    assert.doesNotThrow(() => {
      checker.triggerAtCompileUnit({}, {}, {
        loc: { sourcefile: '/proj/app/urls.py' },
        body: [bareAnnotation('app_name'), bareAnnotation('urlpatterns'), importStatement('django.urls')],
      }, {}, {})
    })

    checker.triggerAtAssignment({}, {}, {
      loc: { sourcefile: '/proj/app/urls.py' },
      left: { name: 'urlpatterns' },
      right: { type: 'ObjectExpression', properties: [] },
    }, {}, {})
    assert.strictEqual(collected, 1)
  })

  it('recognizes Windows backslash and bare urls.py paths and rejects non-urls modules', () => {
    const accepted = [
      'C:\\proj\\app\\urls.py',
      'urls.py',
      '/proj/app/urls.py',
    ]
    const rejected = [
      'C:\\proj\\app\\my_urls.py',
      '/proj/app/urls.py.bak',
      '/proj/app/views.py',
    ]

    for (const filePath of accepted) {
      const checker = new DjangoTaintChecker({})
      let collected = 0
      checker.collectDjangoEntrypointAndSource = (): void => {
        collected++
      }
      checker.triggerAtCompileUnit({}, {}, {
        loc: { sourcefile: filePath },
        body: [importStatement('django.urls')],
      }, {}, {})
      checker.triggerAtAssignment({}, {}, {
        loc: { sourcefile: filePath },
        left: { name: 'urlpatterns' },
        right: { type: 'ObjectExpression', properties: [] },
      }, {}, {})
      assert.strictEqual(collected, 1, `expected urls.py match for ${filePath}`)
    }

    for (const filePath of rejected) {
      const checker = new DjangoTaintChecker({})
      let collected = 0
      checker.collectDjangoEntrypointAndSource = (): void => {
        collected++
      }
      checker.triggerAtCompileUnit({}, {}, {
        loc: { sourcefile: filePath },
        body: [importStatement('django.urls')],
      }, {}, {})
      checker.triggerAtAssignment({}, {}, {
        loc: { sourcefile: filePath },
        left: { name: 'urlpatterns' },
        right: { type: 'ObjectExpression', properties: [] },
      }, {}, {})
      assert.strictEqual(collected, 0, `expected non-urls.py rejection for ${filePath}`)
    }
  })

  it('isolates state across instances and resets stale CBV and sourceScope entries on same-instance rerun', () => {
    const first = new DjangoTaintChecker({})
    const second = new DjangoTaintChecker({})
    let secondCollected = 0
    second.collectDjangoEntrypointAndSource = (): void => {
      secondCollected++
    }

    first.triggerAtCompileUnit({}, {}, {
      loc: { sourcefile: '/proj/app/urls.py' },
      body: [importStatement('django.urls')],
    }, {}, {})
    second.triggerAtAssignment({}, {}, {
      loc: { sourcefile: '/proj/app/urls.py' },
      left: { name: 'urlpatterns' },
      right: { type: 'ObjectExpression', properties: [] },
    }, {}, {})
    assert.strictEqual(secondCollected, 0, 'registerFile must not leak across checker instances')

    const nonDjangoSource = { path: 'custom_src', kind: 'PYTHON_INPUT', scopeFile: 'all', scopeFunc: 'all' }
    first.sourceScope.value.push(nonDjangoSource)
    first.pendingIncludes.push({ includeCall: {}, analyzer: {}, state: {} })
    first.pendingViews.push({ analyzer: {}, scope: {}, state: {}, viewFunction: {}, targetSrcName: [] })
    first.pendingClassViews.push({ analyzer: {}, scope: {}, state: {}, viewFunction: {}, targetSrcName: [] })
    first.visitedFiles.add('/proj/sub/urls.py')

    const cbvFn = makeFnDef('get', '/proj/app/views.py', 10, 5, 11, 30)
    const reqParam = {
      id: { name: 'request' },
      loc: { sourcefile: '/proj/app/views.py', start: { line: 10 }, end: { line: 10 } },
    }
    const prevMaindir = Config.maindir
    Config.maindir = '/proj'
    try {
      first.registerClassViewEntrypointsFromSym({ entryPoints: [] }, {
        value: {
          get: {
            vtype: 'fclos',
            ast: { fdef: { ...cbvFn, parameters: [reqParam] } },
          },
        },
      }, [])
    } finally {
      Config.maindir = prevMaindir
    }
    assert.strictEqual(first.sourceScope.value.length, 2)

    first.triggerAtStartOfAnalyze()
    assert.strictEqual(first.pendingIncludes.length, 0)
    assert.strictEqual(first.pendingViews.length, 0)
    assert.strictEqual(first.pendingClassViews.length, 0)
    assert.strictEqual(first.visitedFiles.size, 0)

    const prevReady = BasicRuleHandler.getPreprocessReady()
    BasicRuleHandler.setPreprocessReady(true)
    try {
      const run1Res = new SymbolValue('', { sid: 'kwargs' })
      first.triggerAtMemberAccess(
        {},
        {},
        makeSelfAttrAccess('kwargs', '/proj/app/views.py', cbvFn),
        makeCbvState(cbvFn),
        { res: run1Res },
      )
      assert.strictEqual(run1Res.taint?.isTaintedRec, true, 'current-run CBV spans must survive triggerAtStartOfAnalyze')

      // Start Run 2 on the same checker instance with only a plain views.py (no urls.py).
      first.triggerAtCompileUnit({}, {}, {
        loc: { sourcefile: '/proj/app/views.py' },
        body: [],
      }, {}, {})

      const run2Res = new SymbolValue('', { sid: 'kwargs' })
      first.triggerAtMemberAccess(
        {},
        {},
        makeSelfAttrAccess('kwargs', '/proj/app/views.py', cbvFn),
        makeCbvState(cbvFn),
        { res: run2Res },
      )
      assert.strictEqual(Boolean(run2Res.taint?.isTaintedRec), false, 'stale CBV span must be cleared on Run 2')
      assert.deepStrictEqual(first.sourceScope.value, [nonDjangoSource], 'only non-Django sourceScope entries may remain')
    } finally {
      BasicRuleHandler.setPreprocessReady(prevReady)
    }
  })

  it('collects annotated urlpatterns VariableDeclaration with init and ignores bare annotation', () => {
    const checker = new DjangoTaintChecker({})
    let collected = 0
    checker.collectDjangoEntrypointAndSource = (): void => {
      collected++
    }
    checker.triggerAtCompileUnit({}, {}, {
      loc: { sourcefile: 'C:\\proj\\app\\urls.py' },
      body: [importStatement('django.urls')],
    }, {}, {})

    checker.triggerAtPreDeclaration({}, {}, {
      type: 'VariableDeclaration',
      id: { type: 'Identifier', name: 'urlpatterns' },
      init: null,
      loc: { sourcefile: 'C:\\proj\\app\\urls.py' },
    }, {})
    assert.strictEqual(collected, 0)

    checker.triggerAtPreDeclaration({}, {}, {
      type: 'VariableDeclaration',
      id: { type: 'Identifier', name: 'urlpatterns' },
      init: { type: 'ObjectExpression', properties: [] },
      loc: { sourcefile: 'C:\\proj\\app\\urls.py' },
    }, {})
    assert.strictEqual(collected, 1)
  })

  it('enforces strict finite 4-coord checks, callstack ownership, and parent cycle/depth guards', () => {
    const checker = new DjangoTaintChecker({})
    const cbvFn = makeFnDef('get', '/proj/app/views.py', 10, 5, 11, 30)
    checker.registerClassViewEntrypointsFromSym({ entryPoints: [] }, {
      value: {
        get: {
          vtype: 'fclos',
          ast: { fdef: cbvFn },
        },
      },
    }, [])

    const prevReady = BasicRuleHandler.getPreprocessReady()
    BasicRuleHandler.setPreprocessReady(true)
    try {
      const validRes = new SymbolValue('', { sid: 'kwargs' })
      checker.triggerAtMemberAccess(
        {},
        {},
        makeSelfAttrAccess('kwargs', '/proj/app/views.py', cbvFn),
        makeCbvState(cbvFn),
        { res: validRes },
      )
      assert.strictEqual(validRes.taint?.isTaintedRec, true)

      const invalidFnDefs: Array<[string, AstNode | undefined]> = [
        ['missing parent', undefined],
        ['missing column', { type: 'FunctionDefinition', loc: { sourcefile: '/proj/app/views.py', start: { line: 10 }, end: { line: 11, column: 30 } } }],
        ['NaN coord', makeFnDef('get', '/proj/app/views.py', Number.NaN, 5, 11, 30)],
        ['Infinity coord', makeFnDef('get', '/proj/app/views.py', 10, 5, Number.POSITIVE_INFINITY, 30)],
        ['float coord', makeFnDef('get', '/proj/app/views.py', 10.5, 5, 11, 30)],
        ['line zero', makeFnDef('get', '/proj/app/views.py', 0, 5, 11, 30)],
        ['negative column', makeFnDef('get', '/proj/app/views.py', 10, -1, 11, 30)],
        ['inverted lines', makeFnDef('get', '/proj/app/views.py', 12, 5, 11, 30)],
        ['inverted columns', makeFnDef('get', '/proj/app/views.py', 10, 20, 10, 5)],
        ['empty sourcefile', makeFnDef('get', '   ', 10, 5, 11, 30)],
        ['sibling method', makeFnDef('run', '/proj/app/views.py', 20, 5, 21, 30)],
      ]
      for (const [label, parentFn] of invalidFnDefs) {
        const res = new SymbolValue('', { sid: 'kwargs' })
        checker.triggerAtMemberAccess(
          {},
          {},
          makeSelfAttrAccess('kwargs', '/proj/app/views.py', parentFn),
          makeCbvState(cbvFn),
          { res },
        )
        assert.strictEqual(Boolean(res.taint?.isTaintedRec), false, `expected fail-closed for ${label}`)
      }

      const wrongFileRes = new SymbolValue('', { sid: 'kwargs' })
      checker.triggerAtMemberAccess(
        {},
        {},
        makeSelfAttrAccess('kwargs', '/proj/app/other.py', cbvFn),
        makeCbvState(cbvFn),
        { res: wrongFileRes },
      )
      assert.strictEqual(Boolean(wrongFileRes.taint?.isTaintedRec), false)

      const otherFn = makeFnDef('helper_entry', '/proj/app/views.py', 40, 1, 43, 10)
      const nonCbvStackRes = new SymbolValue('', { sid: 'kwargs' })
      checker.triggerAtMemberAccess(
        {},
        {},
        makeSelfAttrAccess('kwargs', '/proj/app/views.py', cbvFn),
        makeCbvState(otherFn),
        { res: nonCbvStackRes },
      )
      assert.strictEqual(Boolean(nonCbvStackRes.taint?.isTaintedRec), false)

      const missingStackRes = new SymbolValue('', { sid: 'kwargs' })
      checker.triggerAtMemberAccess(
        {},
        {},
        makeSelfAttrAccess('kwargs', '/proj/app/views.py', cbvFn),
        {},
        { res: missingStackRes },
      )
      assert.strictEqual(Boolean(missingStackRes.taint?.isTaintedRec), false)

      const cycleA: AstNode = { type: 'BlockStatement' }
      const cycleB: AstNode = { type: 'IfStatement', parent: cycleA }
      cycleA.parent = cycleB
      const cycleRes = new SymbolValue('', { sid: 'kwargs' })
      checker.triggerAtMemberAccess(
        {},
        {},
        makeSelfAttrAccess('kwargs', '/proj/app/views.py', cycleA),
        makeCbvState(cbvFn),
        { res: cycleRes },
      )
      assert.strictEqual(Boolean(cycleRes.taint?.isTaintedRec), false)

      let deepNode: AstNode = cbvFn
      for (let i = 0; i < 300; i++) {
        deepNode = { type: 'BlockStatement', parent: deepNode }
      }
      const deepRes = new SymbolValue('', { sid: 'kwargs' })
      checker.triggerAtMemberAccess(
        {},
        {},
        makeSelfAttrAccess('kwargs', '/proj/app/views.py', deepNode),
        makeCbvState(cbvFn),
        { res: deepRes },
      )
      assert.strictEqual(Boolean(deepRes.taint?.isTaintedRec), false)
    } finally {
      BasicRuleHandler.setPreprocessReady(prevReady)
    }
  })

  it('unifies effective CBV method selection so overridden inherited methods are not authorized', () => {
    const checker = new DjangoTaintChecker({})
    const baseGet = makeFnDef('get', '/proj/app/views.py', 10, 5, 12, 20)
    const childGet = makeFnDef('get', '/proj/app/views.py', 20, 5, 22, 20)
    const analyzer = { entryPoints: [] as unknown[] }
    checker.registerClassViewEntrypointsFromSym(analyzer, {
      value: {
        super: { vtype: 'fclos', ast: { fdef: makeFnDef('super', '/proj/app/views.py', 1, 1, 2, 10) } },
        get: { vtype: 'fclos', ast: { fdef: baseGet } },
        '<localDef_get>': { vtype: 'fclos', ast: { fdef: childGet } },
      },
    }, [])

    assert.strictEqual(analyzer.entryPoints.length, 1)
    const prevReady = BasicRuleHandler.getPreprocessReady()
    BasicRuleHandler.setPreprocessReady(true)
    try {
      const baseRes = new SymbolValue('', { sid: 'kwargs' })
      checker.triggerAtMemberAccess(
        {},
        {},
        makeSelfAttrAccess('kwargs', '/proj/app/views.py', baseGet),
        makeCbvState(childGet),
        { res: baseRes },
      )
      assert.strictEqual(Boolean(baseRes.taint?.isTaintedRec), false, 'shadowed base method must not stay authorized')

      const childRes = new SymbolValue('', { sid: 'kwargs' })
      checker.triggerAtMemberAccess(
        {},
        {},
        makeSelfAttrAccess('kwargs', '/proj/app/views.py', childGet),
        makeCbvState(childGet),
        { res: childRes },
      )
      assert.strictEqual(childRes.taint?.isTaintedRec, true)
    } finally {
      BasicRuleHandler.setPreprocessReady(prevReady)
    }
  })

  it('handles POSIX, Windows, mixed-separator, trailing-slash, mismatched, and relative paths in getScopeFile', () => {
    const checker = new DjangoTaintChecker({})
    const prevMaindir = Config.maindir
    const cases: Array<{ maindir: string; sourceFile: string | undefined; expected: string | null }> = [
      { maindir: 'C:\\proj', sourceFile: 'C:\\proj\\app\\views.py', expected: '\\app\\views.py' },
      { maindir: 'C:\\proj\\', sourceFile: 'C:\\proj\\app\\views.py', expected: '\\app\\views.py' },
      { maindir: 'C:\\proj/', sourceFile: 'C:\\proj\\app\\views.py', expected: '\\app\\views.py' },
      { maindir: '/proj', sourceFile: '/proj/app/views.py', expected: '/app/views.py' },
      { maindir: '/proj/', sourceFile: '/proj/app/views.py', expected: '/app/views.py' },
      { maindir: 'C:/proj', sourceFile: 'C:/proj/app/views.py', expected: '/app/views.py' },
      { maindir: 'C:\\proj', sourceFile: 'C:/proj\\app\\views.py', expected: '\\app\\views.py' },
      { maindir: 'C:\\proj', sourceFile: 'app\\views.py', expected: 'app\\views.py' },
      { maindir: 'C:\\proj', sourceFile: 'D:\\other\\app\\views.py', expected: 'D:\\other\\app\\views.py' },
      { maindir: 'C:\\proj', sourceFile: undefined, expected: null },
      { maindir: 'C:\\proj', sourceFile: '', expected: null },
    ]
    try {
      for (const tc of cases) {
        Config.maindir = tc.maindir
        const actual = checker.getScopeFile(tc.sourceFile)
        assert.strictEqual(actual, tc.expected, `maindir=${tc.maindir} sourceFile=${tc.sourceFile}`)
        if (actual !== null && typeof tc.sourceFile === 'string') {
          assert.strictEqual(
            tc.sourceFile.includes(actual),
            true,
            `sourceFile ${tc.sourceFile} must include scopeFile ${actual}`,
          )
        }
      }
    } finally {
      Config.maindir = prevMaindir
    }
  })

  it('guards extractElementsFromNode against cyclic BinaryExpression and deduplicates repeated entrypoints', () => {
    const checker = new DjangoTaintChecker({})
    const callNode: AstNode = { type: 'CallExpression', callee: { type: 'Identifier', name: 'path' } }
    const leaf: AstNode = { type: 'ObjectExpression', properties: [{ value: callNode }] }
    const cyclic: AstNode = { type: 'BinaryExpression', left: leaf }
    cyclic.right = cyclic
    const extracted: AstNode[] = []
    checker.extractElementsFromNode(extracted, cyclic)
    assert.strictEqual(extracted.length, 1)

    const analyzer = { entryPoints: [] as unknown[] }
    const ep = {
      vtype: 'fclos',
      qid: 'app.views.dup_view',
      ast: { fdef: makeFnDef('dup_view', '/proj/app/views.py', 5, 1, 7, 10) },
    }
    checker.registerFuncViewEntrypoint(analyzer, ep, [])
    checker.registerFuncViewEntrypoint(analyzer, ep, [])
    assert.strictEqual(analyzer.entryPoints.length, 1)
  })

  it('merges distinct parameter sources across multiple routes targeting the same function view or CBV method', () => {
    const prevMaindir = Config.maindir
    Config.maindir = '/proj'
    try {
      const makeViewEp = (name: string, params: string[]) => ({
        vtype: 'fclos',
        qid: `app.views.${name}`,
        ast: {
          fdef: {
            ...makeFnDef(name, '/proj/app/views.py', 5, 1, 9, 10),
            parameters: params.map((p, idx) => ({
              id: { name: p },
              loc: { sourcefile: '/proj/app/views.py', start: { line: 5 + idx }, end: { line: 5 + idx } },
            })),
          },
        },
      })

      const cases: Array<{ label: string; first: string[]; second: string[]; expected: string[] }> = [
        { label: 'no-param -> cmd', first: [], second: ['cmd'], expected: ['cmd', 'request'] },
        { label: 'cmd -> no-param', first: ['cmd'], second: [], expected: ['cmd', 'request'] },
        { label: 'cmd -> cmd dedup', first: ['cmd'], second: ['cmd'], expected: ['cmd', 'request'] },
        { label: 'first -> second', first: ['first'], second: ['second'], expected: ['first', 'request', 'second'] },
      ]

      for (const tc of cases) {
        const checker = new DjangoTaintChecker({})
        const analyzer = { entryPoints: [] as unknown[] }
        const ep = makeViewEp('item_view', ['request', 'cmd', 'first', 'second'])
        checker.registerFuncViewEntrypoint(analyzer, ep, tc.first)
        checker.registerFuncViewEntrypoint(analyzer, ep, tc.second)
        assert.strictEqual(analyzer.entryPoints.length, 1, `${tc.label}: expected single entrypoint`)
        const sourcePaths = checker.sourceScope.value.map((s: AstNode) => s.path).sort()
        assert.deepStrictEqual(sourcePaths, tc.expected, `${tc.label}: source mismatch`)
      }

      const forwardCbv = new DjangoTaintChecker({})
      const reverseCbv = new DjangoTaintChecker({})
      const forwardAnalyzer = { entryPoints: [] as unknown[] }
      const reverseAnalyzer = { entryPoints: [] as unknown[] }
      const cbvMethod = makeViewEp('get', ['request', 'cmd'])
      const clsSym = { value: { get: cbvMethod } }
      forwardCbv.registerClassViewEntrypointsFromSym(forwardAnalyzer, clsSym, [])
      forwardCbv.registerClassViewEntrypointsFromSym(forwardAnalyzer, clsSym, ['cmd'])
      reverseCbv.registerClassViewEntrypointsFromSym(reverseAnalyzer, clsSym, ['cmd'])
      reverseCbv.registerClassViewEntrypointsFromSym(reverseAnalyzer, clsSym, [])
      assert.strictEqual(forwardAnalyzer.entryPoints.length, 1)
      assert.strictEqual(reverseAnalyzer.entryPoints.length, 1)
      const forwardPaths = forwardCbv.sourceScope.value.map((s: AstNode) => s.path).sort()
      const reversePaths = reverseCbv.sourceScope.value.map((s: AstNode) => s.path).sort()
      assert.deepStrictEqual(forwardPaths, ['cmd', 'request'])
      assert.deepStrictEqual(reversePaths, ['cmd', 'request'])
    } finally {
      Config.maindir = prevMaindir
    }
  })

  it('distinguishes CBV and non-CBV callers for the exact same shared mixin helper definition', () => {
    const checker = new DjangoTaintChecker({})
    const sharedHelper = makeFnDef('_shared_helper', '/proj/app/views.py', 8, 5, 9, 34)
    const cbvGet = makeFnDef('get', '/proj/app/views.py', 22, 5, 24, 34)
    const plainEntry = makeFnDef('shared_non_cbv_entry', '/proj/app/views.py', 80, 1, 83, 30)
    checker.registerClassViewEntrypointsFromSym({ entryPoints: [] }, {
      value: {
        _shared_helper: { vtype: 'fclos', ast: { fdef: sharedHelper } },
        get: { vtype: 'fclos', ast: { fdef: cbvGet } },
      },
    }, [])

    const prevReady = BasicRuleHandler.getPreprocessReady()
    BasicRuleHandler.setPreprocessReady(true)
    try {
      const cbvRes = new SymbolValue('', { sid: 'kwargs' })
      checker.triggerAtMemberAccess(
        {},
        {},
        makeSelfAttrAccess('kwargs', '/proj/app/views.py', sharedHelper),
        makeCbvState(cbvGet),
        { res: cbvRes },
      )
      assert.strictEqual(cbvRes.taint?.isTaintedRec, true, 'verified CBV caller must taint shared mixin helper')

      const nonCbvRes = new SymbolValue('', { sid: 'kwargs' })
      checker.triggerAtMemberAccess(
        {},
        {},
        makeSelfAttrAccess('kwargs', '/proj/app/views.py', sharedHelper),
        makeCbvState(plainEntry),
        { res: nonCbvRes },
      )
      assert.strictEqual(Boolean(nonCbvRes.taint?.isTaintedRec), false, 'non-CBV caller must not taint shared mixin helper')
    } finally {
      BasicRuleHandler.setPreprocessReady(prevReady)
    }
  })

  it('resolves Windows backslash module paths in resolveViewFromModules and resolveClassSymbolFromModules', () => {
    const checker = new DjangoTaintChecker({})
    const viewFn = { vtype: 'fclos', name: 'detail_view' }
    const clsSym = {
      vtype: 'class',
      value: { get: { vtype: 'fclos' } },
    }
    const members = new Map<string, AstNode>([
      ['C:\\proj\\app\\views.py', { value: { detail_view: viewFn, DetailView: clsSym } }],
    ])
    const analyzer = {
      topScope: { context: { modules: { members } } },
    }

    const foundView = checker.resolveViewFromModules(analyzer, { value: { views: {} } }, {}, 'views', 'detail_view')
    assert.strictEqual(foundView, viewFn)

    const foundClass = checker.resolveClassSymbolFromModules(analyzer, {}, {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'views' },
      property: { type: 'Identifier', name: 'DetailView' },
    })
    assert.strictEqual(foundClass, clsSym)
  })

  it('collects bare-annotation, typed, augmented, and plain urlpatterns end-to-end with strict SARIF assertions', async function () {
    this.timeout(30000)
    const fixtureDir = path.join(__dirname, 'fixtures/django-fix/annotated-urls')
    const { results, executedEntrypoints } = await runDjangoScan(fixtureDir)

    assertExecutedExactlyOnce(executedEntrypoints, ['typed_view', 'aug_view', 'plain_view', 'safe_view'])
    assert.strictEqual(results.length, 3, JSON.stringify(results, null, 2))
    const byEntrypoint = new Map(results.map((r) => [r.entrypoint?.functionName ?? '', r]))

    assertStrictFinding(byEntrypoint.get('typed_view'), {
      entrypoint: 'typed_view',
      fileSuffix: 'annotated-urls/app/views.py',
      sourceLine: 6,
      sinkLine: 8,
      flowLength: 3,
      sourceSnippetContains: 'def typed_view(request):',
      sinkSnippetContains: 'os.system(cmd)',
    })
    assertStrictFinding(byEntrypoint.get('aug_view'), {
      entrypoint: 'aug_view',
      fileSuffix: 'annotated-urls/app/views.py',
      sourceLine: 12,
      sinkLine: 14,
      flowLength: 3,
      sourceSnippetContains: 'def aug_view(request):',
      sinkSnippetContains: 'os.system(cmd)',
    })
    assertStrictFinding(byEntrypoint.get('plain_view'), {
      entrypoint: 'plain_view',
      fileSuffix: 'annotated-urls/app/views.py',
      sourceLine: 18,
      sinkLine: 20,
      flowLength: 3,
      sourceSnippetContains: 'def plain_view(request):',
      sinkSnippetContains: 'os.system(cmd)',
    })
    assert.strictEqual(byEntrypoint.has('safe_view'), false)
  })

  it('scopes self.kwargs and self.args strictly to verified CBV execution with realistic Django View fixtures', async function () {
    this.timeout(30000)
    const fixtureDir = path.join(__dirname, 'fixtures/django-fix/cbv-scoping')
    const { results, executedEntrypoints } = await runDjangoScan(fixtureDir)

    assertExecutedExactlyOnce(executedEntrypoints, [
      'get',
      'post',
      'delete',
      'put',
      'helper_entry',
      'safe_args_entry',
      'shared_non_cbv_entry',
    ])
    assert.strictEqual(results.length, 3, JSON.stringify(results, null, 2))
    const byEntrypoint = new Map(results.map((r) => [r.entrypoint?.functionName ?? '', r]))

    assertStrictFinding(byEntrypoint.get('get'), {
      entrypoint: 'get',
      fileSuffix: 'cbv-scoping/app/views.py',
      sourceLine: 23,
      sinkLine: 23,
      flowLength: 2,
      sourceSnippetContains: 'self.kwargs',
      sinkSnippetContains: 'os.system(self.kwargs["cmd"])',
    })
    assertStrictFinding(byEntrypoint.get('post'), {
      entrypoint: 'post',
      fileSuffix: 'cbv-scoping/app/views.py',
      sourceLine: 14,
      sinkLine: 27,
      flowLength: 3,
      sourceSnippetContains: 'return self.kwargs["cmd"]',
      sinkSnippetContains: 'os.system(self._helper())',
    })
    assertStrictFinding(byEntrypoint.get('delete'), {
      entrypoint: 'delete',
      fileSuffix: 'cbv-scoping/app/views.py',
      sourceLine: 44,
      sinkLine: 44,
      flowLength: 2,
      sourceSnippetContains: 'self.args',
      sinkSnippetContains: 'os.system(self.args[0])',
    })
  })

  it('preserves direct Django routing regressions including re_path, include of non-urls module, direct import, keyword args, and standalone typed urlpatterns', async function () {
    this.timeout(30000)
    const fixtureDir = path.join(__dirname, 'fixtures/django-fix/django-regressions')
    const { results, executedEntrypoints } = await runDjangoScan(fixtureDir)

    assertExecutedExactlyOnce(executedEntrypoints, [
      'direct_view',
      'keyword_view',
      'regex_view',
      'sub_typed_view',
      'sub_safe_view',
      'sub_included_view',
    ])
    assert.strictEqual(results.length, 5, JSON.stringify(results, null, 2))
    const byEntrypoint = new Map(results.map((r) => [r.entrypoint?.functionName ?? '', r]))

    assertStrictFinding(byEntrypoint.get('direct_view'), {
      entrypoint: 'direct_view',
      fileSuffix: 'django-regressions/proj/views.py',
      sourceLine: 6,
      sinkLine: 8,
      flowLength: 3,
      sourceSnippetContains: 'def direct_view(request):',
      sinkSnippetContains: 'os.system(cmd)',
    })
    assertStrictFinding(byEntrypoint.get('keyword_view'), {
      entrypoint: 'keyword_view',
      fileSuffix: 'django-regressions/proj/views.py',
      sourceLine: 12,
      sinkLine: 14,
      flowLength: 3,
      sourceSnippetContains: 'def keyword_view(request):',
      sinkSnippetContains: 'os.system(cmd)',
    })
    assertStrictFinding(byEntrypoint.get('regex_view'), {
      entrypoint: 'regex_view',
      fileSuffix: 'django-regressions/proj/views.py',
      sourceLine: 18,
      sinkLine: 19,
      flowLength: 2,
      sourceSnippetContains: 'def regex_view(request, cmd):',
      sinkSnippetContains: 'os.system(cmd)',
    })
    assertStrictFinding(byEntrypoint.get('sub_typed_view'), {
      entrypoint: 'sub_typed_view',
      fileSuffix: 'django-regressions/sub/views.py',
      sourceLine: 6,
      sinkLine: 8,
      flowLength: 3,
      sourceSnippetContains: 'def sub_typed_view(request):',
      sinkSnippetContains: 'os.system(cmd)',
    })
    assertStrictFinding(byEntrypoint.get('sub_included_view'), {
      entrypoint: 'sub_included_view',
      fileSuffix: 'django-regressions/sub/views.py',
      sourceLine: 17,
      sinkLine: 19,
      flowLength: 3,
      sourceSnippetContains: 'def sub_included_view(request):',
      sinkSnippetContains: 'os.system(cmd)',
    })
    assert.strictEqual(byEntrypoint.has('sub_safe_view'), false)
  })
})
