import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const Parser = require('../../src/engine/parser/parser')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const entryPointConfig = require('../../src/engine/analyzer/common/entrypoint/current-entrypoint')
const {
  findHttpServerEntryPointAndSource,
  findFilesWithHttpHandlers,
  collectVerifiedHttpHandlerInfo,
  isHttpHandlerClass,
  isHttpHandlerSubclass,
} = require('../../src/engine/analyzer/python/httpserver/entrypoint-collector/httpserver-entrypoint')
const HttpServerTaintChecker = require('../../src/checker/taint/python/httpserver-taint-checker')
const { execute } = require('../../src/interface/starter')

const REPO_ROOT = path.resolve(__dirname, '../..')
const FIXTURE_DIR = path.join(__dirname, 'fixtures', 'httpserver-fix')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps')

const ALL_FIXTURE_FILES = [
  'base_handler.py',
  'other_pkg.py',
  'positive_handlers.py',
  'negative_non_http.py',
  'negative_decoy_import.py',
  'same_name_http.py',
  'same_name_plain.py',
  'alias_base_handler.py',
]

type SarifThreadLocation = {
  location?: {
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number; snippet?: { text?: string } }
    }
  }
}

type SarifResult = {
  sinkInfo?: { sinkRule?: string }
  entrypoint?: {
    filePath?: string
    functionName?: string
    funcReceiverType?: string
    attribute?: string
    type?: string
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number }
    }
  }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: SarifThreadLocation[]
    }>
  }>
}

type ScanOutput = {
  results: SarifResult[]
  hasSarif: boolean
  logs: string
}

/**
 * 读取 fixture 目录下全部 Python 文件的 AST 映射
 * @returns {Record<string, any>} filename -> AST 映射
 */
function loadFixtureAstMap(): Record<string, any> {
  const astMap: Record<string, any> = {}
  for (const name of ALL_FIXTURE_FILES) {
    const fullPath = path.join(FIXTURE_DIR, name)
    astMap[fullPath] = Parser.parseSingleFile(fullPath, { language: 'python', uastSDKPath: UAST4PY_PATH })
  }
  return astMap
}

/**
 * 运行完整 YASA 扫描并捕获日志与 SARIF 结果（禁止静默空报告假绿）
 * @param srcDir 待扫描目录
 * @param customEntrypoints 自定义入口点配置
 * @returns {Promise<ScanOutput>} 扫描结果与执行日志
 */
async function scanWithHttpServerChecker(srcDir: string, customEntrypoints: any[]): Promise<ScanOutput> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-httpserver-fix-'))
  const ruleFile = path.join(reportDir, 'rules.json')
  const ruleConfig = [
    {
      checkerIds: ['taint_flow_python_input', 'taint_flow_python_httpserver_input'],
      sources: { TaintSource: [] },
      sinks: {
        FuncCallTaintSink: [{ fsig: 'os.system', args: [0] }],
      },
      entrypoints: customEntrypoints,
    },
  ]
  fs.writeFileSync(ruleFile, JSON.stringify(ruleConfig, null, 2))
  const capturedLogs: string[] = []
  const origStdoutWrite = process.stdout.write.bind(process.stdout)
  const origConsoleLog = console.log.bind(console)
  const capturePrinter = (...args: unknown[]): void => {
    capturedLogs.push(args.map(String).join(' '))
  }
  process.stdout.write = ((chunk: any, encoding?: any, cb?: any) => {
    capturedLogs.push(String(chunk))
    return origStdoutWrite(chunk, encoding, cb)
  }) as any
  console.log = (...args: unknown[]) => {
    capturedLogs.push(args.map(String).join(' '))
    origConsoleLog(...args)
  }
  try {
    await execute(
      null,
      [
        srcDir,
        '--ruleConfigFile',
        ruleFile,
        '--report',
        reportDir,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerIds',
        'taint_flow_python_input,taint_flow_python_httpserver_input',
        '--uastSDKPath',
        UAST4PY_PATH,
      ],
      capturePrinter
    )
    const sarifPath = path.join(reportDir, 'report.sarif')
    const hasSarif = fs.existsSync(sarifPath)
    let results: SarifResult[] = []
    if (hasSarif) {
      const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as { runs?: Array<{ results?: SarifResult[] }> }
      assert.ok(Array.isArray(sarif.runs), 'SARIF runs must be an array')
      results = sarif.runs.flatMap((run) => run.results ?? [])
    }
    const logs = capturedLogs.join('\n')
    assert.ok(logs.includes('Completed symbolInterpret'), 'Scan must complete symbolInterpret')
    assert.ok(logs.includes('analyze done'), 'Scan must reach analyze done')
    return { results, hasSarif, logs }
  } finally {
    process.stdout.write = origStdoutWrite
    console.log = origConsoleLog
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

/**
 * 提取单个 SARIF finding 的 flow 节点列表
 * @param result SARIF result
 * @returns {Array<{ line?: number; snippet: string; uri: string }>} 行号与代码片段列表
 */
function extractFlowSteps(result: SarifResult): Array<{ line?: number; snippet: string; uri: string }> {
  return (
    result.codeFlows
      ?.flatMap((flow) => flow.threadFlows ?? [])
      .flatMap((thread) => thread.locations ?? [])
      .map((loc) => ({
        line: loc.location?.physicalLocation?.region?.startLine,
        snippet: (loc.location?.physicalLocation?.region?.snippet?.text ?? '').trim(),
        uri: (loc.location?.physicalLocation?.artifactLocation?.uri ?? '').replace(/\\/g, '/'),
      })) ?? []
  )
}

/**
 * 规范化 URI 后缀匹配文件名
 * @param uri 原始 URI
 * @param fileName 目标文件名
 * @returns {boolean} 是否匹配
 */
function uriEndsWith(uri: string | undefined, fileName: string): boolean {
  return (uri ?? '').replace(/\\/g, '/').endsWith(fileName)
}

/**
 * 创建带完整方法体记录的 mock taint target
 * @param marks 标记记录数组
 * @returns {any} mock 符号值
 */
function createMockTaintValue(marks: any[]): any {
  const tags = new Set<string>()
  return {
    taint: {
      markSource: (val: any) => marks.push(val),
      add: (tag: string) => {
        tags.add(tag)
        marks.push(tag)
      },
      addTag: (tag: string) => {
        tags.add(tag)
        marks.push(tag)
      },
      isTainted: () => tags.size > 0,
      isTaintedRec: () => tags.size > 0,
      getFirstTrace: () => undefined,
      hasTraces: () => false,
      clearTrace: () => undefined,
      setAllTraces: () => undefined,
      addTrace: () => undefined,
      mergeFrom: () => undefined,
    },
  }
}

describe('Python http.server entrypoint and taint scoping fix', () => {
  it('collects direct, multi-level, qualified, and aliased handlers while isolating same-name classes and fake packages', function () {
    this.timeout(30000)
    const astMap = loadFixtureAstMap()
    const { httpServerEntryPointArray } = findHttpServerEntryPointAndSource(astMap, FIXTURE_DIR)
    const epKeys = new Set(
      httpServerEntryPointArray.map((ep: any) => `${path.basename(ep.filePath)}:${ep.funcReceiverType}.${ep.functionName}`)
    )

    const expectedPositiveEps = [
      'positive_handlers.py:DirectHandler.do_GET',
      'positive_handlers.py:DirectHandler.do_POST',
      'positive_handlers.py:DirectHandler.do_PUT',
      'positive_handlers.py:DirectHandler.do_DELETE',
      'positive_handlers.py:DirectHandler.do_HEAD',
      'positive_handlers.py:MultiLevelHandler.do_GET',
      'positive_handlers.py:QualifiedHandler.do_GET',
      'positive_handlers.py:AliasedHandler.do_GET',
      'positive_handlers.py:AliasClassHandler.do_GET',
      'positive_handlers.py:RfileAliasHandler.do_POST',
      'positive_handlers.py:HelperCallerHandler.do_GET',
      'positive_handlers.py:HelperCallerHandler.do_POST',
      'positive_handlers.py:BranchHandler.do_GET',
      'positive_handlers.py:BranchHandler.do_POST',
      'positive_handlers.py:BranchHandler.do_PUT',
      'positive_handlers.py:BranchHandler.do_DELETE',
      'positive_handlers.py:ExtraSourcesHandler.do_GET',
      'positive_handlers.py:ExtraSourcesHandler.do_POST',
      'positive_handlers.py:ExtraSourcesHandler.do_PUT',
      'positive_handlers.py:ExtraSourcesHandler.do_DELETE',
      'alias_base_handler.py:AliasedMultiLevelHandler.do_GET',
      'alias_base_handler.py:ModuleAliasedMultiLevelHandler.do_GET',
    ]
    for (const key of expectedPositiveEps) {
      assert.ok(epKeys.has(key), `Expected entrypoint ${key}; got ${Array.from(epKeys).join(', ')}`)
    }
    assert.strictEqual(epKeys.has('positive_handlers.py:DirectHandler.helper'), false)
    assert.strictEqual(epKeys.has('positive_handlers.py:HelperCallerHandler.read_request_path'), false)
    assert.strictEqual(epKeys.has('negative_decoy_import.py:DecoyHandler.do_GET'), false)
    assert.strictEqual(epKeys.has('same_name_plain.py:Handler.do_GET'), false)
    assert.strictEqual(epKeys.has('negative_non_http.py:FileStore.run'), false)

    const handlerFiles = findFilesWithHttpHandlers(astMap, FIXTURE_DIR).map((f: string) => path.basename(f))
    assert.ok(handlerFiles.includes('base_handler.py'))
    assert.ok(handlerFiles.includes('positive_handlers.py'))
    assert.ok(handlerFiles.includes('alias_base_handler.py'))
    assert.ok(handlerFiles.includes('same_name_http.py'))
    assert.ok(handlerFiles.includes('negative_non_http.py'))
    assert.strictEqual(handlerFiles.includes('negative_decoy_import.py'), false)
    assert.strictEqual(handlerFiles.includes('same_name_plain.py'), false)
    assert.strictEqual(handlerFiles.includes('other_pkg.py'), false)
  })

  it('rejects fake packages, local same-name bases, non-external qids, and cycles in runtime isHttpHandlerClass', function () {
    this.timeout(30000)
    const astMap = loadFixtureAstMap()
    const info = collectVerifiedHttpHandlerInfo(astMap)
    const baseAst = astMap[path.join(FIXTURE_DIR, 'base_handler.py')]
    const posAst = astMap[path.join(FIXTURE_DIR, 'positive_handlers.py')]
    const decoyAst = astMap[path.join(FIXTURE_DIR, 'negative_decoy_import.py')]
    const otherPkgAst = astMap[path.join(FIXTURE_DIR, 'other_pkg.py')]
    const baseCdef = baseAst.body.find((n: any) => n.type === 'ClassDefinition' && n.id?.name === 'BaseApiHandler')
    const multiCdef = posAst.body.find((n: any) => n.type === 'ClassDefinition' && n.id?.name === 'MultiLevelHandler')
    const qualCdef = posAst.body.find((n: any) => n.type === 'ClassDefinition' && n.id?.name === 'QualifiedHandler')
    const decoyCdef = decoyAst.body.find((n: any) => n.type === 'ClassDefinition' && n.id?.name === 'DecoyHandler')
    const fakeBaseCdef = otherPkgAst.body.find((n: any) => n.type === 'ClassDefinition' && n.id?.name === 'BaseHTTPRequestHandler')

    const baseSym = { vtype: 'class', ast: { cdef: baseCdef } }
    const multiSym = { vtype: 'class', ast: { cdef: multiCdef }, super: baseSym }
    const qualSym = {
      vtype: 'class',
      ast: { cdef: qualCdef },
      super: { node_module: true, qid: 'http.server.BaseHTTPRequestHandler' },
    }
    const localSuffixQidSym = {
      vtype: 'class',
      qid: 'my_app.http.server.BaseHTTPRequestHandler',
      ast: { cdef: { type: 'ClassDefinition', id: { name: 'BaseHTTPRequestHandler' }, supers: [] } },
    }
    const fakeBaseSym = { vtype: 'class', ast: { cdef: fakeBaseCdef } }
    const decoyWithContextSym = { vtype: 'class', ast: { cdef: decoyCdef }, super: fakeBaseSym }
    const decoyNoContextSym = {
      vtype: 'class',
      ast: {
        cdef: {
          type: 'ClassDefinition',
          id: { name: 'DecoyBare' },
          supers: [{ type: 'Identifier', name: 'BaseHTTPRequestHandler' }],
        },
      },
      super: { node_module: true, qid: 'other_pkg.BaseHTTPRequestHandler' },
    }
    const thirdPartySuffixQidSym = {
      vtype: 'class',
      node_module: true,
      qid: 'third_party.http.server.BaseHTTPRequestHandler',
      ast: { cdef: { type: 'ClassDefinition', id: { name: 'BaseHTTPRequestHandler' }, supers: [] } },
    }
    const localOverrideNodeModSym = {
      vtype: 'class',
      node_module: true,
      qid: 'http.server.BaseHTTPRequestHandler',
      ast: { cdef: fakeBaseCdef },
    }

    assert.strictEqual(isHttpHandlerClass(baseSym, info.identityContext), true)
    assert.strictEqual(isHttpHandlerClass(multiSym, info.identityContext), true)
    assert.strictEqual(isHttpHandlerClass(qualSym, info.identityContext), true)
    assert.strictEqual(isHttpHandlerClass(localSuffixQidSym, info.identityContext), false)
    assert.strictEqual(isHttpHandlerClass(thirdPartySuffixQidSym, info.identityContext), false)
    assert.strictEqual(isHttpHandlerClass(localOverrideNodeModSym, info.identityContext), false)
    assert.strictEqual(isHttpHandlerClass(fakeBaseSym, info.identityContext), false)
    assert.strictEqual(isHttpHandlerClass(decoyWithContextSym, info.identityContext), false)
    assert.strictEqual(isHttpHandlerClass(decoyNoContextSym, null), false)

    // Bidirectional same-file class redefinition freezes definition-time parent identity
    const bidirAst = {
      type: 'CompileUnit',
      body: [
        {
          type: 'VariableDeclaration',
          id: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
          init: {
            type: 'ImportExpression',
            from: { type: 'Literal', value: 'http.server' },
            imported: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
          },
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'ParentA' },
          loc: { start: { line: 2, column: 1 }, end: { line: 3, column: 1 } },
          supers: [{ type: 'Identifier', name: 'BaseHTTPRequestHandler' }],
          body: [],
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'EarlyReal' },
          loc: { start: { line: 5, column: 1 }, end: { line: 7, column: 1 } },
          supers: [{ type: 'Identifier', name: 'ParentA' }],
          body: [{ type: 'FunctionDefinition', id: { type: 'Identifier', name: 'do_GET' }, body: [] }],
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'ParentA' },
          loc: { start: { line: 9, column: 1 }, end: { line: 10, column: 1 } },
          supers: [],
          body: [],
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'ParentB' },
          loc: { start: { line: 12, column: 1 }, end: { line: 13, column: 1 } },
          supers: [],
          body: [],
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'OrdinaryEarly' },
          loc: { start: { line: 15, column: 1 }, end: { line: 17, column: 1 } },
          supers: [{ type: 'Identifier', name: 'ParentB' }],
          body: [{ type: 'FunctionDefinition', id: { type: 'Identifier', name: 'do_GET' }, body: [] }],
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'ParentB' },
          loc: { start: { line: 19, column: 1 }, end: { line: 20, column: 1 } },
          supers: [{ type: 'Identifier', name: 'BaseHTTPRequestHandler' }],
          body: [],
        },
      ],
    }
    const bidirEps = findHttpServerEntryPointAndSource({ '/app/bidir.py': bidirAst }, '/app').httpServerEntryPointArray
    assert.deepStrictEqual(
      bidirEps.map((e: any) => `${e.funcReceiverType}.${e.functionName}`),
      ['EarlyReal.do_GET']
    )

    // Module root override: `import http.server; http = LocalHTTP(); class Biz(http.server.BaseHTTPRequestHandler)`
    const rootOverrideAst = {
      type: 'CompileUnit',
      body: [
        {
          type: 'VariableDeclaration',
          id: { type: 'Identifier', name: 'http.server' },
          init: {
            type: 'ImportExpression',
            from: null,
            imported: { type: 'Literal', value: 'http.server' },
          },
        },
        {
          type: 'AssignmentExpression',
          left: { type: 'Identifier', name: 'http' },
          right: { type: 'CallExpression', callee: { type: 'Identifier', name: 'LocalHTTP' }, arguments: [] },
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'BusinessHandler' },
          loc: { start: { line: 5, column: 1 }, end: { line: 7, column: 1 } },
          supers: [
            {
              type: 'MemberAccess',
              computed: false,
              object: {
                type: 'MemberAccess',
                computed: false,
                object: { type: 'Identifier', name: 'http' },
                property: { type: 'Identifier', name: 'server' },
              },
              property: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
            },
          ],
          body: [{ type: 'FunctionDefinition', id: { type: 'Identifier', name: 'do_GET' }, body: [] }],
        },
      ],
    }
    assert.strictEqual(
      findHttpServerEntryPointAndSource({ '/app/override.py': rootOverrideAst }, '/app').httpServerEntryPointArray.length,
      0,
      'Rebinding http root must revoke http.server.* trust'
    )

    // Local http/server.py must shadow stdlib http.server
    const localHttpServerAst = {
      type: 'CompileUnit',
      body: [
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
          loc: { start: { line: 1, column: 1 }, end: { line: 2, column: 1 } },
          supers: [],
          body: [],
        },
      ],
    }
    const localHttpUserAst = {
      type: 'CompileUnit',
      body: [
        {
          type: 'VariableDeclaration',
          id: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
          init: {
            type: 'ImportExpression',
            from: { type: 'Literal', value: 'http.server' },
            imported: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
          },
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'LocalShadowHandler' },
          loc: { start: { line: 3, column: 1 }, end: { line: 5, column: 1 } },
          supers: [{ type: 'Identifier', name: 'BaseHTTPRequestHandler' }],
          body: [{ type: 'FunctionDefinition', id: { type: 'Identifier', name: 'do_GET' }, body: [] }],
        },
      ],
    }
    assert.strictEqual(
      findHttpServerEntryPointAndSource(
        { '/app/http/server.py': localHttpServerAst, '/app/use_local.py': localHttpUserAst },
        '/app'
      ).httpServerEntryPointArray.length,
      0,
      'Local http/server.py must shadow stdlib http.server'
    )

    // True shared-ancestor diamond inheritance through production graph builder
    const realDiamondAst = {
      type: 'CompileUnit',
      body: [
        {
          type: 'VariableDeclaration',
          id: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
          init: {
            type: 'ImportExpression',
            from: { type: 'Literal', value: 'http.server' },
            imported: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
          },
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'Shared' },
          loc: { start: { line: 2, column: 1 }, end: { line: 3, column: 1 } },
          supers: [{ type: 'Identifier', name: 'BaseHTTPRequestHandler' }],
          body: [],
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'Left' },
          loc: { start: { line: 4, column: 1 }, end: { line: 5, column: 1 } },
          supers: [{ type: 'Identifier', name: 'Shared' }],
          body: [],
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'Right' },
          loc: { start: { line: 6, column: 1 }, end: { line: 7, column: 1 } },
          supers: [{ type: 'Identifier', name: 'Shared' }],
          body: [],
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'DiamondChild' },
          loc: { start: { line: 8, column: 1 }, end: { line: 10, column: 1 } },
          supers: [
            { type: 'Identifier', name: 'Left' },
            { type: 'Identifier', name: 'Right' },
          ],
          body: [{ type: 'FunctionDefinition', id: { type: 'Identifier', name: 'do_GET' }, body: [] }],
        },
      ],
    }
    const diamondEps = findHttpServerEntryPointAndSource({ '/app/diamond.py': realDiamondAst }, '/app').httpServerEntryPointArray
    assert.deepStrictEqual(
      diamondEps.map((e: any) => `${e.funcReceiverType}.${e.functionName}`),
      ['DiamondChild.do_GET']
    )

    // Definition-time binding snapshot: later shadowing import must not affect earlier class, and must affect later class
    const snapshotAst = {
      type: 'CompileUnit',
      body: [
        {
          type: 'VariableDeclaration',
          id: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
          init: {
            type: 'ImportExpression',
            from: { type: 'Literal', value: 'http.server' },
            imported: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
          },
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'EarlyRealHandler' },
          supers: [{ type: 'Identifier', name: 'BaseHTTPRequestHandler' }],
          body: [{ type: 'FunctionDefinition', id: { type: 'Identifier', name: 'do_GET' }, body: [] }],
        },
        {
          type: 'VariableDeclaration',
          id: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
          init: {
            type: 'ImportExpression',
            from: { type: 'Literal', value: 'evil_pkg' },
            imported: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
          },
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'LateFakeHandler' },
          supers: [{ type: 'Identifier', name: 'BaseHTTPRequestHandler' }],
          body: [{ type: 'FunctionDefinition', id: { type: 'Identifier', name: 'do_GET' }, body: [] }],
        },
      ],
    }
    const snapEps = findHttpServerEntryPointAndSource({ '/app/snap.py': snapshotAst }, '/app').httpServerEntryPointArray
    assert.deepStrictEqual(
      snapEps.map((e: any) => `${e.funcReceiverType}.${e.functionName}`),
      ['EarlyRealHandler.do_GET']
    )

    // Cyclic super chain A -> B -> A must terminate cleanly and return false
    const cycleA: any = { vtype: 'class', ast: { cdef: { type: 'ClassDefinition', id: { name: 'A' }, supers: [] } } }
    const cycleB: any = { vtype: 'class', ast: { cdef: { type: 'ClassDefinition', id: { name: 'B' }, supers: [] } }, super: cycleA }
    cycleA.super = cycleB
    assert.strictEqual(isHttpHandlerClass(cycleA, info.identityContext), false)

    // Diamond inheritance must not exhaust depth across sibling branches
    const diamondMap = new Map<string, Set<string>>([
      ['Child', new Set(['Left1', 'Right1'])],
      ['Left1', new Set(['Left2'])],
      ['Left2', new Set(['Left3'])],
      ['Left3', new Set(['Left4'])],
      ['Left4', new Set(['Left5'])],
      ['Right1', new Set(['Right2'])],
      ['Right2', new Set(['Right3'])],
      ['Right3', new Set(['Right4'])],
      ['Right4', new Set(['Right5'])],
      ['Right5', new Set(['Right6'])],
      ['Right6', new Set(['BaseHTTPRequestHandler'])],
    ])
    assert.strictEqual(isHttpHandlerSubclass('Child', diamondMap), true)

    // Runtime dynamic registration must reject decoy class (0 entrypoints, 0 spans)
    const checker = new HttpServerTaintChecker({})
    const fakeAnalyzer = {
      entryPoints: [] as any[],
      topScope: {
        context: {
          files: Object.fromEntries(Object.entries(astMap).map(([k, v]) => [k, { astNode: v }])),
        },
      },
    }
    checker.triggerAtStartOfAnalyze(fakeAnalyzer)
    const decoyMethod = {
      vtype: 'fclos',
      ast: { node: decoyCdef.body[0] },
    }
    decoyWithContextSym.super = fakeBaseSym
    const decoyRuntimeSym = { ...decoyWithContextSym, value: { do_GET: decoyMethod } }
    checker.triggerAtFunctionCallAfter(fakeAnalyzer, null, { type: 'CallExpression' }, null, {
      ret: decoyRuntimeSym,
      callInfo: { callArgs: { args: [{ value: decoyRuntimeSym }] } },
    })
    assert.strictEqual(fakeAnalyzer.entryPoints.length, 0, 'Decoy runtime class must register 0 entrypoints')

    // Explicitly verify decoy self.path read got 0 spans / 0 taint marks
    const decoyReadNode = decoyCdef.body[0].body.body
      .flatMap((s: any) => (s.type === 'ExpressionStatement' ? [s.expression] : [s]))
      .find((n: any) => n?.type === 'CallExpression')
      ?.arguments?.[0]
    assert.ok(decoyReadNode, 'Expected decoy self.path MemberAccess node')
    const prevReady = BasicRuleHandler.getPreprocessReady()
    BasicRuleHandler.setPreprocessReady(true)
    try {
      const decoyMarks: any[] = []
      checker.triggerAtMemberAccess(fakeAnalyzer, null, decoyReadNode, null, { res: createMockTaintValue(decoyMarks) })
      assert.strictEqual(decoyMarks.length, 0, 'Decoy self.path must have 0 spans and 0 taint marks')
    } finally {
      BasicRuleHandler.setPreprocessReady(prevReady)
    }
  })

  it('validates 4-coordinate spans against a real positive baseline, guards rebinding/cycles, and resets state across runs', () => {
    const validLoc = { sourcefile: 'dyn.py', start: { line: 2, column: 9 }, end: { line: 2, column: 18 } }
    const validRead = {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'self' },
      property: { type: 'Identifier', name: 'path' },
      loc: validLoc,
    }
    const validMethod = {
      type: 'FunctionDefinition',
      id: { name: 'do_GET' },
      loc: { sourcefile: 'dyn.py', start: { line: 1, column: 5 }, end: { line: 2, column: 18 } },
      body: { type: 'ScopedStatement', body: [validRead] },
    }
    const classSym = {
      vtype: 'class',
      sid: 'DynHandler',
      ast: {
        cdef: {
          type: 'ClassDefinition',
          id: { name: 'DynHandler' },
          supers: [{ type: 'Identifier', name: 'BaseHTTPRequestHandler' }],
        },
        node: { id: { name: 'DynHandler' } },
      },
      value: { do_GET: { vtype: 'fclos', ast: { node: validMethod } } },
    }
    const emptyCallInfo = { callArgs: { args: [] } }
    const checker = new HttpServerTaintChecker({})
    const analyzer1 = { entryPoints: [] as any[], topScope: { context: { files: {} } } }
    checker.triggerAtStartOfAnalyze(analyzer1)
    checker.triggerAtFunctionCallAfter(analyzer1, null, { type: 'CallExpression' }, null, { ret: classSym, callInfo: emptyCallInfo })
    assert.strictEqual(analyzer1.entryPoints.length, 1)

    const prevPreprocessReady = BasicRuleHandler.getPreprocessReady()
    BasicRuleHandler.setPreprocessReady(true)
    try {
      // Positive baseline: complete 4-coord span MUST mark taint
      const posMarks: any[] = []
      checker.triggerAtMemberAccess(analyzer1, null, validRead, null, { res: createMockTaintValue(posMarks) })
      assert.ok(posMarks.length >= 1, 'Valid complete 4-coord span must mark taint')

      // Negative mutations: missing coord, float, zero, inverted span, wrong file, wrong column
      const badLocs = [
        { sourcefile: 'dyn.py', start: { line: 2 }, end: { line: 2, column: 18 } },
        { sourcefile: 'dyn.py', start: { line: 2, column: 9 }, end: { line: 2 } },
        { sourcefile: 'dyn.py', start: { line: 2.5, column: 9 }, end: { line: 2.5, column: 18 } },
        { sourcefile: 'dyn.py', start: { line: 0, column: 9 }, end: { line: 2, column: 18 } },
        { sourcefile: 'dyn.py', start: { line: 3, column: 9 }, end: { line: 2, column: 18 } },
        { sourcefile: 'dyn.py', start: { line: 2, column: 20 }, end: { line: 2, column: 18 } },
        { sourcefile: 'other.py', start: { line: 2, column: 9 }, end: { line: 2, column: 18 } },
        { sourcefile: 'dyn.py', start: { line: 2, column: 10 }, end: { line: 2, column: 18 } },
      ]
      for (const loc of badLocs) {
        const marks: any[] = []
        checker.triggerAtMemberAccess(analyzer1, null, { ...validRead, loc }, null, { res: createMockTaintValue(marks) })
        assert.strictEqual(marks.length, 0, `Invalid/mismatched loc must fail closed: ${JSON.stringify(loc)}`)
      }
    } finally {
      BasicRuleHandler.setPreprocessReady(prevPreprocessReady)
    }

    // Cross-run WeakSet reset
    const analyzer2 = { entryPoints: [] as any[], topScope: { context: { files: {} } } }
    checker.triggerAtStartOfAnalyze(analyzer2)
    checker.triggerAtFunctionCallAfter(analyzer2, null, { type: 'CallExpression' }, null, { ret: classSym, callInfo: emptyCallInfo })
    assert.strictEqual(analyzer2.entryPoints.length, 1, 'Second run must re-register after state reset')

    // Cyclic AST node and cyclic tail-terminator ScopedStatement must terminate safely
    const cyclicNode: any = { type: 'ExpressionStatement' }
    cyclicNode.selfRef = cyclicNode
    const cyclicTail: any = { type: 'ScopedStatement', body: [] }
    cyclicTail.body.push(cyclicTail)
    const cyclicClass = {
      ...classSym,
      value: {
        do_GET: {
          vtype: 'fclos',
          ast: {
            node: {
              ...validMethod,
              body: {
                type: 'ScopedStatement',
                body: [cyclicNode, { type: 'IfStatement', test: null, consequent: cyclicTail, alternative: null }],
              },
            },
          },
        },
      },
    }
    const analyzer3 = { entryPoints: [] as any[], topScope: { context: { files: {} } } }
    checker.triggerAtStartOfAnalyze(analyzer3)
    checker.triggerAtFunctionCallAfter(analyzer3, null, { type: 'CallExpression' }, null, { ret: cyclicClass, callInfo: emptyCallInfo })
    assert.strictEqual(analyzer3.entryPoints.length, 1)

    // P1-1: Zero-iteration loop preserves self, try intermediate rfile alias reaches except, finally applies after return
    const zeroLoopRead = {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'self' },
      property: { type: 'Identifier', name: 'path' },
      loc: { sourcefile: 'cf.py', start: { line: 4, column: 12 }, end: { line: 4, column: 21 } },
    }
    const exceptRfileCall = {
      type: 'CallExpression',
      callee: {
        type: 'MemberAccess',
        object: { type: 'Identifier', name: 'rfile' },
        property: { type: 'Identifier', name: 'read' },
      },
      arguments: [],
      loc: { sourcefile: 'cf.py', start: { line: 9, column: 16 }, end: { line: 9, column: 28 } },
    }
    const tryRfileBind = {
      type: 'AssignmentExpression',
      left: { type: 'Identifier', name: 'rfile' },
      right: {
        type: 'MemberAccess',
        object: { type: 'Identifier', name: 'self' },
        property: { type: 'Identifier', name: 'rfile' },
        loc: { sourcefile: 'cf.py', start: { line: 6, column: 17 }, end: { line: 6, column: 27 } },
      },
    }
    const finSafeRead = {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'self' },
      property: { type: 'Identifier', name: 'path' },
      loc: { sourcefile: 'cf.py', start: { line: 12, column: 16 }, end: { line: 12, column: 25 } },
    }
    const cfMethod = {
      type: 'FunctionDefinition',
      id: { name: 'do_GET' },
      loc: { sourcefile: 'cf.py', start: { line: 1, column: 5 }, end: { line: 13, column: 25 } },
      body: {
        type: 'ScopedStatement',
        body: [
          {
            type: 'RangeStatement',
            right: { type: 'ObjectExpression', properties: [] },
            key: { type: 'Identifier', name: 'self' },
            body: { type: 'ScopedStatement', body: [] },
          },
          zeroLoopRead,
          {
            type: 'TryStatement',
            body: { type: 'ScopedStatement', body: [tryRfileBind, { type: 'ThrowStatement', argument: null }] },
            handlers: [{ type: 'CatchClause', parameter: null, body: { type: 'ScopedStatement', body: [exceptRfileCall] } }],
            finalizer: {
              type: 'ScopedStatement',
              body: [
                {
                  type: 'AssignmentExpression',
                  left: { type: 'MemberAccess', object: { type: 'Identifier', name: 'self' }, property: { type: 'Identifier', name: 'path' } },
                  right: { type: 'Literal', value: '/safe' },
                },
                finSafeRead,
              ],
            },
          },
        ],
      },
    }
    const cfClass = {
      vtype: 'class',
      sid: 'CfHandler',
      ast: {
        cdef: { type: 'ClassDefinition', id: { name: 'CfHandler' }, supers: [{ type: 'Identifier', name: 'BaseHTTPRequestHandler' }] },
        node: { id: { name: 'CfHandler' } },
      },
      value: { do_GET: { vtype: 'fclos', ast: { node: cfMethod } } },
    }
    const cfAnalyzer = { entryPoints: [] as any[], topScope: { context: { files: {} } } }
    checker.triggerAtStartOfAnalyze(cfAnalyzer)
    checker.triggerAtFunctionCallAfter(cfAnalyzer, null, { type: 'CallExpression' }, null, { ret: cfClass, callInfo: emptyCallInfo })
    const prevReadyCf = BasicRuleHandler.getPreprocessReady()
    BasicRuleHandler.setPreprocessReady(true)
    try {
      const loopMarks: any[] = []
      checker.triggerAtMemberAccess(cfAnalyzer, null, zeroLoopRead, null, { res: createMockTaintValue(loopMarks) })
      assert.ok(loopMarks.length >= 1, 'Zero-iteration for-loop must preserve self binding')

      const exceptMarks: any[] = []
      checker.triggerAtFunctionCallAfter(cfAnalyzer, null, exceptRfileCall, null, { ret: createMockTaintValue(exceptMarks), callInfo: emptyCallInfo })
      assert.ok(exceptMarks.length >= 1, 'Try-body rfile alias must reach except handler')

      const finMarks: any[] = []
      checker.triggerAtMemberAccess(cfAnalyzer, null, finSafeRead, null, { res: createMockTaintValue(finMarks) })
      assert.strictEqual(finMarks.length, 0, 'Finally safe overwrite must revoke taint inside finally')
    } finally {
      BasicRuleHandler.setPreprocessReady(prevReadyCf)
    }

    // R5-P1-1: Isolate every try/finally (no except) case in its own method with fresh initial state
    // and pre-overwrite positive baselines so prior state or ReturnStatement can never mask results.
    const makeTryFinallyClass = (className: string, sourcefile: string, stmts: any[]): any => ({
      vtype: 'class',
      sid: className,
      ast: {
        cdef: { type: 'ClassDefinition', id: { name: className }, supers: [{ type: 'Identifier', name: 'BaseHTTPRequestHandler' }] },
        node: { id: { name: className } },
      },
      value: {
        do_GET: {
          vtype: 'fclos',
          ast: {
            node: {
              type: 'FunctionDefinition',
              id: { name: 'do_GET' },
              loc: { sourcefile, start: { line: 1, column: 5 }, end: { line: 12, column: 25 } },
              body: { type: 'ScopedStatement', body: stmts },
            },
          },
        },
      },
    })
    const makeSelfPathRead = (sourcefile: string, line: number, col = 16): any => ({
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'self' },
      property: { type: 'Identifier', name: 'path' },
      loc: { sourcefile, start: { line, column: col }, end: { line, column: col + 9 } },
    })
    const safePathAssign = {
      type: 'AssignmentExpression',
      left: { type: 'MemberAccess', object: { type: 'Identifier', name: 'self' }, property: { type: 'Identifier', name: 'path' } },
      right: { type: 'Literal', value: '/safe' },
    }
    const makeIntParseCall = (sourcefile: string, line: number): any => ({
      type: 'CallExpression',
      callee: { type: 'Identifier', name: 'int' },
      arguments: [
        {
          type: 'CallExpression',
          callee: {
            type: 'MemberAccess',
            object: {
              type: 'MemberAccess',
              object: { type: 'Identifier', name: 'self' },
              property: { type: 'Identifier', name: 'headers' },
              loc: { sourcefile, start: { line, column: 13 }, end: { line, column: 25 } },
            },
            property: { type: 'Identifier', name: 'get' },
          },
          arguments: [{ type: 'Literal', value: 'X-Number' }, { type: 'Literal', value: '0' }],
        },
      ],
    })
    const registerIsolated = (cls: any): any => {
      const a = { entryPoints: [] as any[], topScope: { context: { files: {} } } }
      checker.triggerAtStartOfAnalyze(a)
      checker.triggerAtFunctionCallAfter(a, null, { type: 'CallExpression' }, null, { ret: cls, callInfo: emptyCallInfo })
      return a
    }

    const prevReadyTf = BasicRuleHandler.getPreprocessReady()
    BasicRuleHandler.setPreprocessReady(true)
    try {
      // Case A: Mid-try potentially-throwing int(self.headers.get(...)) before safe overwrite -> taint preserved in finally,
      // while normal post-try continuation still observes the completed safe overwrite.
      const finMidTryRead = makeSelfPathRead('tf_mid.py', 6, 20)
      const postTryAfterSafeRead = makeSelfPathRead('tf_mid.py', 7, 16)
      const midAnalyzer = registerIsolated(
        makeTryFinallyClass('MidTryThrowHandler', 'tf_mid.py', [
          {
            type: 'TryStatement',
            body: { type: 'ScopedStatement', body: [makeIntParseCall('tf_mid.py', 3), safePathAssign] },
            handlers: [],
            finalizer: { type: 'ScopedStatement', body: [finMidTryRead] },
          },
          postTryAfterSafeRead,
        ])
      )
      const midTryMarks: any[] = []
      checker.triggerAtMemberAccess(midAnalyzer, null, finMidTryRead, null, { res: createMockTaintValue(midTryMarks) })
      assert.ok(midTryMarks.length >= 1, 'Mid-try exception before self.path overwrite must preserve taint into finally without except')
      const postSafeMarks: any[] = []
      checker.triggerAtMemberAccess(midAnalyzer, null, postTryAfterSafeRead, null, { res: createMockTaintValue(postSafeMarks) })
      assert.strictEqual(postSafeMarks.length, 0, 'Normal post-try continuation must still observe completed try safe overwrite')

      // Case B (isolated): Finally safe overwrite revokes taint from a clean initial state (verified against pre-overwrite baseline).
      const finOverridePreRead = makeSelfPathRead('tf_fin_safe.py', 2, 16)
      const finOverrideSafeRead = makeSelfPathRead('tf_fin_safe.py', 7, 16)
      const finOverrideAnalyzer = registerIsolated(
        makeTryFinallyClass('FinOverrideSafeHandler', 'tf_fin_safe.py', [
          finOverridePreRead,
          {
            type: 'TryStatement',
            body: { type: 'ScopedStatement', body: [makeIntParseCall('tf_fin_safe.py', 4)] },
            handlers: [],
            finalizer: { type: 'ScopedStatement', body: [safePathAssign, finOverrideSafeRead] },
          },
        ])
      )
      const finOverridePreMarks: any[] = []
      checker.triggerAtMemberAccess(finOverrideAnalyzer, null, finOverridePreRead, null, { res: createMockTaintValue(finOverridePreMarks) })
      assert.ok(finOverridePreMarks.length >= 1, 'Pre-overwrite self.path baseline must mark taint')
      const finSafeMarks: any[] = []
      checker.triggerAtMemberAccess(finOverrideAnalyzer, null, finOverrideSafeRead, null, { res: createMockTaintValue(finSafeMarks) })
      assert.strictEqual(finSafeMarks.length, 0, 'Finally safe overwrite must still yield 0 taint')

      // Case C (isolated): Try-body rfile alias before ReturnStatement reaches finally without except.
      const finAfterReturnRead = {
        type: 'CallExpression',
        callee: { type: 'MemberAccess', object: { type: 'Identifier', name: 'rfile' }, property: { type: 'Identifier', name: 'read' } },
        arguments: [],
        loc: { sourcefile: 'tf_ret.py', start: { line: 6, column: 16 }, end: { line: 6, column: 28 } },
      }
      const retAnalyzer = registerIsolated(
        makeTryFinallyClass('ReturnAliasHandler', 'tf_ret.py', [
          {
            type: 'TryStatement',
            body: {
              type: 'ScopedStatement',
              body: [
                {
                  type: 'AssignmentExpression',
                  left: { type: 'Identifier', name: 'rfile' },
                  right: {
                    type: 'MemberAccess',
                    object: { type: 'Identifier', name: 'self' },
                    property: { type: 'Identifier', name: 'rfile' },
                    loc: { sourcefile: 'tf_ret.py', start: { line: 3, column: 17 }, end: { line: 3, column: 27 } },
                  },
                },
                { type: 'ReturnStatement', argument: null },
              ],
            },
            handlers: [],
            finalizer: { type: 'ScopedStatement', body: [finAfterReturnRead] },
          },
        ])
      )
      const finReturnAliasMarks: any[] = []
      checker.triggerAtFunctionCallAfter(retAnalyzer, null, finAfterReturnRead, null, { ret: createMockTaintValue(finReturnAliasMarks), callInfo: emptyCallInfo })
      assert.ok(finReturnAliasMarks.length >= 1, 'Try-body rfile alias before ReturnStatement must reach finally without except')

      // Case D (isolated): Deterministic safe overwrite alone in try (no throwing stmt before it) yields 0 taint in finally,
      // contrasted directly against a pre-try positive baseline on the exact same method.
      const detSafePreRead = makeSelfPathRead('tf_det_safe.py', 2, 16)
      const finDetSafeRead = makeSelfPathRead('tf_det_safe.py', 6, 16)
      const detSafeAnalyzer = registerIsolated(
        makeTryFinallyClass('DetSafeOverwriteHandler', 'tf_det_safe.py', [
          detSafePreRead,
          {
            type: 'TryStatement',
            body: { type: 'ScopedStatement', body: [safePathAssign] },
            handlers: [],
            finalizer: { type: 'ScopedStatement', body: [finDetSafeRead] },
          },
        ])
      )
      const detSafePreMarks: any[] = []
      checker.triggerAtMemberAccess(detSafeAnalyzer, null, detSafePreRead, null, { res: createMockTaintValue(detSafePreMarks) })
      assert.ok(detSafePreMarks.length >= 1, 'Pre-try self.path baseline must mark taint before deterministic safe overwrite')
      const finDetSafeMarks: any[] = []
      checker.triggerAtMemberAccess(detSafeAnalyzer, null, finDetSafeRead, null, { res: createMockTaintValue(finDetSafeMarks) })
      assert.strictEqual(finDetSafeMarks.length, 0, 'Deterministic safe overwrite alone in try must yield 0 taint in finally')
    } finally {
      BasicRuleHandler.setPreprocessReady(prevReadyTf)
    }

    // P2-C: Another framework's entrypoint named do_GET with attribute HTTP must NOT activate verified handler helper
    const helperRead = {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'self' },
      property: { type: 'Identifier', name: 'path' },
      loc: { sourcefile: 'h.py', start: { line: 5, column: 16 }, end: { line: 5, column: 25 } },
    }
    const helperAst = {
      type: 'CompileUnit',
      body: [
        {
          type: 'VariableDeclaration',
          id: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
          init: {
            type: 'ImportExpression',
            from: { type: 'Literal', value: 'http.server' },
            imported: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
          },
        },
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'RealHandler' },
          loc: { start: { line: 2, column: 1 }, end: { line: 6, column: 1 } },
          supers: [{ type: 'Identifier', name: 'BaseHTTPRequestHandler' }],
          body: [
            {
              type: 'FunctionDefinition',
              id: { type: 'Identifier', name: 'do_GET' },
              loc: { sourcefile: 'h.py', start: { line: 3, column: 5 }, end: { line: 3, column: 20 } },
              body: { type: 'ScopedStatement', body: [] },
            },
            {
              type: 'FunctionDefinition',
              id: { type: 'Identifier', name: 'get_path' },
              loc: { sourcefile: 'h.py', start: { line: 4, column: 5 }, end: { line: 5, column: 25 } },
              body: { type: 'ScopedStatement', body: [helperRead] },
            },
          ],
        },
      ],
    }
    const helperAnalyzer = { entryPoints: [] as any[], topScope: { context: { files: { 'h.py': { astNode: helperAst } } } } }
    checker.triggerAtStartOfAnalyze(helperAnalyzer)
    const prevReadyH = BasicRuleHandler.getPreprocessReady()
    BasicRuleHandler.setPreprocessReady(true)
    try {
      const otherFwMarks: any[] = []
      entryPointConfig.runWithEntryPointContext(
        { filePath: '/other_fw.py', functionName: 'do_GET', attribute: 'HTTP', funcLocStart: 99 },
        () => {
          checker.triggerAtMemberAccess(helperAnalyzer, null, helperRead, null, { res: createMockTaintValue(otherFwMarks) })
        }
      )
      assert.strictEqual(otherFwMarks.length, 0, 'Unverified same-named HTTP do_GET must not activate helper span')

      const verifiedMarks: any[] = []
      entryPointConfig.runWithEntryPointContext(
        { filePath: '/h.py', functionName: 'do_GET', attribute: 'HTTP', funcLocStart: 3, entryPointSymVal: { ast: { node: { loc: { sourcefile: 'h.py', start: { line: 3 } } } } } },
        () => {
          checker.triggerAtMemberAccess(helperAnalyzer, null, helperRead, null, { res: createMockTaintValue(verifiedMarks) })
        }
      )
      assert.ok(verifiedMarks.length >= 1, 'Verified HTTP do_GET entrypoint must activate helper span')
    } finally {
      BasicRuleHandler.setPreprocessReady(prevReadyH)
    }
  })

  it('asserts exact HTTP-phase and fallback-phase SARIF results separately and proves negative scans actually executed', async function () {
    this.timeout(90000)
    const customEntrypoints = [
      { filePath: '/negative_non_http.py', functionName: 'run', funcReceiverType: 'FileStore' },
      { filePath: '/negative_non_http.py', functionName: 'run', funcReceiverType: 'HeaderReader' },
      { filePath: '/negative_non_http.py', functionName: 'run', funcReceiverType: 'CommandRunner' },
      { filePath: '/negative_non_http.py', functionName: 'run', funcReceiverType: 'StreamReader' },
      { filePath: '/negative_non_http.py', functionName: 'standalone_reader' },
      { filePath: '/positive_handlers.py', functionName: 'helper', funcReceiverType: 'DirectHandler' },
      { filePath: '/negative_decoy_import.py', functionName: 'do_GET', funcReceiverType: 'DecoyHandler' },
      { filePath: '/same_name_plain.py', functionName: 'do_GET', funcReceiverType: 'Handler' },
    ]
    const mainScan = await scanWithHttpServerChecker(FIXTURE_DIR, customEntrypoints)
    assert.strictEqual(mainScan.hasSarif, true, 'Main scan must emit report.sarif')

    const expectedHttpFindings = [
      { file: 'positive_handlers.py', fn: 'do_GET', sinkLine: 16, sourceLine: 16 },
      { file: 'positive_handlers.py', fn: 'do_POST', sinkLine: 21, sourceLine: 19 },
      { file: 'positive_handlers.py', fn: 'do_PUT', sinkLine: 24, sourceLine: 24 },
      { file: 'positive_handlers.py', fn: 'do_DELETE', sinkLine: 27, sourceLine: 27 },
      { file: 'positive_handlers.py', fn: 'do_GET', sinkLine: 38, sourceLine: 38 },
      { file: 'positive_handlers.py', fn: 'do_GET', sinkLine: 43, sourceLine: 43 },
      { file: 'positive_handlers.py', fn: 'do_GET', sinkLine: 48, sourceLine: 48 },
      { file: 'positive_handlers.py', fn: 'do_GET', sinkLine: 53, sourceLine: 53 },
      { file: 'positive_handlers.py', fn: 'do_POST', sinkLine: 61, sourceLine: 59 },
      { file: 'positive_handlers.py', fn: 'do_GET', sinkLine: 67, sourceLine: 70 },
      { file: 'positive_handlers.py', fn: 'do_GET', sinkLine: 85, sourceLine: 85 },
      { file: 'positive_handlers.py', fn: 'do_PUT', sinkLine: 102, sourceLine: 98 },
      { file: 'positive_handlers.py', fn: 'do_PUT', sinkLine: 102, sourceLine: 100 },
      { file: 'positive_handlers.py', fn: 'do_DELETE', sinkLine: 109, sourceLine: 108 },
      { file: 'positive_handlers.py', fn: 'do_GET', sinkLine: 114, sourceLine: 114 },
      { file: 'positive_handlers.py', fn: 'do_POST', sinkLine: 117, sourceLine: 117 },
      { file: 'positive_handlers.py', fn: 'do_PUT', sinkLine: 120, sourceLine: 120 },
      { file: 'positive_handlers.py', fn: 'do_DELETE', sinkLine: 124, sourceLine: 123 },
      { file: 'alias_base_handler.py', fn: 'do_GET', sinkLine: 8, sourceLine: 8 },
      { file: 'alias_base_handler.py', fn: 'do_GET', sinkLine: 13, sourceLine: 13 },
    ]

    const httpResults = mainScan.results.filter((r) => r.entrypoint?.attribute === 'HTTP')
    const fallbackResults = mainScan.results.filter((r) => r.entrypoint?.attribute === 'fullCallGraphMade')
    const otherResults = mainScan.results.filter(
      (r) => r.entrypoint?.attribute !== 'HTTP' && r.entrypoint?.attribute !== 'fullCallGraphMade'
    )
    assert.strictEqual(otherResults.length, 0, `Unexpected entrypoint attributes: ${JSON.stringify(otherResults.map((r) => r.entrypoint))}`)

    const describeResult = (r: SarifResult): string => {
      const flowSteps = extractFlowSteps(r)
      const sourceLine = flowSteps.find((step) => step.snippet.includes('SOURCE:'))?.line ?? -1
      const sinkLine = r.locations?.[0]?.physicalLocation?.region?.startLine ?? -1
      const file = path.basename((r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '').replace(/\\/g, '/'))
      return `${file}:${r.entrypoint?.functionName}:${sourceLine}->${sinkLine}`
    }

    const expectedKeys = expectedHttpFindings.map((e) => `${e.file}:${e.fn}:${e.sourceLine}->${e.sinkLine}`).sort()
    const observedHttpKeys = httpResults.map(describeResult).sort()
    assert.deepStrictEqual(
      observedHttpKeys,
      expectedKeys,
      `HTTP-phase findings mismatch.\nExpected: ${expectedKeys.join(', ')}\nObserved: ${observedHttpKeys.join(', ')}\nFallback: ${fallbackResults.map(describeResult).join(', ')}`
    )

    // Verify every HTTP-phase finding has exact sinkRule, source/sink URIs, and source/sink lines
    for (const result of httpResults) {
      assert.strictEqual(result.sinkInfo?.sinkRule, 'os.system')
      const sinkLoc = result.locations?.[0]?.physicalLocation
      const sinkFile = path.basename((sinkLoc?.artifactLocation?.uri ?? '').replace(/\\/g, '/'))
      const sinkLine = sinkLoc?.region?.startLine ?? -1
      const flowSteps = extractFlowSteps(result)
      const sourceStep = flowSteps.find((step) => step.snippet.includes('SOURCE:'))
      const sinkStep = flowSteps.find((step) => step.snippet.includes('SINK:'))
      assert.ok(sourceStep, `Missing SOURCE step in ${describeResult(result)}`)
      assert.strictEqual(uriEndsWith(sourceStep?.uri, sinkFile), true)
      assert.ok(sinkStep, `Missing SINK step in ${describeResult(result)}`)
      assert.strictEqual(sinkStep?.line, sinkLine)
      assert.ok(sinkStep?.snippet.includes('os.system'))
    }

    // Fallback phase must match exact expected count and trace set (consumable multiset check)
    const expectedFallbackKeys = [
      'alias_base_handler.py:do_GET:8->8',
      'alias_base_handler.py:do_GET:13->13',
      'positive_handlers.py:do_GET:16->16',
      'positive_handlers.py:do_POST:19->21',
      'positive_handlers.py:do_POST:20->21',
      'positive_handlers.py:do_PUT:24->24',
      'positive_handlers.py:do_DELETE:27->27',
      'positive_handlers.py:do_GET:38->38',
      'positive_handlers.py:do_GET:43->43',
      'positive_handlers.py:do_GET:48->48',
      'positive_handlers.py:do_GET:53->53',
      'positive_handlers.py:do_POST:59->61',
      'positive_handlers.py:do_GET:70->67',
      'positive_handlers.py:do_GET:85->85',
      'positive_handlers.py:do_PUT:98->102',
      'positive_handlers.py:do_PUT:100->102',
      'positive_handlers.py:do_DELETE:108->109',
      'positive_handlers.py:do_GET:114->114',
      'positive_handlers.py:do_POST:117->117',
      'positive_handlers.py:do_PUT:120->120',
      'positive_handlers.py:do_DELETE:123->124',
    ].sort()
    const observedFallbackKeys = fallbackResults.map(describeResult).sort()
    for (const fb of fallbackResults) {
      assert.strictEqual(fb.sinkInfo?.sinkRule, 'os.system')
    }
    assert.deepStrictEqual(
      observedFallbackKeys,
      expectedFallbackKeys,
      `Fallback-phase findings mismatch.\nExpected: ${expectedFallbackKeys.join(', ')}\nObserved: ${observedFallbackKeys.join(', ')}`
    )

    // Negative-only scan (with real local other_pkg.py and same_name_plain.py)
    const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer')
    const executedEntryIdentities = new Set<string>()
    const origExecuteCallEntryPoint = PythonAnalyzer.prototype.executeCallEntryPoint
    PythonAnalyzer.prototype.executeCallEntryPoint = function (entryPoint: any, ast: any, state: any) {
      const file = path.basename(String(entryPoint?.filePath ?? '').replace(/\\/g, '/'))
      const clsName = entryPoint?.entryPointSymVal?.parent?.ast?.node?.id?.name || entryPoint?.funcReceiverType || ''
      const fnName = entryPoint?.functionName || ''
      executedEntryIdentities.add(`${file}:${clsName}.${fnName}`)
      return origExecuteCallEntryPoint.call(this, entryPoint, ast, state)
    }
    const negOnlyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-httpserver-negonly-'))
    try {
      for (const f of ['other_pkg.py', 'negative_non_http.py', 'negative_decoy_import.py', 'same_name_plain.py']) {
        fs.copyFileSync(path.join(FIXTURE_DIR, f), path.join(negOnlyDir, f))
      }
      const negScan = await scanWithHttpServerChecker(negOnlyDir, [
        { filePath: '/negative_non_http.py', functionName: 'run', funcReceiverType: 'FileStore' },
        { filePath: '/negative_non_http.py', functionName: 'run', funcReceiverType: 'HeaderReader' },
        { filePath: '/negative_non_http.py', functionName: 'run', funcReceiverType: 'CommandRunner' },
        { filePath: '/negative_non_http.py', functionName: 'run', funcReceiverType: 'StreamReader' },
        { filePath: '/negative_non_http.py', functionName: 'standalone_reader' },
        { filePath: '/negative_decoy_import.py', functionName: 'do_GET', funcReceiverType: 'DecoyHandler' },
        { filePath: '/same_name_plain.py', functionName: 'do_GET', funcReceiverType: 'Handler' },
      ])
      assert.strictEqual(negScan.results.length, 0, `Negative-only scan must produce 0 findings, got ${negScan.results.length}`)
      const requiredNegIdentities = [
        'negative_non_http.py:FileStore.run',
        'negative_non_http.py:HeaderReader.run',
        'negative_non_http.py:CommandRunner.run',
        'negative_non_http.py:StreamReader.run',
        'negative_non_http.py:.standalone_reader',
        'negative_decoy_import.py:DecoyHandler.do_GET',
        'same_name_plain.py:Handler.do_GET',
      ]
      for (const id of requiredNegIdentities) {
        assert.ok(
          executedEntryIdentities.has(id),
          `Expected negative entrypoint ${id} to execute; executed: ${Array.from(executedEntryIdentities).sort().join(', ')}`
        )
      }
    } finally {
      PythonAnalyzer.prototype.executeCallEntryPoint = origExecuteCallEntryPoint
      fs.rmSync(negOnlyDir, { recursive: true, force: true })
    }
  })
})
