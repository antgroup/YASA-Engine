import { describe, it, beforeEach, afterEach } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const Parser = require('../../src/engine/parser/parser')
const OutputStrategyAutoRegister = require('../../src/engine/analyzer/common/output-strategy-auto-register')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')
const ExpressTaintChecker = require('../../src/checker/taint/js/express/express-taint-checker')
const H3TaintChecker = require('../../src/checker/taint/js/h3/hthree-taint-checker')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')

const {
  CHECKER_ID_H3,
  TAINT_TAG_NAME_H3,
  H3_SOURCE_HELPERS,
  collectH3HandlersFromAst,
  isH3EventMemberSource,
  extractAccessChain,
} = H3TaintChecker

const RULE_CONFIG_JS = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js.json')
const CHECKER_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-config.json')
const CHECKER_PACK_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-pack-config.json')
const H3_FIXTURE_DIR = path.resolve(__dirname, './fixtures/h3')

interface SavedConfig {
  analyzer: unknown
  language: unknown
  entryPointMode: unknown
  ruleConfigFile: unknown
  maindirPrefix: unknown
  checkerIds: unknown
  checkerPackIds: unknown
}

interface ExpectedSarifItem {
  ep?: string
  src: number
  sink: number
  rule: string
  attr: string[]
  uriSuffix: string
}

let savedConfig: SavedConfig

function saveConfig(): SavedConfig {
  return {
    analyzer: Config.analyzer,
    language: Config.language,
    entryPointMode: Config.entryPointMode,
    ruleConfigFile: Config.ruleConfigFile,
    maindirPrefix: Config.maindirPrefix,
    checkerIds: Config.checkerIds,
    checkerPackIds: Config.checkerPackIds,
  }
}

function restoreConfig(prev: SavedConfig): void {
  Config.analyzer = prev.analyzer
  Config.language = prev.language
  Config.entryPointMode = prev.entryPointMode
  Config.ruleConfigFile = prev.ruleConfigFile
  Config.maindirPrefix = prev.maindirPrefix
  Config.checkerIds = prev.checkerIds
  Config.checkerPackIds = prev.checkerPackIds
}

function parseCode(code: string, filename = '/tmp/h3-unit/app.js'): any {
  const cache = new Map<string, string[]>()
  cache.set(filename, code.split(/\n/))
  return Parser.parseSingleFile(filename, { language: 'javascript', sourcefile: filename }, cache)
}

function getReturnArgument(ast: any): any {
  let block = ast.body[0]?.body
  while (block?.type === 'ScopedStatement' && Array.isArray(block.body)) {
    const retStmt = block.body.find((stmt: any) => stmt?.type === 'ReturnStatement')
    if (retStmt) return retStmt.argument
    block = block.body[0]
  }
  return undefined
}

async function runAnalysisOnDir(
  targetDir: string,
  options?: { checkerIds?: string[]; checkerPackIds?: string[] }
): Promise<{
  findings: any[]
  entryPoints: any[]
  executedEntryPoints: any[]
  sarif: any
}> {
  const checkerIds = options?.checkerIds ?? [CHECKER_ID_H3]
  const checkerPackIds = options?.checkerPackIds ?? []

  Config.analyzer = 'JavaScriptAnalyzer'
  Config.language = 'javascript'
  Config.entryPointMode = 'SELF_COLLECT'
  Config.ruleConfigFile = RULE_CONFIG_JS
  Config.maindirPrefix = targetDir
  Config.checkerIds = checkerIds
  Config.checkerPackIds = checkerPackIds

  const outputStrategyAutoRegister = new OutputStrategyAutoRegister()
  outputStrategyAutoRegister.autoRegisterAllStrategies()

  BasicRuleHandler.resetRules?.()
  BasicRuleHandler.setPreprocessReady(false)

  const analyzer = new JsAnalyzer({
    ...Config,
    language: 'javascript',
    analyzer: 'JavaScriptAnalyzer',
    entryPointMode: 'SELF_COLLECT',
    checkerIds,
    checkerPackIds,
    ruleConfigFile: RULE_CONFIG_JS,
    maindirPrefix: targetDir,
  })

  await analyzer.analyzeProject(targetDir)
  const { resultManager } = analyzer.getCheckerManager()
  const allFindings = resultManager.getFindings() || {}
  const findings = (allFindings.taintflow || []) as any[]
  const outputStrategy = new TaintOutputStrategy()
  const sarif = outputStrategy.getTaintFlowAsSarif(findings, allFindings.callgraph || {})
  return {
    findings,
    entryPoints: analyzer.entryPoints || [],
    executedEntryPoints: analyzer.getEntryPointMetrics ? analyzer.getEntryPointMetrics() : [],
    sarif,
  }
}

async function runH3Analysis(
  files: Record<string, string>,
  options?: { checkerIds?: string[]; checkerPackIds?: string[] }
): Promise<{
  findings: any[]
  entryPoints: any[]
  executedEntryPoints: any[]
  sarif: any
}> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-h3-test-'))
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(tmpDir, relPath)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content, 'utf8')
    }
    return await runAnalysisOnDir(tmpDir, options)
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

function expandExecPairs(
  entries: Array<{ ep?: string; src: number; sink: number; uriSuffix: string }>,
  extras: ExpectedSarifItem[] = []
): ExpectedSarifItem[] {
  const out: ExpectedSarifItem[] = []
  for (const e of entries) {
    const cmd: ExpectedSarifItem = {
      src: e.src,
      sink: e.sink,
      rule: 'child_process.exec',
      attr: ['NodejsCommandInjection'],
      uriSuffix: e.uriSuffix,
    }
    const ex: ExpectedSarifItem = {
      src: e.src,
      sink: e.sink,
      rule: 'exec',
      attr: ['NodejsExec'],
      uriSuffix: e.uriSuffix,
    }
    if (e.ep !== undefined) {
      cmd.ep = e.ep
      ex.ep = e.ep
    }
    out.push(cmd, ex)
  }
  return out.concat(extras)
}

function normalizeSarifItems(items: ExpectedSarifItem[]): ExpectedSarifItem[] {
  return [...items].sort(
    (a, b) =>
      a.sink - b.sink ||
      a.src - b.src ||
      String(a.ep || '').localeCompare(String(b.ep || '')) ||
      a.rule.localeCompare(b.rule) ||
      a.uriSuffix.localeCompare(b.uriSuffix)
  )
}

function assertPerEntryPointCounts(results: any[], expected: Record<string, number>): void {
  const actual: Record<string, number> = {}
  for (const r of results) {
    const fn = String(r.entrypoint?.functionName || '')
    assert.ok(fn.length > 0, 'SARIF result must carry entrypoint.functionName')
    actual[fn] = (actual[fn] || 0) + 1
  }
  const sortKeys = (obj: Record<string, number>) =>
    Object.fromEntries(Object.entries(obj).sort(([a], [b]) => a.localeCompare(b)))
  assert.deepStrictEqual(sortKeys(actual), sortKeys(expected))
}

function assertSarifMultiset(
  results: any[],
  expected: ExpectedSarifItem[],
  options?: { expectedFramework?: string | undefined; checkFramework?: boolean }
): void {
  const checkEp = expected.some((item) => item.ep !== undefined)
  const checkFramework = options?.checkFramework ?? true
  const expectedFramework = options?.expectedFramework ?? 'h3'
  const actual: ExpectedSarifItem[] = results.map((result: any) => {
    const sinkLoc = result.locations?.[0]?.physicalLocation
    const threadLocs = result.codeFlows?.[0]?.threadFlows?.[0]?.locations || []
    assert.ok(threadLocs.length >= 2, 'SARIF codeFlows should contain source and sink locations')
    const srcLoc = threadLocs[0]?.location?.physicalLocation
    const lastLoc = threadLocs[threadLocs.length - 1]?.location?.physicalLocation
    assert.strictEqual(
      lastLoc?.region?.startLine,
      sinkLoc?.region?.startLine,
      'SARIF trace terminal step line should match sink location line'
    )
    const uri = String(sinkLoc?.artifactLocation?.uri || '')
    const uriSuffix = path.basename(uri)
    const srcUri = String(srcLoc?.artifactLocation?.uri || '')
    const lastUri = String(lastLoc?.artifactLocation?.uri || '')
    assert.ok(srcUri.length > 0, 'SARIF first trace URI must be present')
    assert.ok(lastUri.length > 0, 'SARIF last trace URI must be present')
    assert.strictEqual(path.basename(srcUri), uriSuffix, 'SARIF first trace URI should match expected file')
    assert.strictEqual(path.basename(lastUri), uriSuffix, 'SARIF last trace URI should match expected file')
    assert.ok(
      String(srcLoc?.region?.snippet?.text || '').includes('SOURCE:'),
      'SARIF first trace step snippet should contain SOURCE: marker'
    )
    assert.ok(
      String(lastLoc?.region?.snippet?.text || '').includes('SINK:'),
      'SARIF last trace step snippet should contain SINK: marker'
    )
    if (checkFramework) {
      assert.strictEqual(result.entrypoint?.framework, expectedFramework, 'SARIF entrypoint framework mismatch')
    }
    const item: ExpectedSarifItem = {
      src: srcLoc?.region?.startLine,
      sink: sinkLoc?.region?.startLine,
      rule: result.sinkInfo?.sinkRule,
      attr: result.sinkInfo?.sinkAttribute,
      uriSuffix,
    }
    if (checkEp) item.ep = String(result.entrypoint?.functionName || '')
    return item
  })
  assert.deepStrictEqual(normalizeSarifItems(actual), normalizeSarifItems(expected))
}

describe('h3-taint-checker unit tests and config registration', () => {
  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  it('registers only in standalone taint-flow-h3 pack without polluting default or inner JS packs', () => {
    const checkerConfig = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8'))
    const h3Entry = checkerConfig.find((item: any) => item.checkerId === CHECKER_ID_H3)
    assert.ok(h3Entry, 'checker-config.json should contain taint_flow_h3_input')
    assert.strictEqual(h3Entry.checkerPath, 'checker/taint/js/h3/hthree-taint-checker.ts')

    const packConfig = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8'))
    const h3Pack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-h3')
    assert.ok(h3Pack && h3Pack.checkerIds.includes(CHECKER_ID_H3), 'checker-pack-config.json should contain taint-flow-h3')

    const defaultPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-javascript-default')
    assert.strictEqual(defaultPack?.checkerIds.includes(CHECKER_ID_H3), false)

    const innerPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-javascript-inner')
    assert.strictEqual(innerPack?.checkerIds.includes(CHECKER_ID_H3), false)

    const ruleConfig = JSON.parse(fs.readFileSync(RULE_CONFIG_JS, 'utf8'))
    assert.ok(Array.isArray(ruleConfig) && ruleConfig.some((item: any) => item.checkerIds?.includes(CHECKER_ID_H3)))
  })

  it('preserves default ExpressTaintChecker checkerId and taintTagName', () => {
    const expressChecker = new ExpressTaintChecker({ getFindings: () => ({}) })
    assert.strictEqual(expressChecker.getCheckerId(), 'taint_flow_express_input')
    assert.strictEqual(expressChecker.taintTagName, 'EXPRESS_INPUT')
  })

  it('collects zero handlers and helpers when file does not import h3', () => {
    const ast = parseCode(`
      import { defineEventHandler, getQuery } from 'not-h3';
      function createApp() { return { use() { return this; } }; }
      function createRouter() { return { get() { return this; }, handler: () => {} }; }
      const app = createApp();
      const router = createRouter();
      const h = defineEventHandler((event) => getQuery(event));
      router.get('/x', (event) => event.path);
      app.use('/y', h);
      app.use(router.handler);
    `)
    const result = collectH3HandlersFromAst(ast)
    assert.strictEqual(result.handlers.length, 0)
    assert.strictEqual(result.verifiedHelperCalls.size, 0)
  })

  it('respects lexical scope for shadowed require, params, reassignments, and nested function overrides', () => {
    const ast = parseCode(`
      const { createApp, createRouter, defineEventHandler, getQuery } = require('h3');
      function shadowedRequire(require) {
        const fakePkg = require('h3');
        fakePkg.defineEventHandler((event) => fakePkg.getQuery(event));
      }
      function shadowedParam(defineEventHandler, getQuery, app, router) {
        defineEventHandler((event) => getQuery(event));
        app.use('/a', (event) => event.path);
        router.get('/b', (event) => event.path);
      }
      function reassigned() {
        let localApp = createApp();
        localApp = { use() {} };
        localApp.use('/c', (event) => event.path);
        let localGetQuery = getQuery;
        localGetQuery = () => ({});
        localGetQuery(event);
      }
      let outerApp = createApp();
      let outerGetQuery = getQuery;
      let outerDefine = defineEventHandler;
      function uncalledReset() {
        outerApp = { use() {} };
        outerGetQuery = () => ({});
        outerDefine = (fn) => fn;
        outerApp.use('/inside-after-reset', (event) => outerGetQuery(event));
        outerDefine((event) => outerGetQuery(event));
      }
      outerApp.use('/ok', (event) => outerGetQuery(event));
    `)
    const result = collectH3HandlersFromAst(ast)
    assert.strictEqual(result.handlers.length, 1, 'uncalled reset inside nested function must invalidate inside and preserve outside')
    assert.strictEqual(result.handlers[0].method, 'use')
    assert.strictEqual(result.verifiedHelperCalls.size, 1)
    assert.strictEqual(Array.from(result.verifiedHelperCalls.values())[0], 'getQuery')
  })

  it('collects handlers registered with variable paths, template literals, and app.use options', () => {
    const ast = parseCode(`
      import { createApp, createRouter, getQuery } from 'h3';
      const app = createApp();
      const router = createRouter();
      const base = '/api';
      const routePath = '/items/:id';
      const prefix = '/v1';
      const opts = { lazy: false };
      const bareHandler = (event) => getQuery(event);
      router.get(routePath, (event) => event.context.params?.id);
      router.post(\`\${base}/submit\`, (event) => event.path);
      app.use(prefix, (event) => event.path);
      app.use(bareHandler, { lazy: false });
      app.use(bareHandler, opts);
      app.use(prefix, bareHandler, opts);
    `)
    const result = collectH3HandlersFromAst(ast)
    assert.strictEqual(result.handlers.length, 6)
    assert.deepStrictEqual(
      result.handlers.map((h: any) => h.method).sort(),
      ['get', 'post', 'use', 'use', 'use', 'use']
    )
  })

  it('collects all 8 router methods, object-syntax defineEventHandler, skips router.handler and mounted fromNodeMiddleware', () => {
    const ast = parseCode(`
      import { createApp, createRouter, defineEventHandler, eventHandler, fromNodeMiddleware, getQuery } from 'h3';
      const app = createApp();
      const router = createRouter();
      router
        .get('/g', (e) => e.path)
        .post('/p', (e) => e.path)
        .put('/u', (e) => e.path)
        .delete('/d', (e) => e.path)
        .patch('/pa', (e) => e.path)
        .head('/h', (e) => e.path)
        .options('/o', (e) => e.path)
        .use('/u2', (e) => e.path);
      app.use(router.handler);
      app.use('/direct', eventHandler((e) => getQuery(e)));
      const wrapped = defineEventHandler({
        onRequest: [(e) => e.path],
        onBeforeResponse: (e) => e.node.req.url,
        handler: (e) => e.headers.get('x-a'),
      });
      app.use('/wrapped', wrapped);
      const nodeMw = fromNodeMiddleware((req, res, next) => next());
      app.use('/legacy', nodeMw);
      app.use('/legacy-inline', fromNodeMiddleware((req, res, next) => next()));
    `)
    const result = collectH3HandlersFromAst(ast)
    assert.strictEqual(result.handlers.length, 12)
    assert.deepStrictEqual(
      result.handlers.map((h: any) => h.method).sort(),
      [
        'defineEventHandler.handler',
        'defineEventHandler.onBeforeResponse',
        'defineEventHandler.onRequest',
        'delete',
        'eventHandler',
        'get',
        'head',
        'options',
        'patch',
        'post',
        'put',
        'use',
      ]
    )
    assert.strictEqual(H3_SOURCE_HELPERS.size, 18)
  })

  it('matches h3 event member sources precisely and rejects safe properties', () => {
    const taintedExprs = [
      'event.node.req.url',
      'event.node.req.headers',
      "event.node.req.headers['x-cmd']",
      'event.path',
      'event.headers',
      'event.headers.get',
      'event.context.params',
      'event.context.params.id',
    ]
    for (const expr of taintedExprs) {
      const ast = parseCode(`function f(event) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `expected return node for ${expr}`)
      assert.strictEqual(isH3EventMemberSource(retNode, 'event'), true, `expected tainted source: ${expr}`)
    }

    const safeExprs = [
      'event',
      'event.node.res',
      'event.node.res.statusCode',
      'event.context.requestId',
      'event.context',
      'other.path',
      'other.node.req.url',
    ]
    for (const expr of safeExprs) {
      const ast = parseCode(`function f(event) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `expected return node for ${expr}`)
      assert.strictEqual(isH3EventMemberSource(retNode, 'event'), false, `expected safe expression: ${expr}`)
    }
  })

  it('rejects h3 helpers called with non-event local objects statically', () => {
    const checker = new H3TaintChecker({ getFindings: () => ({}) })
    const calls: any[] = []
    const origAnalyzer = Config.analyzer
    const origMode = Config.entryPointMode
    const origMark = IntroduceTaint.markTaintSource
    const origSuperAfter = ExpressTaintChecker.prototype.triggerAtFunctionCallAfter
    Config.analyzer = 'JavaScriptAnalyzer'
    Config.entryPointMode = 'SELF_COLLECT'
    IntroduceTaint.markTaintSource = (_res: unknown, payload: unknown) => {
      calls.push(payload)
    }
    ExpressTaintChecker.prototype.triggerAtFunctionCallAfter = () => {}
    try {
      const ast = parseCode(`
        import { defineEventHandler, getQuery, readBody } from 'h3';
        export default defineEventHandler(async (event) => {
          const localFake = { id: 'safe' };
          const q = getQuery(localFake);
          const b = await readBody(localFake);
          return { q, b, real: getQuery(event) };
        });
      `, '/tmp/non-event.js')
      const { handlers, verifiedHelperCalls } = collectH3HandlersFromAst(ast, '/tmp/non-event.js')
      assert.strictEqual(handlers.length, 1)
      checker.verifiedHelperCallsByFile.set('/tmp/non-event.js', verifiedHelperCalls)
      ;(checker as any).registerHandlerScope('/tmp/non-event.js', handlers[0], handlers[0].fnNode)

      const foundCalls: any[] = []
      const walk = (n: any) => {
        if (!n || typeof n !== 'object') return
        if (n.type === 'CallExpression' && ['getQuery', 'readBody'].includes(n.callee?.name)) {
          foundCalls.push(n)
        }
        for (const k of Object.keys(n)) {
          if (k === 'parent' || k === 'loc' || k === '_meta') continue
          const v = n[k]
          if (Array.isArray(v)) v.forEach(walk)
          else if (v && typeof v === 'object') walk(v)
        }
      }
      walk(ast)
      assert.strictEqual(foundCalls.length, 3)
      for (const callNode of foundCalls) {
        checker.triggerAtFunctionCallAfter(null, null, callNode, null, { ret: { taint: {} } })
      }
      assert.strictEqual(calls.length, 1, 'only getQuery(event) should taint; localFake calls must be rejected')
    } finally {
      ExpressTaintChecker.prototype.triggerAtFunctionCallAfter = origSuperAfter
      IntroduceTaint.markTaintSource = origMark
      Config.analyzer = origAnalyzer
      Config.entryPointMode = origMode
    }
  })

  it('guards against cyclic ASTs and defers seenHandlerKeys until scope registration succeeds', () => {
    const cyclicMember: any = { type: 'MemberAccess', property: { type: 'Identifier', name: 'path' } }
    cyclicMember.object = cyclicMember
    assert.strictEqual(extractAccessChain(cyclicMember), undefined)

    const cyclicUnit: any = { type: 'CompileUnit', body: [] }
    cyclicUnit.body.push(cyclicUnit)
    const cyclicResult = collectH3HandlersFromAst(cyclicUnit)
    assert.strictEqual(cyclicResult.handlers.length, 0)

    const cyclicArr: any = { type: 'ArrayExpression', elements: [] }
    cyclicArr.elements.push(cyclicArr)
    const cyclicArrayUnit: any = {
      type: 'CompileUnit',
      body: [
        {
          type: 'ImportExpression',
          from: { type: 'Literal', value: 'h3', literalType: 'string' },
          local: { type: 'Identifier', name: 'h3' },
        },
        {
          type: 'ExpressionStatement',
          expression: {
            type: 'CallExpression',
            callee: {
              type: 'MemberAccess',
              object: { type: 'Identifier', name: 'h3' },
              property: { type: 'Identifier', name: 'defineEventHandler' },
              computed: false,
            },
            arguments: [
              {
                type: 'ObjectExpression',
                properties: [
                  {
                    key: { type: 'Identifier', name: 'onRequest' },
                    value: cyclicArr,
                  },
                ],
              },
            ],
          },
        },
      ],
    }
    assert.strictEqual(collectH3HandlersFromAst(cyclicArrayUnit).handlers.length, 0)

    const checker = new H3TaintChecker({ getFindings: () => ({}) })
    const badFn = {
      type: 'FunctionDefinition',
      parameters: [{ type: 'Identifier', name: 'event' }],
      loc: { start: { line: 1 }, end: { line: 3, column: 1 }, sourcefile: '/tmp/dedup.js' },
    }
    const fclos = { vtype: 'fclos', parent: {}, ast: { node: badFn } }
    const funcsByFile = new Map([['/tmp/dedup.js', [fclos]]])
    ;(checker as any).processCollectedHandler(
      { fnNode: badFn, enclosingFnChain: [], handlerName: 'h', handlerNode: badFn, method: 'use', sourcefile: '/tmp/dedup.js' },
      '/tmp/dedup.js',
      funcsByFile,
      { parent: { qid: 'mod' } },
      new Map()
    )
    assert.strictEqual((checker as any).seenHandlerKeys.size, 0, 'failed scope registration must not poison seenHandlerKeys')
  })

  it('fails closed on missing AST location metadata for member access, helper call, and registration', () => {
    const checker = new H3TaintChecker({ getFindings: () => ({}) })
    const calls: any[] = []
    const origAnalyzer = Config.analyzer
    const origMode = Config.entryPointMode
    const origMark = IntroduceTaint.markTaintSource
    Config.analyzer = 'JavaScriptAnalyzer'
    Config.entryPointMode = 'SELF_COLLECT'
    IntroduceTaint.markTaintSource = (_res: unknown, payload: unknown) => {
      calls.push(payload)
    }
    try {
      checker.handlerScopesByFile.set('/tmp/app.js', [
        {
          filePath: '/tmp/app.js',
          normalizedFilePath: '/tmp/app.js',
          functionName: 'h',
          param0Name: 'event',
          span: { startLine: 1, startCol: 0, endLine: 10, endCol: 0 },
          shadowedFnSpans: [],
          destructuredAliases: [],
          fnNode: {} as any,
        },
      ])
      checker.verifiedHelperCallsByFile.set('/tmp/app.js', new Map([['3:4-3:19', 'getQuery']]))

      const memberInfo = { res: { taint: {} } }
      checker.triggerAtMemberAccess(
        null,
        null,
        {
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'event' },
          property: { type: 'Identifier', name: 'path' },
          computed: false,
          loc: { start: { line: 2, column: 4 }, end: { line: 2, column: 14 }, sourcefile: '/tmp/app.js' },
        },
        null,
        memberInfo
      )
      assert.strictEqual(calls.length, 1, 'complete loc member access should taint')

      checker.triggerAtMemberAccess(
        null,
        null,
        {
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'event' },
          property: { type: 'Identifier', name: 'path' },
          computed: false,
          loc: { start: { line: 2 }, end: { line: 2, column: 14 }, sourcefile: '/tmp/app.js' },
        },
        null,
        memberInfo
      )
      assert.strictEqual(calls.length, 1, 'missing startCol must fail closed')

      const origSuperAfter = ExpressTaintChecker.prototype.triggerAtFunctionCallAfter
      ExpressTaintChecker.prototype.triggerAtFunctionCallAfter = () => {}
      try {
        checker.triggerAtFunctionCallAfter(
          null,
          null,
          {
            type: 'CallExpression',
            callee: { type: 'Identifier', name: 'getQuery' },
            arguments: [{ type: 'Identifier', name: 'event' }],
            loc: { start: { line: 3, column: 4 }, end: { line: 3, column: 19 }, sourcefile: '/tmp/app.js' },
          },
          null,
          { ret: { taint: {} } }
        )
        assert.strictEqual(calls.length, 2, 'verified helper call with event should taint')

        checker.triggerAtFunctionCallAfter(
          null,
          null,
          {
            type: 'CallExpression',
            callee: { type: 'Identifier', name: 'getQuery' },
            arguments: [{ type: 'Identifier', name: 'event' }],
            loc: { start: { line: 3 }, end: { line: 3, column: 19 }, sourcefile: '/tmp/app.js' },
          },
          null,
          { ret: { taint: {} } }
        )
        assert.strictEqual(calls.length, 2, 'missing startCol on helper call must fail closed')
      } finally {
        ExpressTaintChecker.prototype.triggerAtFunctionCallAfter = origSuperAfter
      }

      const badFn = {
        type: 'FunctionDefinition',
        parameters: [{ type: 'Identifier', name: 'event' }],
        loc: { start: { line: 1 }, end: { line: 3, column: 1 }, sourcefile: '/tmp/bad.js' },
      }
      assert.strictEqual((checker as any).registerHandlerScope('/tmp/bad.js', { handlerName: 'bad' }, badFn), undefined)
      assert.strictEqual(checker.handlerScopesByFile.has('/tmp/bad.js'), false)
    } finally {
      IntroduceTaint.markTaintSource = origMark
      Config.analyzer = origAnalyzer
      Config.entryPointMode = origMode
    }
  })

  it('clears state when reusing the same checker instance across analyses', () => {
    const checker = new H3TaintChecker({ getFindings: () => ({}) })
    const makeAnalyzer = (file: string, code: string) => {
      const ast = parseCode(code, file)
      const fclos = { vtype: 'fclos', parent: {}, ast: { node: ast.body[0] } }
      return {
        entryPoints: [] as any[],
        fileManager: { [file]: { astNode: ast } },
        topScope: {
          context: {
            funcs: { fn: fclos },
            modules: { members: new Map([[file, { parent: { qid: 'mod' } }]]) },
          },
        },
      }
    }
    const origAnalyzer = Config.analyzer
    const origMode = Config.entryPointMode
    Config.analyzer = 'JavaScriptAnalyzer'
    Config.entryPointMode = 'SELF_COLLECT'
    try {
      const a1 = makeAnalyzer(
        '/tmp/reuse/first.js',
        `import { defineEventHandler, getQuery } from 'h3'; export default defineEventHandler(function h1(event) { return getQuery(event); });`
      )
      checker.handlerScopesByFile.set('/tmp/reuse/stale.js', [])
      checker.verifiedHelperCallsByFile.set('/tmp/reuse/stale.js', new Map([['1:0-1:5', 'getQuery']]))
      ;(checker as any).seenHandlerKeys.add('/tmp/reuse/stale.js::1:0-1:10')
      checker.triggerAtStartOfAnalyze(a1)
      assert.strictEqual(a1.entryPoints.length, 1)
      assert.strictEqual(checker.handlerScopesByFile.has('/tmp/reuse/stale.js'), false)
      assert.strictEqual(checker.verifiedHelperCallsByFile.has('/tmp/reuse/stale.js'), false)
      assert.strictEqual((checker as any).seenHandlerKeys.has('/tmp/reuse/stale.js::1:0-1:10'), false)

      const a2 = makeAnalyzer(
        '/tmp/reuse/second.js',
        `import { defineEventHandler, readBody } from 'h3'; export default defineEventHandler(function h2(event) { return readBody(event); });`
      )
      checker.triggerAtStartOfAnalyze(a2)
      assert.strictEqual(a2.entryPoints.length, 1)
      assert.strictEqual(checker.entryPoints.length, 1)
      assert.strictEqual(checker.handlerScopesByFile.has('/tmp/reuse/first.js'), false)
      assert.strictEqual(checker.handlerScopesByFile.has('/tmp/reuse/second.js'), true)
    } finally {
      Config.analyzer = origAnalyzer
      Config.entryPointMode = origMode
    }
  })
})

describe('h3-taint-checker end-to-end taint analysis (JsAnalyzer + SARIF)', function () {
  this.timeout(30000)

  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  it('analyzes fixtures/h3/esm-app.js with exact per-entrypoint finding and SARIF assertions', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-h3-esm-'))
    try {
      fs.copyFileSync(path.join(H3_FIXTURE_DIR, 'esm-app.js'), path.join(tmpDir, 'esm-app.js'))
      const { findings, entryPoints, executedEntryPoints, sarif } = await runAnalysisOnDir(tmpDir)
      assert.strictEqual(entryPoints.length, 19)
      assert.strictEqual(executedEntryPoints.length, 19)
      assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_H3))
      assert.strictEqual(findings.length, 49)
      const results = sarif?.runs?.[0]?.results || []
      assertPerEntryPointCounts(results, {
        '<anonymousFunc_28_35_32_2>': 2,
        '<anonymousFunc_34_51_38_2>': 2,
        '<anonymousFunc_40_50_46_2>': 2,
        '<anonymousFunc_48_52_58_2>': 2,
        '<anonymousFunc_60_51_67_2>': 2,
        '<anonymousFunc_69_42_79_2>': 4,
        '<anonymousFunc_81_51_85_2>': 2,
        '<anonymousFunc_87_50_91_2>': 2,
        '<anonymousFunc_94_14_103_4>': 8,
        '<anonymousFunc_104_21_109_4>': 4,
        '<anonymousFunc_110_12_114_4>': 2,
        '<anonymousFunc_117_53_121_2>': 2,
        '<anonymousFunc_123_54_127_2>': 2,
        '<anonymousFunc_129_52_133_2>': 2,
        '<anonymousFunc_140_17_142_4>': 2,
        '<anonymousFunc_143_20_148_4>': 2,
        '<anonymousFunc_149_17_152_4>': 4,
        '<anonymousFunc_153_23_156_4>': 2,
        '<anonymousFunc_158_20_160_2>': 1,
      })
      assertSarifMultiset(
        results,
        expandExecPairs(
          [
            { ep: '<anonymousFunc_28_35_32_2>', src: 29, sink: 30, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_34_51_38_2>', src: 35, sink: 36, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_40_50_46_2>', src: 41, sink: 43, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_48_52_58_2>', src: 49, sink: 53, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_60_51_67_2>', src: 61, sink: 64, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_69_42_79_2>', src: 70, sink: 72, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_69_42_79_2>', src: 74, sink: 76, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_81_51_85_2>', src: 82, sink: 83, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_87_50_91_2>', src: 88, sink: 89, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_94_14_103_4>', src: 95, sink: 96, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_94_14_103_4>', src: 97, sink: 98, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_94_14_103_4>', src: 99, sink: 100, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_94_14_103_4>', src: 101, sink: 102, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_104_21_109_4>', src: 105, sink: 106, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_104_21_109_4>', src: 107, sink: 108, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_110_12_114_4>', src: 111, sink: 112, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_117_53_121_2>', src: 118, sink: 119, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_123_54_127_2>', src: 124, sink: 125, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_129_52_133_2>', src: 130, sink: 131, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_140_17_142_4>', src: 141, sink: 141, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_143_20_148_4>', src: 144, sink: 146, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_149_17_152_4>', src: 150, sink: 150, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_149_17_152_4>', src: 151, sink: 151, uriSuffix: 'esm-app.js' },
            { ep: '<anonymousFunc_153_23_156_4>', src: 154, sink: 155, uriSuffix: 'esm-app.js' },
          ],
          [{ ep: '<anonymousFunc_158_20_160_2>', src: 159, sink: 159, rule: 'eval', attr: ['NodejsExec'], uriSuffix: 'esm-app.js' }]
        )
      )
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('analyzes fixtures/h3/cjs-app.js with exact per-entrypoint finding and SARIF assertions', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-h3-cjs-'))
    try {
      fs.copyFileSync(path.join(H3_FIXTURE_DIR, 'cjs-app.js'), path.join(tmpDir, 'cjs-app.js'))
      const { findings, entryPoints, executedEntryPoints, sarif } = await runAnalysisOnDir(tmpDir)
      assert.strictEqual(entryPoints.length, 4)
      assert.strictEqual(executedEntryPoints.length, 4)
      assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_H3))
      assert.strictEqual(findings.length, 7)
      const results = sarif?.runs?.[0]?.results || []
      assertPerEntryPointCounts(results, {
        '<anonymousFunc_5_41_9_2>': 2,
        '<anonymousFunc_11_40_15_2>': 2,
        '<anonymousFunc_20_23_23_2>': 2,
        '<anonymousFunc_25_33_27_2>': 1,
      })
      assertSarifMultiset(
        results,
        expandExecPairs(
          [
            { ep: '<anonymousFunc_5_41_9_2>', src: 6, sink: 7, uriSuffix: 'cjs-app.js' },
            { ep: '<anonymousFunc_11_40_15_2>', src: 12, sink: 13, uriSuffix: 'cjs-app.js' },
            { ep: '<anonymousFunc_20_23_23_2>', src: 21, sink: 22, uriSuffix: 'cjs-app.js' },
          ],
          [{ ep: '<anonymousFunc_25_33_27_2>', src: 26, sink: 26, rule: 'eval', attr: ['NodejsExec'], uriSuffix: 'cjs-app.js' }]
        )
      )
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('analyzes real TypeScript fixture fixtures/h3/ts-app.ts with exact per-entrypoint finding and SARIF assertions', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-h3-ts-'))
    try {
      fs.copyFileSync(path.join(H3_FIXTURE_DIR, 'ts-app.ts'), path.join(tmpDir, 'ts-app.ts'))
      const { findings, entryPoints, executedEntryPoints, sarif } = await runAnalysisOnDir(tmpDir)
      assert.strictEqual(entryPoints.length, 4)
      assert.strictEqual(executedEntryPoints.length, 4)
      assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_H3))
      assert.strictEqual(findings.length, 7)
      const results = sarif?.runs?.[0]?.results || []
      assertPerEntryPointCounts(results, {
        '<anonymousFunc_12_35_16_2>': 2,
        '<anonymousFunc_18_47_22_2>': 2,
        '<anonymousFunc_27_23_32_2>': 1,
        '<anonymousFunc_34_27_39_2>': 2,
      })
      assertSarifMultiset(
        results,
        expandExecPairs(
          [
            { ep: '<anonymousFunc_12_35_16_2>', src: 13, sink: 14, uriSuffix: 'ts-app.ts' },
            { ep: '<anonymousFunc_18_47_22_2>', src: 19, sink: 20, uriSuffix: 'ts-app.ts' },
            { ep: '<anonymousFunc_34_27_39_2>', src: 35, sink: 37, uriSuffix: 'ts-app.ts' },
          ],
          [{ ep: '<anonymousFunc_27_23_32_2>', src: 28, sink: 30, rule: 'eval', attr: ['NodejsExec'], uriSuffix: 'ts-app.ts' }]
        )
      )
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('executes negative-cases.js entrypoints (including mounted fromNodeMiddleware) and reports zero findings', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-h3-neg-'))
    try {
      fs.copyFileSync(path.join(H3_FIXTURE_DIR, 'negative-cases.js'), path.join(tmpDir, 'negative-cases.js'))
      const { findings, entryPoints, executedEntryPoints, sarif } = await runAnalysisOnDir(tmpDir)
      assert.strictEqual(entryPoints.length, 2, 'fromNodeMiddleware must not emit h3 entrypoints')
      assert.strictEqual(executedEntryPoints.length, 2, 'both negative-case entrypoints must have executed')
      assert.strictEqual(findings.length, 0)
      assert.strictEqual(sarif?.runs?.[0]?.results?.length, 0)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('handles variable paths, template literal paths, and app.use(prefix, handler) end-to-end', async () => {
    const { findings, entryPoints, executedEntryPoints, sarif } = await runH3Analysis({
      'dyn-routes.js': `
        import { createApp, createRouter, getQuery } from 'h3';
        import { exec } from 'child_process';
        const app = createApp();
        const router = createRouter();
        const base = '/api';
        const itemPath = '/items/:id';
        const prefix = '/v1';
        router.get(itemPath, (event) => {
          const id = event.context.params?.id;
          if (id) exec(id);
        });
        router.post(\`\${base}/submit\`, (event) => {
          exec(String(getQuery(event).cmd));
        });
        app.use(prefix, (event) => {
          exec(event.path);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 3)
    assert.strictEqual(executedEntryPoints.length, 3)
    assert.strictEqual(findings.length, 6)
    const results = sarif?.runs?.[0]?.results || []
    const epNames = entryPoints.map((ep: any) => String(ep.functionName))
    assertPerEntryPointCounts(results, { [epNames[0]]: 2, [epNames[1]]: 2, [epNames[2]]: 2 })
    assertSarifMultiset(
      results,
      expandExecPairs([
        { src: 10, sink: 11, uriSuffix: 'dyn-routes.js' },
        { src: 14, sink: 14, uriSuffix: 'dyn-routes.js' },
        { src: 17, sink: 17, uriSuffix: 'dyn-routes.js' },
      ])
    )
  })

  it('propagates event aliases, invalidates reassigned names, and preserves earlier aliases', async () => {
    const { findings, entryPoints, executedEntryPoints, sarif } = await runH3Analysis({
      'alias-rebind.js': `
        import { defineEventHandler, getQuery } from 'h3';
        import { exec } from 'child_process';
        const safeEvent = { path: '/safe', node: { req: { url: '/safe' } } };
        export const aliasHandler = defineEventHandler((event) => {
          let saved = event;
          const second = saved;
          exec(saved.path);
          exec(String(getQuery(second).cmd));
          event = safeEvent;
          exec(event.path);
          exec(String(getQuery(event).after));
          exec(saved.path);
          saved = safeEvent;
          exec(saved.path);
          exec(String(getQuery(second).still));
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(executedEntryPoints.length, 1)
    assert.strictEqual(findings.length, 8)
    assertSarifMultiset(
      sarif?.runs?.[0]?.results || [],
      expandExecPairs([
        { src: 8, sink: 8, uriSuffix: 'alias-rebind.js' },
        { src: 9, sink: 9, uriSuffix: 'alias-rebind.js' },
        { src: 13, sink: 13, uriSuffix: 'alias-rebind.js' },
        { src: 16, sink: 16, uriSuffix: 'alias-rebind.js' },
      ])
    )
  })

  it('merges conditional branch event aliases with may-be-event union semantics', async () => {
    const { findings, entryPoints, executedEntryPoints, sarif } = await runH3Analysis({
      'alias-branch.js': `
        import { defineEventHandler, getQuery } from 'h3';
        import { exec } from 'child_process';
        const safeEvent = { path: '/safe', headers: new Headers() };
        export const bothAssignEvent = defineEventHandler((event) => {
          let selected;
          if (event.headers.get('x-mode')) {
            selected = event;
          } else {
            selected = event;
          }
          exec(selected.path);
          exec(String(getQuery(selected).cmd));
        });
        export const singleBranchEvent = defineEventHandler((event) => {
          let selected = safeEvent;
          if (event.headers.get('x-use-request')) {
            selected = event;
          }
          exec(selected.path);
          exec(String(getQuery(selected).cmd));
        });
        export const bothInvalidate = defineEventHandler((event) => {
          if (event.headers.get('x-reset')) {
            event = safeEvent;
          } else {
            event = safeEvent;
          }
          exec(event.path);
          exec(String(getQuery(event).cmd));
        });
        export const elseOnlyEvent = defineEventHandler((event) => {
          let selected = safeEvent;
          if (event.headers.get('x-safe')) {
            selected = safeEvent;
          } else {
            selected = event;
          }
          exec(selected.path);
          exec(String(getQuery(selected).cmd));
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 4)
    assert.strictEqual(executedEntryPoints.length, 4)
    assert.strictEqual(findings.length, 12)
    const results = sarif?.runs?.[0]?.results || []
    const epBoth = String(entryPoints[0].functionName)
    const epSingle = String(entryPoints[1].functionName)
    const epElse = String(entryPoints[3].functionName)
    assertPerEntryPointCounts(results, { [epBoth]: 4, [epSingle]: 4, [epElse]: 4 })
    assertSarifMultiset(
      results,
      expandExecPairs([
        { ep: epBoth, src: 12, sink: 12, uriSuffix: 'alias-branch.js' },
        { ep: epBoth, src: 13, sink: 13, uriSuffix: 'alias-branch.js' },
        { ep: epSingle, src: 20, sink: 20, uriSuffix: 'alias-branch.js' },
        { ep: epSingle, src: 21, sink: 21, uriSuffix: 'alias-branch.js' },
        { ep: epElse, src: 39, sink: 39, uriSuffix: 'alias-branch.js' },
        { ep: epElse, src: 40, sink: 40, uriSuffix: 'alias-branch.js' },
      ])
    )
  })

  it('restores same-name local helpers and isolates module-level collisions end-to-end', async () => {
    const { findings, entryPoints, executedEntryPoints, sarif } = await runH3Analysis({
      'local-helpers.js': `
        import { createRouter, getQuery } from 'h3';
        import { exec } from 'child_process';
        function safeMod(v) { return 'safe'; }
        function sinkMod(v) { exec(v); }
        function factoryA() {
          function safeMod(v) { exec(v); }
          return createRouter().get('/a', (event) => {
            safeMod(String(getQuery(event).cmd));
          });
        }
        function factoryB() {
          function sinkMod(v) { return 'safe'; }
          return createRouter().get('/b', (event) => {
            sinkMod(String(getQuery(event).cmd));
          });
        }
        factoryA();
        factoryB();
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    assert.strictEqual(executedEntryPoints.length, 2)
    assert.strictEqual(findings.length, 2)
    const results = sarif?.runs?.[0]?.results || []
    const unsafeEp = String(entryPoints[0].functionName)
    assertPerEntryPointCounts(results, { [unsafeEp]: 2 })
    assertSarifMultiset(results, expandExecPairs([{ ep: unsafeEp, src: 9, sink: 7, uriSuffix: 'local-helpers.js' }]))
  })

  it('preserves declaration-site closure identity when handler is defined in outer scope and registered in inner scope', async () => {
    const { findings, entryPoints, executedEntryPoints, sarif } = await runH3Analysis({
      'cross-layer.js': `
        import { createRouter, getQuery } from 'h3';
        import { exec } from 'child_process';
        function pick(v) { return 'mod-safe'; }
        function outerUnsafe() {
          function pick(v) { return v; }
          const hUnsafe = (event) => { exec(pick(String(getQuery(event).cmd))); };
          function innerSafe() {
            function pick(v) { return 'inner-safe'; }
            createRouter().get('/u', hUnsafe);
          }
          innerSafe();
        }
        function outerSafe() {
          function pick(v) { return 'outer-safe'; }
          const hSafe = (event) => { exec(pick(String(getQuery(event).cmd))); };
          function innerUnsafe() {
            function pick(v) { return v; }
            createRouter().get('/s', hSafe);
          }
          innerUnsafe();
        }
        outerUnsafe();
        outerSafe();
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    assert.strictEqual(executedEntryPoints.length, 2)
    assert.strictEqual(findings.length, 2)
    const results = sarif?.runs?.[0]?.results || []
    assertPerEntryPointCounts(results, { hUnsafe: 2 })
    assertSarifMultiset(results, expandExecPairs([{ ep: 'hUnsafe', src: 7, sink: 7, uriSuffix: 'cross-layer.js' }]))
  })

  it('handles destructured event params, block isolation, and sequential reassignment', async () => {
    const { findings, entryPoints, executedEntryPoints, sarif } = await runH3Analysis({
      'edge-scopes.js': `
        import { defineEventHandler, getQuery } from 'h3';
        import { exec } from 'child_process';
        const safeEvent = { path: '/safe', node: { req: { url: '/safe' } } };
        export const destruct = defineEventHandler(({ path, headers }) => {
          exec(path);
          const cmd = headers.get('x-cmd');
          if (cmd) exec(cmd);
        });
        export const rebind = defineEventHandler((event) => {
          exec(String(getQuery(event).before));
          {
            const event = safeEvent;
            exec(event.path);
            exec(String(getQuery(event).inner));
          }
          exec(event.path);
          event = safeEvent;
          exec(event.path);
          exec(String(getQuery(event).after));
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    assert.strictEqual(executedEntryPoints.length, 2)
    assert.strictEqual(findings.length, 8)
    assertSarifMultiset(
      sarif?.runs?.[0]?.results || [],
      expandExecPairs([
        { src: 5, sink: 6, uriSuffix: 'edge-scopes.js' },
        { src: 5, sink: 8, uriSuffix: 'edge-scopes.js' },
        { src: 11, sink: 11, uriSuffix: 'edge-scopes.js' },
        { src: 17, sink: 17, uriSuffix: 'edge-scopes.js' },
      ])
    )
  })

  it('matches multiple handlers on the same line with distinct parameter names and spans', async () => {
    const { findings, entryPoints, executedEntryPoints, sarif } = await runH3Analysis({
      'same-line.js': `
        import { createRouter, getQuery } from 'h3';
        import { exec } from 'child_process';
        const router = createRouter();
        router.get('/a', (e1) => { exec(String(getQuery(e1).a)); }); router.get('/b', (e2) => { exec(e2.path); });
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    assert.strictEqual(executedEntryPoints.length, 2)
    const epNames = entryPoints.map((ep: any) => String(ep.functionName)).sort()
    assert.notStrictEqual(epNames[0], epNames[1], 'same-line handlers must have distinct span-based names')
    assert.strictEqual(findings.length, 4)
    assertPerEntryPointCounts(sarif?.runs?.[0]?.results || [], { [epNames[0]]: 2, [epNames[1]]: 2 })
    assertSarifMultiset(
      sarif?.runs?.[0]?.results || [],
      expandExecPairs([
        { src: 5, sink: 5, uriSuffix: 'same-line.js' },
        { src: 5, sink: 5, uriSuffix: 'same-line.js' },
      ])
    )
  })

  it('loads and detects h3 taint flows via standalone taint-flow-h3 pack and round-trips serialized SARIF on disk', async () => {
    const { findings, entryPoints, executedEntryPoints, sarif } = await runH3Analysis(
      {
        'pack.js': `
          import { defineEventHandler, readBody } from 'h3';
          import { exec } from 'child_process';
          export default defineEventHandler(async (event) => {
            const body = await readBody(event);
            exec(String(body.cmd));
          });
        `,
      },
      { checkerIds: [], checkerPackIds: ['taint-flow-h3'] }
    )
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(executedEntryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_H3))

    const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-h3-sarif-'))
    try {
      const sarifPath = path.join(tmpOut, 'report.sarif.json')
      fs.writeFileSync(sarifPath, JSON.stringify(sarif, null, 2), 'utf8')
      const diskSarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
      assertSarifMultiset(diskSarif?.runs?.[0]?.results || [], expandExecPairs([{ src: 5, sink: 6, uriSuffix: 'pack.js' }]))
    } finally {
      fs.rmSync(tmpOut, { recursive: true, force: true })
    }
  })

  it('keeps Express standalone taint-flow-express pack working end-to-end with EXPRESS_INPUT', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-express-reg-'))
    try {
      const ruleConfigPath = path.join(tmpDir, 'express-rule.json')
      const baseRules = JSON.parse(fs.readFileSync(RULE_CONFIG_JS, 'utf8'))
      const expressRules = [
        {
          ...baseRules[0],
          entrypoints: [{ filePath: 'express-app.js', functionName: 'handler', attribute: 'HTTP' }],
        },
      ]
      fs.writeFileSync(ruleConfigPath, JSON.stringify(expressRules, null, 2), 'utf8')
      fs.writeFileSync(
        path.join(tmpDir, 'express-app.js'),
        `const { exec } = require('child_process');\nfunction handler(req, res) {\n  exec(req.query.cmd);\n}\nmodule.exports = { handler };\n`,
        'utf8'
      )

      Config.analyzer = 'JavaScriptAnalyzer'
      Config.language = 'javascript'
      Config.entryPointMode = 'ONLY_CUSTOM'
      Config.ruleConfigFile = ruleConfigPath
      Config.maindirPrefix = tmpDir
      Config.checkerIds = []
      Config.checkerPackIds = ['taint-flow-express']

      new OutputStrategyAutoRegister().autoRegisterAllStrategies()
      BasicRuleHandler.resetRules?.()
      BasicRuleHandler.setPreprocessReady(false)

      const analyzer = new JsAnalyzer({
        ...Config,
        language: 'javascript',
        analyzer: 'JavaScriptAnalyzer',
        entryPointMode: 'ONLY_CUSTOM',
        checkerIds: [],
        checkerPackIds: ['taint-flow-express'],
        ruleConfigFile: ruleConfigPath,
        maindirPrefix: tmpDir,
      })
      await analyzer.analyzeProject(tmpDir)
      const allFindings = analyzer.getCheckerManager().resultManager.getFindings() || {}
      const findings = (allFindings.taintflow || []) as any[]
      assert.strictEqual(analyzer.entryPoints.length, 1)
      assert.strictEqual(findings.length, 2)
      assert.ok(findings.every((f) => f.kind === 'EXPRESS_INPUT'))
      const sarif = new TaintOutputStrategy().getTaintFlowAsSarif(findings, allFindings.callgraph || {})
      assertSarifMultiset(
        sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ ep: 'handler', src: 3, sink: 3, uriSuffix: 'express-app.js' }]),
        { checkFramework: false }
      )
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})
