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
const ElysiaTaintChecker = require('../../src/checker/taint/js/elysia/elysia-taint-checker')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')

const {
  CHECKER_ID_ELYSIA,
  TAINT_TAG_NAME_ELYSIA,
  collectElysiaHandlersFromAst,
  isElysiaMemberSource,
} = ElysiaTaintChecker

const RULE_CONFIG_JS = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js.json')
const CHECKER_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-config.json')
const CHECKER_PACK_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-pack-config.json')
const ELYSIA_FIXTURE_DIR = path.resolve(__dirname, './fixtures/elysia')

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

function parseCode(code: string, filename = '/tmp/elysia-unit/app.js'): any {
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
  sarif: any
}> {
  const checkerIds = options?.checkerIds ?? [CHECKER_ID_ELYSIA]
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
    sarif,
  }
}

async function runElysiaAnalysis(
  files: Record<string, string>,
  options?: { checkerIds?: string[]; checkerPackIds?: string[] }
): Promise<{
  findings: any[]
  entryPoints: any[]
  sarif: any
}> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-elysia-test-'))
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
  entries: Array<{ src: number; sink: number; uriSuffix: string }>,
  extras: ExpectedSarifItem[] = []
): ExpectedSarifItem[] {
  const out: ExpectedSarifItem[] = []
  for (const e of entries) {
    out.push({ src: e.src, sink: e.sink, rule: 'child_process.exec', attr: ['NodejsCommandInjection'], uriSuffix: e.uriSuffix })
    out.push({ src: e.src, sink: e.sink, rule: 'exec', attr: ['NodejsExec'], uriSuffix: e.uriSuffix })
  }
  return out.concat(extras)
}

function normalizeSarifItems(items: ExpectedSarifItem[]): ExpectedSarifItem[] {
  return [...items].sort(
    (a, b) =>
      a.sink - b.sink ||
      a.src - b.src ||
      a.rule.localeCompare(b.rule) ||
      a.uriSuffix.localeCompare(b.uriSuffix)
  )
}

function assertSarifMultiset(results: any[], expected: ExpectedSarifItem[]): void {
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
    assert.ok(srcUri.length > 0, 'SARIF source URI must be present')
    assert.strictEqual(path.basename(srcUri), uriSuffix, 'SARIF source URI should match expected file')
    return {
      src: srcLoc?.region?.startLine,
      sink: sinkLoc?.region?.startLine,
      rule: result.sinkInfo?.sinkRule,
      attr: result.sinkInfo?.sinkAttribute,
      uriSuffix,
    }
  })
  assert.deepStrictEqual(normalizeSarifItems(actual), normalizeSarifItems(expected))
}

describe('elysia-taint-checker unit tests and config registration', () => {
  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  it('registers only in standalone taint-flow-elysia pack without polluting default or inner JS packs', () => {
    const checkerConfig = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8'))
    const elysiaEntry = checkerConfig.find((item: any) => item.checkerId === CHECKER_ID_ELYSIA)
    assert.ok(elysiaEntry, 'checker-config.json should contain taint_flow_elysia_input')
    assert.strictEqual(elysiaEntry.checkerPath, 'checker/taint/js/elysia/elysia-taint-checker.ts')

    const packConfig = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8'))
    const elysiaPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-elysia')
    assert.ok(
      elysiaPack && elysiaPack.checkerIds.includes(CHECKER_ID_ELYSIA),
      'checker-pack-config.json should contain taint-flow-elysia'
    )

    const defaultPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-javascript-default')
    assert.strictEqual(defaultPack?.checkerIds.includes(CHECKER_ID_ELYSIA), false)

    const innerPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-javascript-inner')
    assert.strictEqual(innerPack?.checkerIds.includes(CHECKER_ID_ELYSIA), false)

    const ruleConfig = JSON.parse(fs.readFileSync(RULE_CONFIG_JS, 'utf8'))
    assert.ok(Array.isArray(ruleConfig) && ruleConfig.some((item: any) => item.checkerIds?.includes(CHECKER_ID_ELYSIA)))
  })

  it('preserves default ExpressTaintChecker checkerId and taintTagName', () => {
    const expressChecker = new ExpressTaintChecker({ getFindings: () => ({}) })
    assert.strictEqual(expressChecker.getCheckerId(), 'taint_flow_express_input')
    assert.strictEqual(expressChecker.taintTagName, 'EXPRESS_INPUT')
  })

  it('collects zero handlers when file does not import elysia (including Map.get and fake class)', () => {
    const ast = parseCode(`
      class Elysia {
        get() { return this; }
        group() { return this; }
        use() { return this; }
      }
      const map = new Map();
      map.get('k', ({ query }) => exec(query.cmd));
      const app = new Elysia();
      app.get('/items', (ctx) => exec(ctx.params.id));
      app.group('/g', (g) => g.post('/p', (ctx) => exec(ctx.body.x)));
      app.use((sub) => sub.onBeforeHandle((ctx) => exec(ctx.headers['x-cmd'])));
    `)
    assert.strictEqual(collectElysiaHandlersFromAst(ast).length, 0)
  })

  it('respects lexical scope for shadowed require, parameter shadowing, reassignment, and mixed factory returns', () => {
    const ast = parseCode(`
      const { Elysia } = require('elysia');
      function shadowedRequire(require) {
        const fakePkg = require('elysia');
        const srv = new fakePkg.Elysia();
        srv.get('/fake-req', (ctx) => exec(ctx.query.cmd));
      }
      const app = new Elysia();
      function configureOther(app) {
        app.get('/shadow', (ctx) => exec(ctx.query.cmd));
      }
      function reassignApp() {
        let localApp = new Elysia();
        localApp = new OtherFramework();
        localApp.onBeforeHandle((ctx) => exec(ctx.query.cmd));
      }
      function mixedBefore(flag) {
        let selected = new CustomServer();
        if (flag) return selected;
        selected = new Elysia();
        return selected;
      }
      function mixedAfter(flag) {
        let selected = new Elysia();
        if (flag) return selected;
        selected = new CustomServer();
        return selected;
      }
      function emptyReturn(flag) {
        if (flag) return;
        return new Elysia();
      }
      mixedBefore(true).get('/mb', (ctx) => exec(ctx.query.cmd));
      mixedAfter(true).get('/ma', (ctx) => exec(ctx.query.cmd));
      emptyReturn(false).get('/er', (ctx) => exec(ctx.query.cmd));
    `)
    assert.strictEqual(collectElysiaHandlersFromAst(ast).length, 0)
  })

  it('collects routes from hoisted factory declarations and safely terminates recursive factories and plugins', () => {
    const hoistedAst = parseCode(`
      const { Elysia } = require('elysia');
      const hoisted = hoistedFactory();
      function hoistedFactory() {
        return new Elysia();
      }
      hoisted.get('/hoisted', (ctx) => exec(ctx.query.cmd));
    `)
    const hoistedHandlers = collectElysiaHandlersFromAst(hoistedAst)
    assert.strictEqual(hoistedHandlers.length, 1)
    assert.strictEqual(hoistedHandlers[0].method, 'get')

    const hoistedAliasAst = parseCode(`
      const { Elysia } = require('elysia');
      const make = createApp;
      const app = make();
      function createApp() {
        return new Elysia();
      }
      app.post('/alias', ({ body }) => exec(body.cmd));
    `)
    const hoistedAliasHandlers = collectElysiaHandlersFromAst(hoistedAliasAst)
    assert.strictEqual(hoistedAliasHandlers.length, 1)
    assert.strictEqual(hoistedAliasHandlers[0].method, 'post')

    const declaredBeforeRequireAst = parseCode(`
      function createApp() {
        return new Elysia();
      }
      const { Elysia } = require('elysia');
      const app = createApp();
      app.put('/before-req', (ctx) => exec(ctx.query.cmd));
    `)
    const beforeReqHandlers = collectElysiaHandlersFromAst(declaredBeforeRequireAst)
    assert.strictEqual(beforeReqHandlers.length, 1)
    assert.strictEqual(beforeReqHandlers[0].method, 'put')

    const recursiveAst = parseCode(`
      const { Elysia } = require('elysia');
      const a = factA();
      function factA() { return factB(); }
      function factB() { return factA(); }
      a.get('/loop', (ctx) => exec(ctx.query.cmd));
    `)
    assert.strictEqual(collectElysiaHandlersFromAst(recursiveAst).length, 0)

    const recursivePluginAst = parseCode(`
      const { Elysia } = require('elysia');
      function loopPlugin(sub) { return sub.use(loopPlugin); }
      new Elysia().use(loopPlugin);
    `)
    assert.strictEqual(collectElysiaHandlersFromAst(recursivePluginAst).length, 0)
  })

  it('isolates named plugin temporary param0 binding without promoting it to a standalone factory', () => {
    const ast = parseCode(`
      import { Elysia } from 'elysia';
      function sharedPlugin(sub) {
        return sub.get('/shared', ({ query }) => exec(query.cmd));
      }
      const app1 = new Elysia().use(sharedPlugin);
      const app2 = new Elysia().use(sharedPlugin);
      const fakeApp = { get() { return this; } };
      sharedPlugin(fakeApp).post('/fake-after-plugin', ({ body }) => exec(body.cmd));
    `)
    const handlers = collectElysiaHandlersFromAst(ast)
    assert.strictEqual(handlers.length, 2, 're-registering a named plugin on app1 and app2 must keep collecting its route')
    assert.ok(
      handlers.every((h: any) => h.method === 'get'),
      'calling sharedPlugin with a non-Elysia object must not be treated as a factory'
    )
  })

  it('supports 3-arg group() with variable options object and named callback', () => {
    const ast = parseCode(`
      import { Elysia } from 'elysia';
      const groupOpts = { detail: { tags: ['v2'] } };
      function registerV3(g) {
        return g.post('/items', ({ body }) => exec(body.cmd));
      }
      const app = new Elysia()
        .group('/v2', groupOpts, (g) => g.get('/list', ({ query }) => exec(query.cmd)))
        .group('/v3', groupOpts, registerV3);
    `)
    const handlers = collectElysiaHandlersFromAst(ast)
    assert.strictEqual(handlers.length, 2)
    assert.deepStrictEqual(
      handlers.map((h: any) => h.method).sort(),
      ['get', 'post']
    )
  })

  it('handles 55 chained Elysia route registrations without hitting an artificial depth limit', () => {
    const chain = Array.from({ length: 55 }, (_, i) => `.get('/r${i}', ({ query }) => exec(query.c${i}))`).join('\n')
    const ast = parseCode(`
      import { Elysia } from 'elysia';
      const app = new Elysia()
      ${chain};
    `)
    const handlers = collectElysiaHandlersFromAst(ast)
    assert.strictEqual(handlers.length, 55)
    assert.ok(handlers.every((h: any) => h.method === 'get'))
  })

  it('collects all 8 HTTP methods, 4 lifecycle hooks, nested group, and chained use/builder calls', () => {
    const ast = parseCode(`
      import { Elysia } from 'elysia';
      const app = new Elysia()
        .state('x', 1)
        .decorate('y', 2)
        .get('/g', (ctx) => ctx.query)
        .post('/p', (ctx) => ctx.body)
        .put('/u', (ctx) => ctx.params)
        .patch('/pa', (ctx) => ctx.cookie)
        .delete('/d', (ctx) => ctx.headers)
        .all('/a', (ctx) => ctx.request)
        .head('/h', (ctx) => ctx.path)
        .options('/o', (ctx) => ctx.url)
        .onBeforeHandle((ctx) => ctx.headers)
        .onParse((ctx) => ctx.body)
        .onTransform((ctx) => ctx.params)
        .onAfterHandle((ctx) => ctx.query)
        .group('/v1', { detail: {} }, (g) => g.get('/inner', ({ query }) => query.a))
        .use((sub) => sub.post('/plug', ({ body }) => body.b));
    `)
    const handlers = collectElysiaHandlersFromAst(ast)
    assert.strictEqual(handlers.length, 14)
    assert.deepStrictEqual(
      handlers.map((h: any) => h.method).sort(),
      [
        'all',
        'delete',
        'get',
        'get',
        'head',
        'onAfterHandle',
        'onBeforeHandle',
        'onParse',
        'onTransform',
        'options',
        'patch',
        'post',
        'post',
        'put',
      ]
    )
  })

  it('fails closed on missing AST location metadata and blocks entrypoint registration without complete span', () => {
    const checker = new ElysiaTaintChecker({ getFindings: () => ({}) })
    const makeMemberNode = (loc: Record<string, unknown> | undefined) => ({
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'ctx' },
      property: { type: 'Identifier', name: 'query' },
      computed: false,
      ...(loc ? { loc } : {}),
    })
    const calls: any[] = []
    const origAnalyzer = Config.analyzer
    const origMode = Config.entryPointMode
    const origMarkTaintSource = IntroduceTaint.markTaintSource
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
          param0Name: 'ctx',
          span: { startLine: 1, startCol: 0, endLine: 10, endCol: 0 },
          shadowedFnSpans: [],
          destructuredAliases: [],
          fnNode: {} as any,
        },
      ])
      const info = { res: { taint: {} } }
      checker.triggerAtMemberAccess(
        null,
        null,
        makeMemberNode({ start: { line: 2, column: 4 }, end: { line: 2, column: 13 }, sourcefile: '/tmp/app.js' }),
        null,
        info
      )
      assert.strictEqual(calls.length, 1, 'complete loc positive control should invoke markTaintSource')

      checker.triggerAtMemberAccess(
        null,
        null,
        makeMemberNode({ start: { line: 2 }, end: { line: 2, column: 13 }, sourcefile: '/tmp/app.js' }),
        null,
        info
      )
      checker.triggerAtMemberAccess(
        null,
        null,
        makeMemberNode({ start: { line: 2, column: 4 }, end: { line: 2 }, sourcefile: '/tmp/app.js' }),
        null,
        info
      )
      assert.strictEqual(calls.length, 1, 'missing startCol/endCol must fail closed')

      const badFnNoStartCol = {
        type: 'FunctionDefinition',
        parameters: [{ type: 'Identifier', name: 'ctx' }],
        loc: { start: { line: 1 }, end: { line: 3, column: 1 }, sourcefile: '/tmp/bad.js' },
      }
      assert.strictEqual(
        (checker as any).registerHandlerScope('/tmp/bad.js', { handlerName: 'bad' }, badFnNoStartCol),
        undefined
      )
      assert.strictEqual(checker.handlerScopesByFile.has('/tmp/bad.js'), false)
    } finally {
      IntroduceTaint.markTaintSource = origMarkTaintSource
      Config.analyzer = origAnalyzer
      Config.entryPointMode = origMode
    }
  })

  it('matches Elysia context member taint sources precisely without tainting bare ctx or safe properties', () => {
    const memberSources = [
      'ctx.query',
      'ctx.query.cmd',
      'ctx.body',
      'ctx.body.payload',
      'ctx.params',
      'ctx.params.id',
      'ctx.headers',
      "ctx.headers['x-input']",
      'ctx.cookie',
      'ctx.cookie.session.value',
      'ctx.request',
      'ctx.request.url',
      'ctx.path',
      'ctx.url',
    ]
    for (const expr of memberSources) {
      const ast = parseCode(`function f(ctx) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `expected return node for ${expr}`)
      assert.strictEqual(isElysiaMemberSource(retNode, 'ctx'), true, `expected member taint source: ${expr}`)
    }

    const safeExprs = ['ctx', 'ctx.set', 'ctx.set.status', 'ctx.store', 'ctx.redirect', 'ctx.status', 'other.query.cmd']
    for (const expr of safeExprs) {
      const ast = parseCode(`function f(ctx) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `expected return node for ${expr}`)
      assert.strictEqual(isElysiaMemberSource(retNode, 'ctx'), false, `expected safe expression: ${expr}`)
    }

    // onParse excludes parsed body while keeping raw request accessible
    const onParseBodyAst = parseCode('function f(ctx) { return ctx.body.raw; }')
    const onParseReqAst = parseCode('function f(ctx) { return ctx.request.url; }')
    assert.strictEqual(isElysiaMemberSource(getReturnArgument(onParseBodyAst), 'ctx', 'onParse'), false)
    assert.strictEqual(isElysiaMemberSource(getReturnArgument(onParseReqAst), 'ctx', 'onParse'), true)
  })

  it('clears entryPoints, handlerScopesByFile, and seenHandlerKeys when reusing the same checker instance', () => {
    const checker = new ElysiaTaintChecker({ getFindings: () => ({}) })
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
      const firstCode = `import { Elysia } from 'elysia'; const app = new Elysia().get('/a', function h(ctx) { return ctx.query.a; });`
      const secondCode = `import { Elysia } from 'elysia'; const app = new Elysia().post('/b', function h2(ctx) { return ctx.body.b; });`
      const a1 = makeAnalyzer('/tmp/reuse/first.js', firstCode)
      checker.handlerScopesByFile.set('/tmp/reuse/stale.js', [])
      ;(checker as any).seenHandlerKeys.add('/tmp/reuse/stale.js::1:0-1:10')
      ;(checker as any).handlerScopeByKey.set('/tmp/reuse/stale.js::1:0-1:10', {})
      checker.triggerAtStartOfAnalyze(a1)
      assert.strictEqual(a1.entryPoints.length, 1)
      assert.strictEqual(checker.handlerScopesByFile.has('/tmp/reuse/stale.js'), false)
      assert.strictEqual((checker as any).seenHandlerKeys.has('/tmp/reuse/stale.js::1:0-1:10'), false)
      assert.strictEqual((checker as any).handlerScopeByKey.has('/tmp/reuse/stale.js::1:0-1:10'), false)

      const a2 = makeAnalyzer('/tmp/reuse/second.js', secondCode)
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

describe('elysia-taint-checker end-to-end taint analysis (JsAnalyzer + SARIF)', function () {
  this.timeout(30000)

  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  it('analyzes fixtures/elysia/esm-app.js with exact SARIF multiset assertions', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-elysia-esm-'))
    try {
      fs.copyFileSync(path.join(ELYSIA_FIXTURE_DIR, 'esm-app.js'), path.join(tmpDir, 'esm-app.js'))
      const { findings, entryPoints, sarif } = await runAnalysisOnDir(tmpDir)
      assert.strictEqual(entryPoints.length, 17)
      assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_ELYSIA))
      assert.strictEqual(findings.length, 33)
      assert.strictEqual(
        findings.some((f) => f.node?.loc?.start?.line === 23),
        false,
        'onParse must not taint unparsed body.raw (line 23)'
      )
      assertSarifMultiset(
        sarif?.runs?.[0]?.results || [],
        expandExecPairs(
          [
            { src: 5, sink: 6, uriSuffix: 'esm-app.js' },
            { src: 11, sink: 11, uriSuffix: 'esm-app.js' },
            { src: 17, sink: 18, uriSuffix: 'esm-app.js' },
            { src: 20, sink: 21, uriSuffix: 'esm-app.js' },
            { src: 28, sink: 28, uriSuffix: 'esm-app.js' },
            { src: 31, sink: 32, uriSuffix: 'esm-app.js' },
            { src: 34, sink: 35, uriSuffix: 'esm-app.js' },
            { src: 37, sink: 38, uriSuffix: 'esm-app.js' },
            { src: 40, sink: 41, uriSuffix: 'esm-app.js' },
            { src: 43, sink: 44, uriSuffix: 'esm-app.js' },
            { src: 46, sink: 47, uriSuffix: 'esm-app.js' },
            { src: 49, sink: 50, uriSuffix: 'esm-app.js' },
            { src: 56, sink: 56, uriSuffix: 'esm-app.js' },
            { src: 58, sink: 59, uriSuffix: 'esm-app.js' },
            { src: 63, sink: 64, uriSuffix: 'esm-app.js' },
            { src: 71, sink: 71, uriSuffix: 'esm-app.js' },
          ],
          [{ src: 53, sink: 53, rule: 'eval', attr: ['NodejsExec'], uriSuffix: 'esm-app.js' }]
        )
      )
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('analyzes fixtures/elysia/cjs-app.js with exact SARIF multiset assertions', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-elysia-cjs-'))
    try {
      fs.copyFileSync(path.join(ELYSIA_FIXTURE_DIR, 'cjs-app.js'), path.join(tmpDir, 'cjs-app.js'))
      const { findings, entryPoints, sarif } = await runAnalysisOnDir(tmpDir)
      assert.strictEqual(entryPoints.length, 5)
      assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_ELYSIA))
      assert.strictEqual(findings.length, 9)
      assertSarifMultiset(
        sarif?.runs?.[0]?.results || [],
        expandExecPairs(
          [
            { src: 5, sink: 5, uriSuffix: 'cjs-app.js' },
            { src: 10, sink: 10, uriSuffix: 'cjs-app.js' },
            { src: 15, sink: 16, uriSuffix: 'cjs-app.js' },
            { src: 22, sink: 23, uriSuffix: 'cjs-app.js' },
          ],
          [{ src: 35, sink: 35, rule: 'eval', attr: ['NodejsExec'], uriSuffix: 'cjs-app.js' }]
        )
      )
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('analyzes real TypeScript fixture fixtures/elysia/ts-app.ts with exact SARIF multiset assertions', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-elysia-ts-'))
    try {
      fs.copyFileSync(path.join(ELYSIA_FIXTURE_DIR, 'ts-app.ts'), path.join(tmpDir, 'ts-app.ts'))
      const { findings, entryPoints, sarif } = await runAnalysisOnDir(tmpDir)
      assert.strictEqual(entryPoints.length, 3)
      assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_ELYSIA))
      assert.strictEqual(findings.length, 7)
      assertSarifMultiset(
        sarif?.runs?.[0]?.results || [],
        expandExecPairs(
          [
            { src: 9, sink: 10, uriSuffix: 'ts-app.ts' },
            { src: 9, sink: 11, uriSuffix: 'ts-app.ts' },
            { src: 19, sink: 20, uriSuffix: 'ts-app.ts' },
          ],
          [{ src: 15, sink: 15, rule: 'eval', attr: ['NodejsExec'], uriSuffix: 'ts-app.ts' }]
        )
      )
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('reports zero findings on fixtures/elysia/negative-cases.js', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-elysia-neg-'))
    try {
      fs.copyFileSync(path.join(ELYSIA_FIXTURE_DIR, 'negative-cases.js'), path.join(tmpDir, 'negative-cases.js'))
      const { findings, entryPoints, sarif } = await runAnalysisOnDir(tmpDir)
      assert.strictEqual(entryPoints.length, 2)
      assert.strictEqual(findings.length, 0)
      assert.strictEqual(sarif?.runs?.[0]?.results?.length, 0)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('reports zero findings for unparsed body inside onParse while tainting request', async () => {
    const { findings, entryPoints, sarif } = await runElysiaAnalysis({
      'on-parse-stage.js': `
        import { Elysia } from 'elysia';
        import { exec } from 'child_process';
        const app = new Elysia()
          .onParse((ctx) => {
            if (ctx.body) {
              exec(ctx.body.raw);
            }
          })
          .onParse(({ request }) => {
            exec(request.url);
          })
          .post('/upload', ({ body }) => {
            exec(body.payload);
          });
      `,
    })
    assert.strictEqual(entryPoints.length, 3)
    assert.strictEqual(findings.length, 4)
    assertSarifMultiset(
      sarif?.runs?.[0]?.results || [],
      expandExecPairs([
        { src: 10, sink: 11, uriSuffix: 'on-parse-stage.js' },
        { src: 13, sink: 14, uriSuffix: 'on-parse-stage.js' },
      ])
    )
  })

  it('unions allowed sources when the same handler is reused across onParse and onBeforeHandle regardless of order', async () => {
    const parseFirst = await runElysiaAnalysis({
      'reuse-parse-first.js': `
        import { Elysia } from 'elysia';
        import { exec } from 'child_process';
        function inspectInput(ctx) {
          if (ctx.body) {
            exec(ctx.body.payload);
          }
        }
        const app = new Elysia()
          .onParse(inspectInput)
          .onBeforeHandle(inspectInput)
          .post('/upload', ({ body }) => {
            return body.payload;
          });
      `,
    })
    const beforeFirst = await runElysiaAnalysis({
      'reuse-before-first.js': `
        import { Elysia } from 'elysia';
        import { exec } from 'child_process';
        function inspectInput(ctx) {
          if (ctx.body) {
            exec(ctx.body.payload);
          }
        }
        const app = new Elysia()
          .onBeforeHandle(inspectInput)
          .onParse(inspectInput)
          .post('/upload', ({ body }) => {
            return body.payload;
          });
      `,
    })
    for (const [label, res, file] of [
      ['onParse->onBeforeHandle', parseFirst, 'reuse-parse-first.js'],
      ['onBeforeHandle->onParse', beforeFirst, 'reuse-before-first.js'],
    ] as const) {
      assert.strictEqual(res.entryPoints.length, 2, `${label} should register 2 deduplicated entrypoints`)
      assert.strictEqual(res.findings.length, 2, `${label} should allow body.payload via onBeforeHandle`)
      assert.ok(
        res.findings.every((f: any) => f.entrypoint?.functionName === 'inspectInput'),
        `${label} findings should belong to inspectInput`
      )
      assertSarifMultiset(
        res.sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ src: 5, sink: 6, uriSuffix: file }])
      )
    }
  })

  it('handles nested and default-value destructured context parameters', async () => {
    const { findings, entryPoints, sarif } = await runElysiaAnalysis({
      'destruct-forms.js': `
        import { Elysia } from 'elysia';
        import { exec } from 'child_process';
        const app = new Elysia()
          .get('/nested', ({ query: { cmd } }) => {
            exec(cmd);
          })
          .get('/default/:id', ({ params = {} }) => {
            exec(params.id);
          })
          .post('/rename', ({ body: payload }) => {
            exec(payload.cmd);
          });
      `,
    })
    assert.strictEqual(entryPoints.length, 3)
    assert.strictEqual(findings.length, 6)
    assertSarifMultiset(
      sarif?.runs?.[0]?.results || [],
      expandExecPairs([
        { src: 5, sink: 6, uriSuffix: 'destruct-forms.js' },
        { src: 8, sink: 9, uriSuffix: 'destruct-forms.js' },
        { src: 11, sink: 12, uriSuffix: 'destruct-forms.js' },
      ])
    )
  })

  it('stops tainting after top-level or bare-block reassignment while isolating const-shadowing blocks', async () => {
    const { findings, entryPoints, sarif } = await runElysiaAnalysis({
      'rebind-deterministic.js': `
        import { Elysia } from 'elysia';
        import { exec } from 'child_process';
        const internalCtx = { query: { cmd: 'safe' }, headers: { 'x-cmd': 'safe' } };
        const app = new Elysia()
          .get('/const-block', (ctx) => {
            exec(ctx.query.before);
            function uncalled() {
              ctx = internalCtx;
            }
            {
              const ctx = internalCtx;
              exec(ctx.query.inConstBlock);
            }
            exec(ctx.query.afterConstBlock);
          })
          .get('/bare-block', (ctx) => {
            {
              ctx = internalCtx;
              exec(ctx.query.inBareBlock);
            }
            exec(ctx.query.afterBareBlock);
          })
          .get('/top-level', (ctx) => {
            ctx = internalCtx;
            exec(ctx.query.after);
            const { query } = ctx;
            exec(query.destructured);
          })
          .get('/destruct-rebind', ({ query }) => {
            query = { cmd: 'safe' };
            exec(query.cmd);
          })
          .get('/destruct-const', ({ query }) => {
            {
              const query = { cmd: 'safe' };
              exec(query.cmd);
            }
            exec(query.afterConst);
          });
      `,
    })
    assert.strictEqual(entryPoints.length, 5)
    assert.strictEqual(findings.length, 6)
    assertSarifMultiset(
      sarif?.runs?.[0]?.results || [],
      expandExecPairs([
        { src: 7, sink: 7, uriSuffix: 'rebind-deterministic.js' },
        { src: 15, sink: 15, uriSuffix: 'rebind-deterministic.js' },
        { src: 34, sink: 39, uriSuffix: 'rebind-deterministic.js' },
      ])
    )
  })

  it('isolates conditional branch reassignment using a runtime-uncertain header guard', async () => {
    const { findings, entryPoints, sarif } = await runElysiaAnalysis({
      'rebind-branch.js': `
        import { Elysia } from 'elysia';
        import { exec } from 'child_process';
        const internalCtx = { query: { cmd: 'safe' } };
        const app = new Elysia().get('/branch', (ctx) => {
          if (ctx.headers['x-use-internal']) {
            ctx = internalCtx;
            exec(ctx.query.inBranch);
          }
          exec(ctx.query.afterBranch);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    const epName = String(entryPoints[0].functionName)
    assert.strictEqual(findings.length, 4, 'afterBranch (line 10) must yield exact 4 findings across path states')
    assert.ok(findings.every((f: any) => f.node?.loc?.start?.line === 10), 'inBranch (line 8) must not taint')
    assert.ok(
      findings.every((f: any) => String(f.entrypoint?.functionName) === epName),
      'all branch findings must belong to the branch entrypoint'
    )
    assertSarifMultiset(
      sarif?.runs?.[0]?.results || [],
      expandExecPairs([
        { src: 10, sink: 10, uriSuffix: 'rebind-branch.js' },
        { src: 10, sink: 10, uriSuffix: 'rebind-branch.js' },
      ])
    )
  })

  it('restores enclosing local helpers across factories and nested groups while isolating same-name helpers', async () => {
    const { findings, entryPoints, sarif } = await runElysiaAnalysis({
      'local-helpers.js': `
        import { Elysia } from 'elysia';
        import { exec } from 'child_process';
        function safeMod(v) { return 'safe'; }
        function sinkMod(v) { exec(v); }
        function factoryA() {
          function safeMod(v) { exec(v); }
          return new Elysia().group('/a', (g) =>
            g.get('/run', ({ query }) => {
              safeMod(query.cmd);
            })
          );
        }
        function factoryB() {
          function sinkMod(v) { return 'safe'; }
          return new Elysia().group('/b', (g) =>
            g.get('/run', ({ query }) => {
              sinkMod(query.cmd);
            })
          );
        }
        factoryA();
        factoryB();
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    assert.strictEqual(findings.length, 2)
    assertSarifMultiset(sarif?.runs?.[0]?.results || [], expandExecPairs([{ src: 9, sink: 7, uriSuffix: 'local-helpers.js' }]))
  })

  it('blocks module-level fallback when a member handler receiver is locally shadowed', async () => {
    const { findings, entryPoints } = await runElysiaAnalysis({
      'shadow-member.js': `
        import { Elysia } from 'elysia';
        import { exec } from 'child_process';
        const handlers = { show(ctx) { exec(ctx.query.cmd); } };
        const app = new Elysia();
        function setup(handlers) {
          app.get('/shadow', handlers.show);
        }
        setup({ show() {} });
      `,
    })
    assert.strictEqual(entryPoints.length, 0)
    assert.strictEqual(findings.length, 0)
  })

  it('matches multiple handlers on the same line with distinct parameter names and spans', async () => {
    const { findings, entryPoints, sarif } = await runElysiaAnalysis({
      'same-line.js': `
        import { Elysia } from 'elysia';
        import { exec } from 'child_process';
        const app = new Elysia();
        app.get('/a', (c) => { exec(c.query.a); }); app.get('/b/:b', (ctx) => { exec(ctx.params.b); });
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    const epNames = entryPoints.map((ep: any) => String(ep.functionName)).sort()
    assert.strictEqual(epNames.length, 2)
    assert.notStrictEqual(epNames[0], epNames[1], 'same-line handlers must have distinct span-based names')
    assert.strictEqual(findings.length, 4)
    const findingEpNames = findings.map((f: any) => String(f.entrypoint?.functionName)).sort()
    assert.deepStrictEqual(findingEpNames, [epNames[0], epNames[0], epNames[1], epNames[1]])
    assertSarifMultiset(
      sarif?.runs?.[0]?.results || [],
      expandExecPairs([
        { src: 5, sink: 5, uriSuffix: 'same-line.js' },
        { src: 5, sink: 5, uriSuffix: 'same-line.js' },
      ])
    )
  })

  it('preserves outer Elysia binding when an uncalled nested function reassigns app', async () => {
    const { findings, entryPoints, sarif } = await runElysiaAnalysis({
      'uncalled-reset.js': `
        import { Elysia } from 'elysia';
        import { exec } from 'child_process';
        let app = new Elysia();
        function reset() {
          app = new OtherFramework();
        }
        app.get('/ok', (ctx) => {
          exec(ctx.query.cmd);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assertSarifMultiset(sarif?.runs?.[0]?.results || [], expandExecPairs([{ src: 9, sink: 9, uriSuffix: 'uncalled-reset.js' }]))
  })

  it('loads and detects Elysia taint flows via standalone taint-flow-elysia pack', async () => {
    const { findings, entryPoints, sarif } = await runElysiaAnalysis(
      {
        'pack.js': `
          import { Elysia } from 'elysia';
          import { exec } from 'child_process';
          const app = new Elysia().get('/pack', ({ headers }) => {
            exec(headers['x-pack-cmd']);
          });
        `,
      },
      { checkerIds: [], checkerPackIds: ['taint-flow-elysia'] }
    )
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_ELYSIA))
    assertSarifMultiset(sarif?.runs?.[0]?.results || [], expandExecPairs([{ src: 4, sink: 5, uriSuffix: 'pack.js' }]))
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
      assertSarifMultiset(sarif?.runs?.[0]?.results || [], expandExecPairs([{ src: 3, sink: 3, uriSuffix: 'express-app.js' }]))
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})
