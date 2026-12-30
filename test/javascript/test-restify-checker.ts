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
const RestifyTaintChecker = require('../../src/checker/taint/js/restify/restify-taint-checker')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')

const {
  CHECKER_ID_RESTIFY,
  TAINT_TAG_NAME_RESTIFY,
  collectRestifyHandlersFromAst,
  isRestifyMemberSource,
  isRestifyCallSource,
} = RestifyTaintChecker

const RULE_CONFIG_JS = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js.json')
const CHECKER_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-config.json')
const CHECKER_PACK_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-pack-config.json')
const RESTIFY_FIXTURE_DIR = path.resolve(__dirname, './fixtures/restify')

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

function parseCode(code: string, filename = '/tmp/restify-unit/app.js'): any {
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
  const checkerIds = options?.checkerIds ?? [CHECKER_ID_RESTIFY]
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

async function runRestifyAnalysis(
  files: Record<string, string>,
  options?: { checkerIds?: string[]; checkerPackIds?: string[] }
): Promise<{
  findings: any[]
  entryPoints: any[]
  sarif: any
}> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-restify-test-'))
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

describe('restify-taint-checker unit tests and config registration', () => {
  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  it('registers only in standalone taint-flow-restify pack without polluting default or inner JS packs', () => {
    const checkerConfig = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8'))
    const restifyEntry = checkerConfig.find((item: any) => item.checkerId === CHECKER_ID_RESTIFY)
    assert.ok(restifyEntry, 'checker-config.json should contain taint_flow_restify_input')
    assert.strictEqual(restifyEntry.checkerPath, 'checker/taint/js/restify/restify-taint-checker.ts')

    const packConfig = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8'))
    const restifyPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-restify')
    assert.ok(
      restifyPack && restifyPack.checkerIds.includes(CHECKER_ID_RESTIFY),
      'checker-pack-config.json should contain taint-flow-restify'
    )

    const defaultPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-javascript-default')
    assert.strictEqual(defaultPack?.checkerIds.includes(CHECKER_ID_RESTIFY), false)

    const innerPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-javascript-inner')
    assert.strictEqual(innerPack?.checkerIds.includes(CHECKER_ID_RESTIFY), false)

    const ruleConfig = JSON.parse(fs.readFileSync(RULE_CONFIG_JS, 'utf8'))
    assert.ok(Array.isArray(ruleConfig) && ruleConfig.some((item: any) => item.checkerIds?.includes(CHECKER_ID_RESTIFY)))
  })

  it('preserves default ExpressTaintChecker checkerId and taintTagName', () => {
    const expressChecker = new ExpressTaintChecker({ getFindings: () => ({}) })
    assert.strictEqual(expressChecker.getCheckerId(), 'taint_flow_express_input')
    assert.strictEqual(expressChecker.taintTagName, 'EXPRESS_INPUT')
  })

  it('collects zero handlers when file does not import restify (including Map.get and custom objects)', () => {
    const ast = parseCode(`
      const map = new Map();
      map.get('k', (req) => exec(req.query.cmd));
      const server = fakeRestify.createServer();
      server.get('/items', (req, res, next) => exec(req.params.id));
      server.use((req, res, next) => exec(req.headers['x-cmd']));
      server.pre((req, res, next) => exec(req.header('x-cmd')));
    `)
    assert.strictEqual(collectRestifyHandlersFromAst(ast).length, 0)
  })

  it('respects lexical scope for shadowed require, parameter shadowing, reassignment, and mixed factory returns', () => {
    const ast = parseCode(`
      const restify = require('restify');
      function shadowedRequire(require) {
        const fake = require('restify');
        const srv = fake.createServer();
        srv.get('/fake-req', (req) => exec(req.query.cmd));
      }
      const server = restify.createServer();
      function configureOther(server) {
        server.get('/shadow', (req) => exec(req.query.cmd));
      }
      function reassignServer() {
        let localSrv = restify.createServer();
        localSrv = new OtherFramework();
        localSrv.use((req) => exec(req.query.cmd));
      }
      function mixedBefore(flag) {
        let selected = new CustomServer();
        if (flag) return selected;
        selected = restify.createServer();
        return selected;
      }
      function mixedAfter(flag) {
        let selected = restify.createServer();
        if (flag) return selected;
        selected = new CustomServer();
        return selected;
      }
      function emptyReturn(flag) {
        if (flag) return;
        return restify.createServer();
      }
      const hoisted = hoistedFactory();
      function hoistedFactory() {
        return restify.createServer();
      }
      mixedBefore(true).get('/mb', (req) => exec(req.query.cmd));
      mixedAfter(true).get('/ma', (req) => exec(req.query.cmd));
      emptyReturn(false).get('/er', (req) => exec(req.query.cmd));
    `)
    // Only hoistedFactory's route is valid; mixedBefore, mixedAfter, emptyReturn, shadowed require/server stay 0
    const handlers = collectRestifyHandlersFromAst(ast)
    assert.strictEqual(handlers.length, 0)
  })

  it('collects routes from hoisted factory declarations and safely terminates recursive factories', () => {
    const hoistedAst = parseCode(`
      const restify = require('restify');
      const hoisted = hoistedFactory();
      function hoistedFactory() {
        return restify.createServer();
      }
      hoisted.get('/hoisted', (req) => exec(req.query.cmd));
    `)
    const hoistedHandlers = collectRestifyHandlersFromAst(hoistedAst)
    assert.strictEqual(hoistedHandlers.length, 1)
    assert.strictEqual(hoistedHandlers[0].method, 'get')

    const hoistedAliasAst = parseCode(`
      const restify = require('restify');
      const make = createApp;
      const server = make();
      function createApp() {
        return restify.createServer();
      }
      server.get('/alias', (req) => exec(req.query.cmd));
    `)
    const hoistedAliasHandlers = collectRestifyHandlersFromAst(hoistedAliasAst)
    assert.strictEqual(hoistedAliasHandlers.length, 1)
    assert.strictEqual(hoistedAliasHandlers[0].method, 'get')

    const declaredBeforeRequireAst = parseCode(`
      function createApp() {
        return restify.createServer();
      }
      const restify = require('restify');
      const server = createApp();
      server.get('/before-req', (req) => exec(req.query.cmd));
    `)
    const beforeReqHandlers = collectRestifyHandlersFromAst(declaredBeforeRequireAst)
    assert.strictEqual(beforeReqHandlers.length, 1)
    assert.strictEqual(beforeReqHandlers[0].method, 'get')

    const recursiveAst = parseCode(`
      const restify = require('restify');
      const a = factA();
      function factA() { return factB(); }
      function factB() { return factA(); }
      a.get('/loop', (req) => exec(req.query.cmd));
    `)
    assert.strictEqual(collectRestifyHandlersFromAst(recursiveAst).length, 0)
  })

  it('treats only middleware methods (use/pre) as chainable server receivers, not HTTP route calls', () => {
    const ast = parseCode(`
      const restify = require('restify');
      const server = restify.createServer();
      server.get('/a', (req) => req.query.a).post('/b', (req) => req.query.b);
      server.use((req, res, next) => next()).pre((req, res, next) => next()).del('/c', (req) => req.query.c);
    `)
    // get('/a') + use + pre + del('/c') = 4; chained .post('/b') after .get() is excluded
    const handlers = collectRestifyHandlersFromAst(ast)
    assert.strictEqual(handlers.length, 4)
    assert.deepStrictEqual(
      handlers.map((h: any) => h.method).sort(),
      ['del', 'get', 'pre', 'use']
    )
  })

  it('fails closed on missing AST location metadata and blocks entrypoint registration without complete span', () => {
    const checker = new RestifyTaintChecker({ getFindings: () => ({}) })
    const makeMemberNode = (loc: Record<string, unknown> | undefined) => ({
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'req' },
      property: { type: 'Identifier', name: 'query' },
      computed: false,
      ...(loc ? { loc } : {}),
    })
    const makeHeaderCallNode = (loc: Record<string, unknown> | undefined) => ({
      type: 'CallExpression',
      callee: {
        type: 'MemberAccess',
        object: { type: 'Identifier', name: 'req' },
        property: { type: 'Identifier', name: 'header' },
        computed: false,
      },
      arguments: [{ type: 'Literal', value: 'x-cmd' }],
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
          param0Name: 'req',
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
      checker.triggerAtFunctionCallAfter(
        null,
        null,
        makeHeaderCallNode({ start: { line: 3, column: 4 }, end: { line: 3, column: 23 }, sourcefile: '/tmp/app.js' }),
        null,
        { fclos: {}, ret: { taint: {} } }
      )
      assert.strictEqual(calls.length, 2, 'complete loc positive controls should invoke markTaintSource')

      // Missing startCol and missing endCol must fail closed
      checker.triggerAtMemberAccess(
        null,
        null,
        makeMemberNode({ start: { line: 2 }, end: { line: 2, column: 13 }, sourcefile: '/tmp/app.js' }),
        null,
        info
      )
      checker.triggerAtFunctionCallAfter(
        null,
        null,
        makeHeaderCallNode({ start: { line: 3, column: 4 }, end: { line: 3 }, sourcefile: '/tmp/app.js' }),
        null,
        { fclos: {}, ret: { taint: {} } }
      )
      assert.strictEqual(calls.length, 2, 'missing startCol/endCol must fail closed')

      // Incomplete handler span must prevent both scope and entrypoint registration
      const badFnNoStartCol = {
        type: 'FunctionDefinition',
        parameters: [{ type: 'Identifier', name: 'req' }],
        loc: { start: { line: 1 }, end: { line: 3, column: 1 }, sourcefile: '/tmp/bad.js' },
      }
      assert.strictEqual((checker as any).registerHandlerScope('/tmp/bad.js', { handlerName: 'bad' }, badFnNoStartCol), false)
      assert.strictEqual(checker.handlerScopesByFile.has('/tmp/bad.js'), false)
    } finally {
      IntroduceTaint.markTaintSource = origMarkTaintSource
      Config.analyzer = origAnalyzer
      Config.entryPointMode = origMode
    }
  })

  it('matches Restify member and call taint sources precisely without false positives', () => {
    const memberSources = [
      'req.params',
      'req.params.id',
      'req.query',
      'req.query.cmd',
      'req.body',
      'req.body.cmd',
      'req.headers',
      "req.headers['x-input']",
      'req.url',
      'req.username',
      'req.authorization',
      'req.authorization.credentials',
      'req.files',
      'req.files.upload.name',
      'req.rawBody',
    ]
    for (const expr of memberSources) {
      const ast = parseCode(`function f(req, res, next) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `expected return node for ${expr}`)
      assert.strictEqual(isRestifyMemberSource(retNode, 'req'), true, `expected member taint source: ${expr}`)
    }

    const callSources = ["req.header('x-cmd')", 'req.href()', 'req.getHref()', 'req.path()', 'req.getPath()', 'req.getQuery()']
    for (const expr of callSources) {
      const ast = parseCode(`function f(req, res, next) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `expected return node for ${expr}`)
      assert.strictEqual(isRestifyCallSource(retNode, 'req'), true, `expected call taint source: ${expr}`)
    }

    const safeExprs = ['res.send', 'req.method', 'req.server', 'req.log', 'req.id', 'other.query.cmd']
    for (const expr of safeExprs) {
      const ast = parseCode(`function f(req, res, next) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `expected return node for ${expr}`)
      assert.strictEqual(isRestifyMemberSource(retNode, 'req'), false)
      assert.strictEqual(isRestifyCallSource(retNode, 'req'), false)
    }
  })

  it('collects all 7 HTTP methods, object path configs, handler chains, arrays, use/pre, and factory servers', () => {
    const ast = parseCode(`
      const restify = require('restify');
      function makeSrv() {
        const s = restify.createServer();
        return s;
      }
      const server = makeSrv();
      const mw = (req, res, next) => next();
      server.pre(mw);
      server.use(restify.plugins.bodyParser());
      server.use((req, res, next) => next());
      server.get('/g', (req, res, next) => next());
      server.post({ path: '/p', version: '1.0.0' }, mw, (req, res, next) => next());
      server.put('/u', [(req, res, next) => next()]);
      server.patch('/pa', (req, res, next) => next());
      server.del('/d', (req, res, next) => next());
      server.head('/h', (req, res, next) => next());
      server.opts('/o', (req, res, next) => next());
    `)
    assert.strictEqual(collectRestifyHandlersFromAst(ast).length, 10)
  })

  it('clears entryPoints, handlerScopesByFile, and seenHandlerKeys when reusing the same checker instance', () => {
    const checker = new RestifyTaintChecker({ getFindings: () => ({}) })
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
      const firstCode = `const restify = require('restify'); const s = restify.createServer(); s.get('/a', function h(req) { return req.query.a; });`
      const secondCode = `const restify = require('restify'); const s = restify.createServer(); s.post('/b', function h2(req) { return req.body.b; });`
      const a1 = makeAnalyzer('/tmp/reuse/first.js', firstCode)
      // Pre-populate stale state directly to verify reset clears all three structures
      checker.handlerScopesByFile.set('/tmp/reuse/stale.js', [])
      ;(checker as any).seenHandlerKeys.add('/tmp/reuse/stale.js::1:0-1:10')
      checker.triggerAtStartOfAnalyze(a1)
      assert.strictEqual(a1.entryPoints.length, 1)
      assert.strictEqual(checker.handlerScopesByFile.has('/tmp/reuse/stale.js'), false)
      assert.strictEqual((checker as any).seenHandlerKeys.has('/tmp/reuse/stale.js::1:0-1:10'), false)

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

describe('restify-taint-checker end-to-end taint analysis (JsAnalyzer + SARIF)', function () {
  this.timeout(30000)

  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  it('analyzes fixtures/restify/cjs-server.js with exact SARIF multiset assertions', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-restify-cjs-'))
    try {
      fs.copyFileSync(path.join(RESTIFY_FIXTURE_DIR, 'cjs-server.js'), path.join(tmpDir, 'cjs-server.js'))
      const { findings, entryPoints, sarif } = await runAnalysisOnDir(tmpDir)
      assert.strictEqual(entryPoints.length, 12)
      assert.strictEqual(findings.length, 23)
      assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_RESTIFY))
      assertSarifMultiset(
        sarif?.runs?.[0]?.results || [],
        expandExecPairs(
          [
            { src: 84, sink: 21, uriSuffix: 'cjs-server.js' },
            { src: 25, sink: 25, uriSuffix: 'cjs-server.js' },
            { src: 30, sink: 30, uriSuffix: 'cjs-server.js' },
            { src: 37, sink: 37, uriSuffix: 'cjs-server.js' },
            { src: 42, sink: 42, uriSuffix: 'cjs-server.js' },
            { src: 47, sink: 47, uriSuffix: 'cjs-server.js' },
            { src: 53, sink: 53, uriSuffix: 'cjs-server.js' },
            { src: 64, sink: 64, uriSuffix: 'cjs-server.js' },
            { src: 69, sink: 69, uriSuffix: 'cjs-server.js' },
            { src: 74, sink: 74, uriSuffix: 'cjs-server.js' },
            { src: 79, sink: 79, uriSuffix: 'cjs-server.js' },
          ],
          [{ src: 59, sink: 59, rule: 'eval', attr: ['NodejsExec'], uriSuffix: 'cjs-server.js' }]
        )
      )
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('analyzes fixtures/restify/esm-server.js with exact SARIF multiset assertions', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-restify-esm-'))
    try {
      fs.copyFileSync(path.join(RESTIFY_FIXTURE_DIR, 'esm-server.js'), path.join(tmpDir, 'esm-server.js'))
      const { findings, entryPoints, sarif } = await runAnalysisOnDir(tmpDir)
      assert.strictEqual(entryPoints.length, 4)
      assert.strictEqual(findings.length, 13)
      assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_RESTIFY))
      assertSarifMultiset(
        sarif?.runs?.[0]?.results || [],
        expandExecPairs(
          [
            { src: 16, sink: 16, uriSuffix: 'esm-server.js' },
            { src: 20, sink: 21, uriSuffix: 'esm-server.js' },
            { src: 20, sink: 22, uriSuffix: 'esm-server.js' },
            { src: 20, sink: 23, uriSuffix: 'esm-server.js' },
            { src: 20, sink: 24, uriSuffix: 'esm-server.js' },
            { src: 38, sink: 34, uriSuffix: 'esm-server.js' },
          ],
          [{ src: 29, sink: 29, rule: 'eval', attr: ['NodejsExec'], uriSuffix: 'esm-server.js' }]
        )
      )
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('analyzes real TypeScript fixture fixtures/restify/ts-server.ts with exact SARIF multiset assertions', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-restify-ts-'))
    try {
      fs.copyFileSync(path.join(RESTIFY_FIXTURE_DIR, 'ts-server.ts'), path.join(tmpDir, 'ts-server.ts'))
      const { findings, entryPoints, sarif } = await runAnalysisOnDir(tmpDir)
      assert.strictEqual(entryPoints.length, 3)
      assert.strictEqual(findings.length, 6)
      assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_RESTIFY))
      assertSarifMultiset(
        sarif?.runs?.[0]?.results || [],
        expandExecPairs(
          [
            { src: 9, sink: 9, uriSuffix: 'ts-server.ts' },
            { src: 14, sink: 16, uriSuffix: 'ts-server.ts' },
          ],
          [
            { src: 14, sink: 17, rule: 'res.send', attr: ['NodejsResponseWrite'], uriSuffix: 'ts-server.ts' },
            { src: 22, sink: 22, rule: 'eval', attr: ['NodejsExec'], uriSuffix: 'ts-server.ts' },
          ]
        )
      )
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('reports zero findings on fixtures/restify/negative-cases.js', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-restify-neg-'))
    try {
      fs.copyFileSync(path.join(RESTIFY_FIXTURE_DIR, 'negative-cases.js'), path.join(tmpDir, 'negative-cases.js'))
      const { findings, entryPoints, sarif } = await runAnalysisOnDir(tmpDir)
      assert.strictEqual(entryPoints.length, 1)
      assert.strictEqual(findings.length, 0)
      assert.strictEqual(sarif?.runs?.[0]?.results?.length, 0)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('stops tainting after top-level or bare-block reassignment while isolating const-shadowing blocks', async () => {
    const { findings, entryPoints, sarif } = await runRestifyAnalysis({
      'rebind-deterministic.js': `
        const restify = require('restify');
        const { exec } = require('child_process');
        const server = restify.createServer();
        server.use(restify.plugins.queryParser());
        const internalReq = { query: { cmd: 'safe' }, header: () => 'safe' };
        server.get('/const-block', (req, res, next) => {
          exec(req.query.before);
          function uncalled() {
            req = internalReq;
          }
          {
            const req = internalReq;
            exec(req.query.inConstBlock);
          }
          exec(req.query.afterConstBlock);
          return next();
        });
        server.get('/bare-block', (req, res, next) => {
          {
            req = internalReq;
            exec(req.query.inBareBlock);
          }
          exec(req.query.afterBareBlock);
          return next();
        });
        server.get('/top-level', (req, res, next) => {
          req = internalReq;
          exec(req.query.after);
          exec(req.header('x-after'));
          const { query } = req;
          exec(query.destructured);
          return next();
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 3)
    const perEntryCounts = entryPoints.map((ep: any) => ({
      line: ep.funcLocStart,
      count: findings.filter((f: any) => f.entrypoint?.funcLocStart === ep.funcLocStart).length,
    }))
    assert.deepStrictEqual(
      perEntryCounts.sort((a: any, b: any) => a.line - b.line),
      [
        { line: 7, count: 4 },
        { line: 19, count: 0 },
        { line: 27, count: 0 },
      ]
    )
    assertSarifMultiset(
      sarif?.runs?.[0]?.results || [],
      expandExecPairs([
        { src: 8, sink: 8, uriSuffix: 'rebind-deterministic.js' },
        { src: 16, sink: 16, uriSuffix: 'rebind-deterministic.js' },
      ])
    )
  })

  it('isolates conditional branch reassignment using a runtime-uncertain header guard', async () => {
    const { findings, entryPoints } = await runRestifyAnalysis({
      'rebind-branch.js': `
        const restify = require('restify');
        const { exec } = require('child_process');
        const server = restify.createServer();
        server.use(restify.plugins.queryParser());
        const internalReq = { query: { cmd: 'safe' }, header: () => 'safe' };
        server.get('/branch', (req, res, next) => {
          if (req.header('x-use-internal')) {
            req = internalReq;
            exec(req.query.inBranch);
          }
          exec(req.query.afterBranch);
          return next();
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.ok(findings.every((f: any) => f.node?.loc?.start?.line === 12), 'inBranch (line 10) must not taint')
    assert.ok(findings.length >= 2, 'afterBranch (line 12) must remain tainted along the untaken branch')
  })

  it('restores enclosing local helpers for synthesized handlers and isolates module vs local same-name helpers', async () => {
    const { findings, entryPoints, sarif } = await runRestifyAnalysis({
      'local-helpers.js': `
        const restify = require('restify');
        const { exec } = require('child_process');
        function safeMod(v) { return 'safe'; }
        function sinkMod(v) { exec(v); }
        function factoryA() {
          const srv = restify.createServer();
          srv.use(restify.plugins.queryParser());
          function safeMod(v) { exec(v); }
          srv.get('/a', function h(req) { safeMod(req.query.cmd); });
          return srv;
        }
        function factoryB() {
          const srv = restify.createServer();
          srv.use(restify.plugins.queryParser());
          function sinkMod(v) { return 'safe'; }
          srv.get('/b', function h(req) { sinkMod(req.query.cmd); });
          return srv;
        }
        factoryA();
        factoryB();
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    // Only factoryA's handler (line 10) calling local safeMod (line 9) reaches exec(v)
    assert.strictEqual(findings.length, 2)
    assertSarifMultiset(sarif?.runs?.[0]?.results || [], expandExecPairs([{ src: 10, sink: 9, uriSuffix: 'local-helpers.js' }]))
  })

  it('blocks module-level fallback when a member handler receiver is locally shadowed', async () => {
    const { findings, entryPoints } = await runRestifyAnalysis({
      'shadow-member.js': `
        const restify = require('restify');
        const { exec } = require('child_process');
        const handlers = { show(req) { exec(req.query.cmd); } };
        const server = restify.createServer();
        function setup(handlers) {
          server.get('/shadow', handlers.show);
        }
        setup({ show() {} });
      `,
    })
    assert.strictEqual(entryPoints.length, 0)
    assert.strictEqual(findings.length, 0)
  })

  it('matches multiple handlers on the same line with distinct parameter names and spans', async () => {
    const { findings, entryPoints, sarif } = await runRestifyAnalysis({
      'same-line.js': `
        const restify = require('restify');
        const { exec } = require('child_process');
        const server = restify.createServer();
        server.use(restify.plugins.queryParser());
        server.get('/a', (request) => { exec(request.query.a); }); server.get('/b', (req) => { exec(req.params.b); });
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    const epNames = entryPoints.map((ep: any) => String(ep.functionName)).sort()
    assert.strictEqual(epNames.length, 2)
    assert.notStrictEqual(epNames[0], epNames[1], 'same-line handlers must have distinct span-based names')
    assert.strictEqual(findings.length, 4)
    // Assert each distinct same-line handler owns exactly 2 findings (no cross-attribution or cancellation)
    const findingEpNames = findings.map((f: any) => String(f.entrypoint?.functionName)).sort()
    assert.deepStrictEqual(findingEpNames, [epNames[0], epNames[0], epNames[1], epNames[1]])
    assertSarifMultiset(
      sarif?.runs?.[0]?.results || [],
      expandExecPairs([
        { src: 6, sink: 6, uriSuffix: 'same-line.js' },
        { src: 6, sink: 6, uriSuffix: 'same-line.js' },
      ])
    )
  })

  it('preserves outer Restify binding when an uncalled nested function reassigns server', async () => {
    const { findings, entryPoints, sarif } = await runRestifyAnalysis({
      'uncalled-reset.js': `
        const restify = require('restify');
        const { exec } = require('child_process');
        let server = restify.createServer();
        server.use(restify.plugins.queryParser());
        function reset() {
          server = new OtherFramework();
        }
        server.get('/ok', (req) => {
          exec(req.query.cmd);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assertSarifMultiset(sarif?.runs?.[0]?.results || [], expandExecPairs([{ src: 10, sink: 10, uriSuffix: 'uncalled-reset.js' }]))
  })

  it('loads and detects Restify taint flows via standalone taint-flow-restify pack', async () => {
    const { findings, entryPoints, sarif } = await runRestifyAnalysis(
      {
        'pack.js': `
          const restify = require('restify');
          const { exec } = require('child_process');
          const server = restify.createServer();
          server.get('/pack', (req) => {
            exec(req.header('x-pack-cmd'));
          });
        `,
      },
      { checkerIds: [], checkerPackIds: ['taint-flow-restify'] }
    )
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_RESTIFY))
    assertSarifMultiset(sarif?.runs?.[0]?.results || [], expandExecPairs([{ src: 6, sink: 6, uriSuffix: 'pack.js' }]))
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
