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
const AdonisTaintChecker = require('../../src/checker/taint/js/adonis/adonis-taint-checker')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')

const {
  CHECKER_ID_ADONIS,
  TAINT_TAG_NAME_ADONIS,
  ADONIS_REQUEST_SOURCE_METHODS,
  collectAdonisHandlersFromAst,
  isAdonisCtxMemberSource,
  extractAccessChain,
  getParam0Name,
  collectValidCtxRootRoles,
  analyzeCaseBodyExit,
  hasSwitchBreak,
} = AdonisTaintChecker

const RULE_CONFIG_JS = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js.json')
const CHECKER_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-config.json')
const CHECKER_PACK_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-pack-config.json')
const ADONIS_FIXTURE_DIR = path.resolve(__dirname, './fixtures/adonis')

interface SavedConfig {
  analyzer: unknown
  language: unknown
  entryPointMode: unknown
  ruleConfigFile: unknown
  maindirPrefix: unknown
  checkerIds: unknown
  checkerPackIds: unknown
  reportDir: unknown
  preprocessReady: boolean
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
    reportDir: Config.reportDir,
    preprocessReady: BasicRuleHandler.getPreprocessReady(),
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
  Config.reportDir = prev.reportDir
  BasicRuleHandler.setPreprocessReady(prev.preprocessReady)
}

function parseCode(code: string, filename = '/tmp/adonis-unit/app.js'): any {
  const cache = new Map<string, string[]>()
  cache.set(filename, code.split(/\n/))
  return Parser.parseSingleFile(filename, { language: 'javascript', sourcefile: filename }, cache)
}

async function runAnalysisOnDir(
  targetDir: string,
  options?: { checkerIds?: string[]; checkerPackIds?: string[] }
): Promise<{
  analyzer: any
  resultManager: any
  findings: any[]
  entryPoints: any[]
  executedEntryPoints: any[]
  sarif: any
}> {
  const checkerIds = options?.checkerIds ?? [CHECKER_ID_ADONIS]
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
    analyzer,
    resultManager,
    findings,
    entryPoints: analyzer.entryPoints || [],
    executedEntryPoints: analyzer.getEntryPointMetrics ? analyzer.getEntryPointMetrics() : [],
    sarif,
  }
}

async function runAdonisAnalysis(
  files: Record<string, string>,
  options?: { checkerIds?: string[]; checkerPackIds?: string[] }
): Promise<{
  analyzer: any
  resultManager: any
  findings: any[]
  entryPoints: any[]
  executedEntryPoints: any[]
  sarif: any
}> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-adonis-test-'))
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

function assertExecutedEntryPoints(executed: any[], expectedCounts: Record<string, number>): void {
  const actual: Record<string, number> = {}
  for (const m of executed) {
    if (m?.skipped) continue
    const fn = String(m?.function || '')
    assert.ok(fn.length > 0, 'Executed entrypoint metric must carry function name')
    actual[fn] = (actual[fn] || 0) + 1
  }
  const sortKeys = (obj: Record<string, number>) =>
    Object.fromEntries(Object.entries(obj).sort(([a], [b]) => a.localeCompare(b)))
  assert.deepStrictEqual(sortKeys(actual), sortKeys(expectedCounts))
}

function assertSarifMultiset(results: any[], expected: ExpectedSarifItem[]): void {
  const checkEp = expected.some((item) => item.ep !== undefined)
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
    assert.strictEqual(result.entrypoint?.framework, 'adonis', 'SARIF entrypoint.framework should be adonis')
    const item: ExpectedSarifItem = {
      src: Number(srcLoc?.region?.startLine),
      sink: Number(sinkLoc?.region?.startLine),
      rule: String(result.sinkInfo?.sinkRule || ''),
      attr: Array.isArray(result.sinkInfo?.sinkAttribute)
        ? [...result.sinkInfo.sinkAttribute].map(String)
        : result.sinkInfo?.sinkAttribute
          ? [String(result.sinkInfo.sinkAttribute)]
          : [],
      uriSuffix,
    }
    if (checkEp) {
      item.ep = String(result.entrypoint?.functionName || '')
    }
    return item
  })

  assert.deepStrictEqual(normalizeSarifItems(actual), normalizeSarifItems(expected))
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

describe('AdonisJS taint checker', () => {
  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  describe('configuration and registration', () => {
    it('registers taint_flow_adonis_input in checker-config and standalone pack only', () => {
      const checkers = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8')) as Array<{
        checkerId: string
        checkerPath: string
      }>
      const adonisEntry = checkers.find((c) => c.checkerId === CHECKER_ID_ADONIS)
      assert.ok(adonisEntry, 'checker-config.json must register taint_flow_adonis_input')
      assert.strictEqual(adonisEntry.checkerPath, 'checker/taint/js/adonis/adonis-taint-checker.ts')

      const packs = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8')) as Array<{
        checkerPackId: string
        checkerIds: string[]
      }>
      const adonisPack = packs.find((p) => p.checkerPackId === 'taint-flow-adonis')
      assert.ok(adonisPack, 'checker-pack-config.json must register taint-flow-adonis')
      assert.deepStrictEqual(adonisPack.checkerIds, [CHECKER_ID_ADONIS, 'callgraph', 'sanitizer'])

      const defaultPack = packs.find((p) => p.checkerPackId === 'taint-flow-javascript-default')
      const innerPack = packs.find((p) => p.checkerPackId === 'taint-flow-javascript-inner')
      assert.ok(defaultPack && !defaultPack.checkerIds.includes(CHECKER_ID_ADONIS))
      assert.ok(innerPack && !innerPack.checkerIds.includes(CHECKER_ID_ADONIS))
    })

    it('subclasses ExpressTaintChecker and preserves Express defaults', () => {
      const mockResultManager = { newFinding: () => {}, getFindings: () => ({}) }
      const expressChecker = new ExpressTaintChecker(mockResultManager)
      assert.strictEqual(expressChecker.getCheckerId(), 'taint_flow_express_input')
      assert.strictEqual(expressChecker.taintTagName, 'EXPRESS_INPUT')

      const adonisChecker = new AdonisTaintChecker(mockResultManager)
      assert.ok(adonisChecker instanceof ExpressTaintChecker)
      assert.strictEqual(adonisChecker.getCheckerId(), CHECKER_ID_ADONIS)
      assert.strictEqual(adonisChecker.taintTagName, TAINT_TAG_NAME_ADONIS)
      assert.strictEqual(adonisChecker.taintTagName, 'ADONIS_INPUT')
    })

    it('overrides triggerAtIdentifier as an explicit no-op', () => {
      const origFn = IntroduceTaint.introduceTaintAtIdentifier
      let called = false
      IntroduceTaint.introduceTaintAtIdentifier = () => {
        called = true
      }
      try {
        Config.analyzer = 'JavaScriptAnalyzer'
        const checker = new AdonisTaintChecker({ newFinding: () => {}, getFindings: () => ({}) })
        checker.triggerAtIdentifier({}, {}, {}, {}, { res: {} })
        assert.strictEqual(called, false)
      } finally {
        IntroduceTaint.introduceTaintAtIdentifier = origFn
      }
    })

    it('is idempotent across repeated triggerAtStartOfAnalyze calls', () => {
      const code = [
        "import router from '@adonisjs/core/services/router'",
        "router.get('/idem', (ctx) => ctx.request.input('a'))",
      ].join('\n')
      const ast = parseCode(code, '/tmp/idem.js')
      const checker = new AdonisTaintChecker({ newFinding: () => {}, getFindings: () => ({}) })
      const fnNode = ast.body[1].expression.arguments[1]
      const fakeFclos = { vtype: 'fclos', parent: { qid: '/tmp/idem' }, ast: { node: fnNode } }
      const fakeAnalyzer: any = {
        entryPoints: [{ functionName: 'otherCheckerEntry' }],
        fileManager: { '/tmp/idem.js': { astNode: ast } },
        topScope: {
          context: {
            funcs: { '/tmp/idem.f': fakeFclos },
            modules: { members: new Map([['/tmp/idem.js', { parent: { qid: '/tmp/idem' } }]]) },
          },
        },
      }
      Config.analyzer = 'JavaScriptAnalyzer'
      Config.entryPointMode = 'SELF_COLLECT'
      checker.triggerAtStartOfAnalyze(fakeAnalyzer)
      assert.strictEqual(fakeAnalyzer.entryPoints.length, 2)
      checker.triggerAtStartOfAnalyze(fakeAnalyzer)
      assert.strictEqual(fakeAnalyzer.entryPoints.length, 2, 'Double init must not duplicate entrypoints')
      assert.strictEqual(fakeAnalyzer.entryPoints[0].functionName, 'otherCheckerEntry')
    })
  })

  describe('static helpers and precision boundaries', () => {
    it('exports all 22 AdonisJS request source methods', () => {
      const required = [
        'input',
        'qs',
        'body',
        'all',
        'only',
        'except',
        'param',
        'params',
        'header',
        'headers',
        'cookie',
        'plainCookie',
        'encryptedCookie',
        'cookiesList',
        'raw',
        'url',
        'completeUrl',
        'ip',
        'ips',
        'file',
        'files',
        'allFiles',
      ]
      assert.strictEqual(ADONIS_REQUEST_SOURCE_METHODS.size, required.length)
      for (const method of required) {
        assert.ok(ADONIS_REQUEST_SOURCE_METHODS.has(method), `Missing source method: ${method}`)
      }
    })

    it('distinguishes real member sources from bare headers method refs and raw metadata', () => {
      const matchCases = [
        'function h(ctx) { return ctx.params }',
        'function h(ctx) { return ctx.params.id }',
        "function h(ctx) { return ctx['params'].id }",
        'function h(ctx) { return ctx.request.request.url }',
        'function h(ctx) { return ctx.request.request.headers }',
        "function h(ctx) { return ctx.request.request.headers['x-cmd'] }",
        'function h(ctx) { return ctx.request.request.rawHeaders }',
      ]
      for (const src of matchCases) {
        const arg = getReturnArgument(parseCode(src))
        assert.strictEqual(isAdonisCtxMemberSource(arg, 'ctx'), true, `Expected source match for: ${src}`)
      }

      const rejectCases = [
        'function h(ctx) { return ctx.request.headers }',
        'function h(ctx) { return ctx.request.request }',
        'function h(ctx) { return ctx.request.request.socket }',
        'function h(ctx) { return ctx.request.request.httpVersion }',
        'function h(ctx) { return ctx.request.request.complete }',
        'function h(ctx) { return ctx.request.method }',
        'function h(ctx) { return ctx.response.send }',
        'function h(ctx, params) { return ctx[params] }',
        'function h(ctx, headers) { return ctx.request[headers] }',
        'function h(other) { return other.params.id }',
      ]
      for (const src of rejectCases) {
        const arg = getReturnArgument(parseCode(src))
        assert.strictEqual(isAdonisCtxMemberSource(arg, 'ctx'), false, `Expected non-source for: ${src}`)
      }
    })

    it('rejects cyclic ASTs and missing, NaN, Infinity, float, negative, or inverted spans', () => {
      const cyclic: any = { type: 'MemberAccess', property: { type: 'Identifier', name: 'x' } }
      cyclic.object = cyclic
      assert.strictEqual(extractAccessChain(cyclic), undefined)

      const cyclicUnit: any = { type: 'CompileUnit', body: [] }
      cyclicUnit.body.push(cyclicUnit)
      assert.deepStrictEqual(collectAdonisHandlersFromAst(cyclicUnit, '/tmp/cyclic.js').handlers, [])

      const badLocs = [
        { start: { line: 1, column: 1 }, end: { line: 1 } },
        { start: { line: Number.NaN, column: 1 }, end: { line: 1, column: 5 } },
        { start: { line: 1, column: Number.POSITIVE_INFINITY }, end: { line: 1, column: 5 } },
        { start: { line: 1.5, column: 1 }, end: { line: 2, column: 5 } },
        { start: { line: 0, column: 0 }, end: { line: 1, column: 5 } },
        { start: { line: 1, column: -1 }, end: { line: 1, column: 5 } },
        { start: { line: 3, column: 1 }, end: { line: 2, column: 5 } },
        { start: { line: 2, column: 10 }, end: { line: 2, column: 5 } },
      ]
      for (const loc of badLocs) {
        const mockFn: any = {
          type: 'FunctionDefinition',
          parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'ctx' } }],
          body: {
            type: 'ScopedStatement',
            body: [{ type: 'Identifier', name: 'ctx', loc }],
          },
        }
        assert.strictEqual(getParam0Name(mockFn), 'ctx')
        assert.strictEqual(collectValidCtxRootRoles(mockFn, 'ctx').size, 0, `Invalid span must fail closed: ${JSON.stringify(loc)}`)
      }
    })

    it('enforces CJS .default contract, static computed keys, and rejects invalid controller tuples', () => {
      const code = `
        import router from '@adonisjs/core/services/router'
        class ItemsController {
          index(ctx) { return ctx.request.all() }
        }
        function show(ctx) { return ctx.params.id }
        const varPath = '/dynamic-var'
        const get = 'not-a-method'
        router.get('/items', [ItemsController, 'index'])
        router['get']('/items/:id', show)
        router.get(varPath, (ctx) => ctx.request.url())
        router.route('/multi', ['GET', 'POST'], (ctx) => ctx.request.raw())
        router[get]('/bad-computed', (ctx) => ctx.request.input('x'))
        function shadow(router) {
          router.get('/skip', (ctx) => ctx.request.input('a'))
        }
        const FakeController = { store: (ctx) => ctx.request.input('b') }
        router.post('/fake-ctrl', [FakeController, 'store'])
      `
      const { handlers } = collectAdonisHandlersFromAst(parseCode(code), '/tmp/unit.js')
      assert.deepStrictEqual(
        handlers.map((h: any) => h.handlerName || h.fnNode?.name),
        ['ItemsController.index', 'show', handlers[2].fnNode.name, handlers[3].fnNode.name]
      )
      assert.deepStrictEqual(
        handlers.map((h: any) => h.method),
        ['get', 'get', 'get', 'route']
      )

      // Bare CJS namespace object and destructured unbound route method must be rejected
      const badCjs = `
        const ns = require('@adonisjs/core/services/router')
        const { get: routeGet } = require('@adonisjs/core/services/router')
        ns.get('/bare', (ctx) => ctx.request.input('a'))
        routeGet('/unbound', (ctx) => ctx.request.input('b'))
      `
      assert.deepStrictEqual(collectAdonisHandlersFromAst(parseCode(badCjs), '/tmp/bad-cjs.js').handlers, [])

      // Explicit `.default` CJS interop and dynamic-key rejection on `.default`
      const cjsInterop = `
        const ns = require('@adonisjs/core/services/router')
        const defaultKey = 'default'
        const badRouter = ns[defaultKey]
        badRouter.get('/bad', (ctx) => ctx.request.input('a'))
        ns['default'].post('/good', (ctx) => ctx.request.input('b'))
      `
      const cjsRes = collectAdonisHandlersFromAst(parseCode(cjsInterop), '/tmp/cjs-interop.js')
      assert.strictEqual(cjsRes.handlers.length, 1)
      assert.strictEqual(cjsRes.handlers[0].method, 'post')

      // Non-Adonis module must yield zero handlers
      const nonAdonis = `
        import router from 'other-router'
        router.get('/x', (ctx) => ctx.request.input('a'))
      `
      assert.deepStrictEqual(collectAdonisHandlersFromAst(parseCode(nonAdonis), '/tmp/non.js').handlers, [])
    })

    it('merges conditional router aliases conservatively during route collection', () => {
      const code = `
        import router from '@adonisjs/core/services/router'
        let r = {}
        if (Math.random() > 0.5) {
          r = router
        } else {
          r = {}
        }
        r.get('/one-branch-router', (ctx) => ctx.request.input('a'))

        let dead = router
        if (Math.random() > 0.5) {
          dead = {}
        } else {
          dead = {}
        }
        dead.get('/both-safe', (ctx) => ctx.request.input('b'))
      `
      const { handlers } = collectAdonisHandlersFromAst(parseCode(code), '/tmp/cf-router.js')
      assert.strictEqual(handlers.length, 1, 'One-branch router must survive merge; both-branches safe must be killed')
      assert.strictEqual(handlers[0].method, 'get')
    })

    it('preserves full function/controller identities and multi-candidate unions across branches', () => {
      const sameReplace = `
        import router from '@adonisjs/core/services/router'
        function oldHandler(ctx) { return ctx.request.input('old') }
        function newHandler(ctx) { return ctx.request.input('new') }
        let selected = oldHandler
        if (Math.random() > 0.5) {
          selected = newHandler
        } else {
          selected = newHandler
        }
        router.get('/both-new', selected)
      `
      const resSame = collectAdonisHandlersFromAst(parseCode(sameReplace), '/tmp/merge-same.js')
      assert.deepStrictEqual(
        resSame.handlers.map((h: any) => h.fnNode?.id?.name || h.handlerName),
        ['newHandler']
      )

      const diffCandidates = `
        import router from '@adonisjs/core/services/router'
        function handlerA(ctx) { return ctx.request.input('a') }
        function handlerB(ctx) { return ctx.request.input('b') }
        let chosen = handlerA
        if (Math.random() > 0.5) {
          chosen = handlerA
        } else {
          chosen = handlerB
        }
        router.get('/both-diff', chosen)
      `
      const resDiff = collectAdonisHandlersFromAst(parseCode(diffCandidates), '/tmp/merge-diff.js')
      assert.deepStrictEqual(
        resDiff.handlers.map((h: any) => h.fnNode?.id?.name || h.handlerName).sort(),
        ['handlerA', 'handlerB']
      )

      const noElse = `
        import router from '@adonisjs/core/services/router'
        function initialH(ctx) { return ctx.request.input('i') }
        function overrideH(ctx) { return ctx.request.input('o') }
        let target = initialH
        if (Math.random() > 0.5) {
          target = overrideH
        }
        router.get('/no-else', target)
      `
      const resNoElse = collectAdonisHandlersFromAst(parseCode(noElse), '/tmp/merge-noelse.js')
      assert.deepStrictEqual(
        resNoElse.handlers.map((h: any) => h.fnNode?.id?.name || h.handlerName).sort(),
        ['initialH', 'overrideH']
      )

      const ctrlReplace = `
        import router from '@adonisjs/core/services/router'
        class OldCtrl {
          store(ctx) { return ctx.request.input('old') }
        }
        class NewCtrl {
          store(ctx) { return ctx.request.input('new') }
        }
        let ActiveCtrl = OldCtrl
        if (Math.random() > 0.5) {
          ActiveCtrl = NewCtrl
        } else {
          ActiveCtrl = NewCtrl
        }
        router.post('/ctrl', [ActiveCtrl, 'store'])
      `
      const resCtrl = collectAdonisHandlersFromAst(parseCode(ctrlReplace), '/tmp/merge-ctrl.js')
      assert.strictEqual(resCtrl.handlers.length, 1)
      assert.strictEqual(resCtrl.handlers[0].handlerName, 'ActiveCtrl.store')
      assert.strictEqual(
        resCtrl.handlers[0].fnNode?.loc?.start?.line,
        7,
        'Merged controller must point to NewCtrl.store (line 7), not OldCtrl.store'
      )

      const blockShadow = `
        import router from '@adonisjs/core/services/router'
        function outerH(ctx) { return ctx.request.input('outer') }
        function innerH(ctx) { return ctx.request.input('inner') }
        let selected = outerH
        {
          const selected = innerH
          void selected
        }
        router.get('/shadow-ok', selected)
      `
      const resShadow = collectAdonisHandlersFromAst(parseCode(blockShadow), '/tmp/merge-shadow.js')
      assert.strictEqual(resShadow.handlers.length, 1)
      assert.strictEqual(resShadow.handlers[0].fnNode?.id?.name, 'outerH')
    })

    it('propagates switch fallthrough for ScopeFrame router aliases and isolates on break', () => {
      const code = `
        import router from '@adonisjs/core/services/router'
        let rFt = {}
        switch (process.env.MODE) {
          case 'a':
            rFt = router
          case 'b':
            rFt.get('/fallthrough', (ctx) => ctx.request.input('ft'))
            break
          default:
            break
        }
        let rBrk = {}
        switch (process.env.MODE) {
          case 'a':
            rBrk = router
            break
          case 'b':
            rBrk.get('/isolated', (ctx) => ctx.request.input('iso'))
            break
          default:
            break
        }
      `
      const { handlers } = collectAdonisHandlersFromAst(parseCode(code), '/tmp/sw-router.js')
      assert.strictEqual(handlers.length, 1, 'Fallthrough must collect /fallthrough; break must isolate /isolated')
      assert.strictEqual(handlers[0].fnNode?.loc?.start?.line, 8)
    })

    it('captures break-site router state on conditional break and guards cyclic/deep switch ASTs', () => {
      const condBreakCode = `
        import router from '@adonisjs/core/services/router'
        const fallbackRouter = { get: () => {} }
        let selected = fallbackRouter
        switch (process.env.MODE) {
          case 'enabled':
            selected = router
            if (process.env.USE_ROUTER) {
              break
            }
            selected = fallbackRouter
            break
          default:
            selected = fallbackRouter
        }
        selected.get('/cond-break', (ctx) => ctx.request.input('cb'))

        let aborted = fallbackRouter
        switch (process.env.MODE) {
          case 'ret':
            if (process.env.ABORT) {
              aborted = router
              throw new Error('abort')
            }
            aborted = fallbackRouter
            break
          default:
            aborted = fallbackRouter
        }
        aborted.get('/after-throw', (ctx) => ctx.request.input('ab'))
      `
      const { handlers } = collectAdonisHandlersFromAst(parseCode(condBreakCode), '/tmp/sw-cond-break.js')
      assert.strictEqual(handlers.length, 1, 'Conditional break must keep router; thrown branch must not leak')
      assert.strictEqual(handlers[0].fnNode?.loc?.start?.line, 16)

      // P2-1: cyclic and deep AST guards + continue classification
      const contNode: any = { type: 'ContinueStatement' }
      assert.strictEqual(analyzeCaseBodyExit([contNode]), 'abrupt')
      const cyclicBlock: any = { type: 'ScopedStatement', body: [] }
      cyclicBlock.body.push(cyclicBlock)
      assert.strictEqual(analyzeCaseBodyExit(cyclicBlock), 'fallthrough')
      assert.strictEqual(hasSwitchBreak(cyclicBlock), false)

      let deep: any = { type: 'BreakStatement' }
      for (let i = 0; i < 250; i++) {
        deep = { type: 'ScopedStatement', body: [deep] }
      }
      assert.strictEqual(analyzeCaseBodyExit(deep), 'fallthrough')
      assert.strictEqual(hasSwitchBreak(deep), false)

      // Direct production switch-walker cycle and depth termination tests
      const cyclicSwitchBlock: any = { type: 'ScopedStatement', body: [] }
      cyclicSwitchBlock.body.push(cyclicSwitchBlock)
      const cyclicSwitch: any = {
        type: 'SwitchStatement',
        discriminant: { type: 'Identifier', name: 'x' },
        cases: [{ type: 'CaseClause', test: { type: 'Literal', value: 'a' }, body: cyclicSwitchBlock }],
      }
      const cyclicSwitchUnit: any = {
        type: 'CompileUnit',
        body: [
          {
            type: 'ImportExpression',
            from: { type: 'Literal', value: '@adonisjs/core/services/router' },
            local: { type: 'Identifier', name: 'r' },
          },
          cyclicSwitch,
        ],
      }
      assert.deepStrictEqual(collectAdonisHandlersFromAst(cyclicSwitchUnit, '/tmp/cyclic-sw.js').handlers, [])

      const deepSwitch: any = {
        type: 'SwitchStatement',
        discriminant: { type: 'Identifier', name: 'x' },
        cases: [{ type: 'CaseClause', test: { type: 'Literal', value: 'a' }, body: deep }],
      }
      const deepSwitchUnit: any = {
        type: 'CompileUnit',
        body: [
          {
            type: 'ImportExpression',
            from: { type: 'Literal', value: '@adonisjs/core/services/router' },
            local: { type: 'Identifier', name: 'r' },
          },
          deepSwitch,
        ],
      }
      assert.deepStrictEqual(collectAdonisHandlersFromAst(deepSwitchUnit, '/tmp/deep-sw.js').handlers, [])

      const mockFnWithCyclicSwitch: any = {
        type: 'FunctionDefinition',
        parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'ctx' } }],
        body: { type: 'ScopedStatement', body: [cyclicSwitch, deepSwitch] },
      }
      assert.strictEqual(collectValidCtxRootRoles(mockFnWithCyclicSwitch, 'ctx').size, 0)
    })

    it('prevents block-local router shadows from leaking through switch break snapshots', () => {
      const code = `
        import router from '@adonisjs/core/services/router'
        const fallbackRouter = { get: () => {} }

        let outerSafe = fallbackRouter
        switch (process.env.MODE) {
          case 'a': {
            const outerSafe = router
            break
          }
          default:
            break
        }
        outerSafe.get('/must-not-leak', (ctx) => ctx.request.input('leak'))

        let outerNested = fallbackRouter
        switch (process.env.MODE) {
          case 'a': {
            const outerNested = router
            {
              if (process.env.FLAG) {
                break
              }
            }
          }
          default:
            break
        }
        outerNested.get('/must-not-leak-nested', (ctx) => ctx.request.input('leak2'))

        let outerReal = router
        switch (process.env.MODE) {
          case 'a': {
            const outerReal = fallbackRouter
            break
          }
          default:
            break
        }
        outerReal.get('/must-keep-real', (ctx) => ctx.request.input('keep'))
      `
      const { handlers } = collectAdonisHandlersFromAst(parseCode(code), '/tmp/sw-block-shadow.js')
      assert.strictEqual(handlers.length, 1, 'Only outerReal route must be collected; block-local shadows must not leak')
      assert.strictEqual(handlers[0].fnNode?.loc?.start?.line, 40)
    })
  })

  describe('end-to-end analysis and production SARIF output', () => {
    it('analyzes standalone taint-flow-adonis pack and verifies real outputFindings() disk SARIF', async () => {
      const { resultManager, entryPoints, sarif } = await runAnalysisOnDir(ADONIS_FIXTURE_DIR, {
        checkerIds: [],
        checkerPackIds: ['taint-flow-adonis'],
      })

      assert.strictEqual(entryPoints.length, 22, 'Should register 22 verified AdonisJS entrypoints (0 non-Adonis)')
      const results = sarif?.runs?.[0]?.results || []
      assert.strictEqual(results.length, 43, 'Exact total SARIF rule results across all fixtures')

      assertPerEntryPointCounts(results, {
        // v5-cjs-interop.js (2)
        '<anonymousFunc_6_28_9_2>': 2,
        // v6-cjs-interop.js (4)
        '<anonymousFunc_8_29_11_2>': 2,
        '<anonymousFunc_13_35_17_2>': 2,
        // ts-app.ts (7)
        'OrdersController.create': 4,
        '<anonymousFunc_22_29_25_2>': 2,
        '<anonymousFunc_27_30_30_2>': 1,
        // v5-esm-app.js (5)
        '<anonymousFunc_4_25_8_2>': 2,
        '<anonymousFunc_10_24_14_2>': 2,
        '<anonymousFunc_17_23_20_4>': 1,
        // v6-esm-app.js (25)
        namedGetHandler: 2,
        'UsersController.store': 4,
        '<anonymousFunc_27_23_31_2>': 2,
        '<anonymousFunc_33_24_37_2>': 2,
        '<anonymousFunc_39_26_42_2>': 2,
        '<anonymousFunc_44_20_47_2>': 2,
        '<anonymousFunc_49_41_52_2>': 2,
        '<anonymousFunc_55_38_58_2>': 2,
        '<anonymousFunc_61_31_71_4>': 2,
        '<anonymousFunc_72_27_75_4>': 1,
        '<anonymousFunc_78_20_78_71>': 2,
        '<anonymousFunc_78_93_78_144>': 2,
      })

      const expected = expandExecPairs(
        [
          // v5-cjs-interop.js
          { ep: '<anonymousFunc_6_28_9_2>', src: 7, sink: 8, uriSuffix: 'v5-cjs-interop.js' },
          // v6-cjs-interop.js
          { ep: '<anonymousFunc_8_29_11_2>', src: 9, sink: 10, uriSuffix: 'v6-cjs-interop.js' },
          { ep: '<anonymousFunc_13_35_17_2>', src: 14, sink: 16, uriSuffix: 'v6-cjs-interop.js' },
          // ts-app.ts
          { ep: 'OrdersController.create', src: 11, sink: 13, uriSuffix: 'ts-app.ts' },
          { ep: 'OrdersController.create', src: 10, sink: 15, uriSuffix: 'ts-app.ts' },
          { ep: '<anonymousFunc_22_29_25_2>', src: 23, sink: 24, uriSuffix: 'ts-app.ts' },
          // v5-esm-app.js
          { ep: '<anonymousFunc_4_25_8_2>', src: 5, sink: 7, uriSuffix: 'v5-esm-app.js' },
          { ep: '<anonymousFunc_10_24_14_2>', src: 11, sink: 13, uriSuffix: 'v5-esm-app.js' },
          // v6-esm-app.js
          { ep: 'namedGetHandler', src: 15, sink: 17, uriSuffix: 'v6-esm-app.js' },
          { ep: 'UsersController.store', src: 6, sink: 7, uriSuffix: 'v6-esm-app.js' },
          { ep: 'UsersController.store', src: 5, sink: 9, uriSuffix: 'v6-esm-app.js' },
          { ep: '<anonymousFunc_27_23_31_2>', src: 28, sink: 30, uriSuffix: 'v6-esm-app.js' },
          { ep: '<anonymousFunc_33_24_37_2>', src: 34, sink: 36, uriSuffix: 'v6-esm-app.js' },
          { ep: '<anonymousFunc_39_26_42_2>', src: 40, sink: 41, uriSuffix: 'v6-esm-app.js' },
          { ep: '<anonymousFunc_44_20_47_2>', src: 45, sink: 46, uriSuffix: 'v6-esm-app.js' },
          { ep: '<anonymousFunc_49_41_52_2>', src: 50, sink: 51, uriSuffix: 'v6-esm-app.js' },
          { ep: '<anonymousFunc_55_38_58_2>', src: 56, sink: 57, uriSuffix: 'v6-esm-app.js' },
          { ep: '<anonymousFunc_61_31_71_4>', src: 69, sink: 70, uriSuffix: 'v6-esm-app.js' },
          { ep: '<anonymousFunc_78_20_78_71>', src: 78, sink: 78, uriSuffix: 'v6-esm-app.js' },
          { ep: '<anonymousFunc_78_93_78_144>', src: 78, sink: 78, uriSuffix: 'v6-esm-app.js' },
        ],
        [
          {
            ep: '<anonymousFunc_27_30_30_2>',
            src: 28,
            sink: 29,
            rule: 'eval',
            attr: ['NodejsExec'],
            uriSuffix: 'ts-app.ts',
          },
          {
            ep: '<anonymousFunc_17_23_20_4>',
            src: 18,
            sink: 19,
            rule: 'eval',
            attr: ['NodejsExec'],
            uriSuffix: 'v5-esm-app.js',
          },
          {
            ep: '<anonymousFunc_72_27_75_4>',
            src: 73,
            sink: 74,
            rule: 'eval',
            attr: ['NodejsExec'],
            uriSuffix: 'v6-esm-app.js',
          },
        ]
      )

      assertSarifMultiset(results, expected)

      // Production TaintOutputStrategy.outputFindings() disk report verification
      const tmpReportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-adonis-report-'))
      try {
        Config.reportDir = tmpReportDir
        const outputStrategy = new TaintOutputStrategy()
        outputStrategy.outputFindings(resultManager, 'adonis-report.sarif.json', Config, null)
        const reportPath = path.join(tmpReportDir, 'adonis-report.sarif.json')
        assert.ok(fs.existsSync(reportPath), 'outputFindings() must write SARIF report to disk')
        const diskSarif = JSON.parse(fs.readFileSync(reportPath, 'utf8'))
        assertSarifMultiset(diskSarif?.runs?.[0]?.results || [], expected)
      } finally {
        fs.rmSync(tmpReportDir, { recursive: true, force: true })
      }
    })

    it('executes negative-cases.js cleanly with 1 entrypoint and 0 findings; 0 entrypoints on non-adonis-app.js', async () => {
      const negSrc = fs.readFileSync(path.join(ADONIS_FIXTURE_DIR, 'negative-cases.js'), 'utf8')
      const neg = await runAdonisAnalysis({ 'negative-cases.js': negSrc })
      assert.strictEqual(neg.entryPoints.length, 1, 'negative-cases.js must register exactly 1 entrypoint')
      assert.strictEqual(neg.entryPoints[0].functionName, '<anonymousFunc_11_30_41_2>')
      assertExecutedEntryPoints(neg.executedEntryPoints, { '<anonymousFunc_11_30_41_2>': 1 })
      assert.strictEqual(neg.findings.length, 0)
      assert.strictEqual(neg.sarif?.runs?.[0]?.results?.length || 0, 0)

      const nonSrc = fs.readFileSync(path.join(ADONIS_FIXTURE_DIR, 'non-adonis-app.js'), 'utf8')
      const non = await runAdonisAnalysis({ 'non-adonis-app.js': nonSrc })
      assert.strictEqual(non.entryPoints.length, 0)
      assertExecutedEntryPoints(non.executedEntryPoints, {})
      assert.strictEqual(non.findings.length, 0)
      assert.strictEqual(non.sarif?.runs?.[0]?.results?.length || 0, 0)
    })

    it('covers remaining request source methods with valid :id route parameter', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import router from '@adonisjs/core/services/router'",
        'router.post("/more/:id", (ctx) => {',
        '  const a = String(ctx.request.all().cmd || "")',
        '  exec(a)',
        '  const b = String(ctx.request.params().id || "")',
        '  exec(b)',
        '  const c = String(ctx.request.cookiesList().session || "")',
        '  exec(c)',
        '  const d = String(ctx.request.url() || "")',
        '  exec(d)',
        '  const e = String(ctx.request.ips()[0] || "")',
        '  exec(e)',
        '  const f = String(ctx.request.file("upload")?.clientName || "")',
        '  exec(f)',
        '  const g = String(ctx.request.files("uploads")[0]?.clientName || "")',
        '  exec(g)',
        '  const h = String(ctx.request.allFiles().doc?.clientName || "")',
        '  exec(h)',
        '})',
      ].join('\n')
      const { sarif } = await runAdonisAnalysis({ 'more-sources.js': code })
      const results = sarif?.runs?.[0]?.results || []
      assert.strictEqual(results.length, 16, '8 request source methods x 2 exec rules = 16 findings')
      assertSarifMultiset(
        results,
        expandExecPairs([
          { src: 4, sink: 5, uriSuffix: 'more-sources.js' },
          { src: 6, sink: 7, uriSuffix: 'more-sources.js' },
          { src: 8, sink: 9, uriSuffix: 'more-sources.js' },
          { src: 10, sink: 11, uriSuffix: 'more-sources.js' },
          { src: 12, sink: 13, uriSuffix: 'more-sources.js' },
          { src: 14, sink: 15, uriSuffix: 'more-sources.js' },
          { src: 16, sink: 17, uriSuffix: 'more-sources.js' },
          { src: 18, sink: 19, uriSuffix: 'more-sources.js' },
        ])
      )
    })

    it('merges loop, switch, and try/catch/finally CtxRoles accurately with positive and negative controls', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import router from '@adonisjs/core/services/router'",
        'router.get("/cf-pos", (ctx) => {',
        '  let r1 = { input: () => "init" }',
        '  for (let i = 0; i < 2; i++) {',
        '    r1 = ctx.request',
        '  }',
        '  exec(String(r1.input("a")))',
        '  let r2 = { input: () => "init" }',
        '  switch (ctx.request.header("x-mode")) {',
        '    case "a": r2 = ctx.request; break',
        '    default: r2 = { input: () => "safe" }',
        '  }',
        '  exec(String(r2.input("b")))',
        '  let r3 = { input: () => "init" }',
        '  try {',
        '    r3 = ctx.request',
        '  } catch (_err) {',
        '    r3 = { input: () => "fallback" }',
        '  }',
        '  exec(String(r3.input("c")))',
        '})',
        'router.get("/cf-neg", (ctx) => {',
        '  let d = ctx.request',
        '  do {',
        '    d = { input: () => "safe-do" }',
        '  } while (ctx.request.header("x-loop"))',
        '  exec(String(d.input("d")))',
        '  let f = ctx.request',
        '  try {',
        '    f = ctx.request',
        '  } finally {',
        '    f = { input: () => "safe-finally" }',
        '  }',
        '  exec(String(f.input("e")))',
        '})',
      ].join('\n')
      const { entryPoints, executedEntryPoints, sarif } = await runAdonisAnalysis({ 'control-flow.js': code })
      assert.strictEqual(entryPoints.length, 2)
      assertExecutedEntryPoints(executedEntryPoints, {
        '<anonymousFunc_3_23_22_2>': 1,
        '<anonymousFunc_23_23_36_2>': 1,
      })
      const results = sarif?.runs?.[0]?.results || []
      assert.strictEqual(results.length, 6, 'cf-pos has 3 tainted exec sinks x 2 rules = 6; cf-neg has 0')
      assertPerEntryPointCounts(results, {
        '<anonymousFunc_3_23_22_2>': 6,
      })
      assertSarifMultiset(
        results,
        expandExecPairs([
          { ep: '<anonymousFunc_3_23_22_2>', src: 8, sink: 8, uriSuffix: 'control-flow.js' },
          { ep: '<anonymousFunc_3_23_22_2>', src: 14, sink: 14, uriSuffix: 'control-flow.js' },
          { ep: '<anonymousFunc_3_23_22_2>', src: 21, sink: 21, uriSuffix: 'control-flow.js' },
        ])
      )
    })

    it('handles switch fallthrough, break isolation, safe overwrite after fallthrough, and no-default in CtxRoles', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import router from '@adonisjs/core/services/router'",
        'router.get("/sw-pos", (ctx) => {',
        '  let rFt = { input: () => "safe" }',
        '  switch (ctx.request.header("x-ft")) {',
        '    case "a":',
        '      rFt = ctx.request',
        '    case "b":',
        '      exec(String(rFt.input("ft")))',
        '      break',
        '    default:',
        '      break',
        '  }',
        '  let rNoDef = ctx.request',
        '  switch (ctx.request.header("x-nodef")) {',
        '    case "x":',
        '      rNoDef = { input: () => "safe-x" }',
        '      break',
        '  }',
        '  exec(String(rNoDef.input("nodef")))',
        '})',
        'router.get("/sw-neg", (ctx) => {',
        '  let rIso = { input: () => "safe" }',
        '  switch (ctx.request.header("x-iso")) {',
        '    case "a":',
        '      rIso = ctx.request',
        '      break',
        '    case "b":',
        '      exec(String(rIso.input("iso")))',
        '      break',
        '    default:',
        '      break',
        '  }',
        '  let rKill = { input: () => "safe" }',
        '  switch (ctx.request.header("x-kill")) {',
        '    case "a":',
        '      rKill = ctx.request',
        '    case "b":',
        '      rKill = { input: () => "safe-b" }',
        '      break',
        '    default:',
        '      rKill = { input: () => "safe-def" }',
        '      break',
        '  }',
        '  exec(String(rKill.input("kill")))',
        '})',
      ].join('\n')
      const { entryPoints, executedEntryPoints, sarif } = await runAdonisAnalysis({ 'switch-ft.js': code })
      assert.strictEqual(entryPoints.length, 2)
      assertExecutedEntryPoints(executedEntryPoints, {
        '<anonymousFunc_3_23_21_2>': 1,
        '<anonymousFunc_22_23_46_2>': 1,
      })
      const results = sarif?.runs?.[0]?.results || []
      assert.strictEqual(results.length, 4, 'sw-pos: fallthrough (2) + no-default (2); sw-neg: 0')
      assertSarifMultiset(
        results,
        expandExecPairs([
          { ep: '<anonymousFunc_3_23_21_2>', src: 9, sink: 9, uriSuffix: 'switch-ft.js' },
          { ep: '<anonymousFunc_3_23_21_2>', src: 20, sink: 20, uriSuffix: 'switch-ft.js' },
        ])
      )
    })

    it('preserves exact conditional break state in CtxRoles while isolating safe, return, and continue paths', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import router from '@adonisjs/core/services/router'",
        'router.get("/cb-pos", (ctx) => {',
        '  let r = { input: () => "safe-init" }',
        '  switch (ctx.request.header("x-mode")) {',
        '    case "a":',
        '      r = ctx.request',
        '      if (ctx.request.header("x-early")) {',
        '        break',
        '      }',
        '      r = { input: () => "safe-after" }',
        '      break',
        '    default:',
        '      r = { input: () => "safe-def" }',
        '  }',
        '  exec(String(r.input("cb")))',
        '})',
        'router.get("/cb-neg", (ctx) => {',
        '  let rSafe = ctx.request',
        '  switch (ctx.request.header("x-safe")) {',
        '    case "a":',
        '      if (ctx.request.header("x-early")) {',
        '        rSafe = { input: () => "safe-1" }',
        '        break',
        '      }',
        '      rSafe = { input: () => "safe-2" }',
        '      break',
        '    default:',
        '      rSafe = { input: () => "safe-def" }',
        '  }',
        '  exec(String(rSafe.input("safe")))',
        '  let rRet = { input: () => "safe-init" }',
        '  switch (ctx.request.header("x-ret")) {',
        '    case "a":',
        '      if (ctx.request.header("x-abort")) {',
        '        rRet = ctx.request',
        '        return',
        '      }',
        '      rRet = { input: () => "safe-normal" }',
        '      break',
        '    default:',
        '      rRet = { input: () => "safe-def" }',
        '  }',
        '  exec(String(rRet.input("ret")))',
        '  let rCont = { input: () => "safe-init" }',
        '  for (let i = 0; i < 1; i++) {',
        '    switch (ctx.request.header("x-cont")) {',
        '      case "a":',
        '        if (ctx.request.header("x-skip")) {',
        '          rCont = ctx.request',
        '          continue',
        '        }',
        '        rCont = { input: () => "safe-normal" }',
        '        break',
        '      default:',
        '        rCont = { input: () => "safe-def" }',
        '    }',
        '    exec(String(rCont.input("cont")))',
        '  }',
        '})',
      ].join('\n')
      const { entryPoints, executedEntryPoints, sarif } = await runAdonisAnalysis({ 'switch-cond-break.js': code })
      assert.strictEqual(entryPoints.length, 2)
      assertExecutedEntryPoints(executedEntryPoints, {
        '<anonymousFunc_3_23_17_2>': 1,
        '<anonymousFunc_18_23_60_2>': 1,
      })
      const results = sarif?.runs?.[0]?.results || []
      assert.strictEqual(results.length, 2, 'cb-pos must report 2 exec findings; cb-neg must report 0')
      assertSarifMultiset(
        results,
        expandExecPairs([{ ep: '<anonymousFunc_3_23_17_2>', src: 16, sink: 16, uriSuffix: 'switch-cond-break.js' }])
      )
    })

    it('prevents block-local request shadows from leaking or clobbering across switch break snapshots', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import router from '@adonisjs/core/services/router'",
        'router.get("/sb-neg", (ctx) => {',
        '  let req = { input: () => "safe-outer" }',
        '  switch (ctx.request.header("x-mode")) {',
        '    case "a": {',
        '      const req = ctx.request',
        '      break',
        '    }',
        '    case "b": {',
        '      const req = ctx.request',
        '      {',
        '        if (ctx.request.header("x-nested")) {',
        '          break',
        '        }',
        '      }',
        '      break',
        '    }',
        '    default:',
        '      break',
        '  }',
        '  exec(String(req.input("safe")))',
        '})',
        'router.get("/sb-pos", (ctx) => {',
        '  let req = ctx.request',
        '  switch (ctx.request.header("x-mode")) {',
        '    case "a": {',
        '      const req = { input: () => "safe-inner" }',
        '      break',
        '    }',
        '    default:',
        '      break',
        '  }',
        '  exec(String(req.input("keep")))',
        '})',
      ].join('\n')
      const { entryPoints, executedEntryPoints, sarif } = await runAdonisAnalysis({ 'switch-block-shadow.js': code })
      assert.strictEqual(entryPoints.length, 2)
      assertExecutedEntryPoints(executedEntryPoints, {
        '<anonymousFunc_3_23_23_2>': 1,
        '<anonymousFunc_24_23_35_2>': 1,
      })
      const results = sarif?.runs?.[0]?.results || []
      assert.strictEqual(results.length, 2, 'sb-neg must have 0 findings; sb-pos must retain outer request (2 findings)')
      assertSarifMultiset(
        results,
        expandExecPairs([{ ep: '<anonymousFunc_24_23_35_2>', src: 34, sink: 34, uriSuffix: 'switch-block-shadow.js' }])
      )
    })

    it('executes replacement handler cleanly after same-kind branch merge (function -> function)', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import router from '@adonisjs/core/services/router'",
        'function oldSafeHandler(_ctx) {',
        '  exec("echo safe")',
        '}',
        'function newTaintedHandler(ctx) {',
        '  exec(String(ctx.request.input("cmd")))',
        '}',
        'let selected = oldSafeHandler',
        'if (process.env.USE_NEW) {',
        '  selected = newTaintedHandler',
        '} else {',
        '  selected = newTaintedHandler',
        '}',
        'router.get("/selected", selected)',
      ].join('\n')
      const { entryPoints, executedEntryPoints, sarif } = await runAdonisAnalysis({ 'branch-fn.js': code })
      assert.strictEqual(entryPoints.length, 1)
      assert.strictEqual(entryPoints[0].functionName, 'selected')
      assertExecutedEntryPoints(executedEntryPoints, { selected: 1 })
      const results = sarif?.runs?.[0]?.results || []
      assert.strictEqual(results.length, 2)
      assertSarifMultiset(results, expandExecPairs([{ ep: 'selected', src: 7, sink: 7, uriSuffix: 'branch-fn.js' }]))
    })

    it('resolves group referenced callbacks and declaration-site closures with same-name helper contrast', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import router from '@adonisjs/core/services/router'",
        'function registerTaintingGroup() {',
        '  function pick(val) { return val }',
        '  function handleTaint(ctx) {',
        '    exec(String(pick(ctx.request.input("cmd"))))',
        '  }',
        '  router.group(() => {',
        '    router.get("/taint", handleTaint)',
        '  }).prefix("/v1")',
        '}',
        'function registerSafeGroup() {',
        '  function pick(_val) { return "safe-const" }',
        '  function handleSafe(ctx) {',
        '    exec(String(pick(ctx.request.input("cmd"))))',
        '  }',
        '  router.group(() => {',
        '    router.get("/safe", handleSafe)',
        '  }).prefix("/v2")',
        '}',
        'function outerSafeScope() {',
        '  function transform(_val) { return "safe-outer" }',
        '  function declaredOuter(ctx) {',
        '    exec(String(transform(ctx.request.input("cmd"))))',
        '  }',
        '  function innerTaintScope() {',
        '    function transform(val) { return val }',
        '    router.get("/cross-layer-safe", declaredOuter)',
        '  }',
        '  innerTaintScope()',
        '}',
        'function registerReferencedGroup() {',
        '  router.get("/ref-group", (ctx) => {',
        '    exec(String(ctx.request.input("ref")))',
        '  })',
        '}',
        'router.group(registerReferencedGroup).prefix("/ref")',
        'registerTaintingGroup()',
        'registerSafeGroup()',
        'outerSafeScope()',
      ].join('\n')
      const { entryPoints, executedEntryPoints, sarif } = await runAdonisAnalysis({ 'closure-group.js': code })
      assert.strictEqual(entryPoints.length, 4)
      assertExecutedEntryPoints(executedEntryPoints, {
        handleTaint: 1,
        handleSafe: 1,
        declaredOuter: 1,
        '<anonymousFunc_33_28_35_4>': 1,
      })
      const results = sarif?.runs?.[0]?.results || []
      assertPerEntryPointCounts(results, {
        handleTaint: 2,
        '<anonymousFunc_33_28_35_4>': 2,
      })
    })

    it('invalidates aliases reassigned across both branches and respects nested function shadowing', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import router from '@adonisjs/core/services/router'",
        'router.get("/branch-kill", (ctx) => {',
        '  let req = ctx.request',
        '  if (ctx.request.header("x-use-internal")) {',
        '    req = { input: () => "safe-a" }',
        '  } else {',
        '    req = { input: () => "safe-b" }',
        '  }',
        '  exec(String(req.input("cmd")))',
        '  const inner = (ctx) => {',
        '    exec(String(ctx.request.input("nested")))',
        '  }',
        '  inner({ request: { input: () => "safe-nested" } })',
        '})',
      ].join('\n')
      const { entryPoints, executedEntryPoints, findings, sarif } = await runAdonisAnalysis({
        'branch-kill.js': code,
      })
      assert.strictEqual(entryPoints.length, 1, 'branch-kill.js must register exactly 1 entrypoint')
      assert.strictEqual(entryPoints[0].functionName, '<anonymousFunc_3_28_15_2>')
      assertExecutedEntryPoints(executedEntryPoints, { '<anonymousFunc_3_28_15_2>': 1 })
      assert.strictEqual(findings.length, 0)
      assert.strictEqual(sarif?.runs?.[0]?.results?.length || 0, 0)
    })

    it('preserves Express taint checker analysis with EXPRESS_INPUT tag', async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-express-reg-'))
      try {
        const cfgFile = path.join(tmpDir, 'express-rules.json')
        const baseRules = JSON.parse(fs.readFileSync(RULE_CONFIG_JS, 'utf8'))
        const expressRules = [
          {
            ...baseRules[0],
            entrypoints: [{ filePath: 'express-app.js', functionName: 'handle', attribute: 'HTTP' }],
          },
        ]
        fs.writeFileSync(cfgFile, JSON.stringify(expressRules, null, 2), 'utf8')
        fs.writeFileSync(
          path.join(tmpDir, 'express-app.js'),
          [
            "const { exec } = require('child_process')",
            'function handle(req, res) {',
            '  exec(req.query.cmd)',
            "  res.send('ok')",
            '}',
            'module.exports = { handle }',
          ].join('\n'),
          'utf8'
        )
        Config.analyzer = 'JavaScriptAnalyzer'
        Config.language = 'javascript'
        Config.entryPointMode = 'ONLY_CUSTOM'
        Config.ruleConfigFile = cfgFile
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
          ruleConfigFile: cfgFile,
          maindirPrefix: tmpDir,
        })
        await analyzer.analyzeProject(tmpDir)
        const findings = analyzer.getCheckerManager().resultManager.getFindings()?.taintflow || []
        assert.strictEqual(findings.length, 2, 'Express regression check should detect req.query.cmd on both exec rules')
        assert.ok(
          findings.every((f: any) => f.type === 'taint_flow_express_input' && f.kind === 'EXPRESS_INPUT'),
          'Express findings must retain taint_flow_express_input type and EXPRESS_INPUT kind'
        )
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true })
      }
    })
  })
})
