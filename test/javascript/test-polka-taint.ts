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
const entryPointConfig = require('../../src/engine/analyzer/common/entrypoint/current-entrypoint')
const ExpressTaintChecker = require('../../src/checker/taint/js/express/express-taint-checker')
const PolkaTaintChecker = require('../../src/checker/taint/js/polka/polka-taint-checker')

const {
  CHECKER_ID_POLKA,
  TAINT_TAG_NAME_POLKA,
  POLKA_CORE_REQ_SOURCE_PREFIXES,
  POLKA_MIDDLEWARE_REQ_SOURCE_PREFIXES,
  POLKA_REQ_SOURCE_PREFIXES,
  collectPolkaHandlersFromAst,
  collectValidReqRootSpans,
  isPolkaReqMemberSource,
  extractAccessChain,
  getMemberPropertyName,
  rhsCarriesReq,
  extractSpan,
} = PolkaTaintChecker

const RULE_CONFIG_JS = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js.json')
const CHECKER_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-config.json')
const CHECKER_PACK_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-pack-config.json')
const POLKA_FIXTURE_DIR = path.resolve(__dirname, './fixtures/polka')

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
  if (typeof prev.ruleConfigFile === 'string' && prev.ruleConfigFile !== '') {
    BasicRuleHandler.initRules()
  }
}

function parseCode(code: string, filename = '/tmp/polka-unit/app.js'): any {
  const cache = new Map<string, string[]>()
  cache.set(filename, code.split(/\n/))
  return Parser.parseSingleFile(filename, { language: 'javascript', sourcefile: filename }, cache)
}

async function runAnalysisOnDir(
  targetDir: string,
  options?: {
    checkerIds?: string[]
    checkerPackIds?: string[]
    ruleConfigFile?: string
    entryPointMode?: string
    reportDir?: string
  }
): Promise<{
  analyzer: any
  resultManager: any
  findings: any[]
  entryPoints: any[]
  executedEntryPoints: any[]
  sarif: any
}> {
  const checkerIds = options?.checkerIds ?? [CHECKER_ID_POLKA]
  const checkerPackIds = options?.checkerPackIds ?? []
  const ruleConfigFile = options?.ruleConfigFile ?? RULE_CONFIG_JS
  const entryPointMode = options?.entryPointMode ?? 'SELF_COLLECT'

  Config.analyzer = 'JavaScriptAnalyzer'
  Config.language = 'javascript'
  Config.entryPointMode = entryPointMode
  Config.ruleConfigFile = ruleConfigFile
  Config.maindirPrefix = targetDir
  Config.checkerIds = checkerIds
  Config.checkerPackIds = checkerPackIds
  if (options?.reportDir) {
    Config.reportDir = options.reportDir
  }

  const outputStrategyAutoRegister = new OutputStrategyAutoRegister()
  outputStrategyAutoRegister.autoRegisterAllStrategies()

  BasicRuleHandler.setPreprocessReady(false)
  BasicRuleHandler.initRules()

  const analyzer = new JsAnalyzer({
    ...Config,
    language: 'javascript',
    analyzer: 'JavaScriptAnalyzer',
    entryPointMode,
    checkerIds,
    checkerPackIds,
    ruleConfigFile,
    maindirPrefix: targetDir,
    ...(options?.reportDir ? { reportDir: options.reportDir } : {}),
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

async function runPolkaAnalysis(
  files: Record<string, string>,
  options?: { checkerIds?: string[]; checkerPackIds?: string[]; reportDir?: string }
): Promise<{
  analyzer: any
  resultManager: any
  findings: any[]
  entryPoints: any[]
  executedEntryPoints: any[]
  sarif: any
}> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-polka-test-'))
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
  entries: Array<{ ep?: string; src: number; sink: number; uriSuffix: string }>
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
  return out
}

function extractActualSarifItems(results: any[]): ExpectedSarifItem[] {
  return results.map((r: any) => {
    const loc = r?.locations?.[0]?.physicalLocation
    const uri = String(loc?.artifactLocation?.uri || '').replace(/\\/g, '/')
    const uriSuffix = path.posix.basename(uri)
    const sink = Number(loc?.region?.startLine)
    const steps = r?.codeFlows?.[0]?.threadFlows?.[0]?.locations || []
    assert.ok(steps.length >= 2, 'SARIF codeFlows should contain source and sink locations')
    const srcLoc = steps[0]?.location?.physicalLocation
    const lastLoc = steps[steps.length - 1]?.location?.physicalLocation
    const srcUri = String(srcLoc?.artifactLocation?.uri || '').replace(/\\/g, '/')
    const lastUri = String(lastLoc?.artifactLocation?.uri || '').replace(/\\/g, '/')
    assert.ok(srcUri.length > 0, 'SARIF first codeFlow URI must be present')
    assert.ok(lastUri.length > 0, 'SARIF last codeFlow URI must be present')
    assert.strictEqual(path.posix.basename(srcUri), uriSuffix, 'SARIF first codeFlow URI must match sink file')
    assert.strictEqual(path.posix.basename(lastUri), uriSuffix, 'SARIF last codeFlow URI must match sink file')
    assert.strictEqual(lastLoc?.region?.startLine, sink, 'SARIF last step line should match sink location line')
    assert.ok(String(srcLoc?.region?.snippet?.text || '').includes('SOURCE:'), 'SARIF first step must include SOURCE:')
    assert.ok(String(lastLoc?.region?.snippet?.text || '').includes('SINK:'), 'SARIF last step must include SINK:')
    assert.strictEqual(r?.entrypoint?.framework, 'polka', 'SARIF entrypoint.framework should be polka')
    const src = Number(srcLoc?.region?.startLine)
    const sinkInfo = r?.sinkInfo || {}
    const attrRaw = sinkInfo.sinkAttribute
    const attr = Array.isArray(attrRaw) ? attrRaw.map(String).sort() : attrRaw ? [String(attrRaw)] : []
    return {
      src,
      sink,
      rule: String(sinkInfo.sinkRule || ''),
      attr,
      uriSuffix,
    }
  })
}

function assertSarifMultiset(actualResults: any[], expected: ExpectedSarifItem[]): void {
  const checkEp = expected.some((item) => item.ep !== undefined)
  const actualItems = extractActualSarifItems(actualResults).map((item, idx) =>
    checkEp ? { ...item, ep: String(actualResults[idx]?.entrypoint?.functionName || '') } : item
  )
  const norm = (item: ExpectedSarifItem): string => {
    const epPart = checkEp ? `ep:${item.ep || ''}|` : ''
    return `${epPart}${item.uriSuffix}|src:${item.src}|sink:${item.sink}|rule:${item.rule}|attr:${[...item.attr].sort().join(',')}`
  }
  const actualKeys = actualItems.map(norm).sort()
  const expectedKeys = expected.map(norm).sort()
  assert.deepStrictEqual(actualKeys, expectedKeys)
}

function assertExecutedEntryPoints(metrics: any[], expected: Record<string, number>): void {
  const counts: Record<string, number> = {}
  for (const m of metrics) {
    if (m?.skipped) continue
    const name = String(m?.function || '')
    assert.ok(name.length > 0, 'Executed entrypoint metric must carry function name')
    counts[name] = (counts[name] || 0) + 1
  }
  const sortObj = (obj: Record<string, number>): Record<string, number> =>
    Object.fromEntries(Object.entries(obj).sort(([a], [b]) => a.localeCompare(b)))
  assert.deepStrictEqual(sortObj(counts), sortObj(expected))
}

function readFixtureAsSingleDir(filename: string): Record<string, string> {
  const fullPath = path.join(POLKA_FIXTURE_DIR, filename)
  return { [filename]: fs.readFileSync(fullPath, 'utf8') }
}

describe('PolkaTaintChecker', function () {
  this.timeout(60000)

  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  describe('registration and pack isolation', () => {
    it('registers standalone taint-flow-polka pack without polluting default or inner JS packs', () => {
      const checkerCfg = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8'))
      const packCfg = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8'))
      const ruleCfg = JSON.parse(fs.readFileSync(RULE_CONFIG_JS, 'utf8'))

      const polkaChecker = checkerCfg.find((c: any) => c.checkerId === CHECKER_ID_POLKA)
      assert.ok(polkaChecker, 'taint_flow_polka_input must be registered in checker-config.json')
      assert.strictEqual(polkaChecker.checkerPath, 'checker/taint/js/polka/polka-taint-checker.ts')

      const polkaPack = packCfg.find((p: any) => p.checkerPackId === 'taint-flow-polka')
      assert.ok(polkaPack, 'taint-flow-polka pack must be registered in checker-pack-config.json')
      assert.deepStrictEqual(polkaPack.checkerIds, ['taint_flow_polka_input', 'callgraph', 'sanitizer'])

      const defaultPack = packCfg.find((p: any) => p.checkerPackId === 'taint-flow-javascript-default')
      const innerPack = packCfg.find((p: any) => p.checkerPackId === 'taint-flow-javascript-inner')
      assert.strictEqual(defaultPack.checkerIds.includes(CHECKER_ID_POLKA), false)
      assert.strictEqual(innerPack.checkerIds.includes(CHECKER_ID_POLKA), false)

      assert.strictEqual(ruleCfg[0].checkerIds.includes(CHECKER_ID_POLKA), true)
    })

    it('subclasses ExpressTaintChecker with no-op triggerAtIdentifier', () => {
      const checker = new PolkaTaintChecker({})
      assert.strictEqual(checker instanceof ExpressTaintChecker, true)
      assert.strictEqual(checker.getCheckerId(), CHECKER_ID_POLKA)
      assert.strictEqual(checker.taintTagName, TAINT_TAG_NAME_POLKA)
      assert.strictEqual(
        PolkaTaintChecker.prototype.triggerAtIdentifier !== ExpressTaintChecker.prototype.triggerAtIdentifier,
        true
      )
      assert.doesNotThrow(() => checker.triggerAtIdentifier())
    })
  })

  describe('AST collection, import boundaries, and source predicates', () => {
    it('separates core vs middleware req sources and excludes req.pathname', () => {
      assert.deepStrictEqual(POLKA_CORE_REQ_SOURCE_PREFIXES, [
        'params',
        'query',
        'search',
        'path',
        'url',
        'originalUrl',
        'headers',
        'rawHeaders',
      ])
      assert.deepStrictEqual(POLKA_MIDDLEWARE_REQ_SOURCE_PREFIXES, ['body', 'cookies', 'files'])
      assert.deepStrictEqual(POLKA_REQ_SOURCE_PREFIXES, [
        ...POLKA_CORE_REQ_SOURCE_PREFIXES,
        ...POLKA_MIDDLEWARE_REQ_SOURCE_PREFIXES,
      ])
      for (const prefix of POLKA_REQ_SOURCE_PREFIXES) {
        assert.strictEqual(isPolkaReqMemberSource([prefix]), true)
        assert.strictEqual(isPolkaReqMemberSource([prefix, 'nested']), true)
      }
      assert.strictEqual(isPolkaReqMemberSource([]), false)
      assert.strictEqual(isPolkaReqMemberSource(['pathname']), false)
      assert.strictEqual(isPolkaReqMemberSource(['method']), false)
      assert.strictEqual(isPolkaReqMemberSource(['httpVersion']), false)
      assert.strictEqual(isPolkaReqMemberSource(['socket', 'remoteAddress']), false)
      assert.strictEqual(isPolkaReqMemberSource(['queryExtra']), false)
    })

    it('rejects dynamic computed property names in extractAccessChain and getMemberPropertyName', () => {
      const ast = parseCode('const k = "query"; const a = req[k]; const b = req["query"].cmd;')
      const declA = ast.body[1]
      const declB = ast.body[2]
      assert.strictEqual(extractAccessChain(declA.init), undefined)
      const chainB = extractAccessChain(declB.init)
      assert.ok(chainB)
      assert.strictEqual(chainB.rootName, 'req')
      assert.deepStrictEqual(chainB.segments, ['query', 'cmd'])
      assert.strictEqual(getMemberPropertyName(declA.init.property, true), undefined)
    })

    it('rejects native CJS .default(), direct ESM namespace calls, non-factory named exports, and shadowed require', () => {
      const cjsDefaultDirect = parseCode("require('polka').default().get('/a', (req, res) => res.end(req.query.a))")
      assert.strictEqual(collectPolkaHandlersFromAst(cjsDefaultDirect).handlers.length, 0)

      const cjsDefaultVar = parseCode(
        "const p = require('polka'); p.default().get('/a', (req, res) => res.end(req.query.a))"
      )
      assert.strictEqual(collectPolkaHandlersFromAst(cjsDefaultVar).handlers.length, 0)

      const cjsDefaultDestruct = parseCode(
        "const { default: p } = require('polka'); p().get('/a', (req, res) => res.end(req.query.a))"
      )
      assert.strictEqual(collectPolkaHandlersFromAst(cjsDefaultDestruct).handlers.length, 0)

      const esmNsDirect = parseCode(
        "import * as polkaNs from 'polka'\npolkaNs().get('/bad', (req, res) => res.end(req.query.bad))"
      )
      assert.strictEqual(collectPolkaHandlersFromAst(esmNsDirect).handlers.length, 0)

      const nonFactoryNamed = parseCode(
        "import { Polka } from 'polka'\nPolka().get('/bad', (req, res) => res.end(req.query.bad))"
      )
      assert.strictEqual(collectPolkaHandlersFromAst(nonFactoryNamed).handlers.length, 0)

      const shadowedRequire = parseCode(
        "function require() { return () => ({ get() {} }) }\nconst polka = require('polka')\npolka().get('/x', (req, res) => res.end(req.query.x))"
      )
      assert.strictEqual(collectPolkaHandlersFromAst(shadowedRequire).handlers.length, 0)

      const nonPolka = parseCode(fs.readFileSync(path.join(POLKA_FIXTURE_DIR, 'non-polka-app.js'), 'utf8'))
      assert.strictEqual(collectPolkaHandlersFromAst(nonPolka).handlers.length, 0)
    })

    it('fails closed on invalid spans, single-param onError, cyclic RHS, and deep AST nesting', () => {
      // Valid baseline vs malformed spans
      const validSpan = extractSpan({ start: { line: 3, column: 2 }, end: { line: 3, column: 10 } })
      assert.deepStrictEqual(validSpan, { startLine: 3, startCol: 2, endLine: 3, endCol: 10 })
      assert.strictEqual(extractSpan({ start: { line: NaN, column: 0 }, end: { line: 1, column: 2 } }), undefined)
      assert.strictEqual(extractSpan({ start: { line: Infinity, column: 0 }, end: { line: 1, column: 2 } }), undefined)
      assert.strictEqual(extractSpan({ start: { line: 1.5, column: 0 }, end: { line: 2, column: 2 } }), undefined)
      assert.strictEqual(extractSpan({ start: { line: 1, column: -1 }, end: { line: 1, column: 2 } }), undefined)
      assert.strictEqual(extractSpan({ start: { line: 5, column: 4 }, end: { line: 5, column: 2 } }), undefined)

      // Valid baseline vs invalid node location in triggerAtMemberAccess
      const checker = new PolkaTaintChecker({})
      const sampleAst = parseCode("import polka from 'polka'\npolka().get('/x', (req, res) => { req.query.a })", '/tmp/s.js')
      const { handlers } = collectPolkaHandlersFromAst(sampleAst, '/tmp/s.js')
      assert.strictEqual(handlers.length, 1)
      const validRoot = collectValidReqRootSpans(handlers[0].fnNode, 0)
      assert.strictEqual(validRoot.reqParamName, 'req')
      assert.strictEqual(validRoot.validReqRootSpans.size, 1)

      const savedAnalyzer = Config.analyzer
      const savedMode = Config.entryPointMode
      try {
        Config.analyzer = 'JavaScriptAnalyzer'
        Config.entryPointMode = 'SELF_COLLECT'
        checker.handlerScopesByFile.set('/tmp/s.js', [
          {
            filePath: '/tmp/s.js',
            normalizedFilePath: '/tmp/s.js',
            functionName: '<anonymous>',
            role: 'handler',
            reqParamIndex: 0,
            reqParamName: 'req',
            span: { startLine: 1, startCol: 0, endLine: 10, endCol: 0 },
            validReqRootSpans: validRoot.validReqRootSpans,
            fnNode: handlers[0].fnNode,
          },
        ])
        const badTaint = { markSource: () => { throw new Error('must not mark invalid span') } }
        const badNode = {
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'req' },
          property: { type: 'Identifier', name: 'query' },
          loc: { sourcefile: '/tmp/s.js', start: { line: NaN, column: 0 }, end: { line: 1, column: 5 } },
        }
        assert.doesNotThrow(() => checker.triggerAtMemberAccess({}, {}, badNode, {}, { res: { taint: badTaint } }))
      } finally {
        Config.analyzer = savedAnalyzer
        Config.entryPointMode = savedMode
      }

      // Single-param onError fails closed
      const oneParamAst = parseCode("import polka from 'polka'\npolka({ onError(err) { console.log(err.query.x) } })")
      const oneParam = collectPolkaHandlersFromAst(oneParamAst)
      assert.strictEqual(oneParam.handlers.length, 1)
      const oneRes = collectValidReqRootSpans(oneParam.handlers[0].fnNode, 1)
      assert.strictEqual(oneRes.reqParamName, undefined)
      assert.strictEqual(oneRes.validReqRootSpans.size, 0)

      // Cyclic ConditionalExpression & deep chain in rhsCarriesReq
      const frame = { parent: null, bindings: new Map([['req', true]]), isFunctionBoundary: true }
      const reqId = { type: 'Identifier', name: 'req' }
      assert.strictEqual(rhsCarriesReq(reqId, frame), true)
      const cyclic: any = { type: 'ConditionalExpression', test: reqId, consequent: null, alternative: reqId }
      cyclic.consequent = cyclic
      assert.strictEqual(rhsCarriesReq(cyclic, frame), true)
      const cyclicFalse: any = { type: 'ConditionalExpression', test: reqId, consequent: null, alternative: null }
      cyclicFalse.consequent = cyclicFalse
      cyclicFalse.alternative = cyclicFalse
      assert.strictEqual(rhsCarriesReq(cyclicFalse, frame), false)

      let deepCond: any = reqId
      for (let i = 0; i < 250; i++) {
        deepCond = { type: 'ConditionalExpression', test: reqId, consequent: deepCond, alternative: null }
      }
      assert.strictEqual(rhsCarriesReq(deepCond, frame), false)

      // Shallow switch collects handler normally; direct/indirect cyclic switch terminates safely;
      // 250-level nested switch deepest handler (> MAX_AST_WALK_DEPTH) is NOT collected (both collector and req walker).
      const shallowSwitchAst = parseCode(
        "import polka from 'polka'\nconst app = polka()\nswitch (1) { case 1: app.get('/ok', (req, res) => { req.query.a }); break }",
        '/tmp/sw-shallow.js'
      )
      const shallowRes = collectPolkaHandlersFromAst(shallowSwitchAst, '/tmp/sw-shallow.js')
      assert.strictEqual(shallowRes.handlers.length, 1)
      assert.strictEqual(collectValidReqRootSpans(shallowRes.handlers[0].fnNode, 0).validReqRootSpans.size, 1)

      const selfSwitch: any = { type: 'SwitchStatement', discriminant: reqId, cases: [{ test: null, body: [] }] }
      selfSwitch.cases[0].body.push(selfSwitch)
      assert.doesNotThrow(() => collectPolkaHandlersFromAst({ type: 'CompileUnit', body: [selfSwitch] }, '/tmp/cyc1.js'))
      const fakeFnSelf: any = { type: 'FunctionDefinition', parameters: [reqId], body: selfSwitch }
      assert.doesNotThrow(() => collectValidReqRootSpans(fakeFnSelf, 0))

      const indA: any = { type: 'SwitchStatement', discriminant: reqId, cases: [{ test: null, body: [] }] }
      const indB: any = { type: 'SwitchStatement', discriminant: reqId, cases: [{ test: null, body: [indA] }] }
      indA.cases[0].body.push(indB)
      assert.doesNotThrow(() => collectPolkaHandlersFromAst({ type: 'CompileUnit', body: [indA] }, '/tmp/cyc2.js'))
      const fakeFnInd: any = { type: 'FunctionDefinition', parameters: [reqId], body: indA }
      assert.doesNotThrow(() => collectValidReqRootSpans(fakeFnInd, 0))

      const polkaImportAst = parseCode(
        "import polka from 'polka'\nconst app = polka()\napp.get('/deep', (req, res) => { req.query.deep })",
        '/tmp/deep.js'
      )
      const deepCallStmt = polkaImportAst.body[2]
      let nestedSwitch: any = deepCallStmt
      for (let i = 0; i < 250; i++) {
        nestedSwitch = { type: 'SwitchStatement', discriminant: reqId, cases: [{ test: null, body: [nestedSwitch] }] }
      }
      const deepAst: any = { type: 'CompileUnit', body: [polkaImportAst.body[0], polkaImportAst.body[1], nestedSwitch] }
      assert.strictEqual(collectPolkaHandlersFromAst(deepAst, '/tmp/deep.js').handlers.length, 0)

      let deepReqBody: any = {
        type: 'MemberAccess',
        object: { type: 'Identifier', name: 'req', loc: { sourcefile: '/tmp/d.js', start: { line: 2, column: 2 }, end: { line: 2, column: 5 } } },
        property: { type: 'Identifier', name: 'query' },
      }
      for (let i = 0; i < 250; i++) {
        deepReqBody = { type: 'SwitchStatement', discriminant: { type: 'Literal', value: 1 }, cases: [{ test: null, body: [deepReqBody] }] }
      }
      const deepReqFn: any = { type: 'FunctionDefinition', parameters: [reqId], body: deepReqBody }
      assert.strictEqual(collectValidReqRootSpans(deepReqFn, 0).validReqRootSpans.size, 0)
    })

    it('fails closed in findMatchingHandlerScope when overlapping roles lack active polkaRoleKey', () => {
      const checker = new PolkaTaintChecker({})
      const sharedSpan = { startLine: 3, startCol: 0, endLine: 7, endCol: 1 }
      checker.handlerScopesByFile.set('/tmp/dup.js', [
        {
          filePath: '/tmp/dup.js',
          normalizedFilePath: '/tmp/dup.js',
          functionName: 'shared',
          role: 'error',
          reqParamIndex: 1,
          reqParamName: 'req',
          span: sharedSpan,
          validReqRootSpans: new Set<string>(),
          fnNode: {} as any,
        },
        {
          filePath: '/tmp/dup.js',
          normalizedFilePath: '/tmp/dup.js',
          functionName: 'shared',
          role: 'handler',
          reqParamIndex: 0,
          reqParamName: 'req',
          span: sharedSpan,
          validReqRootSpans: new Set<string>(),
          fnNode: {} as any,
        },
      ])
      const probeNode = {
        type: 'MemberAccess',
        loc: { sourcefile: '/tmp/dup.js', start: { line: 4, column: 2 }, end: { line: 4, column: 10 } },
      }
      const prevEp = entryPointConfig.getCurrentEntryPoint()
      try {
        entryPointConfig.setCurrentEntryPoint({ polkaRoleKey: undefined })
        assert.strictEqual(checker.findMatchingHandlerScope(probeNode), undefined)
        entryPointConfig.setCurrentEntryPoint({ polkaRoleKey: 'handler' })
        assert.strictEqual(checker.findMatchingHandlerScope(probeNode)?.role, 'handler')
        entryPointConfig.setCurrentEntryPoint({ polkaRoleKey: 'error' })
        assert.strictEqual(checker.findMatchingHandlerScope(probeNode)?.role, 'error')
      } finally {
        entryPointConfig.setCurrentEntryPoint(prevEp)
      }
    })
  })

  describe('end-to-end fixture analysis', () => {
    it('detects all Polka routes, middleware, sub-app, spread, add, all, onError, and onNoMatch in CJS fixture', async () => {
      const res = await runPolkaAnalysis(readFixtureAsSingleDir('cjs-app.js'))
      assert.strictEqual(res.entryPoints.length, 20)
      assert.strictEqual(res.findings.length, 34)
      assert.strictEqual(
        res.findings.every((f: any) => f.type === CHECKER_ID_POLKA && f.kind === TAINT_TAG_NAME_POLKA),
        true
      )
      const expectedLines = [38, 43, 48, 53, 59, 63, 69, 75, 80, 93, 97, 101, 105, 110, 114, 118, 122]
      assertSarifMultiset(
        res.sarif?.runs?.[0]?.results || [],
        expandExecPairs(expectedLines.map((ln) => ({ src: ln, sink: ln, uriSuffix: 'cjs-app.js' })))
      )
    })

    it('detects ESM default, namespace .default(), object methods, sub-app, and same-line dual handlers in .mjs fixture', async () => {
      const res = await runPolkaAnalysis(readFixtureAsSingleDir('esm-app.mjs'))
      assert.strictEqual(res.entryPoints.length, 6)
      assertExecutedEntryPoints(res.executedEntryPoints, {
        bodyParser: 1,
        namedRoute: 1,
        show: 1,
        '<anonymousFunc_37_36_40_2>': 1,
        '<anonymousFunc_47_17_47_83>': 1,
        '<anonymousFunc_47_102_47_136>': 1,
      })
      assert.strictEqual(res.findings.length, 8)
      assertSarifMultiset(
        res.sarif?.runs?.[0]?.results || [],
        expandExecPairs([
          { src: 26, sink: 26, uriSuffix: 'esm-app.mjs' },
          { src: 32, sink: 32, uriSuffix: 'esm-app.mjs' },
          { src: 38, sink: 38, uriSuffix: 'esm-app.mjs' },
          { src: 47, sink: 47, uriSuffix: 'esm-app.mjs' },
        ])
      )
    })

    it('detects TypeScript Polka handlers, types, onError, onNoMatch, sub-app, all, and add in .ts fixture', async () => {
      const res = await runPolkaAnalysis(readFixtureAsSingleDir('ts-app.ts'))
      assert.strictEqual(res.entryPoints.length, 7)
      assert.strictEqual(res.findings.length, 10)
      assert.strictEqual(
        res.findings.every((f: any) => f.type === CHECKER_ID_POLKA && f.kind === TAINT_TAG_NAME_POLKA),
        true
      )
      assertSarifMultiset(
        res.sarif?.runs?.[0]?.results || [],
        expandExecPairs([
          { src: 25, sink: 25, uriSuffix: 'ts-app.ts' },
          { src: 30, sink: 30, uriSuffix: 'ts-app.ts' },
          { src: 36, sink: 36, uriSuffix: 'ts-app.ts' },
          { src: 43, sink: 43, uriSuffix: 'ts-app.ts' },
          { src: 55, sink: 55, uriSuffix: 'ts-app.ts' },
        ])
      )
    })

    it('supports Polka 1.0-next (Trouter 4.0) handler array registration', async () => {
      const code = [
        "const { exec } = require('child_process')",
        "const polka = require('polka')",
        'const arr = [',
        '  function mw(req, _res, next) { exec(String(req.headers["x-m"] || "")); next() },',
        '  function done(req, res) { exec(String(req.query.q || "")); res.end("ok") },',
        ']',
        'const app = polka()',
        "app.get('/arr', arr)",
        'module.exports = { app }',
      ].join('\n')
      const res = await runPolkaAnalysis({ 'trouter-four-array.js': code })
      assert.strictEqual(res.entryPoints.length, 2)
      assertExecutedEntryPoints(res.executedEntryPoints, { mw: 1, done: 1 })
      assert.strictEqual(res.findings.length, 4)
      assertSarifMultiset(
        res.sarif?.runs?.[0]?.results || [],
        expandExecPairs([
          { ep: 'mw', src: 4, sink: 4, uriSuffix: 'trouter-four-array.js' },
          { ep: 'done', src: 5, sink: 5, uriSuffix: 'trouter-four-array.js' },
        ])
      )
    })

    it('produces zero findings on valid runnable negative-cases fixture with exact entrypoint execution proof', async () => {
      const res = await runPolkaAnalysis(readFixtureAsSingleDir('negative-cases.js'))
      assert.strictEqual(res.entryPoints.length, 7)
      assertExecutedEntryPoints(res.executedEntryPoints, {
        onError: 1,
        onNoMatch: 1,
        '<anonymousFunc_16_26_22_2>': 1,
        '<anonymousFunc_24_33_30_2>': 1,
        '<anonymousFunc_32_24_37_2>': 1,
        '<anonymousFunc_39_29_44_2>': 1,
        '<anonymousFunc_46_25_48_2>': 1,
      })
      assert.strictEqual(res.findings.length, 0)
    })

    it('produces zero entrypoints and zero findings on non-polka-app fixture', async () => {
      const res = await runPolkaAnalysis(readFixtureAsSingleDir('non-polka-app.js'))
      assert.strictEqual(res.entryPoints.length, 0)
      assert.strictEqual(res.findings.length, 0)
    })
  })

  describe('control-flow, mount tracking, object merge, freezing, and SARIF checks', () => {
    it('tracks mounted sub-apps, listened/exported apps, reassigned sub-app vars, plain objects, and ignores dead local apps', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import polka from 'polka'",
        'let mounted = polka().get("/m", function mountedHandler(req, res) { exec(String(req.query.m)); res.end("m") })',
        'const app = polka().get("/root", function rootHandler(req, res) { exec(String(req.query.r)); res.end("r") })',
        'const plainObj = { get() {} }',
        'app.use("/sub", mounted, plainObj)',
        'mounted = { get() {} }',
        'const deadLocal = polka().get("/dead", function deadHandler(req, res) { exec(String(req.query.d)); res.end("d") })',
        'void deadLocal',
        'const standalone = polka().get("/s", function standaloneHandler(req, res) { exec(String(req.query.s)); res.end("s") })',
        'standalone.listen(4001)',
        'export { app }',
      ].join('\n')
      const res = await runPolkaAnalysis({ 'mount-matrix.js': code })
      assert.strictEqual(res.entryPoints.length, 3)
      assertExecutedEntryPoints(res.executedEntryPoints, {
        mountedHandler: 1,
        rootHandler: 1,
        standaloneHandler: 1,
      })
      assert.strictEqual(res.findings.length, 6)
      assertSarifMultiset(
        res.sarif?.runs?.[0]?.results || [],
        expandExecPairs([
          { ep: 'mountedHandler', src: 3, sink: 3, uriSuffix: 'mount-matrix.js' },
          { ep: 'rootHandler', src: 4, sink: 4, uriSuffix: 'mount-matrix.js' },
          { ep: 'standaloneHandler', src: 10, sink: 10, uriSuffix: 'mount-matrix.js' },
        ])
      )
    })

    it('exports Polka apps via module.exports.app and container variable bundle alongside listened app', async () => {
      const code = [
        "const { exec } = require('child_process')",
        "const polka = require('polka')",
        'const publicProp = polka().get("/p1", function propHandler(req, res) { exec(String(req.query.p1)); res.end("p1") })',
        'const bundledApp = polka().get("/p2", function bundledHandler(req, res) { exec(String(req.query.p2)); res.end("p2") })',
        'const bundle = { app: bundledApp }',
        'const adminApp = polka().get("/adm", function adminHandler(req, res) { exec(String(req.query.a)); res.end("a") })',
        'adminApp.listen(4001)',
        'const deadLocal = polka().get("/dead", function deadLocalHandler(req, res) { exec(String(req.query.d)); res.end("d") })',
        'void deadLocal',
        'module.exports.app = publicProp',
        'module.exports.bundle = bundle',
      ].join('\n')
      const res = await runPolkaAnalysis({ 'cjs-exports.js': code })
      assert.strictEqual(res.entryPoints.length, 3)
      assertExecutedEntryPoints(res.executedEntryPoints, {
        propHandler: 1,
        bundledHandler: 1,
        adminHandler: 1,
      })
      assert.strictEqual(res.findings.length, 6)
      assertSarifMultiset(
        res.sarif?.runs?.[0]?.results || [],
        expandExecPairs([
          { ep: 'propHandler', src: 3, sink: 3, uriSuffix: 'cjs-exports.js' },
          { ep: 'bundledHandler', src: 4, sink: 4, uriSuffix: 'cjs-exports.js' },
          { ep: 'adminHandler', src: 6, sink: 6, uriSuffix: 'cjs-exports.js' },
        ])
      )

      const directBundleCode = [
        "const { exec } = require('child_process')",
        "const polka = require('polka')",
        'const publicApp = polka().get("/pub", function publicHandler(req, res) { exec(String(req.query.pub)); res.end("pub") })',
        'const bundle = { app: publicApp }',
        'const deadApp = polka().get("/dead", function deadHandler2(req, res) { exec(String(req.query.d)); res.end("d") })',
        'void deadApp',
        'module.exports = bundle',
      ].join('\n')
      const res2 = await runPolkaAnalysis({ 'cjs-bundle.js': directBundleCode })
      assert.strictEqual(res2.entryPoints.length, 1)
      assertExecutedEntryPoints(res2.executedEntryPoints, { publicHandler: 1 })
      assert.strictEqual(res2.findings.length, 2)
      assertSarifMultiset(
        res2.sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ ep: 'publicHandler', src: 3, sink: 3, uriSuffix: 'cjs-bundle.js' }])
      )

      const branchBundleCode = [
        "const { exec } = require('child_process')",
        "const polka = require('polka')",
        'const appA = polka().get("/a", function handlerA(req, res) { exec(String(req.query.a)); res.end("a") })',
        'const appB = polka().get("/b", function handlerB(req, res) { exec(String(req.query.b)); res.end("b") })',
        'const adminApp = polka().get("/adm", function adminB(req, res) { exec(String(req.query.adm)); res.end("adm") })',
        'const deadApp = polka().get("/dead", function deadB(req, res) { exec(String(req.query.dead)); res.end("dead") })',
        'void deadApp',
        'let bundle = { app: appA }',
        'if (process.env.ALT) bundle = { app: appB }',
        'module.exports = bundle',
        'adminApp.listen(4001)',
      ].join('\n')
      const res3 = await runPolkaAnalysis({ 'cjs-branch-bundle.js': branchBundleCode })
      assert.strictEqual(res3.entryPoints.length, 3)
      assertExecutedEntryPoints(res3.executedEntryPoints, { handlerA: 1, handlerB: 1, adminB: 1 })
      assert.strictEqual(res3.findings.length, 6)
      assertSarifMultiset(
        res3.sarif?.runs?.[0]?.results || [],
        expandExecPairs([
          { ep: 'handlerA', src: 3, sink: 3, uriSuffix: 'cjs-branch-bundle.js' },
          { ep: 'handlerB', src: 4, sink: 4, uriSuffix: 'cjs-branch-bundle.js' },
          { ep: 'adminB', src: 5, sink: 5, uriSuffix: 'cjs-branch-bundle.js' },
        ])
      )
    })

    it('retains all same-key distinct handlers across if/else merges (forward, reverse, no-else, both replaced)', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import polka from 'polka'",
        'function safeErrFwd(_e, _req, res) { exec("safe-f"); res.end("ok") }',
        'function reqErrFwd(_e, req, res) { exec(String(req.query.e1)); res.end("ok") }',
        'function safeErrRev(_e, _req, res) { exec("safe-r"); res.end("ok") }',
        'function reqErrRev(_e, req, res) { exec(String(req.query.e2)); res.end("ok") }',
        'function safeShowNoElse(_req, res) { exec("safe-n"); res.end("ok") }',
        'function reqShowNoElse(req, res) { exec(String(req.query.s1)); res.end("ok") }',
        'function safeShowBothA(_req, res) { exec("safe-ba"); res.end("ok") }',
        'function safeShowBothB(_req, res) { exec("safe-bb"); res.end("ok") }',
        'function reqShowBothInit(req, res) { exec(String(req.query.sb)); res.end("ok") }',
        'let optsFwd = { onError: safeErrFwd }',
        'if (process.env.F) { optsFwd = { onError: safeErrFwd } } else { optsFwd = { onError: reqErrFwd } }',
        'let optsRev = { onError: reqErrRev }',
        'if (process.env.R) { optsRev = { onError: reqErrRev } } else { optsRev = { onError: safeErrRev } }',
        'let ctrlNoElse = { show: safeShowNoElse }',
        'if (process.env.N) { ctrlNoElse = { show: reqShowNoElse } }',
        'let ctrlBoth = { show: reqShowBothInit }',
        'if (process.env.B) { ctrlBoth = { show: safeShowBothA } } else { ctrlBoth = { show: safeShowBothB } }',
        'const app1 = polka(optsFwd)',
        'const app2 = polka(optsRev)',
        'app1.get("/c", ctrlNoElse.show)',
        'app2.get("/d", ctrlBoth.show)',
        'export { app1, app2 }',
      ].join('\n')
      const res = await runPolkaAnalysis({ 'obj-merge.js': code })
      assertExecutedEntryPoints(res.executedEntryPoints, {
        safeErrFwd: 1,
        reqErrFwd: 1,
        safeErrRev: 1,
        reqErrRev: 1,
        safeShowNoElse: 1,
        reqShowNoElse: 1,
        safeShowBothA: 1,
        safeShowBothB: 1,
      })
      assert.strictEqual(res.findings.length, 6)
      assertSarifMultiset(
        res.sarif?.runs?.[0]?.results || [],
        expandExecPairs([
          { ep: 'reqErrFwd', src: 4, sink: 4, uriSuffix: 'obj-merge.js' },
          { ep: 'reqErrRev', src: 6, sink: 6, uriSuffix: 'obj-merge.js' },
          { ep: 'reqShowNoElse', src: 8, sink: 8, uriSuffix: 'obj-merge.js' },
        ])
      )
    })

    it('handles all 7 try/catch/finally matrix cases plus if/else terminating branches', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import polka from 'polka'",
        'const app = polka()',
        "app.get('/both-kill', (req, res) => {",
        '  let r = req',
        '  if (process.env.A) { r = { query: { cmd: "s1" } } } else { r = { query: { cmd: "s2" } } }',
        '  exec(String(r.query.cmd))',
        '  res.end("ok")',
        '})',
        "app.get('/term-then', (req, res) => {",
        '  let r = req',
        '  if (process.env.B) { r = { query: { cmd: "safe" } }; return res.end("early") }',
        '  exec(String(r.query.cmd))',
        '  res.end("ok")',
        '})',
        "app.get('/term-else-only', (req, res) => {",
        '  let r = { query: { cmd: "safe0" } }',
        '  if (process.env.C) { r = req; return res.end("early") } else { r = { query: { cmd: "safe1" } } }',
        '  exec(String(r.query.cmd))',
        '  res.end("ok")',
        '})',
        "app.get('/m1-mid-throw-finally', (req, res) => {",
        '  let r = req',
        '  try { mayThrow(); r = { query: { cmd: "safe" } } } finally { exec(String(r.query.cmd)) }',
        '  res.end("ok")',
        '})',
        "app.get('/m2-mid-throw-normal-safe', (req, res) => {",
        '  let r = req',
        '  try { mayThrow(); r = { query: { cmd: "safe" } } } finally { void 0 }',
        '  exec(String(r.query.cmd))',
        '  res.end("ok")',
        '})',
        "app.get('/m3-det-safe-finally', (req, res) => {",
        '  let r = req',
        '  try { r = { query: { cmd: "safe" } } } finally { exec(String(r.query.cmd)) }',
        '  res.end("ok")',
        '})',
        "app.get('/m4-finally-overwrite-safe', (req, res) => {",
        '  let r = req',
        '  try { mayThrow(); r = req } finally { r = { query: { cmd: "safe" } } }',
        '  exec(String(r.query.cmd))',
        '  res.end("ok")',
        '})',
        "app.get('/m5-return-alias-finally', (req, res) => {",
        '  let r = { query: { cmd: "safe" } }',
        '  try { r = req; return res.end("early") } finally { exec(String(r.query.cmd)) }',
        '})',
        "app.get('/m6-nested-if-return-finally', (req, res) => {",
        '  let r = { query: { cmd: "safe" } }',
        '  try { if (process.env.D) { r = req; return res.end("early") } } finally { exec(String(r.query.cmd)) }',
        '  res.end("ok")',
        '})',
        "app.get('/m7-det-assign-unreachable-catch', (req, res) => {",
        '  let r = { query: { cmd: "safe" } }',
        '  try { r = { query: { cmd: "safe2" } } } catch (_e) { r = req; exec(String(r.query.cmd)) }',
        '  res.end("ok")',
        '})',
        "app.get('/catch-restore', (req, res) => {",
        '  try { mayThrow() } catch (req) { exec(String(req.query?.x || "")) }',
        '  exec(String(req.query.after))',
        '  res.end("ok")',
        '})',
        "app.get('/r4-1-return-json-throw', (req, res) => {",
        '  let r = req',
        '  try { return JSON.parse(String(r.query.raw)) } catch (_e) { exec(String(r.query.c1)) }',
        '  res.end("ok")',
        '})',
        "app.get('/r4-2-if-header-throw', (req, res) => {",
        '  let r = req',
        '  try { if (JSON.parse(String(r.query.flag))) { r = { query: { cmd: "s" } } } } catch (_e) { exec(String(r.query.c2)) }',
        '  res.end("ok")',
        '})',
        "app.get('/r4-3-inner-finally-safe', (req, res) => {",
        '  let r = req',
        '  try { try { mayThrow() } finally { r = { query: { cmd: "safe" } } } } catch (_e) { exec(String(r.query.c3)) }',
        '  res.end("ok")',
        '})',
        "app.get('/r4-4-inner-finally-taint', (req, res) => {",
        '  let r = { query: { cmd: "safe" } }',
        '  try { try { mayThrow() } finally { r = req } } catch (_e) { exec(String(r.query.c4)) }',
        '  res.end("ok")',
        '})',
        "app.get('/r4-5-inner-return-finally-update', (req, res) => {",
        '  let r = { query: { cmd: "safe" } }',
        '  try { try { r = { query: { cmd: "s0" } }; return res.end("e") } finally { r = req } } finally { exec(String(r.query.c5)) }',
        '})',
        "app.get('/r4-6-finally-cond-safe-normal', (req, res) => {",
        '  let current = req',
        '  try { mayThrow(); current = { query: { cmd: "safe" } } } finally { if (process.env.FL) current = { query: { cmd: "safe2" } } }',
        '  exec(String(current.query.cmd))',
        '  res.end("ok")',
        '})',
        "app.get('/r4-7-finally-block-shadow', (req, res) => {",
        '  let current = req',
        '  try { mayThrow(); current = { query: { cmd: "safe" } } } finally { const current = req; void current }',
        '  exec(String(current.query.cmd))',
        '  res.end("ok")',
        '})',
        "app.get('/catch-rethrow-safe', (req, res) => {",
        '  let r = req',
        '  try { try { mayThrow() } catch (e) { throw e } finally { r = { query: { cmd: "safe" } } } } catch (_e) { exec(String(r.query.cmd)) }',
        '  res.end("ok")',
        '})',
        "app.get('/catch-rethrow-taint', (req, res) => {",
        '  let r = { query: { cmd: "safe" } }',
        '  try { try { mayThrow() } catch (e) { throw e } finally { r = req } } catch (_e) { exec(String(r.query.cmd)) }',
        '  res.end("ok")',
        '})',
      ].join('\n')
      const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-polka-cfg-'))
      try {
        const res = await runPolkaAnalysis({ 'cfg.js': code }, { reportDir })
        assert.strictEqual(res.entryPoints.length, 20)
        assert.strictEqual(res.findings.length, 20)
        const outputStrategy = new TaintOutputStrategy()
        outputStrategy.outputFindings(res.resultManager, 'cfg.sarif.json', Config, null)
        const diskSarif = JSON.parse(fs.readFileSync(path.join(reportDir, 'cfg.sarif.json'), 'utf8'))
        assertSarifMultiset(
          diskSarif?.runs?.[0]?.results || [],
          expandExecPairs([
            { src: 13, sink: 13, uriSuffix: 'cfg.js' },
            { src: 24, sink: 24, uriSuffix: 'cfg.js' },
            { src: 46, sink: 46, uriSuffix: 'cfg.js' },
            { src: 50, sink: 50, uriSuffix: 'cfg.js' },
            { src: 60, sink: 60, uriSuffix: 'cfg.js' },
            { src: 65, sink: 65, uriSuffix: 'cfg.js' },
            { src: 70, sink: 70, uriSuffix: 'cfg.js' },
            { src: 80, sink: 80, uriSuffix: 'cfg.js' },
            { src: 85, sink: 85, uriSuffix: 'cfg.js' },
            { src: 106, sink: 106, uriSuffix: 'cfg.js' },
          ])
        )
      } finally {
        fs.rmSync(reportDir, { recursive: true, force: true })
      }
    })

    it('prevents block-local req shadows from leaking across switch break snapshots', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import polka from 'polka'",
        'const app = polka()',
        "app.get('/sw-neg', (req, res) => {",
        '  let cur = { query: { cmd: "safe" } }',
        '  switch (req.query.mode) {',
        '    case "a": {',
        '      const cur = req',
        '      break',
        '    }',
        '    default:',
        '      break',
        '  }',
        '  exec(String(cur.query.cmd))',
        '  res.end("ok")',
        '})',
        "app.get('/sw-pos', (req, res) => {",
        '  let kept = req',
        '  switch (req.query.keep) {',
        '    case "a": {',
        '      const kept = { query: { cmd: "safe" } }',
        '      break',
        '    }',
        '    default:',
        '      break',
        '  }',
        '  exec(String(kept.query.cmd))',
        '  res.end("ok")',
        '})',
      ].join('\n')
      const res = await runPolkaAnalysis({ 'switch-unwind.js': code })
      assert.strictEqual(res.entryPoints.length, 2)
      assert.strictEqual(res.findings.length, 2)
      assertSarifMultiset(
        res.sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ src: 27, sink: 27, uriSuffix: 'switch-unwind.js' }])
      )
    })

    it('freezes handler arrays and options objects at declaration site', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import polka from 'polka'",
        'function taintErr(_err, req, res) { exec(String(req.query.e)); res.end("e") }',
        'function safeErr(_err, _req, res) { exec("safe-e"); res.end("e") }',
        'let errFn = taintErr',
        'const opts = { onError: errFn }',
        'errFn = safeErr',
        'function taintMw(req, _res, next) { exec(String(req.query.m)); next() }',
        'function safeMw(_req, _res, next) { exec("safe-m"); next() }',
        'let mwFn = taintMw',
        'const mws = [mwFn]',
        'mwFn = safeMw',
        'const app = polka(opts)',
        "app.get('/frozen', ...mws)",
      ].join('\n')
      const res = await runPolkaAnalysis({ 'frozen.js': code })
      assert.strictEqual(res.entryPoints.length, 2)
      assert.strictEqual(res.findings.length, 4)
      assertSarifMultiset(
        res.sarif?.runs?.[0]?.results || [],
        expandExecPairs([
          { src: 3, sink: 3, uriSuffix: 'frozen.js' },
          { src: 8, sink: 8, uriSuffix: 'frozen.js' },
        ])
      )
    })

    it('disambiguates shared functions in both error-first and handler-first registration orders', async () => {
      const makeSharedCode = (handlerFirst: boolean): string => {
        const lines = [
          "import { exec } from 'child_process'",
          "import polka from 'polka'",
          'function shared(first, second, third) {',
          '  const isErr = first instanceof Error',
          '  const res = isErr ? third : second',
          '  exec(String(first?.query?.first || ""))',
          '  exec(String(second?.query?.second || ""))',
          '  if (res && typeof res.end === "function") res.end("ok")',
          '}',
        ]
        if (handlerFirst) {
          lines.push('const app = polka()', "app.get('/shared', shared)", 'const appErr = polka({ onError: shared })', 'export { app, appErr }')
        } else {
          lines.push('const appErr = polka({ onError: shared })', "appErr.get('/shared', shared)", 'export { appErr }')
        }
        return lines.join('\n')
      }

      const forward = await runPolkaAnalysis({ 'shared-fwd.js': makeSharedCode(false) })
      assert.strictEqual(forward.entryPoints.length, 2)
      assertExecutedEntryPoints(forward.executedEntryPoints, { shared: 1, 'shared#handler': 1 })
      assert.strictEqual(forward.findings.length, 4)
      assertSarifMultiset(
        forward.sarif?.runs?.[0]?.results || [],
        expandExecPairs([
          { ep: 'shared#handler', src: 6, sink: 6, uriSuffix: 'shared-fwd.js' },
          { ep: 'shared', src: 7, sink: 7, uriSuffix: 'shared-fwd.js' },
        ])
      )

      const reverse = await runPolkaAnalysis({ 'shared-rev.js': makeSharedCode(true) })
      assert.strictEqual(reverse.entryPoints.length, 2)
      assertExecutedEntryPoints(reverse.executedEntryPoints, { shared: 1, 'shared#error': 1 })
      assert.strictEqual(reverse.findings.length, 4)
      assertSarifMultiset(
        reverse.sarif?.runs?.[0]?.results || [],
        expandExecPairs([
          { ep: 'shared', src: 6, sink: 6, uriSuffix: 'shared-rev.js' },
          { ep: 'shared#error', src: 7, sink: 7, uriSuffix: 'shared-rev.js' },
        ])
      )
    })

    it('preserves declaration-site closure isolation across sibling factory functions', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import polka from 'polka'",
        'const app = polka()',
        'function registerTaint() {',
        '  function pick(v) { return v }',
        '  function handleTaint(req, res) {',
        '    exec(String(pick(req.query.cmd)))',
        '    res.end("ok")',
        '  }',
        "  app.get('/t', handleTaint)",
        '}',
        'function registerSafe() {',
        '  function pick(_v) { return "safe-const" }',
        '  function handleSafe(req, res) {',
        '    exec(String(pick(req.query.cmd)))',
        '    res.end("ok")',
        '  }',
        "  app.get('/s', handleSafe)",
        '}',
        'registerTaint()',
        'registerSafe()',
      ].join('\n')
      const res = await runPolkaAnalysis({ 'closures.js': code })
      assert.strictEqual(res.entryPoints.length, 2)
      assertExecutedEntryPoints(res.executedEntryPoints, { handleTaint: 1, handleSafe: 1 })
      assert.strictEqual(res.findings.length, 2)
      assertSarifMultiset(
        res.sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ src: 7, sink: 7, uriSuffix: 'closures.js' }])
      )
    })

    it('supports idempotent double initialization on the same checker instance without dropping external entrypoints', () => {
      const checker = new PolkaTaintChecker({})
      const ast = parseCode(
        "import polka from 'polka'\nconst app = polka()\napp.get('/a', function h(req, res) { res.end(req.query.a) })",
        '/tmp/reinit/app.js'
      )
      const externalEp = { functionName: 'externalEntry', filePath: '/tmp/ext.js' }
      const fnNode = ast.body[2].expression.arguments[1]
      const fakeFclos = { vtype: 'fclos', parent: null, ast: { node: fnNode } }
      const analyzer = {
        entryPoints: [externalEp],
        topScope: { context: { funcs: { h: fakeFclos }, modules: { members: new Map() } } },
        fileManager: { '/tmp/reinit/app.js': { astNode: ast } },
      }
      const prevAnalyzer = Config.analyzer
      const prevMode = Config.entryPointMode
      try {
        Config.analyzer = 'JavaScriptAnalyzer'
        Config.entryPointMode = 'SELF_COLLECT'
        checker.triggerAtStartOfAnalyze(analyzer)
        assert.strictEqual(analyzer.entryPoints.length, 2)
        assert.strictEqual(analyzer.entryPoints[0], externalEp)
        checker.triggerAtStartOfAnalyze(analyzer)
        assert.strictEqual(analyzer.entryPoints.length, 2)
        assert.strictEqual(analyzer.entryPoints[0], externalEp)
      } finally {
        Config.analyzer = prevAnalyzer
        Config.entryPointMode = prevMode
      }
    })

    it('serializes disk SARIF via outputFindings with sinkInfo, locations, and codeFlows', async () => {
      const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-polka-sarif-'))
      try {
        const res = await runPolkaAnalysis(
          {
            'sarif-app.js': [
              "const { exec } = require('child_process')",
              "const polka = require('polka')",
              'const app = polka()',
              "app.get('/run', (req, res) => {",
              '  const cmd = req.query.cmd',
              '  exec(cmd)',
              "  res.end('ok')",
              '})',
            ].join('\n'),
          },
          { checkerIds: [], checkerPackIds: ['taint-flow-polka'], reportDir }
        )
        assert.strictEqual(res.findings.length, 2)
        const outputStrategy = new TaintOutputStrategy()
        outputStrategy.outputFindings(res.resultManager, 'polka-report.sarif.json', Config, null)
        const sarifPath = path.join(reportDir, 'polka-report.sarif.json')
        assert.strictEqual(fs.existsSync(sarifPath), true, 'polka-report.sarif.json must be written to reportDir')
        const diskSarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
        const results = diskSarif?.runs?.[0]?.results || []
        assert.strictEqual(results.length, 2)
        for (const r of results) {
          assert.ok(r?.sinkInfo?.sinkRule)
          assert.ok(r?.sinkInfo?.sinkAttribute)
          assert.ok(Array.isArray(r?.locations) && r.locations.length >= 1)
          assert.ok(Array.isArray(r?.codeFlows) && r.codeFlows.length >= 1)
          const steps = r.codeFlows[0]?.threadFlows?.[0]?.locations || []
          assert.ok(steps.length >= 2)
        }
        assertSarifMultiset(results, expandExecPairs([{ src: 5, sink: 6, uriSuffix: 'sarif-app.js' }]))
      } finally {
        fs.rmSync(reportDir, { recursive: true, force: true })
      }
    })

    it('preserves Express taint checker isolation with EXPRESS_INPUT tag', async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-express-iso-'))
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
        const { findings } = await runAnalysisOnDir(tmpDir, {
          checkerIds: [],
          checkerPackIds: ['taint-flow-express'],
          ruleConfigFile: cfgFile,
          entryPointMode: 'ONLY_CUSTOM',
        })
        assert.strictEqual(findings.length, 2)
        assert.strictEqual(
          findings.every((f: any) => f.type === 'taint_flow_express_input' && f.kind === 'EXPRESS_INPUT'),
          true
        )
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true })
      }
    })
  })
})
