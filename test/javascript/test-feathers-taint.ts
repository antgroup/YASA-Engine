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
const FeathersTaintChecker = require('../../src/checker/taint/js/feathers/feathers-taint-checker')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')

const {
  CHECKER_ID_FEATHERS,
  TAINT_TAG_NAME_FEATHERS,
  FEATHERS_SERVICE_METHODS,
  collectFeathersHandlersFromAst,
  collectValidFeathersRootRoles,
  matchesFeathersMemberSourceByRole,
  extractAccessChain,
  getMemberPropertyName,
} = FeathersTaintChecker

const RULE_CONFIG_JS = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js.json')
const CHECKER_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-config.json')
const CHECKER_PACK_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-pack-config.json')
const FEATHERS_FIXTURE_DIR = path.resolve(__dirname, './fixtures/feathers')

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

function parseCode(code: string, filename = '/tmp/feathers-unit/app.js'): any {
  const cache = new Map<string, string[]>()
  cache.set(filename, code.split(/\n/))
  return Parser.parseSingleFile(filename, { language: 'javascript', sourcefile: filename }, cache)
}

async function runAnalysisOnDir(
  targetDir: string,
  options?: { checkerIds?: string[]; checkerPackIds?: string[]; ruleConfigFile?: string; entryPointMode?: string }
): Promise<{
  analyzer: any
  resultManager: any
  findings: any[]
  entryPoints: any[]
  executedEntryPoints: any[]
  sarif: any
}> {
  const checkerIds = options?.checkerIds ?? [CHECKER_ID_FEATHERS]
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

async function runFeathersAnalysis(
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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-feathers-test-'))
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

function sortKeys(obj: Record<string, number>): Record<string, number> {
  return Object.fromEntries(Object.entries(obj).sort(([a], [b]) => a.localeCompare(b)))
}

function assertPerEntryPointCounts(results: any[], expected: Record<string, number>): void {
  const actual: Record<string, number> = {}
  for (const r of results) {
    const fn = String(r.entrypoint?.functionName || '')
    assert.ok(fn.length > 0, 'SARIF result must carry entrypoint.functionName')
    actual[fn] = (actual[fn] || 0) + 1
  }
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
    assert.strictEqual(result.entrypoint?.framework, 'feathers', 'SARIF entrypoint.framework should be feathers')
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

describe('Feathers taint checker', () => {
  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  describe('configuration and registration', () => {
    it('registers taint_flow_feathers_input in checker-config, rule_config_js, and standalone pack only', () => {
      const checkers = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8')) as Array<{
        checkerId: string
        checkerPath: string
      }>
      const entry = checkers.find((c) => c.checkerId === CHECKER_ID_FEATHERS)
      assert.ok(entry, 'checker-config.json must register taint_flow_feathers_input')
      assert.strictEqual(entry.checkerPath, 'checker/taint/js/feathers/feathers-taint-checker.ts')

      const packs = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8')) as Array<{
        checkerPackId: string
        checkerIds: string[]
      }>
      const feathersPack = packs.find((p) => p.checkerPackId === 'taint-flow-feathers')
      assert.ok(feathersPack, 'checker-pack-config.json must register taint-flow-feathers')
      assert.deepStrictEqual(feathersPack.checkerIds, [CHECKER_ID_FEATHERS, 'callgraph', 'sanitizer'])

      const defaultPack = packs.find((p) => p.checkerPackId === 'taint-flow-javascript-default')
      const innerPack = packs.find((p) => p.checkerPackId === 'taint-flow-javascript-inner')
      assert.ok(defaultPack && !defaultPack.checkerIds.includes(CHECKER_ID_FEATHERS))
      assert.ok(innerPack && !innerPack.checkerIds.includes(CHECKER_ID_FEATHERS))

      const ruleConfig = JSON.parse(fs.readFileSync(RULE_CONFIG_JS, 'utf8')) as Array<{ checkerIds: string[] }>
      assert.ok(ruleConfig[0].checkerIds.includes(CHECKER_ID_FEATHERS))
    })

    it('subclasses ExpressTaintChecker and preserves Express defaults', () => {
      const mockResultManager = { newFinding: () => {}, getFindings: () => ({}) }
      const expressChecker = new ExpressTaintChecker(mockResultManager)
      assert.strictEqual(expressChecker.getCheckerId(), 'taint_flow_express_input')
      assert.strictEqual(expressChecker.taintTagName, 'EXPRESS_INPUT')

      const feathersChecker = new FeathersTaintChecker(mockResultManager)
      assert.ok(feathersChecker instanceof ExpressTaintChecker)
      assert.strictEqual(feathersChecker.getCheckerId(), CHECKER_ID_FEATHERS)
      assert.strictEqual(feathersChecker.taintTagName, TAINT_TAG_NAME_FEATHERS)
      assert.strictEqual(feathersChecker.taintTagName, 'FEATHERS_INPUT')
      assert.deepStrictEqual([...FEATHERS_SERVICE_METHODS].sort(), ['create', 'find', 'get', 'patch', 'remove', 'update'])
    })

    it('overrides triggerAtIdentifier as an explicit no-op', () => {
      const origFn = IntroduceTaint.introduceTaintAtIdentifier
      let called = false
      IntroduceTaint.introduceTaintAtIdentifier = () => {
        called = true
      }
      try {
        Config.analyzer = 'JavaScriptAnalyzer'
        const checker = new FeathersTaintChecker({ newFinding: () => {}, getFindings: () => ({}) })
        checker.triggerAtIdentifier({}, {}, {}, {}, { res: {} })
        assert.strictEqual(called, false)
      } finally {
        IntroduceTaint.introduceTaintAtIdentifier = origFn
      }
    })
  })

  describe('AST unit checks and fail-closed guards', () => {
    it('rejects missing, NaN, Infinity, float, negative, and inverted spans in trigger hooks', () => {
      const checker = new FeathersTaintChecker({ newFinding: () => {}, getFindings: () => ({}) })
      const origMark = IntroduceTaint.markTaintSource
      let marked = 0
      IntroduceTaint.markTaintSource = () => {
        marked++
      }
      try {
        Config.analyzer = 'JavaScriptAnalyzer'
        Config.entryPointMode = 'SELF_COLLECT'
        const badLocs = [
          undefined,
          { sourcefile: '/tmp/a.js', start: { line: NaN, column: 0 }, end: { line: 1, column: 5 } },
          { sourcefile: '/tmp/a.js', start: { line: 1, column: Infinity }, end: { line: 1, column: 5 } },
          { sourcefile: '/tmp/a.js', start: { line: 1.5, column: 0 }, end: { line: 2, column: 5 } },
          { sourcefile: '/tmp/a.js', start: { line: -1, column: 0 }, end: { line: 1, column: 5 } },
          { sourcefile: '/tmp/a.js', start: { line: 3, column: 2 }, end: { line: 2, column: 1 } },
        ]
        for (const loc of badLocs) {
          checker.triggerAtMemberAccess(
            {},
            {},
            { type: 'MemberAccess', loc, object: { type: 'Identifier', name: 'params', loc }, property: { type: 'Identifier', name: 'query', loc }, computed: false },
            {},
            { res: { taint: {} } }
          )
          checker.triggerAtEndOfNode(
            {},
            {},
            { type: 'Identifier', name: 'data', loc },
            {},
            { val: { taint: {} } }
          )
        }
        assert.strictEqual(marked, 0)
      } finally {
        IntroduceTaint.markTaintSource = origMark
      }
    })

    it('respects computed property identity, cyclic AST guards, and method-scoped hook context matrix', () => {
      const staticKey = { type: 'Literal', value: 'query' }
      const dynamicKey = { type: 'Identifier', name: 'query' }
      assert.strictEqual(getMemberPropertyName(staticKey, true), 'query')
      assert.strictEqual(getMemberPropertyName(dynamicKey, true), undefined)
      assert.strictEqual(getMemberPropertyName(dynamicKey, false), 'query')

      const rootId = { type: 'Identifier', name: 'ctx' }
      const dynamicMember = { type: 'MemberAccess', object: rootId, property: dynamicKey, computed: true }
      const chain = extractAccessChain(dynamicMember)
      assert.ok(chain)
      assert.deepStrictEqual(chain.segments, ['*'])

      const cyclic: any = { type: 'MemberAccess', property: { type: 'Identifier', name: 'query' }, computed: false }
      cyclic.object = cyclic
      assert.strictEqual(extractAccessChain(cyclic), undefined)

      const ctxRole = {
        id: false,
        data: false,
        params: false,
        context: true,
        contextArgs: false,
        fromAllArgs: false,
      }
      const paramsRole = {
        id: false,
        data: false,
        params: true,
        context: false,
        contextArgs: false,
        fromAllArgs: false,
      }
      const allArgRole = {
        id: true,
        data: true,
        params: true,
        context: false,
        contextArgs: false,
        fromAllArgs: true,
      }
      const realDataRole = {
        id: false,
        data: true,
        params: false,
        context: false,
        contextArgs: false,
        fromAllArgs: false,
      }
      assert.strictEqual(
        matchesFeathersMemberSourceByRole({ rootName: 'params', rootNode: rootId, segments: ['provider'] }, paramsRole),
        false
      )
      assert.strictEqual(
        matchesFeathersMemberSourceByRole(
          { rootName: 'first', rootNode: rootId, segments: ['provider'] },
          allArgRole,
          'all'
        ),
        false,
        'all hook aliased argument must exclude provider metadata'
      )
      assert.strictEqual(
        matchesFeathersMemberSourceByRole(
          { rootName: 'data', rootNode: rootId, segments: ['provider'] },
          realDataRole,
          'create'
        ),
        true,
        'real create(data) payload must still treat data.provider as tainted'
      )
      assert.strictEqual(
        matchesFeathersMemberSourceByRole({ rootName: 'params', rootNode: rootId, segments: ['query', 'cmd'] }, paramsRole),
        true
      )
      // Method-scoped hook context checks (P0-2)
      assert.strictEqual(
        matchesFeathersMemberSourceByRole({ rootName: 'ctx', rootNode: rootId, segments: ['id'] }, ctxRole, 'create'),
        false
      )
      assert.strictEqual(
        matchesFeathersMemberSourceByRole({ rootName: 'ctx', rootNode: rootId, segments: ['id'] }, ctxRole, 'remove'),
        true
      )
      assert.strictEqual(
        matchesFeathersMemberSourceByRole({ rootName: 'ctx', rootNode: rootId, segments: ['data', 'cmd'] }, ctxRole, 'find'),
        false
      )
      assert.strictEqual(
        matchesFeathersMemberSourceByRole({ rootName: 'ctx', rootNode: rootId, segments: ['data', 'cmd'] }, ctxRole, 'create'),
        true
      )
      assert.strictEqual(
        matchesFeathersMemberSourceByRole(
          { rootName: 'ctx', rootNode: rootId, segments: ['arguments', '0', 'provider'] },
          ctxRole,
          'find'
        ),
        false
      )
      assert.strictEqual(
        matchesFeathersMemberSourceByRole(
          { rootName: 'ctx', rootNode: rootId, segments: ['arguments', '0', 'query', 'cmd'] },
          ctxRole,
          'find'
        ),
        true
      )
      assert.strictEqual(
        matchesFeathersMemberSourceByRole(
          { rootName: 'ctx', rootNode: rootId, segments: ['arguments', '1', 'provider'] },
          ctxRole,
          'create'
        ),
        false
      )
    })

    it('distinguishes ESM namespaces, non-factory exports, plain express(), and shadowed require (P1-3)', () => {
      const shadowedAst = parseCode([
        'function boot(require) {',
        "  const { feathers } = require('@feathersjs/feathers')",
        '  const app = feathers()',
        "  app.use('/x', { create(data) { return data.cmd } })",
        '}',
      ].join('\n'))
      assert.strictEqual(collectFeathersHandlersFromAst(shadowedAst).handlers.length, 0)

      const esmNsDirectCall = parseCode([
        "import * as fns from '@feathersjs/feathers'",
        'const app = fns()',
        "app.use('/x', { create(data) { return data.cmd } })",
      ].join('\n'))
      assert.strictEqual(collectFeathersHandlersFromAst(esmNsDirectCall).handlers.length, 0)

      const esmExpressNsDirectCall = parseCode([
        "import { feathers } from '@feathersjs/feathers'",
        "import * as expressNs from '@feathersjs/express'",
        'const app = expressNs(feathers())',
        "app.use('/x', { create(data) { return data.cmd } })",
      ].join('\n'))
      assert.strictEqual(collectFeathersHandlersFromAst(esmExpressNsDirectCall).handlers.length, 0)

      const nonFactoryExport = parseCode([
        "import { notFeathers } from '@feathersjs/feathers'",
        'const app = notFeathers()',
        "app.use('/x', { create(data) { return data.cmd } })",
      ].join('\n'))
      assert.strictEqual(collectFeathersHandlersFromAst(nonFactoryExport).handlers.length, 0)

      const plainExpress = parseCode([
        "import { feathers } from '@feathersjs/feathers'",
        "import express, { json } from '@feathersjs/express'",
        'const app1 = express()',
        "app1.use('/a', { create(data) { return data.cmd } })",
        'const app2 = json(feathers())',
        "app2.use('/b', { create(data) { return data.cmd } })",
        'const app3 = express({ fake: true })',
        "app3.use('/c', { create(data) { return data.cmd } })",
      ].join('\n'))
      assert.strictEqual(collectFeathersHandlersFromAst(plainExpress).handlers.length, 0)

      const validNsCall = parseCode([
        "import * as fns from '@feathersjs/feathers'",
        "import * as ens from '@feathersjs/express'",
        'const app = ens.default(fns.feathers())',
        "app.use('/ok', { create(data) { return data.cmd } })",
      ].join('\n'))
      assert.strictEqual(collectFeathersHandlersFromAst(validNsCall).handlers.length, 1)
    })

    it('terminates on cyclic/deeply nested express() wrappers with shallow baseline and traverses switch return/throw expressions (P1-4, P2-2)', () => {
      const validSvcObj = {
        type: 'ObjectExpression',
        properties: [
          {
            type: 'ObjectProperty',
            key: { type: 'Identifier', name: 'create' },
            computed: false,
            value: {
              type: 'FunctionDefinition',
              id: { type: 'Identifier', name: 'create' },
              name: 'create',
              parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'data' } }],
              body: { type: 'ScopedStatement', body: [] },
            },
          },
        ],
      }

      // Shallow valid express(feathers()) baseline must produce exactly 1 entrypoint
      const shallowAst = parseCode(
        [
          "import { feathers } from '@feathersjs/feathers'",
          "import express from '@feathersjs/express'",
          'const app = express(feathers())',
          "app.use('/ok', { create(data) { return data.cmd } })",
        ].join('\n')
      )
      assert.strictEqual(
        collectFeathersHandlersFromAst(shallowAst).handlers.length,
        1,
        'shallow valid express(feathers()) baseline must collect 1 handler'
      )

      // Cyclic express(express(...)) AST with valid service object
      const cyclicAst = parseCode("import { feathers } from '@feathersjs/feathers'\nimport express from '@feathersjs/express'")
      const cyclicCall: any = {
        type: 'CallExpression',
        callee: { type: 'Identifier', name: 'express' },
        arguments: [],
      }
      cyclicCall.arguments.push(cyclicCall)
      cyclicAst.body.push({
        type: 'ExpressionStatement',
        expression: {
          type: 'CallExpression',
          callee: {
            type: 'MemberAccess',
            object: cyclicCall,
            property: { type: 'Identifier', name: 'use' },
            computed: false,
          },
          arguments: [{ type: 'Literal', value: '/cyc' }, validSvcObj],
        },
      })
      assert.strictEqual(collectFeathersHandlersFromAst(cyclicAst).handlers.length, 0)

      // Deeply nested express(express(...)) exceeding MAX_AST_WALK_DEPTH with valid service object
      const deepAst = parseCode("import { feathers } from '@feathersjs/feathers'\nimport express from '@feathersjs/express'")
      let inner: any = { type: 'CallExpression', callee: { type: 'Identifier', name: 'feathers' }, arguments: [] }
      for (let i = 0; i < 250; i++) {
        inner = { type: 'CallExpression', callee: { type: 'Identifier', name: 'express' }, arguments: [inner] }
      }
      deepAst.body.push({
        type: 'ExpressionStatement',
        expression: {
          type: 'CallExpression',
          callee: {
            type: 'MemberAccess',
            object: inner,
            property: { type: 'Identifier', name: 'use' },
            computed: false,
          },
          arguments: [{ type: 'Literal', value: '/deep' }, validSvcObj],
        },
      })
      assert.strictEqual(collectFeathersHandlersFromAst(deepAst).handlers.length, 0)

      // Switch case return and throw expressions must still be walked
      const swAst = parseCode([
        "import { feathers } from '@feathersjs/feathers'",
        'const app = feathers()',
        'function pick(mode) {',
        '  switch (mode) {',
        "    case 'r': return app.use('/ret', { create(data) { return data.cmd } })",
        "    case 't': throw app.use('/thr', { get(id) { return id } })",
        '  }',
        '}',
      ].join('\n'))
      assert.strictEqual(collectFeathersHandlersFromAst(swAst).handlers.length, 2)

      const roleAst = parseCode([
        'function handler(data, params) {',
        '  switch (params.query.mode) {',
        "    case 'r': return data.cmd",
        "    case 't': throw new Error(data.err)",
        '  }',
        '}',
      ].join('\n'))
      const roles = collectValidFeathersRootRoles(roleAst.body[0], 'service', 'create')
      assert.ok(roles.size >= 3, 'return and throw expressions inside switch cases must record data roles')
    })

    it('is idempotent on double-init, clears stale markers, and preserves foreign entrypoints (P2-3)', () => {
      Config.analyzer = 'JavaScriptAnalyzer'
      Config.entryPointMode = 'SELF_COLLECT'
      const src = fs.readFileSync(path.join(FEATHERS_FIXTURE_DIR, 'cjs-app.js'), 'utf8')
      const ast = parseCode(src, '/tmp/feathers-unit/cjs-app.js')
      const fakeSym = { vtype: 'fclos', parent: { qid: 'm' }, ast: { node: ast } }
      const foreignEp = { functionName: 'foreignEntry', filePath: '/tmp/other.js', framework: 'other' }
      const analyzer: any = {
        entryPoints: [foreignEp],
        topScope: { context: { funcs: {}, modules: { members: new Map([['/tmp/feathers-unit/cjs-app.js', fakeSym]]) } } },
        fileManager: { '/tmp/feathers-unit/cjs-app.js': { astNode: ast } },
      }
      const handlers = collectFeathersHandlersFromAst(ast, '/tmp/feathers-unit/cjs-app.js').handlers
      handlers.forEach((h: any, idx: number) => {
        analyzer.topScope.context.funcs[`f${idx}`] = {
          vtype: 'fclos',
          parent: fakeSym,
          ast: { node: h.fnNode },
        }
      })
      const checker = new FeathersTaintChecker({ newFinding: () => {}, getFindings: () => ({}) })
      checker.triggerAtStartOfAnalyze(analyzer)
      const firstKeys = analyzer.entryPoints.map(
        (ep: any) => `${ep.functionName}|${ep.filePath}|${ep.funcLocStart}:${ep.funcLocEnd}|${ep.feathersRoleKey || ''}`
      )
      assert.strictEqual(firstKeys.length, 4, 'foreign entrypoint + 3 feathers entrypoints')

      // Inject stale scope marker before second init
      checker.handlerScopesByFile.set('/tmp/stale.js', [{} as any])
      checker.triggerAtStartOfAnalyze(analyzer)
      const secondKeys = analyzer.entryPoints.map(
        (ep: any) => `${ep.functionName}|${ep.filePath}|${ep.funcLocStart}:${ep.funcLocEnd}|${ep.feathersRoleKey || ''}`
      )
      assert.deepStrictEqual(secondKeys, firstKeys)
      assert.strictEqual(checker.handlerScopesByFile.has('/tmp/stale.js'), false)
      assert.ok(analyzer.entryPoints.includes(foreignEp), 'foreign checker entrypoint must be preserved')
    })

    it('tracks valid roles accurately for destructured __tmpN__ params with span-level checks (P2-1)', () => {
      const code = [
        'async function hook({ data, params: { query, provider } }) {',
        '  const a = data.cmd',
        '  const b = query.run',
        '  const c = provider',
        '  data = { cmd: "safe-reassigned" }',
        '  const d = data.cmd',
        '  return a + b + c + d',
        '}',
      ].join('\n')
      const ast = parseCode(code)
      const fnNode = ast.body[0]
      const roles = collectValidFeathersRootRoles(fnNode, 'hook', 'create')
      const spanOf = (n: any) =>
        `${n.loc.start.line}:${n.loc.start.column}-${n.loc.end.line}:${n.loc.end.column}`

      // Lowered __tmpN__ roots (data = __tmp0__.data, query = __tmp0__.params.query, provider = __tmp0__.params.provider)
      const bodyStmts = fnNode.body.body
      const dataDecl = bodyStmts.find((s: any) => s.type === 'VariableDeclaration' && s.id?.name === 'data')
      const queryDecl = bodyStmts.find((s: any) => s.type === 'VariableDeclaration' && s.id?.name === 'query')
      const providerDecl = bodyStmts.find((s: any) => s.type === 'VariableDeclaration' && s.id?.name === 'provider')
      assert.ok(dataDecl && queryDecl && providerDecl, 'destructured declarations must exist in lowered UAST')

      // __tmpN__ identifier in dataDecl.init.object must carry context role
      const tmpRole = roles.get(spanOf(dataDecl.init.object))
      assert.ok(tmpRole && tmpRole.context, 'lowered __tmpN__ param must hold context role')

      // params.query chain must match as a Feathers taint source
      const queryChain = extractAccessChain(queryDecl.init)
      assert.ok(queryChain && matchesFeathersMemberSourceByRole(queryChain, tmpRole, 'create'))

      // params.provider chain must NOT match as a Feathers taint source
      const providerChain = extractAccessChain(providerDecl.init)
      assert.ok(providerChain && !matchesFeathersMemberSourceByRole(providerChain, tmpRole, 'create'))

      // Collect identifier usages inside inner ScopedStatement
      const innerStmts = bodyStmts.find((s: any) => s.type === 'ScopedStatement')?.body || []
      const dataBeforeReassign = innerStmts[0]?.init?.object
      const providerUse = innerStmts[2]?.init
      const dataAfterReassign = innerStmts[4]?.init?.object
      assert.strictEqual(roles.get(spanOf(dataBeforeReassign))?.data, true, 'destructured data must hold data role')
      assert.strictEqual(roles.get(spanOf(providerUse)), undefined, 'destructured provider must have no source role')
      assert.strictEqual(
        roles.get(spanOf(dataAfterReassign)),
        undefined,
        'reassigned data after safe literal must revoke data role'
      )
    })
  })

  describe('end-to-end analysis and SARIF verification', function () {
    this.timeout(60000)

    it('analyzes esm-app.js with standalone taint-flow-feathers pack and verifies real outputFindings() disk SARIF', async () => {
      const src = fs.readFileSync(path.join(FEATHERS_FIXTURE_DIR, 'esm-app.js'), 'utf8')
      const { resultManager, entryPoints, executedEntryPoints, sarif } = await runFeathersAnalysis(
        { 'esm-app.js': src },
        { checkerIds: [], checkerPackIds: ['taint-flow-feathers'] }
      )
      assert.strictEqual(entryPoints.length, 11, 'esm-app.js must register 6 service methods + 5 hooks')
      assertExecutedEntryPoints(executedEntryPoints, {
        'messagesService.find': 1,
        'messagesService.get': 1,
        'messagesService.create': 1,
        'messagesService.update': 1,
        'messagesService.patch': 1,
        'messagesService.remove': 1,
        '<anonymousFunc_69_7_72_8>': 1,
        '<anonymousFunc_80_7_84_8>': 1,
        '<anonymousFunc_87_7_90_8>': 1,
        '<anonymousFunc_95_7_97_8>': 1,
        '<anonymousFunc_102_7_105_8>': 1,
      })

      const results = sarif?.runs?.[0]?.results || []
      const expected = expandExecPairs([
        { ep: 'messagesService.find', src: 34, sink: 34, uriSuffix: 'esm-app.js' },
        { ep: 'messagesService.get', src: 38, sink: 38, uriSuffix: 'esm-app.js' },
        { ep: 'messagesService.get', src: 39, sink: 39, uriSuffix: 'esm-app.js' },
        { ep: 'messagesService.create', src: 43, sink: 43, uriSuffix: 'esm-app.js' },
        { ep: 'messagesService.create', src: 44, sink: 44, uriSuffix: 'esm-app.js' },
        { ep: 'messagesService.update', src: 48, sink: 48, uriSuffix: 'esm-app.js' },
        { ep: 'messagesService.update', src: 49, sink: 49, uriSuffix: 'esm-app.js' },
        { ep: 'messagesService.update', src: 50, sink: 50, uriSuffix: 'esm-app.js' },
        { ep: 'messagesService.patch', src: 54, sink: 54, uriSuffix: 'esm-app.js' },
        { ep: 'messagesService.patch', src: 55, sink: 55, uriSuffix: 'esm-app.js' },
        { ep: 'messagesService.remove', src: 59, sink: 59, uriSuffix: 'esm-app.js' },
        { ep: '<anonymousFunc_69_7_72_8>', src: 70, sink: 70, uriSuffix: 'esm-app.js' },
        { ep: '<anonymousFunc_80_7_84_8>', src: 81, sink: 81, uriSuffix: 'esm-app.js' },
        { ep: '<anonymousFunc_80_7_84_8>', src: 82, sink: 82, uriSuffix: 'esm-app.js' },
        { ep: '<anonymousFunc_87_7_90_8>', src: 88, sink: 88, uriSuffix: 'esm-app.js' },
        { ep: '<anonymousFunc_95_7_97_8>', src: 95, sink: 96, uriSuffix: 'esm-app.js' },
        { ep: '<anonymousFunc_102_7_105_8>', src: 103, sink: 103, uriSuffix: 'esm-app.js' },
      ])
      assertSarifMultiset(results, expected)

      const tmpReportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-feathers-report-'))
      try {
        Config.reportDir = tmpReportDir
        const outputStrategy = new TaintOutputStrategy()
        outputStrategy.outputFindings(resultManager, 'feathers-report.sarif.json', Config, null)
        const reportPath = path.join(tmpReportDir, 'feathers-report.sarif.json')
        assert.ok(fs.existsSync(reportPath), 'outputFindings() must write SARIF report to disk')
        const diskSarif = JSON.parse(fs.readFileSync(reportPath, 'utf8'))
        assertSarifMultiset(diskSarif?.runs?.[0]?.results || [], expected)
      } finally {
        fs.rmSync(tmpReportDir, { recursive: true, force: true })
      }
    })

    it('analyzes class-service.js ignoring non-CRUD helper methods with deduplicated SOURCE at line 29 (P2-1)', async () => {
      const src = fs.readFileSync(path.join(FEATHERS_FIXTURE_DIR, 'class-service.js'), 'utf8')
      const { entryPoints, executedEntryPoints, sarif } = await runFeathersAnalysis({ 'class-service.js': src })
      assert.strictEqual(entryPoints.length, 4, 'class-service.js must register find/get/create/patch only')
      assertExecutedEntryPoints(executedEntryPoints, {
        'TasksService.find': 1,
        'TasksService.get': 1,
        'TasksService.create': 1,
        'TasksService.patch': 1,
      })
      const results = sarif?.runs?.[0]?.results || []
      assertPerEntryPointCounts(results, {
        'TasksService.find': 2,
        'TasksService.get': 2,
        'TasksService.create': 2,
        'TasksService.patch': 1,
      })
      assertSarifMultiset(
        results,
        expandExecPairs(
          [
            { ep: 'TasksService.find', src: 5, sink: 7, uriSuffix: 'class-service.js' },
            { ep: 'TasksService.get', src: 13, sink: 13, uriSuffix: 'class-service.js' },
            { ep: 'TasksService.create', src: 29, sink: 29, uriSuffix: 'class-service.js' },
          ],
          [
            {
              ep: 'TasksService.patch',
              src: 34,
              sink: 36,
              rule: 'eval',
              attr: ['NodejsExec'],
              uriSuffix: 'class-service.js',
            },
          ]
        )
      )
    })

    it('analyzes separated CJS v5 (cjs-app.js) and v4 (cjs-v4-app.js) fixtures with hook config/array aliases (P0-1, P2-2)', async () => {
      const v5Src = fs.readFileSync(path.join(FEATHERS_FIXTURE_DIR, 'cjs-app.js'), 'utf8')
      const v5 = await runFeathersAnalysis({ 'cjs-app.js': v5Src })
      assert.strictEqual(v5.entryPoints.length, 3, 'cjs-app.js must register items.create, items.get, and itemGetHook')
      assertExecutedEntryPoints(v5.executedEntryPoints, { 'items.create': 1, 'items.get': 1, itemGetHook: 1 })
      assertPerEntryPointCounts(v5.sarif?.runs?.[0]?.results || [], { 'items.create': 2, itemGetHook: 2 })
      assertSarifMultiset(
        v5.sarif?.runs?.[0]?.results || [],
        expandExecPairs([
          { ep: 'items.create', src: 8, sink: 8, uriSuffix: 'cjs-app.js' },
          { ep: 'itemGetHook', src: 20, sink: 20, uriSuffix: 'cjs-app.js' },
        ])
      )

      const v4Src = fs.readFileSync(path.join(FEATHERS_FIXTURE_DIR, 'cjs-v4-app.js'), 'utf8')
      const v4 = await runFeathersAnalysis({ 'cjs-v4-app.js': v4Src })
      assert.strictEqual(v4.entryPoints.length, 2)
      assertExecutedEntryPoints(v4.executedEntryPoints, { 'legacy.get': 1, legacyHook: 1 })
      assertSarifMultiset(
        v4.sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ ep: 'legacyHook', src: 15, sink: 15, uriSuffix: 'cjs-v4-app.js' }])
      )
    })

    it('analyzes real TypeScript typed fixture ts-app.ts', async () => {
      const src = fs.readFileSync(path.join(FEATHERS_FIXTURE_DIR, 'ts-app.ts'), 'utf8')
      const { entryPoints, executedEntryPoints, sarif } = await runFeathersAnalysis({ 'ts-app.ts': src })
      assert.strictEqual(entryPoints.length, 3)
      assertExecutedEntryPoints(executedEntryPoints, {
        'OrdersService.find': 1,
        'OrdersService.create': 1,
        '<anonymousFunc_29_7_33_8>': 1,
      })
      const results = sarif?.runs?.[0]?.results || []
      assertPerEntryPointCounts(results, {
        'OrdersService.find': 2,
        'OrdersService.create': 4,
        '<anonymousFunc_29_7_33_8>': 1,
      })
      assertSarifMultiset(
        results,
        expandExecPairs(
          [
            { ep: 'OrdersService.find', src: 11, sink: 12, uriSuffix: 'ts-app.ts' },
            { ep: 'OrdersService.create', src: 17, sink: 17, uriSuffix: 'ts-app.ts' },
            { ep: 'OrdersService.create', src: 18, sink: 18, uriSuffix: 'ts-app.ts' },
          ],
          [
            {
              ep: '<anonymousFunc_29_7_33_8>',
              src: 30,
              sink: 31,
              rule: 'eval',
              attr: ['NodejsExec'],
              uriSuffix: 'ts-app.ts',
            },
          ]
        )
      )
    })

    it('reports 0 findings on negative-cases.js (including method-scoped hooks) and 0 entrypoints on non-feathers-app.js', async () => {
      const negSrc = fs.readFileSync(path.join(FEATHERS_FIXTURE_DIR, 'negative-cases.js'), 'utf8')
      const neg = await runFeathersAnalysis({ 'negative-cases.js': negSrc })
      assert.strictEqual(neg.entryPoints.length, 7, 'negative-cases.js mounts 4 methods + 3 hooks only')
      assertExecutedEntryPoints(neg.executedEntryPoints, {
        'safe.find': 1,
        'safe.get': 1,
        'safe.create': 1,
        'safe.update': 1,
        '<anonymousFunc_57_7_62_8>': 1,
        '<anonymousFunc_65_7_69_8>': 1,
        '<anonymousFunc_72_7_81_8>': 1,
      })
      assert.strictEqual(neg.findings.length, 0)
      assert.strictEqual(neg.sarif?.runs?.[0]?.results?.length || 0, 0)

      const nonSrc = fs.readFileSync(path.join(FEATHERS_FIXTURE_DIR, 'non-feathers-app.js'), 'utf8')
      const fakeModSrc = fs.readFileSync(path.join(FEATHERS_FIXTURE_DIR, 'local-fake-feathers.js'), 'utf8')
      const non = await runFeathersAnalysis({
        'non-feathers-app.js': nonSrc,
        'local-fake-feathers.js': fakeModSrc,
      })
      assert.strictEqual(non.entryPoints.length, 0)
      assert.strictEqual(non.findings.length, 0)
    })

    it('preserves distinct roles when one shared function is registered on find and create in either order (P1-1)', async () => {
      const codeFindFirst = [
        "import { exec } from 'child_process'",
        "import { feathers } from '@feathersjs/feathers'",
        'function shared(arg) {',
        '  exec(String(arg.cmd))',
        '}',
        'const app = feathers()',
        "app.use('/s', { find: shared, create: shared })",
      ].join('\n')
      const r1 = await runFeathersAnalysis({ 'shared-find-first.js': codeFindFirst })
      assert.strictEqual(r1.entryPoints.length, 2)
      assertExecutedEntryPoints(r1.executedEntryPoints, { 's.find': 1, 's.create': 1 })
      assertPerEntryPointCounts(r1.sarif?.runs?.[0]?.results || [], { 's.create': 2 })

      assertSarifMultiset(
        r1.sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ ep: 's.create', src: 4, sink: 4, uriSuffix: 'shared-find-first.js' }])
      )

      const codeCreateFirst = [
        "import { exec } from 'child_process'",
        "import { feathers } from '@feathersjs/feathers'",
        'function shared(arg) {',
        '  exec(String(arg.cmd))',
        '}',
        'const app = feathers()',
        "app.use('/s', { create: shared, find: shared })",
      ].join('\n')
      const r2 = await runFeathersAnalysis({ 'shared-create-first.js': codeCreateFirst })
      assert.strictEqual(r2.entryPoints.length, 2)
      assertExecutedEntryPoints(r2.executedEntryPoints, { 's.create': 1, 's.find': 1 })
      assertPerEntryPointCounts(r2.sarif?.runs?.[0]?.results || [], { 's.create': 2 })
      assertSarifMultiset(
        r2.sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ ep: 's.create', src: 4, sink: 4, uriSuffix: 'shared-create-first.js' }])
      )
    })

    it('freezes hook config and array alias bindings at declaration time (P1-1)', async () => {
      // (a) unsafeHook frozen in array before variable reassigned to safeHook
      const caseA = [
        "import { exec } from 'child_process'",
        "import { feathers } from '@feathersjs/feathers'",
        'function unsafeHook(ctx) { exec(String(ctx.data.cmd)) }',
        'function safeHook(_ctx) { exec("echo safe") }',
        'let h = unsafeHook',
        'const hooksArr = [h]',
        'h = safeHook',
        'const app = feathers()',
        "app.use('/a', { async create(data) { return data } })",
        "app.service('a').hooks({ before: { create: hooksArr } })",
      ].join('\n')
      const resA = await runFeathersAnalysis({ 'freeze-a.js': caseA })
      assert.strictEqual(resA.entryPoints.length, 2)
      assertExecutedEntryPoints(resA.executedEntryPoints, { 'a.create': 1, h: 1 })
      assertSarifMultiset(
        resA.sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ ep: 'h', src: 3, sink: 3, uriSuffix: 'freeze-a.js' }])
      )

      // (b) safeHook frozen in array before variable reassigned to unsafeHook
      const caseB = [
        "import { exec } from 'child_process'",
        "import { feathers } from '@feathersjs/feathers'",
        'function safeHook(_ctx) { exec("echo safe") }',
        'function unsafeHook(ctx) { exec(String(ctx.data.cmd)) }',
        'let h = safeHook',
        'const hooksArr = [h]',
        'h = unsafeHook',
        'const app = feathers()',
        "app.use('/b', { async create(data) { return data } })",
        "app.service('b').hooks({ before: { create: hooksArr } })",
      ].join('\n')
      const resB = await runFeathersAnalysis({ 'freeze-b.js': caseB })
      assert.strictEqual(resB.entryPoints.length, 2)
      assertExecutedEntryPoints(resB.executedEntryPoints, { 'b.create': 1, h: 1 })
      assert.strictEqual(resB.findings.length, 0)

      // (c) outer hook config registered inside inner scope where hook name is shadowed
      const caseC = [
        "import { exec } from 'child_process'",
        "import { feathers } from '@feathersjs/feathers'",
        'function target(ctx) { exec(String(ctx.data.cmd)) }',
        'const outerCfg = { before: { create: [target] } }',
        'const app = feathers()',
        "app.use('/c', { async create(data) { return data } })",
        'function mount() {',
        '  function target(_ctx) { exec("echo shadowed-safe") }',
        "  app.service('c').hooks(outerCfg)",
        '  return target',
        '}',
        'mount()',
      ].join('\n')
      const resC = await runFeathersAnalysis({ 'freeze-c.js': caseC })
      assert.strictEqual(resC.entryPoints.length, 2)
      assertExecutedEntryPoints(resC.executedEntryPoints, { 'c.create': 1, target: 1 })
      assertSarifMultiset(
        resC.sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ ep: 'target', src: 3, sink: 3, uriSuffix: 'freeze-c.js' }])
      )

      // (d) two branches produce different hook arrays -> retain both candidates
      const caseD = [
        "import { exec } from 'child_process'",
        "import { feathers } from '@feathersjs/feathers'",
        'function branchSafe(_ctx) { exec("echo safe") }',
        'function branchTaint(ctx) { exec(String(ctx.data.cmd)) }',
        'let arr = [branchSafe]',
        'if (process.env.MODE) { arr = [branchTaint] }',
        'const app = feathers()',
        "app.use('/d', { async create(data) { return data } })",
        "app.service('d').hooks({ before: { create: arr } })",
      ].join('\n')
      const resD = await runFeathersAnalysis({ 'freeze-d.js': caseD })
      assert.strictEqual(resD.entryPoints.length, 3)
      assertExecutedEntryPoints(resD.executedEntryPoints, {
        'd.create': 1,
        branchSafe: 1,
        branchTaint: 1,
      })
      assertSarifMultiset(
        resD.sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ ep: 'branchTaint', src: 4, sink: 4, uriSuffix: 'freeze-d.js' }])
      )
    })

    it('merges mixed single-function and array hook candidates without dropping either and deduplicates identical entries (R4 P1-1)', async () => {
      // 1. Initial unsafe single function, conditionally replaced by safe array [safeHook]
      const mix1 = [
        "import { exec } from 'child_process'",
        "import { feathers } from '@feathersjs/feathers'",
        'function unsafeHook(ctx) { exec(String(ctx.data.cmd)) }',
        'function safeHook(_ctx) { exec("echo safe") }',
        'let selected = unsafeHook',
        'if (process.env.USE_SAFE) { selected = [safeHook] }',
        'const app = feathers()',
        "app.use('/x1', { async create(data) { return data } })",
        "app.service('x1').hooks({ before: { create: selected } })",
      ].join('\n')
      const r1 = await runFeathersAnalysis({ 'mixed-fn-then-arr.js': mix1 })
      assert.strictEqual(r1.entryPoints.length, 3)
      assertExecutedEntryPoints(r1.executedEntryPoints, {
        'x1.create': 1,
        unsafeHook: 1,
        safeHook: 1,
      })
      assertSarifMultiset(
        r1.sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ ep: 'unsafeHook', src: 3, sink: 3, uriSuffix: 'mixed-fn-then-arr.js' }])
      )

      // 2. Initial safe array [safeHook], conditionally replaced by unsafe single function
      const mix2 = [
        "import { exec } from 'child_process'",
        "import { feathers } from '@feathersjs/feathers'",
        'function safeHook(_ctx) { exec("echo safe") }',
        'function unsafeHook(ctx) { exec(String(ctx.data.cmd)) }',
        'let selected = [safeHook]',
        'if (process.env.USE_UNSAFE) { selected = unsafeHook }',
        'const app = feathers()',
        "app.use('/x2', { async create(data) { return data } })",
        "app.service('x2').hooks({ before: { create: selected } })",
      ].join('\n')
      const r2 = await runFeathersAnalysis({ 'mixed-arr-then-fn.js': mix2 })
      assert.strictEqual(r2.entryPoints.length, 3)
      assertExecutedEntryPoints(r2.executedEntryPoints, {
        'x2.create': 1,
        safeHook: 1,
        unsafeHook: 1,
      })
      assertSarifMultiset(
        r2.sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ ep: 'unsafeHook', src: 4, sink: 4, uriSuffix: 'mixed-arr-then-fn.js' }])
      )

      // 3. Same function provided via both single function and array -> deduplicated to 1 hook entry
      const mix3 = [
        "import { exec } from 'child_process'",
        "import { feathers } from '@feathersjs/feathers'",
        'function sameHook(ctx) { exec(String(ctx.data.cmd)) }',
        'let selected = sameHook',
        'if (process.env.AS_ARR) { selected = [sameHook] }',
        'const app = feathers()',
        "app.use('/x3', { async create(data) { return data } })",
        "app.service('x3').hooks({ before: { create: selected } })",
      ].join('\n')
      const r3 = await runFeathersAnalysis({ 'mixed-dedup.js': mix3 })
      assert.strictEqual(r3.entryPoints.length, 2)
      assertExecutedEntryPoints(r3.executedEntryPoints, {
        'x3.create': 1,
        sameHook: 1,
      })
      assertSarifMultiset(
        r3.sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ ep: 'sameHook', src: 3, sink: 3, uriSuffix: 'mixed-dedup.js' }])
      )
    })

    it('unifies all-hook metadata exclusion across direct, alias, and destructured access (slot 0 and slot 1) while preserving data.provider and mixed merge (P1-2, R4 P2-1)', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import { feathers } from '@feathersjs/feathers'",
        'const app = feathers()',
        "app.use('/m', {",
        '  async find(params) { return { q: params.query } },',
        '  async create(data) {',
        '    exec(String(data.provider))',
        '    return data',
        '  },',
        '  async update(id, data, params) {',
        '    exec(String(data.provider))',
        '    return { id, ok: Boolean(params) }',
        '  },',
        '})',
        "app.service('m').hooks({",
        '  before: {',
        '    all: [',
        '      async function allDirect(context) {',
        '        exec(String(context.arguments[0]?.provider ?? ""))',
        '        exec(String(context.arguments[0]?.authenticated ?? ""))',
        '        exec(String(context.arguments[1]?.provider ?? ""))',
        '        exec(String(context.arguments[1]?.authenticated ?? ""))',
        '      },',
        '      async function allAlias(context) {',
        '        const first = context.arguments[0]',
        '        exec(String(first?.provider ?? ""))',
        '        exec(String(first?.authenticated ?? ""))',
        '        const second = context.arguments[1]',
        '        exec(String(second?.provider ?? ""))',
        '        exec(String(second?.authenticated ?? ""))',
        '      },',
        '      async function allDestruct(context) {',
        '        const [first, second] = context.arguments',
        '        exec(String(first?.provider ?? ""))',
        '        exec(String(second?.provider ?? ""))',
        '      },',
        '      async function allMixedMerge(context) {',
        '        let mixed = context.data',
        '        if (process.env.ALT) { mixed = context.arguments[1] }',
        '        exec(String(mixed.provider))',
        '      },',
        '    ],',
        '    find: [',
        '      async function findAlias(context) {',
        '        const p = context.arguments[0]',
        '        exec(String(p.query.cmd))',
        '        exec(String(p?.provider ?? ""))',
        '      },',
        '    ],',
        '  },',
        '})',
      ].join('\n')
      const res = await runFeathersAnalysis({ 'all-meta-matrix.js': code })
      assert.strictEqual(res.entryPoints.length, 8)
      assertExecutedEntryPoints(res.executedEntryPoints, {
        'm.find': 1,
        'm.create': 1,
        'm.update': 1,
        allDirect: 1,
        allAlias: 1,
        allDestruct: 1,
        allMixedMerge: 1,
        findAlias: 1,
      })
      assertSarifMultiset(
        res.sarif?.runs?.[0]?.results || [],
        expandExecPairs([
          { ep: 'm.create', src: 7, sink: 7, uriSuffix: 'all-meta-matrix.js' },
          { ep: 'm.update', src: 11, sink: 11, uriSuffix: 'all-meta-matrix.js' },
          { ep: 'allMixedMerge', src: 38, sink: 40, uriSuffix: 'all-meta-matrix.js' },
          { ep: 'allMixedMerge', src: 40, sink: 40, uriSuffix: 'all-meta-matrix.js' },
          { ep: 'findAlias', src: 46, sink: 46, uriSuffix: 'all-meta-matrix.js' },
        ])
      )
    })

    it('retains all branch candidates for service object referenced methods (P1-2)', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import { feathers } from '@feathersjs/feathers'",
        'function safeIfElse(_data) { exec("echo safe-a") }',
        'function taintIfElse(data) { exec(String(data.cmd)) }',
        'let implIfElse = safeIfElse',
        'if (process.env.FLAG) { implIfElse = safeIfElse } else { implIfElse = taintIfElse }',
        'function safeNoElse(_data) { exec("echo safe-b") }',
        'function taintNoElse(data) { exec(String(data.cmd)) }',
        'let implNoElse = safeNoElse',
        'if (process.env.FLAG2) { implNoElse = taintNoElse }',
        '{ const implNoElse = safeIfElse; void implNoElse }',
        'const app = feathers()',
        "app.use('/svcA', { create: implIfElse })",
        "app.use('/svcB', { create: implNoElse })",
      ].join('\n')
      const { entryPoints, executedEntryPoints, sarif } = await runFeathersAnalysis({ 'branch-svc.js': code })
      assert.strictEqual(entryPoints.length, 4)
      assertExecutedEntryPoints(executedEntryPoints, {
        'svcA.create#safeIfElse': 1,
        'svcA.create#taintIfElse': 1,
        'svcB.create#safeNoElse': 1,
        'svcB.create#taintNoElse': 1,
      })
      assertPerEntryPointCounts(sarif?.runs?.[0]?.results || [], {
        'svcA.create#taintIfElse': 2,
        'svcB.create#taintNoElse': 2,
      })
      assertSarifMultiset(
        sarif?.runs?.[0]?.results || [],
        expandExecPairs([
          { ep: 'svcA.create#taintIfElse', src: 4, sink: 4, uriSuffix: 'branch-svc.js' },
          { ep: 'svcB.create#taintNoElse', src: 8, sink: 8, uriSuffix: 'branch-svc.js' },
        ])
      )
    })

    it('prevents block-local data shadows from leaking across switch break snapshots', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import { feathers } from '@feathersjs/feathers'",
        'const app = feathers()',
        "app.use('/sw-neg', {",
        '  async create(data, params) {',
        '    let cur = { cmd: "safe-init" }',
        '    switch (params.query.mode) {',
        '      case "a": {',
        '        const cur = data',
        '        break',
        '      }',
        '      default:',
        '        break',
        '    }',
        '    exec(String(cur.cmd))',
        '  },',
        '})',
        "app.use('/sw-pos', {",
        '  async create(data, params) {',
        '    let kept = data',
        '    switch (params.query.keep) {',
        '      case "a": {',
        '        const kept = { cmd: "safe-inner" }',
        '        break',
        '      }',
        '      default:',
        '        break',
        '    }',
        '    exec(String(kept.cmd))',
        '  },',
        '})',
      ].join('\n')
      const { entryPoints, executedEntryPoints, sarif } = await runFeathersAnalysis({ 'switch-unwind.js': code })
      assert.strictEqual(entryPoints.length, 2)
      assertExecutedEntryPoints(executedEntryPoints, { 'sw-neg.create': 1, 'sw-pos.create': 1 })
      const results = sarif?.runs?.[0]?.results || []
      assertPerEntryPointCounts(results, { 'sw-pos.create': 2 })
      assertSarifMultiset(
        results,
        expandExecPairs([{ ep: 'sw-pos.create', src: 29, sink: 29, uriSuffix: 'switch-unwind.js' }])
      )
    })

    it('tracks declaration-site closures across same-name local helpers with registered services (P0-1)', async () => {
      const code = [
        "import { exec } from 'child_process'",
        "import { feathers } from '@feathersjs/feathers'",
        'const app = feathers()',
        "app.use('/t', { async create(data) { return data } })",
        "app.use('/s', { async create(data) { return data } })",
        'function registerTaint() {',
        '  function pick(v) { return v }',
        '  function handleTaint(context) {',
        '    exec(String(pick(context.data.cmd)))',
        '  }',
        "  app.service('t').hooks({ before: { create: [handleTaint] } })",
        '}',
        'function registerSafe() {',
        '  function pick(_v) { return "safe-const" }',
        '  function handleSafe(context) {',
        '    exec(String(pick(context.data.cmd)))',
        '  }',
        "  app.service('s').hooks({ before: { create: [handleSafe] } })",
        '}',
        'registerTaint()',
        'registerSafe()',
      ].join('\n')
      const { entryPoints, executedEntryPoints, sarif } = await runFeathersAnalysis({ 'closures.js': code })
      assert.strictEqual(entryPoints.length, 4)
      assertExecutedEntryPoints(executedEntryPoints, {
        't.create': 1,
        's.create': 1,
        handleTaint: 1,
        handleSafe: 1,
      })
      assertPerEntryPointCounts(sarif?.runs?.[0]?.results || [], { handleTaint: 2 })
      assertSarifMultiset(
        sarif?.runs?.[0]?.results || [],
        expandExecPairs([{ ep: 'handleTaint', src: 9, sink: 9, uriSuffix: 'closures.js' }])
      )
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
        const { findings } = await runAnalysisOnDir(tmpDir, {
          checkerIds: [],
          checkerPackIds: ['taint-flow-express'],
          ruleConfigFile: cfgFile,
          entryPointMode: 'ONLY_CUSTOM',
        })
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
