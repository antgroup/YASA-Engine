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
const HapiTaintChecker = require('../../src/checker/taint/js/hapi/hapi-taint-checker')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')

const { CHECKER_ID_HAPI, TAINT_TAG_NAME_HAPI, collectHapiHandlersFromAst, isHapiMemberSource } = HapiTaintChecker

const RULE_CONFIG_JS = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js.json')
const CHECKER_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-config.json')
const CHECKER_PACK_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-pack-config.json')
const HAPI_BENCHMARK_DIR = path.resolve(__dirname, './fixtures/hapi')

interface SavedConfig {
  analyzer: unknown
  language: unknown
  entryPointMode: unknown
  ruleConfigFile: unknown
  maindirPrefix: unknown
  checkerIds: unknown
  checkerPackIds: unknown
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

function parseCode(code: string, filename = '/tmp/hapi-unit/app.js'): any {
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

async function runHapiAnalysisOnDir(
  targetDir: string,
  options?: { checkerIds?: string[]; checkerPackIds?: string[] }
): Promise<{
  findings: any[]
  entryPoints: any[]
  sarif: any
}> {
  const checkerIds = options?.checkerIds ?? [CHECKER_ID_HAPI]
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

async function runHapiAnalysis(
  files: Record<string, string>,
  options?: { checkerIds?: string[]; checkerPackIds?: string[] }
): Promise<{
  findings: any[]
  entryPoints: any[]
  sarif: any
}> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-hapi-test-'))
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(tmpDir, relPath)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content, 'utf8')
    }
    return await runHapiAnalysisOnDir(tmpDir, options)
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

describe('hapi-taint-checker unit tests and config registration', () => {
  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  it('registers only in standalone taint-flow-hapi pack without polluting default or inner JS packs', () => {
    const checkerConfig = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8'))
    const hapiEntry = checkerConfig.find((item: any) => item.checkerId === CHECKER_ID_HAPI)
    assert.ok(hapiEntry, 'checker-config.json should contain taint_flow_hapi_input')
    assert.strictEqual(hapiEntry.checkerPath, 'checker/taint/js/hapi/hapi-taint-checker.ts')

    const packConfig = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8'))
    const hapiPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-hapi')
    assert.ok(
      hapiPack && hapiPack.checkerIds.includes(CHECKER_ID_HAPI),
      'checker-pack-config.json should contain taint-flow-hapi'
    )

    const defaultPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-javascript-default')
    assert.strictEqual(
      defaultPack?.checkerIds.includes(CHECKER_ID_HAPI),
      false,
      'taint-flow-javascript-default must not contain taint_flow_hapi_input'
    )

    const innerPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-javascript-inner')
    assert.strictEqual(
      innerPack?.checkerIds.includes(CHECKER_ID_HAPI),
      false,
      'taint-flow-javascript-inner must not contain taint_flow_hapi_input'
    )

    const ruleConfig = JSON.parse(fs.readFileSync(RULE_CONFIG_JS, 'utf8'))
    assert.ok(
      Array.isArray(ruleConfig) && ruleConfig.some((item: any) => item.checkerIds?.includes(CHECKER_ID_HAPI)),
      'rule_config_js.json should contain taint_flow_hapi_input'
    )
  })

  it('preserves default ExpressTaintChecker checkerId and taintTagName', () => {
    const expressChecker = new ExpressTaintChecker({ getFindings: () => ({}) })
    assert.strictEqual(expressChecker.getCheckerId(), 'taint_flow_express_input')
    assert.strictEqual(expressChecker.taintTagName, 'EXPRESS_INPUT')
  })

  it('collects zero handlers when file does not import @hapi/hapi or hapi', () => {
    const ast = parseCode(`
      const server = fakeHapi.server();
      server.route({
        method: 'GET',
        path: '/items',
        handler: (request, h) => exec(request.query.cmd),
      });
      server.ext('onRequest', (request, h) => exec(request.headers['x-cmd']));
      server.register({
        name: 'p',
        register: async (srv) => {
          srv.route({ method: 'POST', path: '/p', handler: (req) => exec(req.payload.cmd) });
        },
      });
    `)
    assert.strictEqual(collectHapiHandlersFromAst(ast).length, 0)
  })

  it('respects lexical scope for parameter shadowing and reassignment of server bindings', () => {
    const ast = parseCode(`
      const Hapi = require('@hapi/hapi');
      const server = Hapi.server();
      function configureOther(server) {
        server.route({
          method: 'GET',
          path: '/shadow',
          handler: (request, h) => exec(request.query.cmd),
        });
      }
      function reassignServer() {
        let localSrv = Hapi.server();
        localSrv = new OtherFramework();
        localSrv.ext('onRequest', (request, h) => exec(request.query.cmd));
      }
    `)
    assert.strictEqual(collectHapiHandlersFromAst(ast).length, 0)
  })

  it('fails closed when AST location metadata is missing (with positive control on markTaintSource)', () => {
    const checker = new HapiTaintChecker({ getFindings: () => ({}) })
    const makeMemberNode = (loc: Record<string, unknown> | undefined) => ({
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'request' },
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
          param0Name: 'request',
          span: { startLine: 1, startCol: 0, endLine: 10, endCol: 0 },
          shadowedFnSpans: [],
          destructuredAliases: [],
          fnNode: {} as any,
        },
      ])
      const info = { res: { taint: {} } }

      // Positive control: complete (startLine, startCol, endLine, endCol) must trigger markTaintSource
      checker.triggerAtMemberAccess(
        null,
        null,
        makeMemberNode({
          start: { line: 2, column: 4 },
          end: { line: 2, column: 17 },
          sourcefile: '/tmp/app.js',
        }),
        null,
        info
      )
      assert.strictEqual(calls.length, 1, 'positive control with complete loc should invoke markTaintSource')

      // Negative: missing line number
      checker.triggerAtMemberAccess(
        null,
        null,
        makeMemberNode({
          start: { column: 4 },
          end: { line: 2, column: 17 },
          sourcefile: '/tmp/app.js',
        }),
        null,
        info
      )
      assert.strictEqual(calls.length, 1, 'missing startLine must fail closed')

      // Negative: missing column number
      checker.triggerAtMemberAccess(
        null,
        null,
        makeMemberNode({
          start: { line: 2, column: 4 },
          end: { line: 2 },
          sourcefile: '/tmp/app.js',
        }),
        null,
        info
      )
      assert.strictEqual(calls.length, 1, 'missing endColumn must fail closed')

      // Negative: no loc at all
      checker.triggerAtMemberAccess(null, null, makeMemberNode(undefined), null, info)
      assert.strictEqual(calls.length, 1, 'missing loc object must fail closed')
    } finally {
      IntroduceTaint.markTaintSource = origMarkTaintSource
      Config.analyzer = origAnalyzer
      Config.entryPointMode = origMode
    }
  })

  it('matches Hapi request taint sources precisely without false positives on h or raw.res', () => {
    const memberSources = [
      'request.query',
      'request.query.cmd',
      "request.query['cmd']",
      'request.params',
      'request.params.id',
      'request.payload',
      'request.payload.cmd',
      'request.headers',
      "request.headers['x-input']",
      'request.state',
      'request.state.session',
      'request.path',
      'request.url',
      'request.url.href',
      'request.raw.req',
      'request.raw.req.url',
      'request.raw.req.headers',
    ]
    for (const expr of memberSources) {
      const ast = parseCode(`function f(request, h) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `expected return node for ${expr}`)
      assert.strictEqual(isHapiMemberSource(retNode, 'request'), true, `expected taint source: ${expr}`)
    }

    const safeExprs = [
      'h.response',
      'h.redirect',
      'h.continue',
      'request.method',
      'request.log',
      'request.server',
      'request.raw',
      'request.raw.res',
      'request.auth',
      'request.app',
      'other.query.cmd',
    ]
    for (const expr of safeExprs) {
      const ast = parseCode(`function f(request, h) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `expected return node for ${expr}`)
      assert.strictEqual(isHapiMemberSource(retNode, 'request'), false, `unexpected taint source: ${expr}`)
    }
  })

  it('collects routes, arrays, pre prerequisites, all 6 lifecycle ext events, and plugins', () => {
    const ast = parseCode(`
      const Hapi = require('@hapi/hapi');
      const server = Hapi.server();
      const preRef = (req, h) => h.continue;
      server.route({
        method: 'GET',
        path: '/a',
        handler(req, h) { return req.query.x; },
        options: { pre: [{ method: (req, h) => h.continue }, preRef] },
      });
      server.route([
        {
          method: 'POST',
          path: '/b',
          config: { pre: [{ method(req, h) { return h.continue; } }] },
          handler: async (req, h) => req.payload.x,
        },
      ]);
      server.ext('onRequest', (req, h) => h.continue);
      server.ext('onPreAuth', (req, h) => h.continue);
      server.ext('onPostAuth', (req, h) => h.continue);
      server.ext('onPreHandler', (req, h) => h.continue);
      server.ext('onPostHandler', (req, h) => h.continue);
      server.ext('onPreResponse', (req, h) => h.continue);
      server.ext('onPreStart', (srv) => srv);
      const pluginA = {
        name: 'plugin-a',
        register: async (srv) => {
          srv.route({ method: 'GET', path: '/pa', handler: (req) => req.query.a });
        },
      };
      server.register(pluginA);
      server.register({ plugin: { name: 'plugin-b', register: async (srv) => {
        srv.ext({ type: 'onPreHandler', method: (req, h) => h.continue });
      } }, options: {} });
    `)
    // 1 route handler + 2 options.pre + 1 array route handler + 1 config.pre + 6 ext + 1 pluginA route + 1 pluginB ext = 13
    assert.strictEqual(collectHapiHandlersFromAst(ast).length, 13)
  })
})

describe('hapi-taint-checker end-to-end taint analysis (JsAnalyzer + SARIF)', function () {
  this.timeout(30000)

  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  it('analyzes fixtures/hapi/cjs-server.js with exact counts and serialized SARIF fields', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-hapi-cjs-'))
    try {
      fs.copyFileSync(path.join(HAPI_BENCHMARK_DIR, 'cjs-server.js'), path.join(tmpDir, 'cjs-server.js'))
      const { findings, entryPoints, sarif } = await runHapiAnalysisOnDir(tmpDir)
      // Entrypoints: preCheck, shorthand handler, options.pre inline, arr-one handler, config.pre method, path handler, url handler = 7
      assert.strictEqual(entryPoints.length, 7)
      // Sinks: 6x exec (exec + child_process.exec = 12) + 1x eval (1) = 13
      assert.strictEqual(findings.length, 13)
      assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 6)
      assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 6)
      assert.strictEqual(findings.filter((f) => f.sinkRule === 'eval').length, 1)
      assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_HAPI))

      const results = sarif?.runs?.[0]?.results || []
      assert.strictEqual(results.length, 13)
      const expectedSinkLines = [12, 21, 28, 42, 49, 62, 71]
      const observedSinkLines = new Set<number>()
      for (const result of results) {
        assert.ok(result.sinkInfo?.sinkRule, 'SARIF result should include sinkInfo.sinkRule')
        assert.ok(
          Array.isArray(result.sinkInfo?.sinkAttribute) && result.sinkInfo.sinkAttribute.length > 0,
          'SARIF result should include sinkInfo.sinkAttribute'
        )
        const sinkLoc = result.locations?.[0]?.physicalLocation
        assert.ok(
          sinkLoc?.artifactLocation?.uri?.endsWith('cjs-server.js'),
          'SARIF sink location uri should reference cjs-server.js'
        )
        assert.ok(typeof sinkLoc?.region?.startLine === 'number', 'SARIF sink location should include startLine')
        observedSinkLines.add(sinkLoc.region.startLine)

        const threadLocs = result.codeFlows?.[0]?.threadFlows?.[0]?.locations || []
        assert.ok(threadLocs.length >= 2, 'SARIF codeFlows should contain at least source and sink locations')
        const sourcePhys = threadLocs[0]?.location?.physicalLocation
        const lastPhys = threadLocs[threadLocs.length - 1]?.location?.physicalLocation
        assert.ok(
          sourcePhys?.artifactLocation?.uri?.endsWith('cjs-server.js') &&
            typeof sourcePhys?.region?.startLine === 'number',
          'SARIF trace source step should include file uri and startLine'
        )
        assert.strictEqual(
          lastPhys?.region?.startLine,
          sinkLoc.region.startLine,
          'SARIF trace terminal step line should match sink location line'
        )
      }
      assert.deepStrictEqual(
        [...observedSinkLines].sort((a, b) => a - b),
        expectedSinkLines,
        'SARIF sink locations should cover exact lines of all 7 sinks in cjs-server.js'
      )
      assert.strictEqual(results.filter((r: any) => r.sinkInfo.sinkRule === 'exec').length, 6)
      assert.strictEqual(results.filter((r: any) => r.sinkInfo.sinkRule === 'child_process.exec').length, 6)
      assert.strictEqual(results.filter((r: any) => r.sinkInfo.sinkRule === 'eval').length, 1)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('analyzes fixtures/hapi/esm-server.js (ESM imports, ext forms, plugin array)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-hapi-esm-'))
    try {
      fs.copyFileSync(path.join(HAPI_BENCHMARK_DIR, 'esm-server.js'), path.join(tmpDir, 'esm-server.js'))
      const { findings, entryPoints, sarif } = await runHapiAnalysisOnDir(tmpDir)
      // Entrypoints: onRequest, onPreHandler, onPostAuth, namedPlugin route handler = 4
      assert.strictEqual(entryPoints.length, 4)
      // Sinks: 3x exec (6) + 1x eval (1) = 7
      assert.strictEqual(findings.length, 7)
      assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 3)
      assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 3)
      assert.strictEqual(findings.filter((f) => f.sinkRule === 'eval').length, 1)
      assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_HAPI))
      assert.strictEqual(sarif?.runs?.[0]?.results?.length, 7)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('analyzes real TypeScript fixture fixtures/hapi/ts-server.ts', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-hapi-ts-'))
    try {
      fs.copyFileSync(path.join(HAPI_BENCHMARK_DIR, 'ts-server.ts'), path.join(tmpDir, 'ts-server.ts'))
      const { findings, entryPoints, sarif } = await runHapiAnalysisOnDir(tmpDir)
      // Entrypoints: /ts/{id} handler, onPreAuth ext, /ts-plugin handler = 3
      assert.strictEqual(entryPoints.length, 3)
      // Sinks: 2x exec (4) + 1x eval (1) = 5
      assert.strictEqual(findings.length, 5)
      assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 2)
      assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 2)
      assert.strictEqual(findings.filter((f) => f.sinkRule === 'eval').length, 1)
      assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_HAPI))

      const results = sarif?.runs?.[0]?.results || []
      assert.strictEqual(results.length, 5)
      const sinkLines = [...new Set(results.map((r: any) => r.locations?.[0]?.physicalLocation?.region?.startLine))].sort(
        (a: any, b: any) => a - b
      )
      assert.deepStrictEqual(sinkLines, [12, 20, 32])
      for (const result of results) {
        assert.ok(Boolean(result.sinkInfo?.sinkRule), 'SARIF result should include sinkInfo.sinkRule')
        assert.ok(
          result.locations?.[0]?.physicalLocation?.artifactLocation?.uri?.endsWith('ts-server.ts'),
          'SARIF sink uri should reference ts-server.ts'
        )
        const threadLocs = result.codeFlows?.[0]?.threadFlows?.[0]?.locations || []
        assert.ok(threadLocs.length >= 2, 'SARIF codeFlows should contain source and sink steps')
        assert.strictEqual(
          threadLocs[threadLocs.length - 1]?.location?.physicalLocation?.region?.startLine,
          result.locations?.[0]?.physicalLocation?.region?.startLine
        )
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('reports zero findings on fixtures/hapi/negative-cases.js', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-hapi-neg-'))
    try {
      fs.copyFileSync(path.join(HAPI_BENCHMARK_DIR, 'negative-cases.js'), path.join(tmpDir, 'negative-cases.js'))
      const { findings, entryPoints, sarif } = await runHapiAnalysisOnDir(tmpDir)
      // Only /safe handler is collected; fakeServer, neverCalledInit, and onPreStart are excluded
      assert.strictEqual(entryPoints.length, 1)
      assert.strictEqual(findings.length, 0)
      assert.strictEqual(sarif?.runs?.[0]?.results?.length, 0)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('handles destructured properties from request (query, payload, params, headers)', async () => {
    const { findings, entryPoints } = await runHapiAnalysis({
      'destructure.js': `
        const Hapi = require('@hapi/hapi');
        const { exec } = require('child_process');
        const server = Hapi.server();
        server.route({
          method: 'POST',
          path: '/d',
          handler: async (request, h) => {
            const { query, payload, params, headers } = request;
            exec(query.cmd);
            exec(payload.arg);
            exec(params.id);
            exec(headers['x-cmd']);
            return h.response({ ok: true });
          },
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    // 4x exec (exec + child_process.exec) = 8
    assert.strictEqual(findings.length, 8)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 4)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 4)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_HAPI))
  })

  it('matches multiple handlers on the same line with distinct parameter names', async () => {
    const { findings, entryPoints } = await runHapiAnalysis({
      'same-line.js': `
        const Hapi = require('@hapi/hapi');
        const { exec } = require('child_process');
        const server = Hapi.server();
        server.route({ method: 'GET', path: '/a', handler: (request) => { exec(request.query.a); } }); server.route({ method: 'GET', path: '/b', handler: (req) => { exec(req.query.b); } });
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    assert.strictEqual(findings.length, 4)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 2)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_HAPI))
  })

  it('preserves outer Hapi binding when an uncalled nested function reassigns server', async () => {
    const { findings, entryPoints } = await runHapiAnalysis({
      'uncalled-reset.js': `
        const Hapi = require('@hapi/hapi');
        const { exec } = require('child_process');
        let server = Hapi.server();
        function reset() {
          server = new OtherFramework();
        }
        server.route({
          method: 'GET',
          path: '/ok',
          handler: (request) => {
            exec(request.query.cmd);
          },
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_HAPI))
  })

  it('prioritizes exact AST/span symbol lookup over module-level same-name function', async () => {
    const { findings, entryPoints } = await runHapiAnalysis({
      'local-same-name.js': `
        const Hapi = require('@hapi/hapi');
        const { exec } = require('child_process');
        const server = Hapi.server();
        function handle(request) {}
        function setup() {
          function handle(request) {
            exec(request.query.cmd);
          }
          server.route({ method: 'GET', path: '/local', handler: handle });
        }
        setup();
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_HAPI))
  })

  it('deduplicates a shared named handler registered across route, pre, and ext', async () => {
    const { entryPoints } = await runHapiAnalysis({
      'dedup.js': `
        const Hapi = require('@hapi/hapi');
        const server = Hapi.server();
        function sharedHandler(request, h) {
          return h.continue;
        }
        server.route({
          method: 'GET',
          path: '/a',
          handler: sharedHandler,
          options: { pre: [{ method: sharedHandler }, sharedHandler] },
        });
        server.ext('onRequest', sharedHandler);
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
  })

  it('loads and detects Hapi taint flows via standalone taint-flow-hapi pack', async () => {
    const { findings, entryPoints, sarif } = await runHapiAnalysis(
      {
        'pack.js': `
          const Hapi = require('@hapi/hapi');
          const { exec } = require('child_process');
          const server = Hapi.server();
          server.route({
            method: 'GET',
            path: '/pack',
            handler: (request) => {
              exec(request.query.cmd);
            },
          });
        `,
      },
      { checkerIds: [], checkerPackIds: ['taint-flow-hapi'] }
    )
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assert.strictEqual(sarif?.runs?.[0]?.results?.length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_HAPI))
  })

  it('propagates taint through a standalone plugin-local helper to the exact plugin-local sink line', async () => {
    const { findings, entryPoints, sarif } = await runHapiAnalysis({
      'plugin-local-sink.js': `
        const Hapi = require('@hapi/hapi');
        const { exec } = require('child_process');
        function helper(x) {
          return 'safe';
        }
        const pluginWithLocalSink = {
          name: 'local-sink',
          register: async (server) => {
            function helper(x) {
              exec(x);
            }
            server.route({
              method: 'GET',
              path: '/local-sink',
              handler: (req) => helper(req.query.cmd),
            });
          },
        };
        const server = Hapi.server();
        server.register(pluginWithLocalSink);
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 1)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_HAPI))
    assert.ok(findings.every((f) => f.node?.loc?.start?.line === 11), 'sink must be plugin-local exec(x) on line 11')
    assert.ok(findings.every((f) => f.entrypoint?.funcLocStart === 16), 'entrypoint must be handler on line 16')

    const results = sarif?.runs?.[0]?.results || []
    assert.strictEqual(results.length, 2)
    for (const result of results) {
      const threadLocs = result.codeFlows?.[0]?.threadFlows?.[0]?.locations || []
      assert.ok(threadLocs.length >= 2)
      assert.strictEqual(threadLocs[0]?.location?.physicalLocation?.region?.startLine, 16)
      assert.strictEqual(threadLocs[threadLocs.length - 1]?.location?.physicalLocation?.region?.startLine, 11)
    }
  })

  it('isolates a standalone plugin-local safe helper shadowing a module-level sink helper', async () => {
    const { findings, entryPoints } = await runHapiAnalysis({
      'plugin-safe-shadow.js': `
        const Hapi = require('@hapi/hapi');
        const { exec } = require('child_process');
        function modSinkHelper(x) {
          exec(x);
        }
        const pluginShadowingModSink = {
          name: 'shadow-mod-sink',
          register: async (server) => {
            function modSinkHelper(x) {
              return 'safe';
            }
            server.route({
              method: 'GET',
              path: '/safe-shadow',
              handler: (req) => modSinkHelper(req.query.cmd),
            });
          },
        };
        const server = Hapi.server();
        server.register(pluginShadowingModSink);
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 0)
  })

  it('propagates taint through plugin-local helpers and isolates module-level vs plugin-local same-name helpers', async () => {
    const { findings, entryPoints } = await runHapiAnalysis({
      'plugin-scope.js': `
        const Hapi = require('@hapi/hapi');
        const { exec } = require('child_process');
        function helper(x) {
          return 'safe';
        }
        function modSinkHelper(x) {
          exec(x);
        }
        const pluginWithLocalSink = {
          name: 'local-sink',
          register: async (server) => {
            function helper(x) {
              exec(x);
            }
            server.route({
              method: 'GET',
              path: '/local-sink',
              handler: (req) => helper(req.query.cmd),
            });
          },
        };
        const pluginShadowingModSink = {
          name: 'shadow-mod-sink',
          register: async (server) => {
            function modSinkHelper(x) {
              return 'safe';
            }
            server.route({
              method: 'GET',
              path: '/safe-shadow',
              handler: (req) => modSinkHelper(req.query.cmd),
            });
          },
        };
        const server = Hapi.server();
        server.register([pluginWithLocalSink, pluginShadowingModSink]);
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    // Only pluginWithLocalSink (handler line 19) reaches plugin-local exec(x) (line 14);
    // pluginShadowingModSink (handler line 32) must NOT hit module-level modSinkHelper exec(x) (line 8).
    assert.strictEqual(findings.length, 2)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 1)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_HAPI))
    assert.ok(
      findings.every((f) => f.node?.loc?.start?.line === 14),
      'findings must originate strictly from plugin-local exec(x) on line 14'
    )
    assert.strictEqual(
      findings.filter((f) => f.node?.loc?.start?.line === 8).length,
      0,
      'module-level modSinkHelper exec(x) on line 8 must have 0 findings'
    )
    assert.ok(
      findings.every((f) => f.entrypoint?.funcLocStart === 19),
      'findings must belong strictly to /local-sink handler on line 19'
    )
  })

  it('keeps two distinct plugins with same-named handlers independent and analyzes both', async () => {
    const { findings, entryPoints } = await runHapiAnalysis({
      'two-plugins.js': `
        const Hapi = require('@hapi/hapi');
        const { exec } = require('child_process');
        const pluginA = {
          name: 'plugin-a',
          register: async (server) => {
            server.route({
              method: 'GET',
              path: '/a',
              handler(request) {
                exec(request.query.a);
              },
            });
          },
        };
        const pluginB = {
          name: 'plugin-b',
          register: async (server) => {
            server.route({
              method: 'GET',
              path: '/b',
              handler(request) {
                eval(request.query.b);
              },
            });
          },
        };
        const server = Hapi.server();
        server.register([pluginA, pluginB]);
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    const qids = new Set(entryPoints.map((ep) => ep.entryPointSymVal?.qid))
    assert.strictEqual(qids.size, 2, 'two plugins with same-named handlers must have distinct qids')
    // pluginA: 1x exec (2), pluginB: 1x eval (1) = 3
    assert.strictEqual(findings.length, 3)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'eval').length, 1)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_HAPI))
  })

  it('does not fall back to a module-level same-name handler when shadowed by a parameter or local non-function', async () => {
    const { findings, entryPoints } = await runHapiAnalysis({
      'shadowed-handler-ref.js': `
        const Hapi = require('@hapi/hapi');
        const { exec } = require('child_process');
        const server = Hapi.server();
        function handle(request) {
          exec(request.query.cmd);
        }
        function configureWithParam(handle) {
          server.route({ method: 'GET', path: '/param-shadow', handler: handle });
        }
        function configureWithLocal() {
          const handle = { notAFunction: true };
          server.route({ method: 'GET', path: '/local-shadow', handler: handle });
        }
        configureWithParam(() => {});
        configureWithLocal();
      `,
    })
    assert.strictEqual(entryPoints.length, 0)
    assert.strictEqual(findings.length, 0)
  })

  it('only shadows the inner block inside a nested function and still detects taint after the block closes', async () => {
    const { findings, entryPoints } = await runHapiAnalysis({
      'nested-fn-block-shadow.js': `
        const Hapi = require('@hapi/hapi');
        const { exec } = require('child_process');
        const server = Hapi.server();
        const internalObj = { query: { cmd: 'safe' } };
        server.route({
          method: 'GET',
          path: '/mixed',
          handler: (request) => {
            function inner() {
              {
                const request = internalObj;
                exec(request.query.cmd);
              }
              exec(request.query.after);
            }
            inner();
          },
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    // Only exec(request.query.after) on line 15 fires (exec + child_process.exec = 2); line 13 inside block is shadowed
    assert.strictEqual(findings.length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_HAPI))
    assert.ok(findings.every((f) => f.node?.loc?.start?.line === 15))
  })
})
