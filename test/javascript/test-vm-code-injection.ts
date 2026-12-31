import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const VmCodeInjectionChecker = require('../../src/checker/taint/js/vm/vm-code-injection-checker')
const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

const FIXTURES_DIR = path.join(__dirname, 'fixtures/vm-code-injection')

interface FindingTraceItem {
  tag?: string
}

interface FindingLike {
  ruleId?: string
  cwe?: string
  desc?: string
  line?: number
  sourcefile?: string
  trace?: FindingTraceItem[]
  entrypoint?: {
    functionName?: string
  }
  sinkInfo?: {
    sinkRule?: string
    sinkAttribute?: string[]
  }
}

interface SarifFlowLocationLike {
  location?: {
    message?: { text?: string }
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number }
    }
  }
}

interface SarifResultLike {
  message?: { text?: string }
  sinkInfo?: {
    sinkRule?: string
    sinkAttribute?: string[]
  }
  entrypoint?: {
    functionName?: string
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number }
    }
  }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: SarifFlowLocationLike[]
    }>
  }>
}

interface ScanResult {
  findings: FindingLike[]
  sarifResults: SarifResultLike[]
  sarifExists: boolean
  executedEntryPoints: Set<string>
  countsByEp: Record<string, number>
  registeredIds: string[]
}

interface ExpectedCaseSpec {
  uriSuffix: string
  entrypointName: string
  sinkRule: string
  sinkLine: number
  sourceLine: number
  descPrefix: string
}

function copyFixtureToTempDir(fixtureFile: string): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-vm-codeinj-'))
  fs.copyFileSync(path.join(FIXTURES_DIR, fixtureFile), path.join(tmpDir, fixtureFile))
  return tmpDir
}

function getFlowEntries(result: SarifResultLike): Array<{ uri: string; line: number; text: string }> {
  const locs = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  return locs.map((loc) => ({
    uri: String(loc.location?.physicalLocation?.artifactLocation?.uri ?? ''),
    line: loc.location?.physicalLocation?.region?.startLine ?? -1,
    text: String(loc.location?.message?.text ?? ''),
  }))
}

async function runFixtureScan(fixtureFile: string): Promise<ScanResult> {
  const sourceDir = copyFixtureToTempDir(fixtureFile)
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-vm-codeinj-report-'))
  const prevMainDir = Config.maindir
  const prevMainDirPrefix = Config.maindirPrefix
  const prevReportDir = Config.reportDir
  const prevLanguage = Config.language
  const prevAnalyzer = Config.analyzer
  const prevRuleConfigFile = Config.ruleConfigFile
  const prevEntryPointMode = Config.entryPointMode
  const prevPreprocessReady = BasicRuleHandler.getPreprocessReady()

  try {
    Config.maindir = sourceDir
    Config.maindirPrefix = sourceDir
    Config.reportDir = reportDir
    Config.language = 'javascript'
    Config.analyzer = 'JavaScriptAnalyzer'
    Config.ruleConfigFile = ''
    Config.entryPointMode = 'BOTH'
    BasicRuleHandler.setPreprocessReady(true)

    const analyzer = new JsAnalyzer({
      checkerIds: [],
      checkerPackIds: ['taint-flow-js-vm-code-injection'],
      printers: [],
      language: 'javascript',
      maindir: sourceDir,
      reportDir,
      ruleConfigFile: '',
    })

    const executedEntryPoints = new Set<string>()
    const currentEntryPointMod = require('../../src/engine/analyzer/common/entrypoint/current-entrypoint') as {
      getCurrentEntryPoint: () => { functionName?: string } | undefined
    }
    const origCallBefore = analyzer.checkerManager.checkAtFunctionCallBefore.bind(analyzer.checkerManager)
    const origNewAfter = analyzer.checkerManager.checkAtNewExprAfter.bind(analyzer.checkerManager)
    analyzer.checkerManager.checkAtFunctionCallBefore = (...args: unknown[]) => {
      const epName = currentEntryPointMod.getCurrentEntryPoint()?.functionName
      if (epName) executedEntryPoints.add(epName)
      return origCallBefore(...args)
    }
    analyzer.checkerManager.checkAtNewExprAfter = (...args: unknown[]) => {
      const epName = currentEntryPointMod.getCurrentEntryPoint()?.functionName
      if (epName) executedEntryPoints.add(epName)
      return origNewAfter(...args)
    }

    await analyzer.analyzeProject(sourceDir)
    const resultManager = analyzer.checkerManager.getResultManager()
    const findings = (resultManager.getFindings()[TaintOutputStrategy.outputStrategyId] ?? []) as FindingLike[]

    const countsByEp: Record<string, number> = {}
    for (const f of findings) {
      const key = f.entrypoint?.functionName ?? '<module>'
      countsByEp[key] = (countsByEp[key] ?? 0) + 1
    }
    console.log(`[ep-counts] ${fixtureFile} ${JSON.stringify(countsByEp)}`)

    const sarifPath = path.join(reportDir, 'report.sarif')
    new TaintOutputStrategy().outputFindings(resultManager, 'report.sarif', Config, null)
    const sarifExists = fs.existsSync(sarifPath)
    if (findings.length > 0) {
      assert.strictEqual(sarifExists, true, `Expected SARIF report file at ${sarifPath}`)
    }
    let sarifResults: SarifResultLike[] = []
    if (sarifExists) {
      const parsed = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
        runs?: Array<{ results?: SarifResultLike[] }>
      }
      assert.ok(Array.isArray(parsed.runs), 'SARIF must contain runs array')
      sarifResults = (parsed.runs ?? []).flatMap((r) => r.results ?? [])
    }

    return {
      findings,
      sarifResults,
      sarifExists,
      executedEntryPoints,
      countsByEp,
      registeredIds: Object.keys(analyzer.checkerManager.registered_checkers),
    }
  } finally {
    Config.maindir = prevMainDir
    Config.maindirPrefix = prevMainDirPrefix
    Config.reportDir = prevReportDir
    Config.language = prevLanguage
    Config.analyzer = prevAnalyzer
    Config.ruleConfigFile = prevRuleConfigFile
    Config.entryPointMode = prevEntryPointMode
    BasicRuleHandler.setPreprocessReady(prevPreprocessReady)
    fs.rmSync(sourceDir, { recursive: true, force: true })
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

function assertSarifCases(scan: ScanResult, expected: ExpectedCaseSpec[]): void {
  for (const f of scan.findings) {
    assert.ok(Array.isArray(f.trace) && f.trace.length >= 2, `Expected trace >= 2 steps for ${f.entrypoint?.functionName}`)
    assert.strictEqual(f.trace[0]?.tag, 'SOURCE: ', `Expected SOURCE: tag first for ${f.entrypoint?.functionName}`)
    assert.strictEqual(f.trace[f.trace.length - 1]?.tag, 'SINK: ', `Expected SINK: tag last for ${f.entrypoint?.functionName}`)
  }

  const remaining = [...scan.sarifResults]
  for (const spec of expected) {
    const matchIdx = remaining.findIndex((r) => {
      const uri = String(r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '')
      const flow = getFlowEntries(r)
      return (
        r.entrypoint?.functionName === spec.entrypointName &&
        r.sinkInfo?.sinkRule === spec.sinkRule &&
        r.locations?.[0]?.physicalLocation?.region?.startLine === spec.sinkLine &&
        uri.endsWith(spec.uriSuffix) &&
        flow.length >= 2 &&
        flow[0].uri.endsWith(spec.uriSuffix) &&
        flow[0].line === spec.sourceLine &&
        flow[0].text === 'Step 0' &&
        flow[flow.length - 1].uri.endsWith(spec.uriSuffix) &&
        flow[flow.length - 1].line === spec.sinkLine &&
        flow[flow.length - 1].text === `Step ${flow.length - 1}`
      )
    })
    assert.ok(
      matchIdx >= 0,
      `Missing expected SARIF finding ${JSON.stringify(spec)}; remaining=${JSON.stringify(
        remaining.map((r) => ({
          ep: r.entrypoint?.functionName,
          rule: r.sinkInfo?.sinkRule,
          line: r.locations?.[0]?.physicalLocation?.region?.startLine,
          flow: getFlowEntries(r),
          msg: r.message?.text,
        }))
      )}`
    )
    const [hit] = remaining.splice(matchIdx, 1)
    assert.deepStrictEqual(hit.sinkInfo?.sinkAttribute, ['CWE-94', 'CWE-95'])
    assert.ok(
      String(hit.message?.text ?? '').includes(spec.descPrefix),
      `Expected message to include ${spec.descPrefix}, got: ${hit.message?.text}`
    )
  }

  assert.strictEqual(
    remaining.length,
    0,
    `Unexpected extra SARIF findings: ${JSON.stringify(
      remaining.map((r) => ({
        ep: r.entrypoint?.functionName,
        rule: r.sinkInfo?.sinkRule,
        line: r.locations?.[0]?.physicalLocation?.region?.startLine,
      }))
    )}`
  )
}

function assertAllSafeExecuted(scan: ScanResult, expectedSafeEps: string[], label: string): void {
  for (const ep of expectedSafeEps) {
    assert.ok(
      scan.executedEntryPoints.has(ep),
      `[${label}] Negative entrypoint ${ep} did not execute; executed=${JSON.stringify([...scan.executedEntryPoints])}`
    )
    assert.strictEqual(scan.countsByEp[ep] ?? 0, 0, `[${label}] Expected 0 findings for ${ep}`)
  }
  assert.strictEqual(
    scan.findings.length,
    0,
    `[${label}] Expected 0 findings total, got ${JSON.stringify(
      scan.findings.map((f) => ({ ep: f.entrypoint?.functionName, rule: f.sinkInfo?.sinkRule, line: f.line }))
    )}`
  )
  assert.strictEqual(scan.sarifResults.length, 0)
}

describe('JS/TS Node.js vm and dynamic code execution injection checker (CWE-94/CWE-95)', function () {
  this.timeout(60000)

  it('registers standalone taint-flow-js-vm-code-injection pack cleanly', async () => {
    const scan = await runFixtureScan('esm-vm-vuln.js')
    assert.ok(scan.registeredIds.includes('taint_flow_js_vm_code_injection'))
    assert.ok(!scan.registeredIds.includes('taint_flow_express_input'))
  })

  it('detects ESM node:vm and vm APIs including template literal and concat', async () => {
    const scan = await runFixtureScan('esm-vm-vuln.js')
    assertSarifCases(scan, [
      {
        uriSuffix: 'esm-vm-vuln.js',
        entrypointName: 'vulnRunInThisContext',
        sinkRule: 'js.vm.runInThisContext',
        sinkLine: 6,
        sourceLine: 5,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'esm-vm-vuln.js',
        entrypointName: 'vulnRunInNewContext',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 12,
        sourceLine: 11,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'esm-vm-vuln.js',
        entrypointName: 'vulnRunInContext',
        sinkRule: 'js.vm.runInContext',
        sinkLine: 19,
        sourceLine: 17,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'esm-vm-vuln.js',
        entrypointName: 'vulnNewScript',
        sinkRule: 'js.vm.Script',
        sinkLine: 25,
        sourceLine: 24,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'esm-vm-vuln.js',
        entrypointName: 'vulnCompileFunction',
        sinkRule: 'js.vm.compileFunction',
        sinkLine: 31,
        sourceLine: 30,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'esm-vm-vuln.js',
        entrypointName: 'vulnTemplateLiteral',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 38,
        sourceLine: 36,
        descPrefix: '[string-concat]',
      },
      {
        uriSuffix: 'esm-vm-vuln.js',
        entrypointName: 'vulnStringConcat',
        sinkRule: 'js.vm.runInThisContext',
        sinkLine: 45,
        sourceLine: 43,
        descPrefix: '[string-concat]',
      },
    ])
  })

  it('detects CJS vm sinks and bypasses (mutated allowlist, shadowed Number, stateful regexes)', async () => {
    const scan = await runFixtureScan('cjs-vm-vuln.js')
    assertSarifCases(scan, [
      {
        uriSuffix: 'cjs-vm-vuln.js',
        entrypointName: 'vulnCjsVm',
        sinkRule: 'js.vm.runInThisContext',
        sinkLine: 11,
        sourceLine: 10,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'cjs-vm-vuln.js',
        entrypointName: 'vulnCjsDestructured',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 17,
        sourceLine: 16,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'cjs-vm-vuln.js',
        entrypointName: 'vulnCjsScript',
        sinkRule: 'js.vm.Script',
        sinkLine: 23,
        sourceLine: 22,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'cjs-vm-vuln.js',
        entrypointName: 'vulnMutatedAllowlist',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 31,
        sourceLine: 28,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'cjs-vm-vuln.js',
        entrypointName: 'vulnAliasMutatedAllowlist',
        sinkRule: 'js.vm.runInThisContext',
        sinkLine: 40,
        sourceLine: 37,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'cjs-vm-vuln.js',
        entrypointName: 'vulnShadowedNumber',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 50,
        sourceLine: 49,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'cjs-vm-vuln.js',
        entrypointName: 'vulnStatefulRegexG',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 57,
        sourceLine: 55,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'cjs-vm-vuln.js',
        entrypointName: 'vulnStatefulRegexY',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 66,
        sourceLine: 63,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'cjs-vm-vuln.js',
        entrypointName: 'vulnDynamicRegExpG',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 75,
        sourceLine: 72,
        descPrefix: '[eval-call]',
      },
    ])
  })

  it('detects dynamic Function and eval sinks including globalThis and global', async () => {
    const scan = await runFixtureScan('dynamic-exec-vuln.js')
    assertSarifCases(scan, [
      {
        uriSuffix: 'dynamic-exec-vuln.js',
        entrypointName: 'vulnNewFunctionBody',
        sinkRule: 'js.dynamic.Function',
        sinkLine: 3,
        sourceLine: 2,
        descPrefix: '[string-concat]',
      },
      {
        uriSuffix: 'dynamic-exec-vuln.js',
        entrypointName: 'vulnNewFunctionParam',
        sinkRule: 'js.dynamic.Function',
        sinkLine: 9,
        sourceLine: 8,
        descPrefix: '[dynamic-function]',
      },
      {
        uriSuffix: 'dynamic-exec-vuln.js',
        entrypointName: 'vulnCallFunction',
        sinkRule: 'js.dynamic.Function',
        sinkLine: 15,
        sourceLine: 14,
        descPrefix: '[dynamic-function]',
      },
      {
        uriSuffix: 'dynamic-exec-vuln.js',
        entrypointName: 'vulnGlobalThisFunction',
        sinkRule: 'js.dynamic.Function',
        sinkLine: 21,
        sourceLine: 20,
        descPrefix: '[dynamic-function]',
      },
      {
        uriSuffix: 'dynamic-exec-vuln.js',
        entrypointName: 'vulnGlobalFunction',
        sinkRule: 'js.dynamic.Function',
        sinkLine: 27,
        sourceLine: 26,
        descPrefix: '[dynamic-function]',
      },
      {
        uriSuffix: 'dynamic-exec-vuln.js',
        entrypointName: 'vulnEval',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 33,
        sourceLine: 32,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'dynamic-exec-vuln.js',
        entrypointName: 'vulnGlobalThisEval',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 39,
        sourceLine: 38,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'dynamic-exec-vuln.js',
        entrypointName: 'vulnGlobalEval',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 45,
        sourceLine: 44,
        descPrefix: '[eval-call]',
      },
    ])
  })

  it('detects R2/R3 edge cases: regexes, control-flow, hoisting, block restore, cross-fn aliases, multi-arg, static spread, shared helper', async () => {
    const scan = await runFixtureScan('edge-vuln-cases.js')
    assertSarifCases(scan, [
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnRegexBadRangeAZ',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 20,
        sourceLine: 18,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnRegexBadRange0z',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 28,
        sourceLine: 26,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnRegexMultilineM',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 36,
        sourceLine: 34,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnDynamicRegExpFlags',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 46,
        sourceLine: 42,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnLoopReassign',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 57,
        sourceLine: 52,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnTryReassign',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 69,
        sourceLine: 62,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnCatchReassign',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 82,
        sourceLine: 74,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnTryIntermediateThrow',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 97,
        sourceLine: 88,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnSwitchReassign',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 112,
        sourceLine: 103,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnSwitchFallthroughRebind',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 122,
        sourceLine: 117,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnHoistedNumberShadow',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 133,
        sourceLine: 131,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnBlockExitRestoresVm',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 150,
        sourceLine: 141,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnBlockRebindRegex',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 161,
        sourceLine: 155,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnConditionalAliasMutation',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 174,
        sourceLine: 167,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnCrossFnMutateThenDetach',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 189,
        sourceLine: 187,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnCrossFnCondAliasA',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 206,
        sourceLine: 204,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnCrossFnCondAliasB',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 214,
        sourceLine: 212,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnCrossFnLocalDeclAssignMutate',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 229,
        sourceLine: 227,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnMultiArgFunction',
        sinkRule: 'js.dynamic.Function',
        sinkLine: 237,
        sourceLine: 235,
        descPrefix: '[dynamic-function]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnMultiArgFunction',
        sinkRule: 'js.dynamic.Function',
        sinkLine: 237,
        sourceLine: 236,
        descPrefix: '[dynamic-function]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnStaticSpreadDynamicCodeSlot',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 243,
        sourceLine: 242,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnSharedHelperA',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 14,
        sourceLine: 248,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnSharedHelperB',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 14,
        sourceLine: 252,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnCrossFnExprMutate',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 264,
        sourceLine: 262,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnCrossFnArrowMutate',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 278,
        sourceLine: 276,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnTryFinallyNoCatch',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 290,
        sourceLine: 284,
        descPrefix: '[eval-call]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnBlockFirstBindVmFunc',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 301,
        sourceLine: 296,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnBlockReplaceVmFunc',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 311,
        sourceLine: 306,
        descPrefix: '[direct-code]',
      },
      {
        uriSuffix: 'edge-vuln-cases.js',
        entrypointName: 'vulnTryFinallyIndirectNoCatch',
        sinkRule: 'js.dynamic.eval',
        sinkLine: 324,
        sourceLine: 316,
        descPrefix: '[eval-call]',
      },
    ])
  })

  it('analyzes real TypeScript fixture with zero false positive on sandbox data', async () => {
    const scan = await runFixtureScan('ts-vm-vuln.ts')
    assert.ok(scan.executedEntryPoints.has('tsSafeSandboxData'), 'Expected tsSafeSandboxData to execute')
    assertSarifCases(scan, [
      {
        uriSuffix: 'ts-vm-vuln.ts',
        entrypointName: 'tsVulnRunInNewContext',
        sinkRule: 'js.vm.runInNewContext',
        sinkLine: 14,
        sourceLine: 13,
        descPrefix: '[string-concat]',
      },
      {
        uriSuffix: 'ts-vm-vuln.ts',
        entrypointName: 'tsVulnNewScript',
        sinkRule: 'js.vm.Script',
        sinkLine: 20,
        sourceLine: 19,
        descPrefix: '[direct-code]',
      },
    ])
  })

  it('produces zero findings on all ESM safe entrypoints after executing them', async () => {
    const scan = await runFixtureScan('safe-cases.js')
    assertAllSafeExecuted(
      scan,
      [
        'safeSandboxDataNewContext',
        'safeSandboxDataRunInContext',
        'safeScriptOptionsOnly',
        'safeCompileFunctionOptions',
        'safeStaticEvalAndFunction',
        'safeFakeVmObject',
        'safeShadowedFunction',
        'safeShadowedGlobalThis',
        'safeStableAllowlistArray',
        'safeStableAllowlistSet',
        'safeStrictEqualityGuard',
        'safeNumericAndBooleanCoercion',
        'safeStrictRegexGuard',
        'safeEarlyReturnAllowlist',
      ],
      'safe-cases.js'
    )
  })

  it('produces zero findings on all CJS safe entrypoints (require shadowing, hoisting, block restore, cross-fn detach, static spread, eval arg1)', async () => {
    const scan = await runFixtureScan('safe-cjs-cases.js')
    assertAllSafeExecuted(
      scan,
      [
        'safeShadowedEval',
        'safeLocalRequire',
        'safeParamRequireHelper',
        'safeHoistedFunctionShadow',
        'safeBlockScopeNumberRestore',
        'safeBlockDeclareRegexRestore',
        'safeBlockRebindVmLocal',
        'safeLocalAllowlistMutator',
        'safeLocalAllowlistIndependent',
        'safeAllSafeControlFlow',
        'safeCatchOverwriteConstant',
        'detachThenMutateHelper',
        'safeDetachedAliasAllowlist',
        'safeStaticSpreadStaticCodeSlot',
        'mutateSameNameLocalShadow',
        'safeModuleAllowlistUnshadowed',
        'safeTryFinallyOverwriteConstant',
        'safeBlockDeclareVmFuncRestore',
        'safeEvalNonFirstArg',
      ],
      'safe-cjs-cases.js'
    )
  })

  it('stays idempotent across repeated triggerAtStartOfAnalyze calls on the same instance', async () => {
    const sourceDir = copyFixtureToTempDir('ts-vm-vuln.ts')
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-vm-codeinj-report-'))
    const prevMainDir = Config.maindir
    const prevLanguage = Config.language
    const prevAnalyzer = Config.analyzer
    const prevRuleConfigFile = Config.ruleConfigFile
    const prevPreprocessReady = BasicRuleHandler.getPreprocessReady()
    try {
      Config.maindir = sourceDir
      Config.language = 'javascript'
      Config.analyzer = 'JavaScriptAnalyzer'
      Config.ruleConfigFile = ''
      BasicRuleHandler.setPreprocessReady(true)
      const analyzer = new JsAnalyzer({
        checkerIds: [],
        checkerPackIds: ['taint-flow-js-vm-code-injection'],
        printers: [],
        language: 'javascript',
        maindir: sourceDir,
        reportDir,
        ruleConfigFile: '',
      })
      await analyzer.preProcess(sourceDir)
      const checker = analyzer.checkerManager.registered_checkers.taint_flow_js_vm_code_injection
      const epKey = (ep: { type?: string; filePath?: string; functionName?: string; attribute?: string }) =>
        `${ep.type ?? ''}|${String(ep.filePath ?? '').replace(/\\/g, '/').toLowerCase()}|${ep.functionName ?? ''}|${ep.attribute ?? ''}`
      checker.triggerAtStartOfAnalyze(analyzer)
      const firstEpCount = analyzer.entryPoints.length
      const firstEpKeys = analyzer.entryPoints.map(epKey).sort()
      assert.ok(firstEpCount > 0, 'First init must collect at least one entrypoint')
      checker.reportedSites.add('sentinel:stale:site')
      assert.strictEqual(checker.reportedSites.has('sentinel:stale:site'), true)
      checker.triggerAtStartOfAnalyze(analyzer)
      const secondEpCount = analyzer.entryPoints.length
      const secondEpKeys = analyzer.entryPoints.map(epKey).sort()
      assert.strictEqual(secondEpCount, firstEpCount, 'Repeated init must not duplicate entryPoints')
      assert.deepStrictEqual(secondEpKeys, firstEpKeys, 'Repeated init must preserve identical entrypoint key set')
      assert.strictEqual(checker.reportedSites.has('sentinel:stale:site'), false, 'Repeated init must clear stale sentinel')
      assert.strictEqual(checker.reportedSites.size, 0, 'Repeated init must clear reportedSites')
    } finally {
      Config.maindir = prevMainDir
      Config.language = prevLanguage
      Config.analyzer = prevAnalyzer
      Config.ruleConfigFile = prevRuleConfigFile
      BasicRuleHandler.setPreprocessReady(prevPreprocessReady)
      fs.rmSync(sourceDir, { recursive: true, force: true })
      fs.rmSync(reportDir, { recursive: true, force: true })
    }
  })

  it('enforces strict regex grammar, 4-coord ordering, cycle/depth guards, and truncation fail-closed', () => {
    const {
      isStrictSafeRegexPattern,
      areRegexFlagsApproved,
      isExpressionSafe,
      extractGuardEffect,
      branchAlwaysTerminates,
      analyzeScopeAllowlists,
    } = VmCodeInjectionChecker.guardHelpers

    assert.strictEqual(isStrictSafeRegexPattern('^[a-zA-Z0-9_]+$'), true)
    assert.strictEqual(isStrictSafeRegexPattern('^[0-9]{1,8}$'), true)
    assert.strictEqual(isStrictSafeRegexPattern('^\\w+$'), true)
    assert.strictEqual(isStrictSafeRegexPattern('^[A-z]+$'), false)
    assert.strictEqual(isStrictSafeRegexPattern('^[0-z]+$'), false)
    assert.strictEqual(isStrictSafeRegexPattern('^[^;]+$'), false)
    assert.strictEqual(isStrictSafeRegexPattern('^[a-z]+'), false)

    assert.strictEqual(areRegexFlagsApproved(''), true)
    assert.strictEqual(areRegexFlagsApproved('i'), true)
    assert.strictEqual(areRegexFlagsApproved('g'), false)
    assert.strictEqual(areRegexFlagsApproved('y'), false)
    assert.strictEqual(areRegexFlagsApproved('m'), false)

    assert.strictEqual(
      VmCodeInjectionChecker.hasStrictFourCoordLoc({
        sourcefile: 'app.js',
        start: { line: 1, column: 2 },
        end: { line: 1, column: 10 },
      }),
      true
    )
    assert.strictEqual(
      VmCodeInjectionChecker.hasStrictFourCoordLoc({
        sourcefile: 'app.js',
        start: { line: -1, column: 0 },
        end: { line: 1, column: 5 },
      }),
      false
    )
    assert.strictEqual(
      VmCodeInjectionChecker.hasStrictFourCoordLoc({
        sourcefile: 'app.js',
        start: { line: 1.5, column: 0 },
        end: { line: 2, column: 5 },
      }),
      false
    )
    assert.strictEqual(
      VmCodeInjectionChecker.hasStrictFourCoordLoc({
        sourcefile: 'app.js',
        start: { line: 5, column: 10 },
        end: { line: 5, column: 2 },
      }),
      false
    )

    const cyclicExpr: Record<string, unknown> = { type: 'UnaryExpression', operator: '!' }
    cyclicExpr.argument = cyclicExpr
    assert.strictEqual(isExpressionSafe(cyclicExpr, new Set(), new Map(), new Set()), false)
    const cyclicGuard = extractGuardEffect(cyclicExpr)
    assert.strictEqual(cyclicGuard.posSafe.size, 0)
    assert.strictEqual(cyclicGuard.negSafe.size, 0)

    const cyclicBlock: Record<string, unknown> = { type: 'ScopedStatement', body: [] as unknown[] }
    ;(cyclicBlock.body as unknown[]).push(cyclicBlock)
    assert.strictEqual(branchAlwaysTerminates([cyclicBlock]), false)

    let deep: Record<string, unknown> = { type: 'Literal', value: 'ok' }
    for (let i = 0; i < 80; i++) {
      deep = { type: 'UnaryExpression', operator: '!', argument: deep }
    }
    assert.strictEqual(isExpressionSafe(deep, new Set(), new Map(), new Set()), false)
    const truncScan = analyzeScopeAllowlists([deep], 0)
    assert.strictEqual(truncScan.truncated, true)
  })

  it('invalidates intermediate exception state on direct and indirect try assignments even with unconditional safe restore', () => {
    const Parser = require('../../src/engine/parser/parser')
    const ResultManager = require('../../src/engine/analyzer/common/result-manager')

    function findFirstEvalCall(node: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
      if (!node || typeof node !== 'object') return undefined
      if (node.type === 'CallExpression' && (node.callee as Record<string, unknown>)?.name === 'eval') return node
      for (const [key, val] of Object.entries(node)) {
        if (key === 'loc' || key === '_meta' || key === 'parent') continue
        if (Array.isArray(val)) {
          for (const item of val) {
            const hit = findFirstEvalCall(item as Record<string, unknown>)
            if (hit) return hit
          }
        } else if (val && typeof val === 'object') {
          const hit = findFirstEvalCall(val as Record<string, unknown>)
          if (hit) return hit
        }
      }
      return undefined
    }

    function snapshotAtEval(code: string): { safe: boolean; frozenSafe: boolean } {
      const ast = Parser.parseSingleFile(
        'try-matrix.js',
        { language: 'javascript', sourcefile: 'try-matrix.js' },
        new Map([['try-matrix.js', code.split('\n')]])
      )
      const checker = new VmCodeInjectionChecker(new ResultManager())
      checker.indexCompileUnit('try-matrix.js', ast)
      const evalCall = findFirstEvalCall(ast)
      assert.ok(evalCall, `Expected eval() call in snippet:\n${code}`)
      const snap = checker.callGuardSnapshots.get(evalCall)
      assert.ok(snap, 'Expected snapshot recorded for eval() call')
      return {
        safe: snap.safeValueVars.has('x'),
        frozenSafe: snap.frozenBindings.get('x')?.safe === true,
      }
    }

    // 1. Direct assignment, mid-try throw, unconditional safe restore, no catch (engine sequential try overwrites taint)
    const directNoCatch = snapshotAtEval(`
      function f(req) {
        const q = req.query.code
        let x = Number(q)
        try {
          x = q
          JSON.parse(req.query.payload)
          x = '1'
        } finally {
          eval(x)
        }
      }
    `)
    assert.strictEqual(directNoCatch.safe, false)
    assert.strictEqual(directNoCatch.frozenSafe, false)

    // 2. Indirect assignment, mid-try throw, unconditional safe restore, no catch
    const indirectNoCatch = snapshotAtEval(`
      function f(req) {
        const q = req.query.code
        let tmp = Number(q)
        let x = Number(q)
        try {
          tmp = q
          x = tmp
          JSON.parse(req.query.payload)
          tmp = '1'
          x = '1'
        } finally {
          eval(x)
        }
      }
    `)
    assert.strictEqual(indirectNoCatch.safe, false)
    assert.strictEqual(indirectNoCatch.frozenSafe, false)

    // 3. Catch reads intermediate exception state, unconditional safe restore in try
    const catchIntermediate = snapshotAtEval(`
      function f(req) {
        const q = req.query.code
        let x = Number(q)
        try {
          x = q
          JSON.parse(req.query.payload)
          x = '1'
        } catch (e) {
          eval(x)
        }
      }
    `)
    assert.strictEqual(catchIntermediate.safe, false)
    assert.strictEqual(catchIntermediate.frozenSafe, false)

    // 4. Unconditional safe overwrite inside finally
    const finallySafeOverwrite = snapshotAtEval(`
      function f(req) {
        const q = req.query.code
        let x = Number(q)
        try {
          x = q
          JSON.parse(req.query.payload)
        } finally {
          x = '2'
          eval(x)
        }
      }
    `)
    assert.strictEqual(finallySafeOverwrite.safe, true)

    // 5. All assignments in try/catch are provably safe builtins/literals
    const allSafeTry = snapshotAtEval(`
      function f(req) {
        const q = req.query.code
        let x = Number(q)
        try {
          x = parseFloat(q)
        } catch (e) {
          x = Boolean(q)
        } finally {
          eval(x)
        }
      }
    `)
    assert.strictEqual(allSafeTry.safe, true)
  })
})
