import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { execute } = require('../../src/interface/starter') as {
  execute: (context: unknown, args: string[], printer: (...args: unknown[]) => void) => Promise<unknown>
}
const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer') as {
  prototype: {
    executeCallEntryPoint: (entryPoint: { functionName?: string }, ast: unknown, state: unknown) => unknown
  }
}

type SarifFlowLocation = {
  location?: {
    physicalLocation?: {
      region?: { startLine?: number; snippet?: { text?: string } }
    }
  }
}

type SarifResult = {
  entrypoint?: {
    filePath?: string
    functionName?: string
    attribute?: string
    type?: string
  }
  sinkInfo?: {
    sinkRule?: string
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number; snippet?: { text?: string } }
    }
  }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: SarifFlowLocation[]
    }>
  }>
}

type ExpectedFinding = {
  func: string
  file: string
  line: number
  snippet: string
  sinkRule: string
}

type ExpectedFlow = {
  func: string
  sourceLine: number
  sinkLine: number
}

const REPO_ROOT = path.resolve(__dirname, '../..')
const FIXTURE_DIR = path.join(__dirname, 'fixtures/flask-module-request')
const SHADOW_ORDER_DIR = path.join(__dirname, 'fixtures/flask-module-request-shadow-order')
const LOCAL_MODULE_DIR = path.join(__dirname, 'fixtures/flask-module-request-local-module')
const DEFAULT_RULE_CONFIG = path.join(REPO_ROOT, 'resource/python/python-default-rule.json')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

const EXPECTED_HTTP_FINDINGS: ExpectedFinding[] = [
  { func: 'route_mod_data', file: 'app.py', line: 29, snippet: 'os.system(data)', sinkRule: 'os.system' },
  { func: 'route_mod_args', file: 'app.py', line: 35, snippet: 'os.system(cmd)', sinkRule: 'os.system' },
  { func: 'route_mod_form', file: 'app.py', line: 41, snippet: 'os.system(cmd)', sinkRule: 'os.system' },
  { func: 'route_mod_json', file: 'app.py', line: 47, snippet: 'os.system(payload)', sinkRule: 'os.system' },
  { func: 'route_mod_headers', file: 'app.py', line: 53, snippet: 'os.system(hdr)', sinkRule: 'os.system' },
  { func: 'route_mod_cookies', file: 'app.py', line: 59, snippet: 'os.system(ck)', sinkRule: 'os.system' },
  { func: 'route_mod_values', file: 'app.py', line: 65, snippet: 'os.system(val)', sinkRule: 'os.system' },
  { func: 'route_alias_args', file: 'app.py', line: 71, snippet: 'os.system(cmd)', sinkRule: 'os.system' },
  { func: 'route_from_data', file: 'app.py', line: 77, snippet: 'os.system(data)', sinkRule: 'os.system' },
]

const EXPECTED_FLOWS: ExpectedFlow[] = [
  { func: 'route_mod_data', sourceLine: 28, sinkLine: 29 },
  { func: 'route_mod_args', sourceLine: 34, sinkLine: 35 },
  { func: 'route_mod_form', sourceLine: 40, sinkLine: 41 },
  { func: 'route_mod_json', sourceLine: 46, sinkLine: 47 },
  { func: 'route_mod_headers', sourceLine: 52, sinkLine: 53 },
  { func: 'route_mod_cookies', sourceLine: 58, sinkLine: 59 },
  { func: 'route_mod_values', sourceLine: 64, sinkLine: 65 },
  { func: 'route_alias_args', sourceLine: 70, sinkLine: 71 },
  { func: 'route_from_data', sourceLine: 76, sinkLine: 77 },
]

const NEGATIVE_FUNCTIONS = [
  'route_shadow_local',
  'route_custom_obj',
  'route_fake_module',
  'route_pkg_module',
  'route_safe_constant',
]

const NEGATIVE_NO_IMPORT_FUNCTIONS = [
  'no_import_flask_name',
  'param_named_flask',
]

const EXPECTED_SHADOW_ORDER_HTTP: ExpectedFinding[] = [
  { func: 'module_after_shadow', file: 'app.py', line: 43, snippet: 'os.system(data)', sinkRule: 'os.system' },
  { func: 'alias_after_shadow', file: 'app.py', line: 49, snippet: 'os.system(cmd)', sinkRule: 'os.system' },
]

const EXPECTED_SHADOW_ORDER_FLOWS: ExpectedFlow[] = [
  { func: 'module_after_shadow', sourceLine: 42, sinkLine: 43 },
  { func: 'alias_after_shadow', sourceLine: 48, sinkLine: 49 },
]

const SHADOW_ORDER_NEGATIVES = [
  'shadow_first',
  'shadow_tuple',
  'shadow_branch',
]

/**
 * Execute YASA Python scan on a fixture directory and record executed entrypoint function names.
 *
 * @param targetDir - Directory to scan
 * @param checkerId - Checker ID to run
 * @returns Parsed SARIF results and executed entrypoint names in execution order
 */
async function runScanAsync(
  targetDir: string,
  checkerId: string,
  allowMissingReport = false
): Promise<{ results: SarifResult[]; executedFunctions: string[] }> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), `yasa-flask-modreq-${checkerId}-`))
  const executedFunctions: string[] = []
  const originalExec = PythonAnalyzer.prototype.executeCallEntryPoint
  PythonAnalyzer.prototype.executeCallEntryPoint = function patchedExecuteCallEntryPoint(
    entryPoint: { functionName?: string },
    ast: unknown,
    state: unknown
  ): unknown {
    if (entryPoint?.functionName) {
      executedFunctions.push(entryPoint.functionName)
    }
    return originalExec.call(this, entryPoint, ast, state)
  }
  try {
    await execute(
      null,
      [
        targetDir,
        '--ruleConfigFile', DEFAULT_RULE_CONFIG,
        '--report', reportDir,
        '--analyzer', 'PythonAnalyzer',
        '--checkerIds', checkerId,
        '--uastSDKPath', UAST4PY_PATH,
      ],
      () => {}
    )
    const sarifPath = path.join(reportDir, 'report.sarif')
    if (!fs.existsSync(sarifPath)) {
      if (allowMissingReport) {
        return { results: [], executedFunctions }
      }
      assert.fail(`expected SARIF report for ${checkerId}`)
    }
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as { runs?: Array<{ results?: SarifResult[] }> }
    const results = sarif.runs?.flatMap((run) => run.results ?? []) ?? []
    return { results, executedFunctions }
  } finally {
    PythonAnalyzer.prototype.executeCallEntryPoint = originalExec
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

/**
 * Normalize SARIF results for exact comparison.
 *
 * @param results - Raw SARIF result array
 * @param attribute - Optional entrypoint attribute filter
 * @returns Sorted summary records
 */
function summarizeResults(results: SarifResult[], attribute?: string): ExpectedFinding[] {
  return results
    .filter((r) => (attribute ? r.entrypoint?.attribute === attribute : true))
    .map((r) => {
      const loc = r.locations?.[0]?.physicalLocation
      const uri = loc?.artifactLocation?.uri ?? ''
      return {
        func: r.entrypoint?.functionName ?? '',
        file: path.basename(uri),
        line: loc?.region?.startLine ?? -1,
        snippet: (loc?.region?.snippet?.text ?? '').trim(),
        sinkRule: r.sinkInfo?.sinkRule ?? '',
      }
    })
    .sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.func.localeCompare(b.func))
}

/**
 * Verify source and sink line numbers in a SARIF finding's codeFlows.
 *
 * @param result - Single SARIF result
 * @param expectedSourceLine - Expected SOURCE step startLine
 * @param expectedSinkLine - Expected SINK step startLine
 */
function assertFlowLines(result: SarifResult, expectedSourceLine: number, expectedSinkLine: number): void {
  const steps = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  assert.ok(steps.length >= 2, `expected at least 2 codeFlow steps for ${result.entrypoint?.functionName}`)
  const firstStep = steps[0]?.location?.physicalLocation?.region
  const lastStep = steps[steps.length - 1]?.location?.physicalLocation?.region
  assert.strictEqual(firstStep?.startLine, expectedSourceLine, `unexpected SOURCE line for ${result.entrypoint?.functionName}`)
  assert.ok(firstStep?.snippet?.text?.includes('SOURCE:'), `first step must be SOURCE for ${result.entrypoint?.functionName}`)
  assert.strictEqual(lastStep?.startLine, expectedSinkLine, `unexpected SINK line for ${result.entrypoint?.functionName}`)
  assert.ok(lastStep?.snippet?.text?.includes('SINK:'), `last step must be SINK for ${result.entrypoint?.functionName}`)
}

describe('Flask module-qualified request taint detection', function () {
  for (const checkerId of ['taint_flow_python_input', 'taint_flow_python_input_inner']) {
    it(`detects import flask and import flask as fl request sources under ${checkerId} with zero false positives`, async function () {
      this.timeout(60000)
      const { results, executedFunctions } = await runScanAsync(FIXTURE_DIR, checkerId)

      const httpFindings = summarizeResults(results, 'HTTP')
      assert.deepStrictEqual(httpFindings, EXPECTED_HTTP_FINDINGS)

      for (const expectedFlow of EXPECTED_FLOWS) {
        const matched = results.find(
          (r) => r.entrypoint?.attribute === 'HTTP' && r.entrypoint?.functionName === expectedFlow.func
        )
        assert.ok(matched, `missing HTTP SARIF finding for ${expectedFlow.func} under ${checkerId}`)
        assertFlowLines(matched, expectedFlow.sourceLine, expectedFlow.sinkLine)
      }

      for (const negFn of NEGATIVE_FUNCTIONS) {
        assert.ok(executedFunctions.includes(negFn), `${negFn} must have executed under ${checkerId}`)
      }
      if (checkerId === 'taint_flow_python_input') {
        for (const negFn of NEGATIVE_NO_IMPORT_FUNCTIONS) {
          assert.ok(executedFunctions.includes(negFn), `${negFn} must have executed under ${checkerId}`)
        }
      }

      const allNegativeNames = new Set([...NEGATIVE_FUNCTIONS, ...NEGATIVE_NO_IMPORT_FUNCTIONS])
      const falsePositives = results.filter((r) => allNegativeNames.has(r.entrypoint?.functionName ?? ''))
      assert.strictEqual(falsePositives.length, 0, `expected 0 false positives under ${checkerId}`)

      if (checkerId === 'taint_flow_python_input_inner') {
        assert.strictEqual(results.length, EXPECTED_HTTP_FINDINGS.length, 'inner checker should report exact HTTP finding count')
      } else {
        // Only HTTP and fullCallGraphMade entrypoints are permitted in default checker results.
        for (const result of results) {
          const attr = result.entrypoint?.attribute ?? ''
          assert.ok(attr === 'HTTP' || attr === 'fullCallGraphMade', `unexpected entrypoint attribute: ${attr}`)
        }
        // PR#14 owns the cross-entrypoint shared `from flask import request` symbol isolation fix;
        // accept 0 or 1 matching fullCallGraphMade finding for route_from_data while strictly pinning all others.
        const expectedModuleQualified = EXPECTED_HTTP_FINDINGS.filter((f) => f.func !== 'route_from_data')
        const expectedFromData = EXPECTED_HTTP_FINDINGS.find((f) => f.func === 'route_from_data')!
        const allCgFindings = summarizeResults(results, 'fullCallGraphMade')
        const cgModuleQualified = allCgFindings.filter((f) => f.func !== 'route_from_data')
        const cgFromData = allCgFindings.filter((f) => f.func === 'route_from_data')
        assert.deepStrictEqual(cgModuleQualified, expectedModuleQualified)
        assert.ok(cgFromData.length <= 1, 'at most one fullCallGraphMade route_from_data finding is allowed')
        if (cgFromData.length === 1) {
          assert.deepStrictEqual(cgFromData[0], expectedFromData)
        }
      }
    })

    it(`keeps module and alias routes tainted when shadowing routes execute first under ${checkerId}`, async function () {
      this.timeout(60000)
      const { results, executedFunctions } = await runScanAsync(SHADOW_ORDER_DIR, checkerId)

      const firstModuleIdx = executedFunctions.indexOf('module_after_shadow')
      const firstAliasIdx = executedFunctions.indexOf('alias_after_shadow')
      assert.ok(firstModuleIdx >= 0, `module_after_shadow must execute under ${checkerId}`)
      assert.ok(firstAliasIdx >= 0, `alias_after_shadow must execute under ${checkerId}`)
      for (const negFn of SHADOW_ORDER_NEGATIVES) {
        const negIdx = executedFunctions.indexOf(negFn)
        assert.ok(negIdx >= 0, `${negFn} must execute under ${checkerId}`)
        assert.ok(negIdx < firstModuleIdx, `${negFn} must execute before module_after_shadow under ${checkerId}`)
        assert.ok(negIdx < firstAliasIdx, `${negFn} must execute before alias_after_shadow under ${checkerId}`)
      }

      const httpFindings = summarizeResults(results, 'HTTP')
      assert.deepStrictEqual(httpFindings, EXPECTED_SHADOW_ORDER_HTTP)

      for (const expectedFlow of EXPECTED_SHADOW_ORDER_FLOWS) {
        const matched = results.find(
          (r) => r.entrypoint?.attribute === 'HTTP' && r.entrypoint?.functionName === expectedFlow.func
        )
        assert.ok(matched, `missing HTTP SARIF finding for ${expectedFlow.func} under ${checkerId}`)
        assertFlowLines(matched, expectedFlow.sourceLine, expectedFlow.sinkLine)
      }

      const shadowNegSet = new Set(SHADOW_ORDER_NEGATIVES)
      assert.strictEqual(
        results.filter((r) => shadowNegSet.has(r.entrypoint?.functionName ?? '')).length,
        0,
        `shadowing routes must produce 0 findings under ${checkerId}`
      )
      if (checkerId === 'taint_flow_python_input_inner') {
        assert.strictEqual(results.length, EXPECTED_SHADOW_ORDER_HTTP.length)
      } else {
        assert.deepStrictEqual(summarizeResults(results, 'fullCallGraphMade'), EXPECTED_SHADOW_ORDER_HTTP)
        assert.strictEqual(results.length, EXPECTED_SHADOW_ORDER_HTTP.length * 2)
      }
    })

    it(`does not treat a real project-local flask.py module as third-party Flask under ${checkerId}`, async function () {
      this.timeout(60000)
      const { results, executedFunctions } = await runScanAsync(LOCAL_MODULE_DIR, checkerId, true)

      assert.ok(executedFunctions.includes('route_local_flask'), `route_local_flask must execute under ${checkerId}`)
      assert.strictEqual(results.length, 0, `local flask.py module must produce 0 findings under ${checkerId}`)
    })
  }
})
