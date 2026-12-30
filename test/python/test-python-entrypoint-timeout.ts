import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer')
const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const OutputStrategyAutoRegister = require('../../src/engine/analyzer/common/output-strategy-auto-register')
const { createTimeoutLatch } = require('../../src/engine/analyzer/common/entrypoint/deadline-scheduler')

const UAST_SDK_PATH = path.resolve(__dirname, '../../deps')

interface RunResult {
  analyzer: any
  findingLines: Set<number>
  metrics: Array<{ function?: string; skipped: boolean; skipReason?: string }>
}

async function runPythonWithTimeoutConfig(
  sourceCode: string,
  timeoutConfig: {
    entryPointTimeoutQuickMs: number
    entryPointTimeoutMs: number
    scanTimeoutMs: number
    monotonicClock: () => number
  }
): Promise<RunResult> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-timeout-'))
  const srcDir = path.join(tmpDir, 'src')
  const reportDir = path.join(tmpDir, 'report')
  fs.mkdirSync(srcDir, { recursive: true })
  fs.mkdirSync(reportDir, { recursive: true })
  fs.writeFileSync(path.join(srcDir, 'app.py'), sourceCode, 'utf8')

  const ruleConfigPath = path.join(tmpDir, 'rule_config.json')
  fs.writeFileSync(
    ruleConfigPath,
    JSON.stringify([
      {
        checkerIds: ['taint_flow_test'],
        sources: {
          TaintSource: [{ path: 'taint_src' }],
        },
        sinks: {
          FuncCallTaintSink: [{ fsig: 'os.system', args: [0] }],
        },
      },
    ]),
    'utf8'
  )

  const savedConfig = {
    maindir: Config.maindir,
    maindirPrefix: Config.maindirPrefix,
    language: Config.language,
    analyzer: Config.analyzer,
    reportDir: Config.reportDir,
    uastSDKPath: Config.uastSDKPath,
    entryPointMode: Config.entryPointMode,
    entryPointTimeoutQuickMs: Config.entryPointTimeoutQuickMs,
    entryPointTimeoutMs: Config.entryPointTimeoutMs,
    scanTimeoutMs: Config.scanTimeoutMs,
    loadDefaultRule: Config.loadDefaultRule,
    loadExternalRule: Config.loadExternalRule,
    ruleConfigFile: Config.ruleConfigFile,
    checkerIds: Config.checkerIds,
    checkerPackIds: Config.checkerPackIds,
  }

  try {
    new OutputStrategyAutoRegister().autoRegisterAllStrategies()
    Config.maindir = srcDir
    Config.maindirPrefix = srcDir
    Config.language = 'python'
    Config.analyzer = 'PythonAnalyzer'
    Config.reportDir = reportDir
    Config.uastSDKPath = UAST_SDK_PATH
    Config.entryPointMode = 'BOTH'
    Config.entryPointTimeoutQuickMs = timeoutConfig.entryPointTimeoutQuickMs
    Config.entryPointTimeoutMs = timeoutConfig.entryPointTimeoutMs
    Config.scanTimeoutMs = timeoutConfig.scanTimeoutMs
    Config.loadDefaultRule = true
    Config.loadExternalRule = true
    Config.ruleConfigFile = ruleConfigPath
    Config.checkerIds = ['taint_flow_test']
    Config.checkerPackIds = []
    BasicRuleHandler.initRules()

    const analyzer = new PythonAnalyzer({
      ...Config,
      monotonicClock: timeoutConfig.monotonicClock,
      finalizationReserveMs: 0,
      exitReserveMs: 0,
    })

    await analyzer.analyzeProject(srcDir)

    const findingLines = new Set<number>()
    const findingsMap = analyzer.checkerManager?.getResultManager?.()?.getFindings?.() || {}
    for (const list of Object.values(findingsMap)) {
      if (!Array.isArray(list)) continue
      for (const finding of list as any[]) {
        const line = finding?.line ?? finding?.loc?.start?.line
        if (typeof line === 'number') findingLines.add(line)
      }
    }

    return {
      analyzer,
      findingLines,
      metrics: analyzer.getEntryPointMetrics(),
    }
  } finally {
    Object.assign(Config, savedConfig)
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

const TWO_ROUTE_FIXTURE = [
  'import os',
  '',
  'def step(v):',
  '    return v + "_x"',
  '',
  'def route_heavy(taint_src):',
  '    s = step(taint_src)',
  '    s = step(s)',
  '    s = step(s)',
  '    s = step(s)',
  '    s = step(s)',
  '    s = step(s)',
  '    s = step(s)',
  '    s = step(s)',
  '    s = step(s)',
  '    s = step(s)',
  '    s = step(s)',
  '    s = step(s)',
  '    os.system(s)',
  '',
  'def route_short(taint_src):',
  '    os.system(taint_src)',
  '',
].join('\n')

describe('PythonAnalyzer per-entrypoint deadline and timeout budget', function () {
  this.timeout(30000)

  it('aborts an over-budget entrypoint and resets latch so subsequent entrypoints still complete', async function () {
    let ticks = 0
    const clock = (): number => {
      ticks += 1
      return ticks
    }

    const res = await runPythonWithTimeoutConfig(TWO_ROUTE_FIXTURE, {
      entryPointTimeoutQuickMs: 55,
      entryPointTimeoutMs: 55,
      scanTimeoutMs: 100_000,
      monotonicClock: clock,
    })

    const heavyMetric = res.metrics.find((m) => m.function === 'route_heavy')
    const shortMetric = res.metrics.find((m) => m.function === 'route_short')
    assert.ok(heavyMetric, 'route_heavy metric should be recorded')
    assert.ok(shortMetric, 'route_short metric should be recorded')
    assert.strictEqual(heavyMetric.skipped, true)
    assert.strictEqual(heavyMetric.skipReason, 'entrypoint-timeout')
    assert.strictEqual(res.analyzer.getTimeoutAbortCount(), 1)
    assert.strictEqual(res.findingLines.has(19), false, 'aborted route_heavy should not reach sink at line 19')
    assert.strictEqual(shortMetric.skipped, false, 'route_short should finish within its own budget')
    assert.strictEqual(res.findingLines.has(22), true, `route_short should report sink at line 22, got: ${[...res.findingLines]}`)
  })

  it('completes all entrypoints with 0 timeout aborts when budget is sufficient', async function () {
    let ticks = 0
    const clock = (): number => {
      ticks += 1
      return ticks
    }

    const res = await runPythonWithTimeoutConfig(TWO_ROUTE_FIXTURE, {
      entryPointTimeoutQuickMs: 50_000,
      entryPointTimeoutMs: 50_000,
      scanTimeoutMs: 500_000,
      monotonicClock: clock,
    })

    assert.strictEqual(res.analyzer.getTimeoutAbortCount(), 0)
    assert.strictEqual(
      res.metrics.some((m) => m.skipReason === 'entrypoint-timeout' || m.skipReason === 'analysis-deadline'),
      false
    )
    assert.strictEqual(res.findingLines.has(19), true, `route_heavy should report line 19, got: ${[...res.findingLines]}`)
    assert.strictEqual(res.findingLines.has(22), true, `route_short should report line 22, got: ${[...res.findingLines]}`)
  })

  it('skips remaining entrypoints with analysis-deadline once global scanTimeoutMs is exhausted', async function () {
    let now = 0
    const clock = (): number => {
      now += 10
      return now
    }

    const res = await runPythonWithTimeoutConfig(TWO_ROUTE_FIXTURE, {
      entryPointTimeoutQuickMs: 100,
      entryPointTimeoutMs: 100,
      scanTimeoutMs: 35,
      monotonicClock: clock,
    })

    const deadlineSkipped = res.metrics.filter((m) => m.skipReason === 'analysis-deadline')
    assert.ok(deadlineSkipped.length >= 1, 'at least one remaining entrypoint should be skipped by analysis-deadline')
  })

  it('latches timeout monotonically in shouldAbortExecutionForTimeout until reset', function () {
    let clockValue = 100
    const analyzer = new PythonAnalyzer({
      language: 'python',
      checkerIds: [],
      checkerPackIds: [],
      monotonicClock: () => clockValue,
    })
    const latch = createTimeoutLatch()
    const state: any = {
      entryPointDeadline: 150,
      entryPointClock: () => clockValue,
      entryPointTimeoutLatch: latch,
    }

    assert.strictEqual(analyzer.shouldAbortExecutionForTimeout(state), false)
    assert.strictEqual(latch.timedOut, false)

    clockValue = 150
    assert.strictEqual(analyzer.shouldAbortExecutionForTimeout(state), true)
    assert.strictEqual(latch.timedOut, true)
    assert.strictEqual(analyzer.globalState.entryPointTimeout, true)

    clockValue = 50
    assert.strictEqual(analyzer.shouldAbortExecutionForTimeout(state), true)

    latch.reset()
    analyzer.globalState.entryPointTimeout = false
    assert.strictEqual(analyzer.shouldAbortExecutionForTimeout(state), false)
  })
})
