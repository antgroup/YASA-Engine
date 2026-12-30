import { afterEach, beforeEach, describe, it } from 'mocha'
import type { IResultManager } from '../../src/engine/analyzer/common/result-manager'
import * as os from 'os'
import * as path from 'path'
import * as fs from 'fs'
import * as assert from 'assert'

// 单入口内存护栏 flush 单元测试：手工塞入 finding 验证 flushFindingsToReport 正确产出 sarif
import {
  flushFindingsToReport,
  createMemoryGuardState,
  resetForEntryPoint,
  probeMemoryAndUpdate,
} from '../../src/engine/analyzer/common/memory-guard/entrypoint-memory-guard'

const ResultManager = require('../../src/engine/analyzer/common/result-manager') as new () => IResultManager
const Config = require('../../src/config')

describe('memory-guard unit', function () {
  this.timeout(60000)

  describe('report flushing', () => {
    let reportDir: string
    let previousReportDir: string | undefined

    beforeEach(() => {
      previousReportDir = Config.reportDir
      reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-memory-guard-'))
      Config.reportDir = reportDir
    })

    afterEach(() => {
      Config.reportDir = previousReportDir
      fs.rmSync(reportDir, { recursive: true, force: true })
    })

    it('flushFindingsToReport writes sarif when resultManager has findings', function () {
      const fakeFinding = {
        type: 'taint_flow_test',
        line: 1,
        node: {
          loc: { sourcefile: 'fake.py', start: { line: 1, column: 0 }, end: { line: 1, column: 1 } },
          _meta: { nodehash: 'fake' },
        },
        issuecause: 'unit-test',
        entry_fclos: { qid: 'fake.qid' },
        entrypoint: { attribute: ['test'] },
        sinkAttribute: ['test'],
        matchedSanitizerTags: [],
        argNode: undefined,
        trace: [{ file: 'fake.py', line: 1, tag: 'TEST', str: 'unit test', affectedNodeName: 'fake' }],
      }
      const resultManager = new ResultManager()
      resultManager.newFinding(fakeFinding, 'taintflow')
      const total = flushFindingsToReport(resultManager, Config)
      assert.strictEqual(total, 1)
      assert.deepStrictEqual(resultManager.getFindings(), {})
      assert.strictEqual(resultManager.dedupIndex.taintflow.length, 1)
      assert.strictEqual(resultManager.sarifResultsAccumulator.taintflow.runs[0].results.length, 1)
      const sarifPath = path.join(reportDir, 'report.sarif')
      assert.ok(fs.existsSync(sarifPath), 'sarif file should exist after flush')
      const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf-8'))
      const results = sarif?.runs?.[0]?.results ?? []
      assert.strictEqual(results.length, 1)
      console.error(`[unit] flush OK: total=${total}, sarif results=${results.length}`)
    })

    it('flushFindingsToReport returns 0 without writing sarif when resultManager is empty', function () {
      const resultManager = new ResultManager()
      const total = flushFindingsToReport(resultManager, Config)
      assert.deepStrictEqual(resultManager.sarifResultsAccumulator, {})
      assert.deepStrictEqual(resultManager.dedupIndex, {})
      assert.strictEqual(total, 0)
      const sarifPath = path.join(reportDir, 'report.sarif')
      assert.ok(!fs.existsSync(sarifPath), 'no sarif should be written for empty findings')
      console.error('[unit] empty-flush OK: total=0, no sarif')
    })
  })

  it('probeMemoryAndUpdate respects 200ms throttle and sets exceeded over delta limit', function () {
    // delta 模式：用极小 deltaLimitMb 模拟超阈
    const state = createMemoryGuardState()
    state.enabled = true
    state.deltaLimitMb = 0 // 0 byte delta limit — 任何 delta 都超阈
    resetForEntryPoint(state, 'test-ep', 0)
    // 第一次探测：超阈 → exceeded=true
    const first = probeMemoryAndUpdate(state, 0)
    assert.strictEqual(first, true, 'first probe should exceed delta limit')
    assert.strictEqual(state.exceeded, true)
    // 后续节流窗口内调用：cached exceeded=true
    const next = probeMemoryAndUpdate(state, 100)
    assert.strictEqual(next, true, 'throttled call should return cached exceeded')
    console.error('[unit] probe-throttle OK')
  })

  it('disabled guard never aborts', function () {
    const state = createMemoryGuardState()
    state.enabled = false
    state.deltaLimitMb = 0
    resetForEntryPoint(state, 'test-ep', 0)
    const r = probeMemoryAndUpdate(state, 0)
    assert.strictEqual(r, false, 'disabled guard should never abort')
    assert.strictEqual(state.exceeded, false)
    console.error('[unit] disabled-guard OK')
  })

  it('probeMemoryAndUpdate returns false when baselineHeapBytes is 0 (processModule guard)', function () {
    // processModule 阶段未 reset baseline，guard 不生效，避免误杀 entrypoint 收集
    const state = createMemoryGuardState()
    state.enabled = true
    state.deltaLimitMb = 0
    // 不调 resetForEntryPoint，baselineHeapBytes 保持 0
    assert.strictEqual(state.baselineHeapBytes, 0)
    const r = probeMemoryAndUpdate(state, 0)
    assert.strictEqual(r, false, 'guard should not abort when baseline is 0')
    assert.strictEqual(state.exceeded, false)
    console.error('[unit] baseline-zero-guard OK')
  })

  it('createMemoryGuardState reads deltaLimitMb from Config', function () {
    const original = Config.entrypointMemoryLimitDeltaMB
    try {
      Config.entrypointMemoryLimitDeltaMB = 999
      const state = createMemoryGuardState()
      assert.strictEqual(state.deltaLimitMb, 999, 'deltaLimitMb should read from Config.entrypointMemoryLimitDeltaMB')
      console.error('[unit] createMemoryGuardState config-read OK')
    } finally {
      Config.entrypointMemoryLimitDeltaMB = original
    }
  })
})
