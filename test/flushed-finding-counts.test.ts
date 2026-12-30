import * as assert from 'assert'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import type { IResultManager } from '../src/engine/analyzer/common/result-manager'
import { flushFindingsToReport } from '../src/engine/analyzer/common/memory-guard/entrypoint-memory-guard'

const config = require('../src/config')
const ResultManager = require('../src/engine/analyzer/common/result-manager')
const { PerformanceTracker } = require('../src/util/performance-tracker')

describe('analysis overview after report flushes', () => {
  let previousDir: string
  let resultManager: IResultManager

  beforeEach(() => {
    previousDir = config.reportDir
    config.reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-counts-'))
    resultManager = new ResultManager()
  })

  afterEach(() => {
    const dir = config.reportDir
    config.reportDir = previousDir
    fs.rmSync(dir, { recursive: true, force: true })
  })

  function addResult(line: number) {
    resultManager.newFinding({
      desc: 'example',
      line,
      node: {
        loc: { sourcefile: 'sample.js', start: { line, column: 1 }, end: { line, column: 5 } },
        _meta: { nodehash: `row-${line}` },
        _prettyPrint: 'item',
      },
      matchedSanitizerTags: [],
      trace: [],
    }, 'taintflow')
  }

  function count() {
    const tracker = new PerformanceTracker()
    return tracker.collectAnalysisOverview({ checkerManager: { resultManager } }, {}).findingCount
  }

  it('counts results even when a flush clears the live batch', () => {
    addResult(1)
    assert.strictEqual(flushFindingsToReport(resultManager, config), 1)
    assert.deepStrictEqual(resultManager.getFindings(), {})
    const file = path.join(config.reportDir, 'report.sarif')
    const results = JSON.parse(fs.readFileSync(file, 'utf8')).runs[0].results
    assert.strictEqual(results.length, 1)
    assert.strictEqual(count(), results.length)
  })

  it('adds a new batch to the previous results without counting dedup snapshots again', () => {
    addResult(1)
    flushFindingsToReport(resultManager, config)
    addResult(2)
    assert.strictEqual(resultManager.dedupIndex.taintflow.length, 1)
    assert.strictEqual(count(), 2)
  })

  it('preserves the combined count across repeated flushes and an empty flush', () => {
    addResult(1)
    flushFindingsToReport(resultManager, config)
    addResult(2)
    flushFindingsToReport(resultManager, config)
    flushFindingsToReport(resultManager, config)
    assert.strictEqual(resultManager.sarifResultsAccumulator.taintflow.runs[0].results.length, 2)
    assert.strictEqual(count(), 2)
  })

  it('ignores graph data and runs without results', () => {
    resultManager.findings.callgraph = [{}]
    resultManager.sarifResultsAccumulator.callgraph = { runs: [{ results: [{}] }] }
    resultManager.sarifResultsAccumulator.taintflow = { runs: [{}, { results: [{}, {}] }] }
    assert.strictEqual(count(), 2)
  })

  it('retains live counts before any flush', () => {
    addResult(1)
    resultManager.findings.callgraph = [{}]
    assert.strictEqual(count(), 1)
  })

  it('keeps the final incremental report count authoritative', () => {
    addResult(1)
    flushFindingsToReport(resultManager, config)
    const directory = path.join(config.reportDir, 'incremental')
    fs.mkdirSync(directory)
    fs.writeFileSync(path.join(directory, 'incremental-summary.json'), JSON.stringify({ counts: { finalFindings: 7 } }))
    assert.strictEqual(count(), 7)
  })
})
