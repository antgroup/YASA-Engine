import * as assert from 'assert'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import type { IConfig } from '../src/config'

const config: IConfig = require('../src/config')
const { PerformanceTracker } = require('../src/util/performance-tracker')

describe('analysis overview in a reused report directory', () => {
  let previousReportDir: IConfig['reportDir']
  let previousRuntime: IConfig['incrementalRuntime']
  let reportDir: string

  beforeEach(() => {
    previousReportDir = config.reportDir
    previousRuntime = config.incrementalRuntime
    reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-overview-'))
    config.reportDir = reportDir
    config.incrementalRuntime = undefined
  })

  afterEach(() => {
    config.reportDir = previousReportDir
    config.incrementalRuntime = previousRuntime
    fs.rmSync(reportDir, { recursive: true, force: true })
  })

  function writeSummary(finalFindings: number) {
    const dir = path.join(reportDir, 'incremental')
    fs.mkdirSync(dir)
    fs.writeFileSync(path.join(dir, 'incremental-summary.json'), JSON.stringify({ counts: { finalFindings } }))
  }

  function findingCount() {
    const resultManager = { getFindings: () => ({ taintflow: [{}], callgraph: [{}] }) }
    return new PerformanceTracker().collectAnalysisOverview({ checkerManager: { resultManager } }, {}).findingCount
  }

  it('ignores a previous incremental summary during a regular scan', () => {
    writeSummary(17)
    assert.strictEqual(findingCount(), 1)
  })

  it('uses the merged count during an incremental run even when it is zero', () => {
    config.incrementalRuntime = { cacheDir: path.join(reportDir, 'cache'), mode: 'auto' }
    writeSummary(0)
    assert.strictEqual(findingCount(), 0)
  })

  it('keeps the live count until an incremental summary is available', () => {
    config.incrementalRuntime = { cacheDir: path.join(reportDir, 'cache'), mode: 'auto' }
    assert.strictEqual(findingCount(), 1)
  })
})
