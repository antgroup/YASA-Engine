import * as assert from 'assert'
import { describe, it } from 'mocha'

const { PerformanceTracker } = require('../src/util/performance-tracker')

function detailedTracker() {
  const tracker = new PerformanceTracker()
  tracker.setEnableDetailedInstructionStats(true)
  tracker.startInstructionMonitor()
  const node = { type: 'CallExpression' }
  const location = () => 'CallExpression:sample.js:1'
  const originalNow = Date.now
  let now = 1000
  try {
    Date.now = () => now
    // More samples at one location than can safely be passed as function arguments.
    for (let i = 0; i < 200000; i++) {
      tracker.startInstruction()
      now += 99 - (i % 100)
      tracker.endInstructionAndUpdateStats(node, location)
    }
  } finally {
    Date.now = originalNow
  }
  return tracker
}

describe('Instruction statistics', () => {
  it('computes percentiles over all samples of a frequently executed instruction', () => {
    const stats = detailedTracker().collectAnalysisOverview({}, {})
    assert.strictEqual(stats.executionCount, 200000)
    assert.strictEqual(stats.avgExecutionTimePerInstruction, 49.5)
    assert.deepStrictEqual(
      [stats.executionTime70Percent, stats.executionTime99Percent, stats.executionTime100Percent],
      [69, 98, 99]
    )
  })

  it('reports the same maximum in both instruction rankings for a large sample set', () => {
    const tracker = detailedTracker()
    const originalLog = console.log
    const lines: string[] = []
    try {
      console.log = (...args) => lines.push(args.join(' '))
      tracker.outputPerformanceReport()
    } finally {
      console.log = originalLog
    }
    const entries = lines.filter((line) => line.includes('CallExpression at sample.js:1'))
    assert.strictEqual(entries.length, 2)
    for (const entry of entries) {
      assert.match(entry, /Count: 200000, Avg: 49\.50ms, Max: 99\.00ms/)
    }
  })

  it('preserves count percentiles and zero timings when detailed logging is off', () => {
    const tracker = new PerformanceTracker()
    tracker.startInstructionMonitor()
    const node = { type: 'Identifier' }
    for (let count = 100; count >= 1; count--) {
      const location = () => `Identifier:sample.js:${count}`
      for (let i = 0; i < count; i++) {
        tracker.startInstruction()
        tracker.endInstructionAndUpdateStats(node, location)
      }
    }
    const stats = tracker.collectAnalysisOverview({}, {})
    assert.deepStrictEqual(
      [stats.executionTimes70Percent, stats.executionTimes99Percent, stats.executionTimes100Percent],
      [70, 99, 100]
    )
    assert.deepStrictEqual(
      [stats.executionTime70Percent, stats.executionTime99Percent, stats.executionTime100Percent],
      [0, 0, 0]
    )
  })
})
