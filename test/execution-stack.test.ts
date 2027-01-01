import * as assert from 'assert'
import { describe, it } from 'mocha'

const { PerformanceTracker } = require('../src/util/performance-tracker')

describe('PerformanceTracker execution stack', () => {
  it('keeps snapshots stable as the live stack changes', () => {
    const tracker = new PerformanceTracker()
    tracker.setEnableDetailedInstructionStats(true)
    tracker.startInstructionMonitor()
    tracker.startInstruction()
    const snapshot = tracker.getExecutionStack()
    tracker.startInstruction()
    assert.strictEqual(snapshot.length, 1)

    tracker.setEnableDetailedInstructionStats(false)
    assert.deepStrictEqual(tracker.getExecutionStack(), [])
  })

  it('isolates frame edits while still deducting child time from the parent', () => {
    const tracker = new PerformanceTracker()
    const originalNow = Date.now
    let now = 1000
    Date.now = () => now
    try {
      tracker.setEnableDetailedInstructionStats(true)
      tracker.startInstructionMonitor()
      tracker.startInstruction()
      now += 2
      tracker.startInstruction()
      const snapshot = tracker.getExecutionStack()
      snapshot[0].nestedTime = 5
      snapshot[1].startTime = 1001

      now += 3
      tracker.endInstructionAndUpdateStats({ type: 'CallExpression' }, () => 'child')
      const parent = tracker.getExecutionStack()
      now += 7
      tracker.endInstructionAndUpdateStats({ type: 'CallExpression' }, () => 'parent')

      const result = tracker.collectAnalysisOverview({}, {})
      assert.strictEqual(result.executionTime100Percent, 9)
      assert.strictEqual(result.avgExecutionTimePerInstruction, 6)
      assert.deepStrictEqual(parent, [{ startTime: 1000, nestedTime: 3 }])
      assert.strictEqual(snapshot[0].nestedTime, 5)
    } finally {
      Date.now = originalNow
    }
  })
})
