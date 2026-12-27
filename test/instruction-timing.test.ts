import * as assert from 'assert'
import { describe, it } from 'mocha'

const { PerformanceTracker } = require('../src/util/performance-tracker')

function monitor(detailed: boolean) {
  const tracker = new PerformanceTracker()
  let now = 1000
  tracker.setEnableDetailedInstructionStats(detailed)
  return {
    tracker,
    clock: () => now,
    start(at: number) {
      now = 1000 + at
      tracker.startInstruction()
    },
    end(at: number, line: number) {
      now = 1000 + at
      tracker.endInstructionAndUpdateStats({ type: 'CallExpression', line }, (node: { line: number }) => String(node.line))
    },
    overview: () => tracker.collectAnalysisOverview({}, {}),
  }
}

function withMonitor(detailed: boolean, run: (session: ReturnType<typeof monitor>) => void) {
  const session = monitor(detailed)
  const originalNow = Date.now
  Date.now = session.clock
  try {
    session.tracker.startInstructionMonitor()
    run(session)
  } finally {
    Date.now = originalNow
  }
}

describe('PerformanceTracker instruction timing', () => {
  it('subtracts the entire child interval once at each nesting level', () => {
    withMonitor(true, ({ tracker, start, end, overview }) => {
      start(0)
      start(2)
      start(3)
      assert.strictEqual(tracker.getExecutionStackDepth(), 3)
      end(5, 3)
      assert.strictEqual(tracker.getExecutionStack()[1].nestedTime, 2)
      end(9, 2)
      assert.strictEqual(tracker.getExecutionStack()[0].nestedTime, 7)
      end(15, 1)
      assert.strictEqual(tracker.getExecutionStackDepth(), 0)

      // Inclusive times are 15, 7 and 2 ms. Net times are 8, 5 and 2 ms.
      const result = overview()
      assert.strictEqual(result.executionTime100Percent, 8)
      assert.strictEqual(result.avgExecutionTimePerInstruction, 5)
      assert.strictEqual(result.executionCount, 3)
    })
  })

  it('subtracts both siblings and counts repeated visits to one location', () => {
    withMonitor(true, ({ start, end, overview }) => {
      start(0)
      start(1)
      end(4, 2)
      start(5)
      end(7, 2)
      end(20, 1)

      // Revisit the parent and child locations and add a third location.
      start(21)
      end(29, 1)
      start(30)
      end(35, 2)
      start(36)
      end(38, 3)

      const result = overview()
      assert.strictEqual(result.executionTime100Percent, 15)
      assert.strictEqual(result.executionTime70Percent, 8)
      assert.strictEqual(result.avgExecutionTimePerInstruction, 35 / 6)
      assert.strictEqual(result.executedInstruction, 3)
      assert.strictEqual(result.executionCount, 6)
      assert.strictEqual(result.executionTimes100Percent, 3)
      assert.strictEqual(result.avgInstructionExecutionCount, 2)
    })
  })

  it('counts visits without timing or pushing frames in basic mode', () => {
    withMonitor(false, ({ tracker, start, end, overview }) => {
      start(0)
      start(2)
      assert.strictEqual(tracker.getExecutionStackDepth(), 0)
      end(5, 2)
      end(9, 1)
      start(10)
      end(12, 2)

      const result = overview()
      assert.strictEqual(result.executionCount, 3)
      assert.strictEqual(result.executedInstruction, 2)
      assert.strictEqual(result.executionTimes100Percent, 2)
      assert.strictEqual(result.avgExecutionTimePerInstruction, 0)
      assert.strictEqual(result.executionTime100Percent, 0)

      tracker.setEnableDetailedInstructionStats(true)
      assert.strictEqual(tracker.getExecutionStackDepth(), 0)
      assert.strictEqual(overview().executionTime100Percent, 0)
    })
  })

  it('drops previous counts and samples on reset', () => {
    withMonitor(true, ({ tracker, start, end, overview }) => {
      start(0)
      end(12, 1)
      assert.strictEqual(overview().executionTime100Percent, 12)

      tracker.reset()
      const empty = overview()
      assert.strictEqual(empty.executionCount, 0)
      assert.strictEqual(empty.executionTime100Percent, 0)

      tracker.startInstructionMonitor()
      start(14)
      end(16, 1)
      const next = overview()
      assert.strictEqual(next.executionCount, 1)
      assert.strictEqual(next.executionTime100Percent, 2)
    })
  })
})
