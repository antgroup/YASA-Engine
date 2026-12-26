import * as assert from 'assert'
import { describe, it } from 'mocha'

const { PerformanceTracker } = require('../src/util/performance-tracker')

function withClock(run: (clock: { now: number }) => void) {
  const clock = { now: 1000 }
  const originalNow = Date.now
  Date.now = () => clock.now
  try {
    run(clock)
  } finally {
    Date.now = originalNow
  }
}

describe('PerformanceTracker stage timing', () => {
  it('sums recorded durations without adding the surrounding interval', () => {
    withClock((clock) => {
      const tracker = new PerformanceTracker()
      tracker.start('parse')
      clock.now += 40
      tracker.record('parse', 4)
      clock.now += 90
      assert.strictEqual(tracker.getStageTime('parse'), 4)
      tracker.record('parse', 7)
      tracker.end('parse')

      assert.strictEqual(tracker.getStageTime('parse'), 11)
    })
  })

  it('ignores unmatched timer ends and clears completed timings on reset', () => {
    withClock((clock) => {
      const tracker = new PerformanceTracker()
      const timer = tracker.record('parse')
      timer.end()
      assert.strictEqual(tracker.getStageTime('parse'), null)

      timer.start()
      clock.now += 8
      timer.end()
      assert.strictEqual(tracker.getStageTime('parse'), 8)
      clock.now += 33
      timer.end()
      assert.strictEqual(tracker.getStageTime('parse'), 8)

      tracker.reset()
      assert.strictEqual(tracker.getStageTime('parse'), null)
      tracker.record('parse').start()
      clock.now += 3
      tracker.record('parse').end()
      assert.strictEqual(tracker.getStageTime('parse'), 3)
    })
  })

  it('keeps a stage running on a normal read and stops it on a forced read', () => {
    withClock((clock) => {
      const tracker = new PerformanceTracker()
      tracker.start('parse')
      clock.now += 4
      assert.strictEqual(tracker.getStageTime('parse'), 4)
      clock.now += 5
      assert.strictEqual(tracker.getStageTime('parse', true), 9)
      clock.now += 10
      assert.strictEqual(tracker.getStageTime('parse'), 9)
    })
  })
})
