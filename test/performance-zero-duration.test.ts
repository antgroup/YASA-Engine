import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'
import type { IPerformanceTracker } from '../src/util/performance-tracker'

const { PerformanceTracker } = require('../src/util/performance-tracker')

describe('PerformanceTracker zero-duration samples', () => {
  let tracker: IPerformanceTracker
  let now: number
  let originalNow: typeof Date.now

  beforeEach(() => {
    originalNow = Date.now
    now = 1000
    Date.now = () => now
    tracker = new PerformanceTracker()
  })

  afterEach(() => {
    Date.now = originalNow
  })

  it('preserves an explicit zero instead of counting time until the stage ends', () => {
    tracker.start('parse')
    now += 10
    tracker.record('parse', 0)
    now += 40
    tracker.end('parse')
    assert.strictEqual(tracker.getTimings().parse, 0)
  })

  it('preserves a timer measurement completed within a single clock tick', () => {
    const timer = tracker.record('parse')
    assert.ok(timer)
    timer.start()
    timer.end()
    now += 40
    tracker.end('parse')
    assert.strictEqual(tracker.getTimings().parse, 0)
  })

  it('keeps elapsed timing for stages without samples', () => {
    tracker.start('parse')
    now += 40
    tracker.end('parse')
    assert.strictEqual(tracker.getTimings().parse, 40)
  })
})
