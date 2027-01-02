import * as assert from 'assert'
import { describe, it } from 'mocha'

import {
  CallSummaryStageSession,
  executeWithCallSummary,
} from '../../src/engine/analyzer/common/call-summary/session'

function createActiveReplaySession(): CallSummaryStageSession {
  const session = new CallSummaryStageSession({
    strategy: 'skip-only',
    layerLevel: 'basic',
    supportsReplayDelta: true,
    disabledReason: () => 'disabled',
  })
  session.begin('')
  return session
}

function makeCallContext(calleeQid: string) {
  return {
    callerQid: 'caller',
    callee: {
      vtype: 'fclos',
      qid: calleeQid,
      sid: calleeQid,
    } as any,
    callArgs: [],
    riskContext: undefined,
  }
}

describe('CallSummaryStageSession executionStack integrity', function () {
  it('unwinds executionStack and propagates side-effect flag when execute() throws', function () {
    const session = createActiveReplaySession()
    const snapshot = { markedSources: 0, matchedSinks: 0, findings: 0, entrypoints: 0 }

    // Outer frame calls a throwing inner callee and catches the error
    const outerResult = executeWithCallSummary({
      sessions: [session],
      context: makeCallContext('outer'),
      canUse: true,
      captureSideEffectSnapshot: () => ({ ...snapshot }),
      getReturnUsed: () => false,
      applyReplayDelta: () => {},
      buildReplayReturn: () => ({ vtype: 'undefine' }),
      buildHitReturn: () => ({ vtype: 'undefine' }),
      execute: () => {
        assert.throws(() => {
          executeWithCallSummary({
            sessions: [session],
            context: makeCallContext('innerThrowing'),
            canUse: true,
            captureSideEffectSnapshot: () => ({ ...snapshot }),
            getReturnUsed: () => false,
            applyReplayDelta: () => {},
            buildReplayReturn: () => ({ vtype: 'undefine' }),
            buildHitReturn: () => ({ vtype: 'undefine' }),
            execute: () => {
              throw new Error('simulated failure')
            },
          })
        }, /simulated failure/)

        // Enclosing frame must see the nested failure as an observed side effect
        assert.strictEqual(session.hasNestedSideEffectObserved(), true)
        return { vtype: 'undefine' }
      },
    })

    assert.deepStrictEqual(outerResult, { vtype: 'undefine' })
    assert.strictEqual((session as any).executionStack.length, 0)

    // Subsequent lookup of 'outer' must NOT receive a replayDelta because a nested call threw
    const lookup = session.lookupReturn({
      context: makeCallContext('outer'),
      runtime: undefined,
      canUse: true,
    })
    assert.strictEqual(lookup?.replayDelta, undefined)
  })

  it('preserves outer executionStack across nested begin()/finish() stage transitions', function () {
    const session = createActiveReplaySession()
    session.beginExecutionFrame()
    session.beginExecutionFrame()
    session.endExecutionFrame(true) // marks outer frame nestedSideEffectObserved = true

    assert.strictEqual((session as any).executionStack.length, 1)
    assert.strictEqual(session.hasNestedSideEffectObserved(), true)

    // Nested stage begins and finishes
    session.begin('')
    assert.strictEqual((session as any).executionStack.length, 0)
    session.beginExecutionFrame()
    session.endExecutionFrame(false)
    session.finish()

    // Outer executionStack frame and observed side-effect flag must be restored
    assert.strictEqual((session as any).executionStack.length, 1)
    assert.strictEqual(session.hasNestedSideEffectObserved(), true)
  })

  it('still records and replays pure calls normally', function () {
    const session = createActiveReplaySession()
    const snapshot = { markedSources: 0, matchedSinks: 0, findings: 0, entrypoints: 0 }
    let executions = 0
    let replayApplied = 0

    const invoke = () =>
      executeWithCallSummary({
        sessions: [session],
        context: makeCallContext('pureHelper'),
        canUse: true,
        captureSideEffectSnapshot: () => ({ ...snapshot }),
        getReturnUsed: () => false,
        applyReplayDelta: () => {
          replayApplied++
        },
        buildReplayReturn: () => ({ vtype: 'undefine' }),
        buildHitReturn: () => ({ vtype: 'undefine' }),
        execute: () => {
          executions++
          return { vtype: 'undefine' }
        },
      })

    invoke()
    invoke()

    assert.strictEqual(executions, 1)
    assert.strictEqual(replayApplied, 1)
    assert.strictEqual((session as any).executionStack.length, 0)
  })
})
