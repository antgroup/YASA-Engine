import assert from 'node:assert/strict'
import { describe, it } from 'mocha'
import type { State } from '../src/types/analyzer'
import type { CallsiteContext } from '../src/engine/analyzer/common/entrypoint/current-entrypoint'
import { executeIsolatedEntryPoint } from '../src/engine/analyzer/common/entrypoint/entrypoint-execution-isolation'

const current = require('../src/engine/analyzer/common/entrypoint/current-entrypoint')

describe('entrypoint execution isolation', () => {
  type Phase = 'before' | 'execute' | 'after' | 'dispose'
  type Run = (name: string, failure?: Phase, disposition?: 'handled' | 'rethrow' | 'default') => string[]

  function withOuterEntryPoint(test: (run: Run) => void, withCallsites = true) {
    const outer = { functionName: 'outer' }
    const condition = { branch: 1 }
    const caller = { line: 12 }
    const state: State = { pcond: [condition], callstack: [], brs: '', binfo: {}, einfo: {} }
    if (withCallsites) state.callsites = [caller]
    const local: CallsiteContext = current.createCallsiteContext()

    function checkRestored() {
      assert.equal(current.getCurrentEntryPoint(), outer)
      assert.deepEqual(state.pcond, [condition])
      assert.equal(state.pcond[0], condition)
      if (withCallsites) {
        assert.deepEqual(state.callsites, [caller])
        assert.equal(state.callsites[0], caller)
      } else {
        assert.equal('callsites' in state, false)
      }
      assert.deepEqual(local.stack, [])
      assert.equal(local.cachedId, null)
      assert.equal(local.cacheValid, true)
    }

    const run: Run = (name, failure, disposition = 'rethrow') => {
      const entryPoint = { functionName: name }
      const context = {
        analyzer: {}, entryPoint, metricStartTime: 0, findingsBefore: 0,
        executionState: state, callsiteContext: local,
      }
      const steps: string[] = []
      const error = new Error(name)
      const invoke = () => executeIsolatedEntryPoint(context, {
        language: 'test',
        classify: () => 'function',
        before() {
          steps.push('before')
          assert.equal(current.getCurrentEntryPoint(), entryPoint)
          assert.equal(current.getCurrentCallsiteId(), null)
          assert.deepEqual(state.pcond, [condition])
          assert.deepEqual(state.callsites, withCallsites ? [caller] : undefined)
          state.pcond.push({ branch: 2 })
          state.callsites ??= []
          state.callsites.push(name)
          current.pushCallsiteFrame(name)
          assert.ok(current.getCurrentCallsiteId())
          assert.deepEqual(local.stack, [name])
          current.pushCallsiteFrame('nested')
          if (failure === 'before') throw error
        },
        execute() {
          steps.push('execute')
          assert.equal(current.getCurrentEntryPoint(), entryPoint)
          if (failure === 'execute') throw error
        },
        after() {
          steps.push('after')
          assert.equal(current.getCurrentEntryPoint(), entryPoint)
          if (failure === 'after') throw error
        },
        onError: disposition === 'default' ? undefined : (_, cause) => {
          steps.push('onError')
          assert.equal(cause, error)
          return disposition
        },
        dispose() {
          steps.push('dispose')
          if (failure === 'dispose') throw error
        },
      })

      if (failure && disposition !== 'handled') assert.throws(invoke, cause => cause === error)
      else invoke()
      checkRestored()
      return steps
    }

    current.runWithEntryPointContext(outer, () => test(run))
  }

  it('skips execute and after when before throws', () => {
    withOuterEntryPoint(run => {
      assert.deepEqual(run('setup', 'before'), ['before', 'onError', 'dispose'])
    })
  })

  it('pairs after with a failed execution and restores state for the next entrypoint', () => {
    withOuterEntryPoint(run => {
      assert.deepEqual(run('first', 'execute'), ['before', 'execute', 'after', 'onError', 'dispose'])
      assert.deepEqual(run('second'), ['before', 'execute', 'after', 'dispose'])
    })
  })

  it('removes temporary callsites when onError handles the failure', () => {
    withOuterEntryPoint(run => {
      assert.deepEqual(run('handled', 'execute', 'handled'), ['before', 'execute', 'after', 'onError', 'dispose'])
    }, false)
  })

  it('propagates an after failure without an error handler', () => {
    withOuterEntryPoint(run => {
      assert.deepEqual(run('finalize', 'after', 'default'), ['before', 'execute', 'after', 'dispose'])
    })
  })

  it('restores state even when dispose throws', () => {
    withOuterEntryPoint(run => {
      assert.deepEqual(run('cleanup', 'dispose'), ['before', 'execute', 'after', 'dispose'])
    })
  })
})
