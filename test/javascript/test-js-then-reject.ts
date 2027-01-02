import { strict as assert } from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager')
const { getGlobalSymbolTable, setGlobalSymbolTable } = require('../../src/util/global-registry')
const { processPromise } = require('../../src/engine/analyzer/javascript/common/builtins/promise')
const { FunctionValue } = require('../../src/engine/analyzer/common/value/function')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const { UndefinedValue } = require('../../src/engine/analyzer/common/value/undefine')

describe('Promise.then rejection handler', () => {
  let previous: unknown
  beforeEach(() => {
    previous = getGlobalSymbolTable()
    setGlobalSymbolTable(new SymbolTableManager())
  })
  afterEach(() => {
    setGlobalSymbolTable(previous)
  })

  const success = new FunctionValue('', { sid: 'success' })
  const failure = new FunctionValue('', { sid: 'failure' })
  const recovered = { vtype: 'primitive', value: 7 }
  const reason = { vtype: 'primitive', value: 1 }

  function model(settle: (resolve: any, reject: any) => void) {
    const promise = new ObjectValue('', { sid: 'Promise<instance>' })
    const calls: any[] = []
    const analyzer = {
      buildCallArgs(_node: unknown, args: any[]) {
        return args
      },
      executeCall(_node: unknown, fn: any, _state: unknown, _scope: unknown, info: any) {
        if (fn === settle) {
          const [resolve, reject] = info.callArgs
          settle(
            (...args: any[]) => resolve.runtime.execute(resolve, args),
            (...args: any[]) => reject.runtime.execute(reject, args)
          )
        } else {
          calls.push({ fn, args: info.callArgs })
          if (fn === failure) return recovered
        }
      },
    }
    processPromise.call(analyzer, promise, [settle], {}, {}, {})
    function invoke(method: string, ...args: any[]) {
      const fn = promise.members.get(method)
      return fn.runtime.execute.call(analyzer, fn, args, {}, {}, {})
    }
    return { promise, calls, invoke }
  }

  it('passes the rejection reason to the second handler only', () => {
    const { calls, invoke } = model((_, reject) => reject(reason))
    invoke('then', success, failure)
    assert.equal(calls.length, 1)
    assert.equal(calls[0].fn, failure, 'rejection handler')
    assert.equal(calls[0].args.length, 1)
    assert.equal(calls[0].args[0], reason)
    invoke('catch', failure)
    assert.equal(calls[1].args[0], reason)
  })

  it('recognizes an explicit rejection without a value', () => {
    const { calls, invoke } = model((_, reject) => reject())
    invoke('then', new UndefinedValue(), failure)
    assert.equal(calls.length, 1)
    assert.equal(calls[0].fn, failure, 'empty rejection handler')
    assert.ok(calls[0].args[0] instanceof UndefinedValue)
  })

  it('keeps recovery separate from other subscriptions', () => {
    const { promise, calls, invoke } = model((_, reject) => reject(reason))
    const next = invoke('then', success, failure)
    assert.notEqual(next, promise, 'separate continuation')
    assert.equal(next.getMisc('promise').resolve, recovered)
    assert.equal(next.members.get('then').parent, next)
    assert.equal(next.members.get('catch').parent, next)
    invoke('then', new UndefinedValue(), failure)
    assert.equal(calls[1].fn, failure)
    assert.equal(calls[1].args[0], reason)
  })

  it('keeps fulfillment and does not infer rejection from ambiguous or missing state', () => {
    const resolved = model(resolve => resolve(reason))
    resolved.invoke('then', success, failure)
    assert.equal(resolved.calls.length, 1)
    assert.equal(resolved.calls[0].fn, success)
    assert.equal(resolved.calls[0].args[0], reason)
    const mixed = model((resolve, reject) => {
      resolve()
      reject(reason)
    })
    for (const { calls, invoke } of [mixed, model(() => {})]) {
      invoke('then', success, failure)
      assert.equal(calls.length, 1)
      assert.equal(calls[0].fn, success)
    }
  })
})
