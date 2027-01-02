import { strict as assert } from 'assert'
import { describe, it } from 'mocha'

const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const { UndefinedValue } = require('../../src/engine/analyzer/common/value/undefine')
const { processFunctionApply } = require('../../src/engine/analyzer/javascript/common/builtins/function')

describe('Function.apply', () => {
  const receiver = { value: { id: 7 } }
  const target = { parent: {} }
  const analyzer = {
    buildCallArgs(_node: unknown, args: unknown[]) {
      return { args }
    },
    executeSingleCall(fn: any, _state: unknown, _node: unknown, _scope: unknown, info: any) {
      return { receiver: fn._this, args: info.callArgs.args }
    },
  }

  function apply(...inputs: unknown[]) {
    return processFunctionApply.call(analyzer, target, inputs, {}, {}, {})
  }

  it('invokes the target with no arguments for null', () => {
    const result = apply(receiver, new PrimitiveValue('', 'null', null, 'null'))
    assert.equal(result.receiver, receiver)
    assert.deepEqual(result.args, [])
  })

  it('accepts undefined, omitted and empty lists', () => {
    for (const inputs of [[receiver, new UndefinedValue()], [receiver], [receiver, { value: {} }]]) {
      const result = apply(...inputs)
      assert.equal(result.receiver, receiver)
      assert.deepEqual(result.args, [])
    }
    const result = apply()
    assert.ok(result.receiver instanceof UndefinedValue)
    assert.deepEqual(result.args, [])
  })

  it('forwards array elements in order and returns the call result', () => {
    const result = apply(receiver, { value: { 0: false, 1: 0, 2: '' } })
    assert.equal(result.receiver, receiver)
    assert.deepEqual(result.args, [false, 0, ''])
  })
})
