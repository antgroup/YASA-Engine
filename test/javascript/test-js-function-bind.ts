import { strict as assert } from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const Initializer = require('../../src/engine/analyzer/javascript/common/js-initializer')
const { FunctionValue } = require('../../src/engine/analyzer/common/value/function')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager')
const registry = require('../../src/util/global-registry')

describe('Function.bind', () => {
  let previous: unknown
  beforeEach(() => {
    previous = registry.getGlobalSymbolTable()
    registry.setGlobalSymbolTable(new SymbolTableManager())
  })
  afterEach(() => {
    registry.setGlobalSymbolTable(previous)
  })

  function setup() {
    const analyzer = Object.create(JsAnalyzer.prototype)
    const target = new FunctionValue('', { sid: 'read' })
    analyzer.saveVarInCurrentScope = (fn: any, key: any, value: any) => fn.setFieldValue(key.value, value)
    analyzer.postProcessFunctionDefinition(target, { type: 'FunctionDefinition', _meta: {} }, {}, {})
    const calls: any[] = []
    analyzer.executeSingleCall = (fn: any, state: any, site: any, scope: any, info: any) => {
      calls.push({ fn, site, args: info.callArgs.args })
      return info.callArgs.args.map((arg: any) => arg.value)
    }
    const invoke = (fn: any, args: any[], site: any) => fn.runtime.execute.call(analyzer, fn, args, {}, site, {})
    return { calls, target, invoke }
  }

  it('defers the target and preserves both argument locations', () => {
    const { calls, target, invoke } = setup()
    const method = target.members.get('bind')
    assert.ok(method, 'bind registration')
    const receiver = new ObjectValue('', { sid: 'receiver' })
    const prefix = { type: 'Literal', value: 3 }
    const site = { arguments: [{ type: 'Literal', value: 4 }] }
    const bound = invoke(method, [receiver, 3], { arguments: [{}, prefix] })
    assert.equal(calls.length, 0)
    assert.deepEqual(invoke(bound, [4], site), [3, 4])
    assert.equal(calls.length, 1)
    assert.equal(calls[0].site, site)
    assert.equal(calls[0].fn._this, receiver)
    assert.equal(calls[0].args[0].node, prefix)
    assert.equal(calls[0].args[1].node, site.arguments[0])
  })

  it('keeps independent bindings of the same function at one site', () => {
    const { calls, target, invoke } = setup()
    const bind = Initializer.builtin['function.bind']
    assert.equal(typeof bind, 'function', 'bind model')
    const a = new ObjectValue('', { sid: 'a' })
    const b = new ObjectValue('', { sid: 'b' })
    const site = { arguments: [{}, {}] }
    const method = target.members.get('bind')
    const first = invoke(method, [a, 0], site)
    const second = invoke(method, [b, 5], site)
    assert.notEqual(first.uuid, second.uuid)
    assert.deepEqual(invoke(first, [4], site), [0, 4])
    assert.deepEqual(invoke(second, [6], site), [5, 6])
    assert.deepEqual(invoke(first, [7], site), [0, 7])
    assert.equal(calls[0].fn._this, a)
    assert.equal(calls[1].fn._this, b)
    assert.equal(calls[2].fn._this, a)
    assert.equal(target._this, null)
    assert.equal(bind({ parent: null }, [], {}, site).vtype, 'undefine')
  })

  it('keeps call and apply argument forwarding', () => {
    const { target, invoke } = setup()
    const receiver = new ObjectValue('', { sid: 'receiver' })
    assert.deepEqual(invoke(target.members.get('call'), [receiver, 2, 1], {}), [2, 1])
    assert.deepEqual(invoke(target.members.get('apply'), [receiver, { value: [2, 1] }], {}), [2, 1])
  })
})
