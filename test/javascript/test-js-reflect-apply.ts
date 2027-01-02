import { strict as assert } from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const Initializer = require('../../src/engine/analyzer/javascript/common/js-initializer')
const { FunctionValue } = require('../../src/engine/analyzer/common/value/function')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager')
const registry = require('../../src/util/global-registry')

describe('Reflect.apply', () => {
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
    const receiver = new ObjectValue('', { sid: 'receiver' })
    const calls: any[] = []
    analyzer.executeSingleCall = (fn: any, state: any, site: any, scope: any, info: any) => {
      calls.push({ fn, site, args: info.callArgs.args })
      return info.callArgs.args[1]?.value
    }
    const apply = Initializer.builtin['Reflect.apply']
    assert.equal(typeof apply, 'function', 'Reflect.apply model')
    const invoke = (...args: any[]) => apply.call(analyzer, {}, args, {}, { loc: 'site' }, {})
    return { calls, target, receiver, invoke }
  }

  it('registers apply alongside existing Reflect methods', () => {
    const scope = new ObjectValue('', { sid: 'global' })
    Initializer.initReflectBuiltin(scope)
    const methods = scope.members.get('Reflect').members
    assert.ok(methods.has('apply'), 'Reflect.apply registration')
    for (const name of ['apply', 'get', 'set', 'deleteProperty']) {
      assert.equal(methods.get(name).runtime.execute, Initializer.builtin[`Reflect.${name}`])
    }
  })

  it('forwards the receiver, ordered arguments and result', () => {
    const { calls, target, receiver, invoke } = setup()
    const a = { type: 'Literal', value: 0 }
    const b = { type: 'Identifier', name: 'item' }
    const node = { _meta: { isArray: true }, properties: [{ value: a }, { value: b }] }
    const item = new ObjectValue('', { sid: 'item' })
    const list = { ast: { node }, value: { 1: item, 0: 0, extra: 42 } }
    assert.equal(invoke(target, receiver, list), item)
    assert.equal(calls.length, 1)
    assert.equal(calls[0].fn.sid, target.sid)
    assert.equal(calls[0].fn._this, receiver)
    assert.equal(target._this, null)
    assert.equal(calls[0].site.loc, 'site')
    assert.deepEqual(calls[0].args.map((arg: any) => arg.value), [0, item])
    assert.deepEqual(calls[0].args.map((arg: any) => arg.node), [a, b])
  })

  it('distinguishes an empty array from invalid or unsupported inputs', () => {
    const { calls, target, receiver, invoke } = setup()
    const empty = { ast: { node: { _meta: { isArray: true } } }, value: {} }
    invoke(target, receiver, empty)
    assert.equal(calls.length, 1)
    assert.deepEqual(calls[0].args, [])
    for (const list of [null, undefined, { value: null }, { value: {} }, { ...empty, value: { 2: 3 } }]) {
      assert.equal(invoke(target, receiver, list).vtype, 'undefine')
    }
    assert.equal(invoke(receiver, target, empty).vtype, 'undefine')
    assert.equal(calls.length, 1)
  })
})
