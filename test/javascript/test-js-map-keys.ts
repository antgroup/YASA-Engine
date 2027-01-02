import { strict as assert } from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const { processNewMap } = require('../../src/engine/analyzer/javascript/common/builtins/map-builtins')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager')
const registry = require('../../src/util/global-registry')

describe('JavaScript Map keys', () => {
  let previous: unknown
  beforeEach(() => {
    previous = registry.getGlobalSymbolTable()
    registry.setGlobalSymbolTable(new SymbolTableManager())
  })
  afterEach(() => {
    registry.setGlobalSymbolTable(previous)
  })

  const key = (text: string, scope = '') => new PrimitiveValue(scope, text, text, 'string')
  const object = (sid: string) => new ObjectValue('', { sid })

  function mapOf(...args: any[]) {
    const map = processNewMap(object('map'), args, {}, {}, {})
    return (name: string, ...values: any[]) => {
      const method = map.members.get('prototype').members.get(name)
      return method.runtime.execute(method, values, {}, {}, {})
    }
  }

  it('keeps dots, dashes and literal escapes distinct in either order', () => {
    const keys = ['a.b', 'a-b', 'a\\u002eb', 'a%2Eb', 'a_b', '', 'a..b']
    for (const order of [keys, [...keys].reverse()]) {
      const call = mapOf()
      const values = order.map((_, i) => object('value' + i))
      order.forEach((text, i) => call('set', key(text), values[i]))
      order.forEach((text, i) => assert.equal(call('get', key(text)), values[i], 'distinct keys'))
    }
  })

  it('overwrites and deletes only the selected key', () => {
    const call = mapOf()
    const dash = object('dash')
    const newer = object('newer')
    call('set', key('a-b'), dash)
    call('set', key('a.b'), object('old'))
    call('set', key('a.b'), newer)
    assert.equal(call('get', key('a.b')), newer)
    call('delete', key('a.b'))
    assert.equal(call('get', key('a.b')).vtype, 'undefine')
    assert.equal(call('get', key('a-b')), dash, 'surviving key')
  })

  it('reads constructor entries from a different scope', () => {
    const entries = object('entries')
    for (const [index, text] of ['a.b', 'a-b'].entries()) {
      const pair = object('pair' + index)
      pair.setFieldValue('0', key(text, 'init'))
      pair.setFieldValue('1', object('value' + index))
      entries.setFieldValue(String(index), pair)
    }
    const call = mapOf(entries)
    assert.equal(call('get', key('a.b', 'read')).sid, 'value0')
    assert.equal(call('get', key('a-b', 'read')).sid, 'value1')
  })

  it('keeps numeric keys separate from strings', () => {
    const call = mapOf()
    const number = new PrimitiveValue('', '1', 1, 'number')
    const value = object('number')
    call('set', number, value)
    call('set', key('1'), object('string'))
    assert.equal(call('get', number), value)
  })
})
