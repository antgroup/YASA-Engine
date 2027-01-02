import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const List = require('../../src/engine/analyzer/java/common/builtins/list-builtins')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager')
const { getGlobalSymbolTable, setGlobalSymbolTable } = require('../../src/util/global-registry')

function literal(n: number) {
  return new PrimitiveValue('', String(n), n, 'number', 'Literal')
}

function list(size: number) {
  const items = new ObjectValue('', { sid: 'items', qid: 'items' })
  List.List(items, [], {}, {}, {})
  const analyzer = { symbolTable: getGlobalSymbolTable() }
  const call = (name: string, ...args: any[]) =>
    List[name].call(analyzer, { getThisObj: () => items }, args, {}, {}, {})
  for (let i = 0; i < size; i++) call('add', literal(i))
  const values = () => Array.from({ length: items.length }, (_, i) => items.value[i].value)
  return { items, call, values }
}

describe('Java List indexed mutations', () => {
  let previous: unknown
  beforeEach(() => {
    previous = getGlobalSymbolTable()
    setGlobalSymbolTable(new SymbolTableManager())
  })
  afterEach(() => setGlobalSymbolTable(previous))

  it('inserts without replacing the element at the index', () => {
    const { items, call, values } = list(3)
    const old = items.value[1]
    const alias = items.cloneAlias()
    items.setMisc('unionReceiverAlias', alias)
    call('add', literal(1), literal(9))
    assert.deepStrictEqual(values(), [0, 9, 1, 2], 'insertion lost the suffix')
    assert.strictEqual(alias.length, 4)
    assert.strictEqual(alias.value[2], old)
    call('add', literal(0), literal(8))
    call('add', literal(5), literal(7))
    assert.deepStrictEqual(values(), [8, 0, 9, 1, 2, 7])
  })

  it('removes in numeric order across index ten', () => {
    const { items, call, values } = list(12)
    const first = items.value[0]
    const tenth = items.value[10]
    const alias = items.cloneAlias()
    items.setMisc('unionReceiverAlias', alias)
    assert.strictEqual(call('remove', literal(0)), first)
    assert.deepStrictEqual(values(), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11], 'indices sorted as strings')
    assert.strictEqual(alias.length, 11)
    assert.strictEqual(alias.value[9], tenth)
    assert.strictEqual(call('remove', literal(9)), tenth)
    assert.strictEqual(call('remove', literal(9)).value, 11)
    assert.strictEqual(items.value[9], undefined)
    assert.deepStrictEqual(values(), [1, 2, 3, 4, 5, 6, 7, 8, 9])
  })

  it('keeps replacement and append distinct from insertion', () => {
    const { call, values } = list(3)
    assert.strictEqual(call('set', literal(1), literal(9)).value, 1)
    call('add', literal(7))
    assert.deepStrictEqual(values(), [0, 9, 2, 7])
  })
})
