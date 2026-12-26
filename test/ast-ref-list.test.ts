import * as assert from 'assert'
import { describe, it } from 'mocha'
import type { AstNodeManager } from '../src/engine/analyzer/common/value/ast-ref'
import { AstRefList } from '../src/engine/analyzer/common/value/ast-ref-list'
import type { BaseNode } from '../src/types/uast'

const ASTManager: new () => AstNodeManager = require('../src/engine/analyzer/common/ast-manager')
const { identifier } = require('@ant-yasa/uast-spec')

function register(manager: AstNodeManager, hash: string): BaseNode {
  const node = identifier(hash)
  node._meta = { nodehash: hash }
  manager.register(node)
  return node
}

function restore() {
  const manager = new ASTManager()
  const first = register(manager, 'first')
  const last = register(manager, 'last')
  // Cached overloads are restored from hashes before all nodes are available.
  const list = AstRefList.from(JSON.parse('["first","middle","last"]'), () => manager)
  return { manager, list, first, last }
}

describe('AstRefList', () => {
  it('keeps unresolved slots but skips them during iteration', () => {
    const { list, first, last } = restore()
    assert.strictEqual(list.length, 3)
    assert.strictEqual(list.get(0), first)
    assert.strictEqual(list.get(1), undefined)
    assert.strictEqual(list.get(2), last)
    assert.deepStrictEqual([...list], [first, last])
  })

  it('passes original indices to callbacks after a missing reference', () => {
    const { list, first, last } = restore()
    assert.deepStrictEqual(list.map((node, index) => [index, node]), [[0, first], [2, last]])
    const visited: number[] = []
    const selected = list.filter((_, index) => {
      visited.push(index)
      return index === 2
    })
    assert.deepStrictEqual(visited, [0, 2])
    assert.deepStrictEqual(selected, [last])
    const indices: number[] = []
    list.forEach((_, index) => indices.push(index))
    assert.deepStrictEqual(indices, [0, 2])
  })

  it('resolves a previously missing node after registration', () => {
    const { manager, list, first, last } = restore()
    assert.strictEqual(list.get(1), undefined)
    assert.deepStrictEqual([...list], [first, last])
    const middle = register(manager, 'middle')
    assert.strictEqual(list.get(1), middle)
    assert.deepStrictEqual([...list], [first, middle, last])
    assert.deepStrictEqual(list.map((_, index) => index), [0, 1, 2])
    assert.deepStrictEqual(list.filter((_, index) => index === 1), [middle])
  })

  it('preserves order and duplicates when all hashes resolve', () => {
    const manager = new ASTManager()
    const a = register(manager, 'a')
    const b = register(manager, 'b')
    const list = AstRefList.from(['b', 'a', 'b'], () => manager)
    assert.deepStrictEqual([...list], [b, a, b])
    assert.strictEqual(list.get(2), b)
  })

  it('keeps hashes available while the manager is absent', () => {
    const manager = new ASTManager()
    const node = register(manager, 'item')
    let current: AstNodeManager | null = null
    const list = AstRefList.from(['item'], () => current)
    assert.strictEqual(list.length, 1)
    assert.strictEqual(list.get(0), undefined)
    assert.deepStrictEqual([...list], [])
    assert.deepStrictEqual(list.map(() => assert.fail()), [])
    assert.deepStrictEqual(list.filter(() => assert.fail()), [])
    list.forEach(() => assert.fail())
    current = manager
    assert.strictEqual(list.get(0), node)
  })

  it('isolates replacement and truncation in a clone', () => {
    const { manager, list, first, last } = restore()
    const copy = list._clone(() => manager)
    assert.strictEqual(copy.length, 3)
    assert.deepStrictEqual([...copy], [first, last])
    copy.set(0, last)
    assert.strictEqual(copy.get(0), last)
    assert.strictEqual(list.get(0), first)
    const middle = register(manager, 'middle')
    assert.strictEqual(copy.get(1), middle)
    copy.length = 1
    assert.strictEqual(copy.length, 1)
    assert.deepStrictEqual([...copy], [last])
    assert.strictEqual(list.length, 3)
    assert.deepStrictEqual([...list], [first, middle, last])
  })
})
