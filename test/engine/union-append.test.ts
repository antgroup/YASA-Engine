import assert from 'node:assert/strict'
import { describe, it } from 'mocha'
import { PrimitiveValue } from '../../src/engine/analyzer/common/value/primitive'
import { UnionValue } from '../../src/engine/analyzer/common/value/union'

describe('UnionValue.appendValue', () => {
  it('keeps repeated return values in order without resolving earlier members', () => {
    const union = new UnionValue()
    union.uuid = 'symuuid_return'
    const values = Array.from({ length: 64 }, (_, i) => {
      const value = new PrimitiveValue('', String(i), i)
      value.uuid = `symuuid_${i}`
      return value
    })
    const symbols = new Map(values.map(value => [value.uuid, value]))
    let reads = 0
    union.getSymbolTable = () => ({
      has: (key: string) => symbols.has(key),
      get(key: string) {
        reads++
        return symbols.get(key)
      },
    })

    for (const value of values) union.appendValue(value, false)
    union.appendValue(values[0], false)
    assert.equal(reads, 0)

    // A subsequent unique append must still see values added without deduplication.
    union.appendValue(values[0])
    const expected = [...values, values[0]]
    assert.deepEqual([...union.value], expected)
    assert.deepEqual(union.elements.toArray(), expected)
  })

  it('still rejects self references and deduplicates equivalent values by default', () => {
    const union = new UnionValue()
    union.uuid = 'symuuid_return'
    const first = new PrimitiveValue('', 'code', 200)
    const second = new PrimitiveValue('', 'code', 200)
    first.uuid = second.uuid = 'symuuid_code'
    union.getSymbolTable = () => new Map([[first.uuid, first]])

    union.appendValue(union, false)
    union.appendValue(first)
    union.appendValue(second)
    assert.equal(union.value.length, 1)
    union.appendValue(second, false)
    assert.equal(union.value.length, 2)
  })
})
