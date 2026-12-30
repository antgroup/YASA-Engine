import assert from 'node:assert/strict'
import { describe, it } from 'mocha'
import * as bits from '../src/util/bitset'

describe('zero as a bitset element', () => {
  it('visits the singleton zero exactly once', () => {
    const seen: number[] = []
    bits.iter(bits.add(undefined, 0), (value) => seen.push(value))
    assert.deepEqual(seen, [0])
  })

  it('maps zero instead of returning an empty array', () => {
    assert.deepEqual(
      bits.map(bits.fromArray([0]), (value) => value + 1),
      [1]
    )
  })

  it('runs the existential predicate on zero', () => {
    assert.equal(
      bits.some(bits.fromArray([0]), (value) => value === 0),
      true
    )
  })

  it('allows zero to fail a universal predicate', () => {
    assert.equal(
      bits.all(bits.fromArray([0]), (value) => value > 0),
      false
    )
  })

  it('does not invoke callbacks for the empty set', () => {
    const empty = bits.remove(bits.fromArray([0]), 0)
    const fail = (): never => assert.fail('unexpected element')
    bits.iter(empty, fail)
    assert.deepEqual(bits.map(empty, fail), [])
    assert.equal(bits.some(empty, fail), false)
    assert.equal(bits.all(empty, fail), true)
  })

  it('round-trips zero in singleton and multiword representations', () => {
    for (const input of [[0], [0, 0], [32, 0, 31], [63, 64, 0, 32, 0], [7]]) {
      const expected = Array.from(new Set(input)).sort((a, b) => a - b)
      const set = bits.fromArray(input)
      assert.equal(bits.size(set), expected.length)
      assert.deepEqual(bits.toArray(set), expected)
    }
  })
})
