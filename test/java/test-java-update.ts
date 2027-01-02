import * as assert from 'assert'
import { describe, it } from 'mocha'

const JavaAnalyzer = require('../../src/engine/analyzer/java/common/java-analyzer')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')

function local(value: string, owner = 'fclos') {
  const analyzer = Object.create(JavaAnalyzer.prototype)
  const scope = { qid: 'm', vtype: owner }
  let current = new PrimitiveValue('m', 'x', value, 'number', 'Literal')
  current.rtype = { definiteType: { name: 'int' } }
  let reads = 0
  analyzer.processInstruction = () => {
    reads++
    return current
  }
  analyzer.getDefScope = () => scope
  analyzer.saveVarInScope = (_scope: unknown, _id: unknown, next: typeof current) => {
    current = next
  }
  return (operator: string, isSuffix: boolean) => {
    const line = reads + 1
    const loc = { start: { line, column: 0 }, end: { line, column: 3 } }
    const argument = { type: 'Identifier', name: 'x' }
    const result = analyzer.processUnaryExpression(scope, { operator, isSuffix, argument, loc }, {})
    assert.strictEqual(reads, line)
    return { result, stored: current }
  }
}

describe('Java local integer updates', () => {
  it('separates expression values from consecutive writes', () => {
    const update = local('4')
    const a = update('++', true)
    assert.strictEqual(a.result.value, 4, 'postfix lost the old value')
    const b = update('++', false)
    b.result.rtype = { definiteType: { name: 'long' } }
    const c = update('--', true)
    const d = update('--', false)
    const steps = [a, b, c, d]
    assert.deepStrictEqual(steps.map(s => s.result.value), [4, 6, 6, 4])
    assert.deepStrictEqual(steps.map(s => s.stored.value), [5, 6, 5, 4])
  })

  it('preserves numeric writeback across zero', () => {
    const update = local('0')
    const first = update('--', false)
    assert.strictEqual(first.stored.literalType, 'number', 'missing numeric writeback')
    const second = update('++', true)
    assert.strictEqual(first.result.value, -1)
    assert.strictEqual(second.result.value, -1)
    assert.strictEqual(second.stored.value, 0)
  })

  it('keeps the existing fallback for fields and overflow', () => {
    assert.strictEqual(local('4', 'class')('++', true).stored.literalType, null)
    assert.strictEqual(local('2147483647')('++', true).stored.literalType, null)
  })
})
