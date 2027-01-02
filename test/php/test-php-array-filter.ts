import { strict as assert } from 'assert'
import { before, describe, it } from 'mocha'

const PhpAnalyzer = require('../../src/engine/analyzer/php/common/php-analyzer')
const parser = require('../../src/engine/parser/parser')
const builder = require('../../src/engine/parser/php/php-ast-builder')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')

describe('PHP array_filter', () => {
  before(async () => {
    await builder.ensureInitialized()
  })

  function inspect(expression: string) {
    const cache = new Map([['demo.php', [`<?php ${expression};`]]])
    const node = parser.parseSingleFile('demo.php', { language: 'php' }, cache).body[0].expression
    const analyzer = Object.create(PhpAnalyzer.prototype)
    const keep = { vtype: 'fclos', ast: { fdef: {} } }
    const scope = { value: { keep } }
    const array = new ObjectValue('scope', { sid: 'input' })
    array.taint.markSource()
    const primitive = (value: unknown) => ({ vtype: 'primitive', value })
    for (const prop of node.arguments[0].properties || []) {
      array.value[prop.key.value] = primitive(prop.value?.value)
    }
    const args = [array, ...node.arguments.slice(1).map((arg: any) => primitive(arg.value))]
    const calls: any[] = []
    analyzer.executeCall = (site: any, fn: any, state: any, caller: any, info: any) => {
      calls.push({ site, fn, args: info.callArgs.args })
      return primitive(false)
    }
    const result = analyzer.processLibArgToRet(node, { sid: 'array_filter' }, args, scope, {}, {})
    assert.equal(result.getMisc('pass-in'), args)
    assert.ok(result.taint.isTaintedRec)
    return { calls, array, keep, node }
  }

  it('passes the element and preserves the original keyed input', () => {
    const { calls, array, keep, node } = inspect("array_filter([7 => 8], 'keep')")
    assert.equal(calls.length, 1, 'predicate call')
    assert.equal(calls[0].fn, keep)
    assert.equal(calls[0].site, node.arguments[1])
    assert.equal(calls[0].args.length, 1)
    assert.equal(calls[0].args[0].value, array.value[7])
    assert.equal(calls[0].args[0].node, node.arguments[0].properties[0].value)
    assert.deepEqual(Object.keys(array.value), ['7'])
  })

  it('visits values in insertion order with explicit default mode', () => {
    const { calls } = inspect("array_filter([9 => 0, 'a' => false, 2 => 1], 'keep', 0)")
    assert.deepEqual(calls.map(call => call.args[0].value.value), [0, false, 1], 'predicate order')
  })

  it('leaves unsupported and empty calls on the default path', () => {
    for (const expression of [
      "array_filter([], 'keep')",
      "array_filter(['keep'])",
      "array_filter([1], 'unknown')",
      "array_filter([1], 'keep', ARRAY_FILTER_USE_KEY)",
      "array_filter([1], 'keep', 1)",
      "array_filter([$key => 1], 'keep')",
      "array_filter([1 => 7, 8], 'keep')",
      "array_filter([010 => 0, 8 => 1], 'keep')",
      "$array_filter([1], 'keep')",
    ]) {
      assert.deepEqual(inspect(expression).calls, [], expression)
    }
  })
})
