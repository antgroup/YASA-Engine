import { strict as assert } from 'assert'
import { before, describe, it } from 'mocha'

const PhpAnalyzer = require('../../src/engine/analyzer/php/common/php-analyzer')
const parser = require('../../src/engine/parser/parser')
const builder = require('../../src/engine/parser/php/php-ast-builder')

describe('PHP packed callback arguments', () => {
  before(async () => {
    await builder.ensureInitialized()
  })

  function inspect(input: string, helper = 'call_user_func_array') {
    const source = `<?php ${helper}("pick", ${input});`
    const cache = new Map([['demo.php', [source]]])
    const call = parser.parseSingleFile('demo.php', { language: 'php' }, cache).body[0].expression
    const analyzer = Object.create(PhpAnalyzer.prototype)
    const visited: unknown[] = []
    const object = { vtype: 'object', value: { 0: false, 1: true } }
    analyzer.processInstruction = (_scope: unknown, node: any) => {
      if (node?.type !== 'Literal') return object
      if (node !== call.arguments[0]) visited.push(node.value)
      return { vtype: 'primitive', value: node.value }
    }
    analyzer.executeCall = (_node: unknown, _fn: unknown, _state: unknown, _scope: unknown, info: any) =>
      info.callArgs.args
    const scope = { value: { pick: { vtype: 'fclos', ast: { fdef: {} } } } }
    const args = analyzer.processCallExpression(scope, call, {})
    return { args, visited, object, call }
  }

  it('preserves false and zero in iteration order', () => {
    const { args, call } = inspect('[9 => false, 2 => 0, -1 => true]')
    assert.deepEqual(args.map((arg: any) => arg.value.value), [false, 0, true], 'packed positions')
    for (const arg of args) {
      assert.equal(arg.kind, 'positional')
      assert.equal(arg.node, call.arguments[1].properties[arg.index].value)
    }
  })

  it('passes implicit keys and empty lists', () => {
    const { args } = inspect('[false, true]')
    assert.deepEqual(args.map((arg: any) => arg.value.value), [false, true], 'packed pair')
    assert.deepEqual(inspect('[]').args, [])
    assert.deepEqual(inspect('[null]').args.map((arg: any) => arg.value.value), [null])
  })

  it('evaluates duplicate values once and keeps the original slot', () => {
    const { args, visited } = inspect('[1 => 4, 5, 1 => 6]')
    assert.deepEqual(visited, [4, 5, 6], 'packed visits')
    assert.deepEqual(args.map((arg: any) => arg.value.value), [6, 5])
  })

  it('keeps unsupported inputs and ordinary array arguments intact', () => {
    for (const input of [
      '["b" => true]', '[false, "b" => true]', '[$key => true]', '[...$xs]', '$args', '[010 => 1]',
      '[false, /*note*/ true, false]',
    ]) {
      const { args, object } = inspect(input)
      assert.deepEqual(args.map((arg: any) => arg.value), [object], input)
    }
    const { args, object } = inspect('[false, true]', 'call_user_func')
    assert.deepEqual(args.map((arg: any) => arg.value), [object])
  })
})
