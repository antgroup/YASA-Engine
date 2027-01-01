import { strict as assert } from 'assert'
import { describe, it } from 'mocha'

const PhpAnalyzer = require('../../src/engine/analyzer/php/common/php-analyzer')

// A call graph alone cannot distinguish repeated evaluations of the same argument.
function trace(name: string, callback: string | null, inputs: string[]) {
  const analyzer = Object.create(PhpAnalyzer.prototype)
  analyzer.moduleScopes = new Map()
  const events: string[] = []
  const combine = { vtype: 'fclos', ast: { fdef: {} } }
  const scope = { qid: 'scope', value: { combine } }
  const callee = { id: 'callee', type: 'Identifier', name }
  const args = ['callback', ...inputs].map(id => ({ type: 'CallExpression', id }))
  const node = { type: 'CallExpression', callee, arguments: args }

  analyzer.processInstruction = (_scope: unknown, arg: { id: string }) => {
    if (arg === node.callee) return { vtype: 'fclos' }
    events.push(arg.id)
    return { vtype: 'primitive', value: arg === args[0] ? callback : arg.id }
  }
  analyzer.buildCallArgs = (_node: unknown, values: { value: unknown }[]) => values.map(v => v.value)
  analyzer.executeWithSummary = (_scope: unknown, _fn: unknown, _info: unknown, _state: unknown, run: () => unknown) => run()
  analyzer.executeCall = (_node: unknown, fn: unknown, _state: unknown, _scope: unknown, info: { callArgs: unknown[] }) => {
    events.push(fn === combine ? 'combine' : name)
    return { value: info.callArgs }
  }
  const result = analyzer.processCallExpression(scope, node, {})
  return { events, result }
}

describe('PHP array_map arguments', () => {
  for (const inputs of [['first'], ['first', 'more'], ['first', 'more', 'last']]) {
    it(`evaluates ${inputs.length} array${inputs.length === 1 ? '' : 's'} before calling back`, () => {
      const { events, result } = trace('array_map', 'combine', inputs)
      assert.deepEqual(events, ['callback', ...inputs, 'combine'], 'argument order')
      assert.deepEqual(result.value['0'].value, ['first'])
    })
  }

  it('evaluates the callback expression and arrays once on fallback', () => {
    const { events, result } = trace('array_map', null, ['first', 'more'])
    assert.deepEqual(events, ['callback', 'first', 'more', 'array_map'], 'argument order')
    assert.deepEqual(result.value, [null, 'first', 'more'])
  })

  it('evaluates ordinary calls normally', () => {
    const { events, result } = trace('ordinary', null, ['first'])
    assert.deepEqual(events, ['callback', 'first', 'ordinary'])
    assert.deepEqual(result.value, [null, 'first'])
  })
})
