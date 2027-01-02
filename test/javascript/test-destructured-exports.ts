import * as assert from 'assert'
import { describe, it } from 'mocha'

const { parseSingleFile } = require('../../src/engine/parser/javascript/js-ast-builder')

function statements(code: string, sourcefile = 'route.ts') {
  const ast = parseSingleFile(code, { sourcefile })
  const flatten = (node: any): any[] => (node.type === 'Sequence' ? node.expressions.flatMap(flatten) : [node])
  return ast.body.flatMap(flatten) as any[]
}

function exportsOf(nodes: any[]) {
  return nodes.filter((node) => node.type === 'ExportStatement').map((node) => [node.argument.name, node.alias.name])
}

describe('JavaScript and TypeScript destructured exports', () => {
  it('retains a typed initializer once and exports the local names rather than property keys', () => {
    const nodes = statements('export const { handle: POST, GET } = serve<Payload>();')
    assert.deepStrictEqual(exportsOf(nodes), [
      ['POST', 'POST'],
      ['GET', 'GET'],
    ])
    const calls = nodes.filter((node) => node.init?.type === 'CallExpression')
    assert.strictEqual(calls.length, 1)
    assert.strictEqual(calls[0].init.callee.name, 'serve')
    const post = nodes.find((node) => node.id?.name === 'POST')
    assert.strictEqual(post.init.property.name, 'handle')
    assert.strictEqual(post.init.object.name, calls[0].id.name)
  })

  it('preserves source positions, comments, other exports and separate initializer bindings', () => {
    const code = [
      'const text = "export const { fake } = ignored()";',
      'export /* comment */ const { POST } = serve();',
      'export const { GET } = routes();',
      'export const other = 1;',
    ].join('\n')
    const nodes = statements(code, 'handlers.js')
    assert.deepStrictEqual(exportsOf(nodes), [
      ['POST', 'POST'],
      ['GET', 'GET'],
      ['other', 'other'],
    ])
    assert.strictEqual(nodes[0].init.value, 'export const { fake } = ignored()')
    const calls = nodes.filter((node) => node.init?.type === 'CallExpression')
    assert.deepStrictEqual(calls.map((node) => node.init.callee.name), ['serve', 'routes'])
    assert.notStrictEqual(calls[0].id.name, calls[1].id.name)
    assert.strictEqual(calls[0].init.loc.start.line, 2)
    assert.strictEqual(calls[0].init.loc.start.column, 39)
    const post = nodes.find((node) => node.alias?.name === 'POST')
    assert.strictEqual(post.loc.sourcefile, 'handlers.js')
    assert.strictEqual(post.loc.start.line, 2)
    assert.strictEqual(post.loc.start.column, 1)
  })

  it('exports nested bindings and array elements, excluding holes and temporary variables', () => {
    const nodes = statements('export const { nested: { local } } = cfg;\nexport let [first, , third] = values;')
    assert.deepStrictEqual(exportsOf(nodes), [
      ['local', 'local'],
      ['first', 'first'],
      ['third', 'third'],
    ])
  })

  it('exports defaults and rest bindings exactly once across a multi-declarator statement', () => {
    const nodes = statements('export const [first = 1, ...tail] = list, { key: value, ...rest } = obj;')
    assert.deepStrictEqual(exportsOf(nodes), [
      ['first', 'first'],
      ['tail', 'tail'],
      ['value', 'value'],
      ['rest', 'rest'],
    ])
  })

  it('keeps the user binding when its name matches a generated temporary', () => {
    const nodes = statements('export const { x: __tmp0__ } = read();')
    assert.deepStrictEqual(exportsOf(nodes), [['__tmp0__', '__tmp0__']])
    const exported = nodes.find((node) => node.type === 'ExportStatement')
    assert.strictEqual(exported.argument.loc.start.column, 19)
  })

  it('keeps ordinary, local and type-only declarations distinct', () => {
    const nodes = statements('export type T = string;\nconst { local } = input;\nexport { local as value };')
    assert.deepStrictEqual(exportsOf(nodes), [['local', 'value']])
  })
})
