import * as assert from 'assert'
import { describe, it } from 'mocha'
import { Graph } from '../../src/util/graph'

const {
  getAllEntryPointsUsingCallGraph,
  getFclosEntryPointsUsingCallGraphByTargetNode,
} = require('../../src/checker/common/full-callgraph-file-entrypoint')

function definition(name: string, file: string, start: number, end: number) {
  const loc = { sourcefile: file, start: { line: start }, end: { line: end } }
  const funcDef = { id: { name }, loc }
  return { funcDef, funcSymbol: { ast: { fdef: funcDef } } }
}

function roots(graph: Graph, analyzer?: unknown): string[] {
  return getAllEntryPointsUsingCallGraph(graph, analyzer).map((entry: { functionName: string }) => entry.functionName)
}

describe('call graph entry points', () => {
  it('matches aliases by file and line range and keeps node order', () => {
    const graph = new Graph()
    const root = graph.addNode('root', definition('root', 'main.js', 1, 4))
    const target = graph.addNode('target', definition('target', 'a.js', 1, 3))
    graph.addNode('alias', definition('alias', 'a.js', 1, 3))
    graph.addNode('otherFile', definition('otherFile', 'b.js', 1, 3))
    graph.addNode('otherEnd', definition('otherEnd', 'a.js', 1, 4))
    graph.addEdge(root, target, {})
    graph.addEdge(target, target, {})
    assert.deepStrictEqual(roots(graph), ['root', 'otherFile', 'otherEnd'])
  })

  it('ignores only the synthetic entry point', () => {
    const graph = new Graph()
    const synthetic = graph.addNode('<__entry_point__>', {})
    const root = graph.addNode('entry_point', definition('entry_point', 'main.js', 1, 3))
    const leaf = graph.addNode('leaf', definition('leaf', 'main.js', 5, 7))
    graph.addEdge(synthetic, root, {})
    graph.addEdge(root, leaf, {})
    assert.deepStrictEqual(roots(graph), ['entry_point'])
    assert.deepStrictEqual(getFclosEntryPointsUsingCallGraphByTargetNode(leaf.id, graph, []), [root])
  })

  it('keeps callers whose directory contains the synthetic marker', () => {
    const graph = new Graph()
    const file = 'orders/entry_point/report.js'
    const owner = graph.addNode(`report \\n[${file} : 1_3]`, definition('report', file, 1, 3))
    const target = graph.addNode('price', definition('price', 'price.js', 5, 8))
    graph.addEdge(graph.addNode('<__entry_point__>', {}), owner, {})
    graph.addEdge(owner, target, {})
    assert.deepStrictEqual(roots(graph), ['report'])
    assert.deepStrictEqual(getFclosEntryPointsUsingCallGraphByTargetNode(target.id, graph, []), [owner])
  })

  it('resolves a shared callee at most once per edge and node', () => {
    const graph = new Graph()
    const { funcDef, funcSymbol } = definition('round', 'math.js', 1, 3)
    const target = graph.addNode('round', { funcDefNodehash: 'fn', funcSymbolUuid: 'sym' })
    const callers = Array.from({ length: 16 }, (_, i) => `price${i}`)
    callers.forEach((name, i) => {
      graph.addEdge(graph.addNode(name, definition(name, 'price.js', i + 1, i + 1)), target, {})
    })
    let reads = 0
    const astManager = {
      get(key: string) {
        assert.strictEqual(key, 'fn')
        reads++
        return funcDef
      },
    }
    const symbolTable = new Map([['sym', funcSymbol]])
    assert.deepStrictEqual(roots(graph, { astManager, symbolTable }), callers)
    assert.ok(reads <= graph.edges.size + 1, `resolved the shared definition ${reads} times`)
  })
})
