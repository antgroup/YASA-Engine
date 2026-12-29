import * as assert from 'assert'
import { describe, it } from 'mocha'
import { Graph } from '../../src/util/graph'

const {
  getEntryPointsUsingCallGraphByKeyWords,
  getEntryPointsUsingCallGraphByLoc,
  getFclosEntryPointsUsingCallGraphByTargetNode,
} = require('../../src/checker/common/full-callgraph-file-entrypoint')
const sourceLine = require('../../src/engine/analyzer/common/source-line')

function fn(graph: Graph, name: string, line: number, file = 'orders.js', end = line) {
  const loc = { sourcefile: file, start: { line }, end: { line: end } }
  const funcDef = { id: { name }, loc }
  return graph.addNode(`${name} \\n[${file} : ${line}_${end}]`, { funcDef, funcSymbol: { ast: { fdef: funcDef } } })
}

function names(entries: { functionName: string }[]) {
  return entries.map(entry => entry.functionName)
}

describe('reverse call graph lookup', () => {
  it('keeps breadth-first order across duplicate calls and shared parents', () => {
    const graph = new Graph()
    const a = fn(graph, 'a', 1)
    const b = fn(graph, 'b', 2)
    const c = fn(graph, 'c', 3)
    const leaf = fn(graph, 'leaf', 4)
    graph.addEdge(a, b, {})
    graph.addEdge(b, leaf, { candidateId: 'first' })
    graph.addEdge(b, leaf, { candidateId: 'second' })
    graph.addEdge(c, leaf, {})
    graph.addEdge(a, c, {})
    const direct = fn(graph, 'direct', 5)
    graph.addEdge(direct, leaf, {})
    const visited: string[] = []
    const lookup = () => getFclosEntryPointsUsingCallGraphByTargetNode(leaf.id, graph, visited)
    assert.deepStrictEqual(lookup(), [direct, a])
    assert.deepStrictEqual(visited, [leaf.id, b.id, c.id, direct.id, a.id])
    assert.deepStrictEqual(lookup(), [])
  })

  it('matches aliases by the full definition range, including AST references', () => {
    const graph = new Graph()
    const leaf = fn(graph, 'leaf', 2)
    const alias = graph.addNode('alias', { funcDefNodehash: 'ref' })
    const root = fn(graph, 'root', 1)
    graph.addEdge(root, alias, {})
    graph.addEdge(fn(graph, 'otherFile', 4), fn(graph, 'other', 2, 'other.js'), {})
    graph.addEdge(fn(graph, 'otherRange', 5), fn(graph, 'longer', 2, 'orders.js', 3), {})
    const ast = new Map([['ref', leaf.opts.funcDef]])
    assert.deepStrictEqual(getFclosEntryPointsUsingCallGraphByTargetNode(leaf.id, graph, [], ast), [root])
  })

  it('terminates on cycles and sees new incoming edges on the next request', () => {
    const graph = new Graph()
    const a = fn(graph, 'a', 1)
    const b = fn(graph, 'b', 2)
    graph.addEdge(a, b, {})
    graph.addEdge(b, a, {})
    const query = () => names(getEntryPointsUsingCallGraphByLoc([a.opts.funcDef.loc], graph, {}))
    assert.deepStrictEqual(query(), [])
    graph.addEdge(fn(graph, 'main', 3), b, {})
    assert.deepStrictEqual(query(), ['main'])
  })

  it('ignores synthetic callers and keeps the empty-graph result', () => {
    const graph = new Graph()
    const leaf = fn(graph, 'leaf', 2)
    const query = () => getFclosEntryPointsUsingCallGraphByTargetNode(leaf.id, graph, [])
    assert.strictEqual(query(), null)
    graph.addEdge(graph.addNode('<__entry_point__>', {}), leaf, {})
    assert.deepStrictEqual(query(), [leaf])
  })

  it('shares one edge scan across matches, with independent visits per keyword or location', () => {
    const graph = new Graph()
    const file = 'reverse-lookup.js'
    sourceLine.storeCode(file, 'main()\nround(first)\nround(second)')
    const main = fn(graph, 'main', 1, file)
    const a = fn(graph, 'a', 2, file)
    const b = fn(graph, 'b', 3, file)
    graph.addEdge(main, a, {})
    graph.addEdge(main, b, {})
    let reads = 0
    const get = graph.edges.get.bind(graph.edges)
    graph.edges.get = key => {
      reads++
      return get(key)
    }
    const keywords = (terms: string[]) => names(getEntryPointsUsingCallGraphByKeyWords(terms, graph, {}))
    assert.deepStrictEqual(keywords(['absent']), [])
    assert.strictEqual(reads, 0)
    assert.deepStrictEqual(keywords(['round', 'second']), ['main', 'main'])
    assert.ok(reads <= graph.edges.size * 3, `${reads} edge reads for two keywords`)
    reads = 0
    const locs = [a.opts.funcDef.loc, b.opts.funcDef.loc]
    assert.deepStrictEqual(names(getEntryPointsUsingCallGraphByLoc(locs, graph, {})), ['main', 'main'])
    assert.ok(reads <= graph.edges.size * 3, `${reads} edge reads for two locations`)
  })
})
