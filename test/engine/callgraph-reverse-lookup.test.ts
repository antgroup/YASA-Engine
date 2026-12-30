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

// An unrelated target is resolved once per full edge scan and never enters the queue.
function trackScans(graph: Graph) {
  const unrelated = graph.addNode('unrelated', {})
  graph.addEdge(fn(graph, 'other', 11), unrelated, {})
  const scans = { count: 0 }
  const get = graph.nodes.get.bind(graph.nodes)
  graph.nodes.get = id => {
    if (id === unrelated.id) scans.count++
    return get(id)
  }
  return scans
}

describe('reverse call graph lookup', () => {
  it('ignores only the synthetic caller in both scan and index lookups', () => {
    const graph = new Graph()
    const leaf = fn(graph, 'leaf', 1)
    const root = fn(graph, 'build_entry_point', 2, 'entry_point/app.js')
    graph.addEdge(graph.addNode('<__entry_point__>', {}), leaf, {})
    graph.addEdge(root, leaf, {})
    for (const scansLeft of [2, 0]) {
      const result = getFclosEntryPointsUsingCallGraphByTargetNode(
        leaf.id, graph, [], undefined, undefined, { scansLeft }
      )
      assert.deepStrictEqual(result, [root])
    }
  })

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

  it('scans a single caller directly and indexes deeper walks once', () => {
    const graph = new Graph()
    const leaf = fn(graph, 'leaf', 1)
    const caller = fn(graph, 'caller', 2, 'entry_point/app.js')
    graph.addEdge(caller, leaf, {})
    const scans = trackScans(graph)
    const lookup = () => getFclosEntryPointsUsingCallGraphByTargetNode(leaf.id, graph, [])
    assert.deepStrictEqual(lookup(), [caller])
    assert.strictEqual(scans.count, 2)

    const parent = fn(graph, 'parent', 3)
    const root = fn(graph, 'root', 4)
    graph.addEdge(parent, caller, {})
    graph.addEdge(root, parent, {})
    scans.count = 0
    assert.deepStrictEqual(lookup(), [root])
    assert.strictEqual(scans.count, 3)
    graph.addEdge(leaf, root, {})
    assert.deepStrictEqual(lookup(), [])
  })

  it('does not scan edges for a visited target or a missing definition', () => {
    const graph = new Graph()
    const leaf = fn(graph, 'leaf', 1)
    const missing = graph.addNode('missing', {})
    graph.addEdge(leaf, missing, {})
    const get = graph.nodes.get.bind(graph.nodes)
    let reads = 0
    graph.nodes.get = id => {
      reads++
      return get(id)
    }
    assert.deepStrictEqual(getFclosEntryPointsUsingCallGraphByTargetNode(leaf.id, graph, [leaf.id]), [])
    assert.strictEqual(reads, 0)
    assert.deepStrictEqual(getFclosEntryPointsUsingCallGraphByTargetNode(missing.id, graph, []), [])
    assert.strictEqual(reads, 1)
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
    const scans = trackScans(graph)
    const keywords = (terms: string[]) => names(getEntryPointsUsingCallGraphByKeyWords(terms, graph, {}))
    assert.deepStrictEqual(keywords(['absent']), [])
    assert.strictEqual(scans.count, 0)
    assert.deepStrictEqual(keywords(['round']), ['main'])
    assert.strictEqual(scans.count, 1)
    scans.count = 0
    assert.deepStrictEqual(keywords(['round', 'second']), ['main', 'main'])
    assert.strictEqual(scans.count, 1)
    scans.count = 0
    const locs = [a.opts.funcDef.loc, b.opts.funcDef.loc]
    assert.deepStrictEqual(names(getEntryPointsUsingCallGraphByLoc(locs, graph, {})), ['main', 'main'])
    assert.strictEqual(scans.count, 1)
  })
})
