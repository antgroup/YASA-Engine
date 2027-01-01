import * as assert from 'assert'
import { tmpdir } from 'os'
import { join } from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { Graph } from '../src/util/graph'

const Config = require('../src/config')

function makeGraph() {
  const graph = new Graph()
  const run = graph.addNode('run', {})
  const print = graph.addNode('print', {})
  return { graph, run, print }
}

function assertEdges(graph: Graph, expected: string[]) {
  const edges = graph.getEdgesAsArray()
  assert.deepStrictEqual(edges.map((edge) => edge.id).sort(), expected.sort())
  for (const { id, sourceNodeId, targetNodeId } of edges) {
    assert.strictEqual(id.split('@', 1)[0], `${sourceNodeId}->${targetNodeId}`)
  }
}

describe('call graph edge identity', () => {
  const root = join(tmpdir(), 'project')
  let previousRoot: PropertyDescriptor | undefined

  beforeEach(() => {
    previousRoot = Object.getOwnPropertyDescriptor(Config, 'maindir')
    Config.maindir = root
  })

  afterEach(() => {
    if (previousRoot) Object.defineProperty(Config, 'maindir', previousRoot)
    else delete Config.maindir
  })

  it('uses the source column before the node hash and defaults a missing column to zero', () => {
    const { graph, run, print } = makeGraph()
    const sourcefile = join(root, 'app.js')
    const add = (callSiteNodehash: string, column?: number) => {
      const start = column === undefined ? { line: 7 } : { line: 7, column }
      graph.addEdge(run, print, { callSite: { loc: { sourcefile, start } }, callSiteNodehash })
    }
    add('h1')
    assertEdges(graph, ['run->print@loc:app.js:7:0'])
    add('h2', 0)
    add('h2', 8)
    assertEdges(graph, ['run->print@loc:app.js:7:0', 'run->print@loc:app.js:7:8'])
  })

  it('prefers the node hash to the candidate ID when the line is missing', () => {
    const { graph, run, print } = makeGraph()
    const callSite = { loc: { sourcefile: join(root, 'app.js'), start: { column: 2 } } }
    const add = (callSiteNodehash: string, candidateId: string) => {
      graph.addEdge(run, print, { callSite, callSiteNodehash, candidateId })
    }
    add('h1', 'c1')
    add('h1', 'c2')
    add('h2', 'c2')
    assertEdges(graph, ['run->print@nh:h1', 'run->print@nh:h2'])
  })

  it('deduplicates edges without call sites by both endpoints', () => {
    const { graph, run, print } = makeGraph()
    graph.addEdge(run, print, {})
    graph.addEdge(run, print, { callSite: null })
    graph.addEdge(run, graph.addNode('log', {}), {})
    graph.addEdge(graph.addNode('read', {}), print, {})
    assertEdges(graph, ['run->print', 'run->log', 'read->print'])
  })

  it('relativizes paths inside the project but preserves a sibling with the same prefix', () => {
    const { graph, run, print } = makeGraph()
    const relative = join('src', 'a.js')
    const outside = join(tmpdir(), 'project-old', relative)
    for (const sourcefile of [join(root, relative), outside]) {
      graph.addEdge(run, print, {
        callSite: { loc: { sourcefile, start: { line: 9, column: 2 } } },
      })
    }
    assertEdges(graph, [`run->print@loc:${relative}:9:2`, `run->print@loc:${outside}:9:2`])
  })
})
