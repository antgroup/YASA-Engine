import * as assert from 'assert'
import { describe, it } from 'mocha'
import { Graph } from '../src/util/graph'

const ASTManager = require('../src/engine/analyzer/common/ast-manager')
const TaintOutputStrategy = require('../src/checker/common/output/taint-output-strategy')

function location(line: number) {
  return { sourcefile: 'app.js', start: { line, column: 2 }, end: { line, column: 6 } }
}

function exportEdge(inlineLine: number | undefined, registered?: { loc?: ReturnType<typeof location> }) {
  const astManager = new ASTManager()
  const graph = Object.assign(new Graph(), { astManager })
  const from = graph.addNode('run', {})
  const to = graph.addNode('print', {})
  if (registered) astManager.register({ ...registered, _meta: { nodehash: 'call' } })
  graph.addEdge(from, to, {
    callSiteNodehash: 'call',
    callSite: inlineLine === undefined ? undefined : { loc: location(inlineLine) },
  })

  const jsonEdge = Object.values(graph.dumpGraph(astManager).edges)[0]
  const sarifEdge = new TaintOutputStrategy().buildGraphs([graph])[0].edges[0]
  assert.strictEqual(sarifEdge.id, jsonEdge.id)
  return { jsonEdge, sarifEdge }
}

describe('call graph edge locations', () => {
  it('keeps the location used in the edge ID when no AST is registered', () => {
    const { jsonEdge } = exportEdge(7)
    assert.ok(jsonEdge.id.endsWith('@loc:app.js:7:2'))
    assert.deepStrictEqual(jsonEdge.callSite.loc, location(7))
    assert.strictEqual(jsonEdge.callSiteNodehash, 'call')
  })

  it('keeps that location in SARIF graphs on the same lookup miss', () => {
    const { sarifEdge } = exportEdge(7)
    assert.strictEqual(sarifEdge.location?.physicalLocation.artifactLocation.uri, 'app.js')
    assert.strictEqual(sarifEdge.location.physicalLocation.region.startLine, 7)
  })

  it('falls back to the inline location for an AST without a location', () => {
    const { jsonEdge, sarifEdge } = exportEdge(7, {})
    assert.deepStrictEqual(jsonEdge.callSite.loc, location(7))
    assert.strictEqual(sarifEdge.location.physicalLocation.region.endColumn, 6)
  })

  it('retains the registered location when available', () => {
    const { jsonEdge, sarifEdge } = exportEdge(7, { loc: location(9) })
    assert.deepStrictEqual(jsonEdge.callSite.loc, location(9))
    assert.strictEqual(sarifEdge.location.physicalLocation.region.startLine, 9)
  })

  it('does not invent a location for a hash-only edge', () => {
    const { jsonEdge, sarifEdge } = exportEdge(undefined)
    assert.strictEqual(jsonEdge.callSite.loc, undefined)
    assert.strictEqual(sarifEdge.location, undefined)
  })
})
