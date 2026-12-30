import * as assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { Graph } from '../../src/util/graph'

const CallgraphOutputStrategy = require('../../src/checker/common/output/callgraph-output-strategy')
const { ErrorCode } = require('../../src/util/error-code')

describe('call graph report completion', () => {
  let reportDir: string

  beforeEach(() => {
    reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-callgraph-'))
  })

  afterEach(() => {
    fs.rmSync(reportDir, { force: true, recursive: true })
  })

  function writeGraph(graph: Graph, mode: 'dumpCG' | 'dumpAllCG'): void {
    const strategy = new CallgraphOutputStrategy()
    const manager = { getFindings: () => ({ callgraph: [graph] }) }
    strategy.outputFindings(manager, strategy.getOutputFilePath(), { reportDir, [mode]: true })
  }

  it('replaces an existing file with an empty graph before returning', () => {
    const file = path.join(reportDir, 'callgraph.json')
    fs.writeFileSync(file, '{"nodes":{"old":{}},"edges":{}}')
    writeGraph(new Graph(), 'dumpCG')
    assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { nodes: {}, edges: {} })
  })

  it('finishes all batches and preserves the JSON representation of nodes and edges', () => {
    const graph = new Graph()
    const caller = graph.addNode('caller', {})
    const callee = graph.addNode('callee', {})
    const label = '调用"\\'.repeat(1024)
    // Cross the 1 MiB batch boundary and leave an edge in the last batch.
    for (let i = 0; i < 300; i++) {
      graph.addEdge(caller, callee, { candidateId: String(i), label, parent: graph })
    }
    writeGraph(graph, 'dumpAllCG')
    const report = JSON.parse(fs.readFileSync(path.join(reportDir, 'callgraph.json'), 'utf8'))
    assert.equal(report.nodes.caller.funcDef, '')
    assert.equal(Object.keys(report.edges).length, 300)
    const last = report.edges['caller->callee@cand:299']
    assert.equal(last.label, label)
    assert.equal(last.callSite.loc, '')
    assert.ok(!('parent' in last))
  })

  it('reports a failed open through the scan report error code', function () {
    this.timeout(30000)
    const source = path.join(reportDir, 'src')
    fs.mkdirSync(source)
    fs.writeFileSync(path.join(source, 'app.js'), 'function greet() { return "hello" }\ngreet()\n')
    fs.mkdirSync(path.join(reportDir, 'callgraph.json'))

    const scan = spawnSync(
      process.execPath,
      [
        '--require',
        'tsx/cjs',
        path.resolve(__dirname, '../../src/main.ts'),
        '--sourcePath',
        source,
        '--language',
        'javascript',
        '--report',
        reportDir,
        '--dumpCG',
      ],
      { encoding: 'utf8', timeout: 25000 }
    )
    if (scan.error) throw scan.error
    assert.equal(scan.status, ErrorCode.fail_to_generate_report, scan.stderr)
  })
})
