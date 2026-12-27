import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import type { IResultManager } from '../../src/engine/analyzer/common/result-manager'

const Config = require('../../src/config')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const { flushFindingsToReport } = require('../../src/engine/analyzer/common/memory-guard/entrypoint-memory-guard')

function location(line: number) {
  return { sourcefile: 'sample.py', start: { line, column: 0 }, end: { line, column: 3 } }
}

function finding(line: number) {
  const node = { loc: location(line), _meta: { nodehash: `n${line}` }, type: 'Call', _prettyPrint: `f${line}()` }
  return {
    type: 'taint_flow_test', line, node, issuecause: 'test',
    entry_fclos: { qid: 'sample.main' }, matchedSanitizerTags: [],
    trace: [{ file: 'sample.py', line, tag: 'TEST', str: 'sample', node }],
  }
}

describe('flushFindingsToReport', () => {
  let manager: IResultManager
  let previousDir: string
  let directory: string

  beforeEach(() => {
    manager = new ResultManager()
    previousDir = Config.reportDir
    directory = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-flush-'))
    Config.reportDir = directory
  })

  afterEach(() => {
    Config.reportDir = previousDir
    fs.rmSync(directory, { recursive: true, force: true })
  })

  function readResults() {
    return JSON.parse(fs.readFileSync(path.join(directory, 'report.sarif'), 'utf8')).runs[0].results
  }

  it('keeps both batches in order across an empty flush', () => {
    function checkHistory(lines: number[]) {
      assert.deepEqual(manager.getFindings(), {})
      for (const results of [readResults(), manager.sarifResultsAccumulator.taintflow.runs[0].results]) {
        assert.equal(results.length, lines.length)
        lines.forEach((line, i) => {
          const { region, nodeHash } = results[i].locations[0].physicalLocation
          assert.equal(region.startLine, line)
          assert.equal(nodeHash, `n${line}`)
          assert.equal(region.snippet.text, `f${line}()`)
        })
      }
      const history = manager.dedupIndex.taintflow.map(({ node }) => [node.loc, node._meta.nodehash])
      assert.deepEqual(history, lines.map(line => [location(line), `n${line}`]))
    }

    // Use descending lines to distinguish insertion order from source order.
    for (const line of [2, 1]) {
      const item = finding(line)
      const { loc, _meta } = item.node
      manager.newFinding(item, 'taintflow')
      assert.equal(manager.getFindings().taintflow.length, 1)
      assert.equal(flushFindingsToReport(manager), 1)
      loc.start.line = 99
      loc.end.column = 100
      _meta.nodehash = 'edited'
      checkHistory(line === 2 ? [2] : [2, 1])
    }
    assert.equal(flushFindingsToReport(manager), 0)
    checkHistory([2, 1])
  })

  it('detaches trace, caller and entrypoint data from live nodes', () => {
    const item = finding(1)
    const trace = finding(2).node
    const caller = finding(3).node
    const site = { code: 'call', nodeHash: 'site', loc: location(4) }
    const entry = location(5)
    const frame = { qid: 'sample.run', name: 'run', sid: 6, vtype: 'function', ast: { node: caller } }
    const main = { qid: 'sample.main', name: 'main', sid: 7, ast: { node: item.node } }
    manager.newFinding({
      ...item, nd: item.node, argNode: trace, trace: [{ ...item.trace[0], line: 2, node: trace }],
      callstack: [frame], callsites: [site], entrypointLoc: entry, fclos: frame, entry_fclos: main,
    }, 'taintflow')
    assert.equal(flushFindingsToReport(manager), 1)

    const results = readResults()
    assert.equal(results.length, 1)
    const steps = results[0].codeFlows[0].threadFlows[0].locations
    assert.equal(steps[0].location.physicalLocation.nodeHash, 'n2')

    for (const loc of [trace.loc, caller.loc, site.loc, entry]) {
      loc.start.line = 99
      loc.end.column = 100
    }
    trace._meta.nodehash = 'edited'
    caller._meta.nodehash = 'edited'
    site.nodeHash = 'edited'
    const [saved] = manager.dedupIndex.taintflow
    assert.equal(saved.nd, undefined)
    assert.equal(saved.argNode, undefined)
    assert.deepEqual(saved.node, { loc: location(1), _meta: { nodehash: 'n1' }, type: 'Call' })
    assert.deepEqual(saved.trace[0].node, { loc: location(2), _meta: { nodehash: 'n2' } })
    assert.deepEqual(saved.callstack, [{
      qid: 'sample.run', name: 'run', sid: 6, vtype: 'function',
      ast: { node: { loc: location(3), _meta: { nodehash: 'n3' } } },
    }])
    assert.deepEqual(saved.callsites, [{ code: 'call', nodeHash: 'site', loc: location(4) }])
    assert.deepEqual(saved.entrypointLoc, location(5), 'entrypoint location changed after flush')
    assert.deepEqual(saved.fclos, { qid: 'sample.run', name: 'run', sid: 6 })
    assert.deepEqual(saved.entry_fclos, { qid: 'sample.main', name: 'main', sid: 7 })
  })
})
