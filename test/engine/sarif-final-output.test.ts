import * as assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { flushFindingsToReport } from '../../src/engine/analyzer/common/memory-guard/entrypoint-memory-guard'
import type { IResultManager } from '../../src/engine/analyzer/common/result-manager'

const Config = require('../../src/config')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

describe('final SARIF output after a memory guard flush', () => {
  let manager: IResultManager
  let dir: string
  let previousDir: string | undefined
  const strategy = new TaintOutputStrategy()

  beforeEach(() => {
    manager = new ResultManager()
    previousDir = Config.reportDir
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sarif-output-'))
    Config.reportDir = dir
  })

  afterEach(() => {
    Config.reportDir = previousDir
    fs.rmSync(dir, { recursive: true, force: true })
  })

  function add(line: number) {
    const loc = { sourcefile: 'summary.js', start: { line, column: 1 }, end: { line, column: 8 } }
    const node = { type: 'Call', loc, _meta: { nodehash: String(line) } }
    manager.newFinding({
      type: 'taint_flow_test', node, line, issuecause: 'test', matchedSanitizerTags: [],
      entry_fclos: { qid: 'summary.total' },
      trace: [{ file: 'summary.js', line, node, tag: 'TEST', str: 'total()' }],
    }, 'taintflow')
  }

  function lines(folder = dir) {
    const report = JSON.parse(fs.readFileSync(path.join(folder, strategy.getOutputFilePath()), 'utf8'))
    return report.runs[0].results.map((result: any) => result.locations[0].physicalLocation.region.startLine)
  }

  function finish() {
    strategy.outputFindings(manager, strategy.getOutputFilePath(), Config, undefined)
    return lines()
  }

  it('keeps flushed batches in order when the CLI writes the remaining findings', () => {
    add(3)
    flushFindingsToReport(manager, Config)
    add(9)
    flushFindingsToReport(manager, Config)
    assert.deepEqual(lines(), [3, 9])
    add(12)
    assert.deepEqual(finish(), [3, 9, 12])
    assert.deepEqual(finish(), [3, 9, 12])
    assert.equal(manager.sarifResultsAccumulator.taintflow.runs[0].results.length, 2)
    assert.equal(manager.getFindings().taintflow.length, 1)
  })

  it('writes only to the checkpoint destination when a directory override is supplied', () => {
    const checkpoint = path.join(dir, 'checkpoint')
    fs.mkdirSync(checkpoint)
    add(5)
    flushFindingsToReport(manager, Config, undefined, checkpoint)
    assert.deepEqual(lines(checkpoint), [5])
    assert.ok(!fs.existsSync(path.join(dir, strategy.getOutputFilePath())))
  })

  it('does not carry previous batches into a new analysis after an explicit clear', () => {
    add(3)
    flushFindingsToReport(manager, Config)
    manager.clearFindings()
    assert.deepEqual(manager.dedupIndex, {})
    add(8)
    assert.deepEqual(finish(), [8])
  })
})
