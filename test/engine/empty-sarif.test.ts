import * as assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { flushFindingsToReport } from '../../src/engine/analyzer/common/memory-guard/entrypoint-memory-guard'
import type { IResultManager } from '../../src/engine/analyzer/common/result-manager'

const Config = require('../../src/config')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

describe('final SARIF output with no live findings', () => {
  let previousDir: string
  let reportDir: string
  let sarifPath: string

  beforeEach(() => {
    previousDir = Config.reportDir
    reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-empty-sarif-'))
    sarifPath = path.join(reportDir, 'report.sarif')
    Config.reportDir = reportDir
  })

  afterEach(() => {
    Config.reportDir = previousDir
    fs.rmSync(reportDir, { recursive: true, force: true })
  })

  function output(manager: IResultManager) {
    const strategy = new TaintOutputStrategy()
    return strategy.outputFindings(manager, strategy.getOutputFilePath(), Config)
  }

  it('writes an empty run without adding a findings category', () => {
    const manager = new ResultManager()
    const returned = output(manager)
    const report = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
    assert.deepEqual(returned, report)
    assert.equal(report.version, '2.1.0')
    assert.equal(report.runs.length, 1)
    assert.equal(report.runs[0].tool.driver.name, 'yasa')
    assert.deepEqual(report.runs[0].results, [])
    assert.deepEqual(manager.getFindings(), {})
  })

  it('leaves non-taint categories intact when outputting an empty taint run', () => {
    const manager: IResultManager = new ResultManager()
    manager.findings.callgraph = []
    const report = output(manager)
    assert.deepEqual(report.runs[0].results, [])
    assert.deepEqual(manager.getFindings(), { callgraph: [] })
  })

  const oldResults = [{ message: { text: 'old' } }]

  function scanWithOldReport(...args: string[]) {
    const source = path.join(reportDir, 'src')
    fs.mkdirSync(source)
    fs.writeFileSync(path.join(source, 'app.js'), 'function greet(name) { return "hello " + name }\ngreet("YASA")\n')
    fs.writeFileSync(sarifPath, JSON.stringify({ version: '2.1.0', runs: [{ results: oldResults }] }))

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
        '--workerCount',
        '1',
        ...args,
        '--report',
        reportDir,
      ],
      { encoding: 'utf8', timeout: 25000 }
    )
    if (scan.error) throw scan.error
    assert.equal(scan.status, 0, scan.stderr)
    const summary = JSON.parse(fs.readFileSync(path.join(reportDir, 'scan_summary.json'), 'utf8'))
    assert.equal(summary.fileCount, 1)
    assert.equal(summary.findingCount, 0)
    return JSON.parse(fs.readFileSync(sarifPath, 'utf8')).runs[0].results
  }

  it('replaces stale results after a successful scan with zero findings', function () {
    this.timeout(30000)
    assert.deepEqual(scanWithOldReport('--checkerIds', 'taint_flow_js_input'), [])
  })

  for (const args of [
    ['--checkerPackIds', 'taint-flow-javascript-default'],
    ['--checkerIds', 'taint_flow_js_input,callgraph'],
  ]) {
    it(`clears stale taint results alongside callgraph data with ${args.join(' ')}`, function () {
      this.timeout(30000)
      const results = scanWithOldReport(...args, '--dumpAllCG')
      assert.ok(fs.existsSync(path.join(reportDir, 'callgraph.json')))
      assert.deepEqual(results, [])
    })
  }

  it('leaves the SARIF report untouched when only callgraph is requested', function () {
    this.timeout(30000)
    const results = scanWithOldReport('--checkerIds', 'callgraph', '--dumpAllCG')
    assert.ok(fs.existsSync(path.join(reportDir, 'callgraph.json')))
    assert.deepEqual(results, oldResults)
  })

  it('keeps the current scan’s checkpoint when the memory guard cleared the live findings', () => {
    const manager: IResultManager = new ResultManager()
    manager.newFinding(
      {
        desc: 'saved result',
        node: {
          _prettyPrint: 'greet()',
          _meta: { nodehash: 'call' },
          loc: { sourcefile: 'app.js', start: { line: 1, column: 1 }, end: { line: 1, column: 8 } },
        },
        trace: [],
        matchedSanitizerTags: [],
      },
      'taintflow'
    )
    assert.equal(flushFindingsToReport(manager, Config), 1)
    assert.deepEqual(manager.getFindings(), {})
    const checkpoint = fs.readFileSync(sarifPath, 'utf8')
    assert.equal(JSON.parse(checkpoint).runs[0].results[0].message.text, 'saved result')
    output(manager)
    assert.equal(fs.readFileSync(sarifPath, 'utf8'), checkpoint)
    manager.findings.callgraph = []
    output(manager)
    assert.equal(fs.readFileSync(sarifPath, 'utf8'), checkpoint)
  })
})
