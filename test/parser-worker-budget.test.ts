import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { autoWorkerCount, budgetedWorkerCount, usesWorkerBudget } from '../src/util/parser-worker-budget'

describe('automatic parser worker budget', () => {
  const roomy = { totalMB: 32768, perWorkerMB: 512 }
  it('requires an explicit budget and automatic worker mode', () => {
    assert.equal(usesWorkerBudget({ workerCount: 0 }), false)
    assert.equal(usesWorkerBudget({ parserWorkerBudget: roomy }), false)
    assert.equal(usesWorkerBudget({ workerCount: 1, parserWorkerBudget: roomy }), false)
    assert.equal(usesWorkerBudget({ workerCount: 0, parserWorkerBudget: roomy }), true)
    assert.equal(autoWorkerCount(48), 16)
  })

  it('uses the available CPU count with the existing rounding and upper bound', () => {
    assert.equal(budgetedWorkerCount(roomy, 100, 1), 1)
    assert.equal(budgetedWorkerCount(roomy, 100, 6), 3)
    assert.equal(budgetedWorkerCount(roomy, 100, 128), 16)
  })

  it('avoids idle workers when the uncached file count is the smallest limit', () => {
    assert.equal(budgetedWorkerCount(roomy, 10, 48), 10)
    assert.equal(budgetedWorkerCount(roomy, 0, 48), 0)
  })

  it('rounds the memory limit down and permits an exact fit', () => {
    const select = (totalMB: number) => budgetedWorkerCount({ totalMB, perWorkerMB: 512 }, 50, 24)
    assert.equal(select(511), 0)
    assert.equal(select(512), 1)
    assert.equal(select(1023), 1)
    assert.equal(select(1024), 2)
  })

  it('rejects malformed values without coercion', () => {
    for (const value of [0, -1, 1.5, 2 ** 53, NaN, Infinity, null, undefined, '1024', true]) {
      for (const key of ['totalMB', 'perWorkerMB']) {
        assert.equal(budgetedWorkerCount({ ...roomy, [key]: value }, 10, 8), null)
      }
    }
    assert.equal(budgetedWorkerCount(undefined, 10, 8), null)
  })

  it('resets the selected pool size across scans but keeps it across stages', () => {
    const { PerformanceTracker } = require('../src/util/performance-tracker')
    const tracker = new PerformanceTracker()
    tracker.start()
    tracker.parserWorkerCount = 2
    tracker.start('preProcess')
    assert.equal(tracker.parserWorkerCount, 2)
    tracker.start()
    assert.equal(tracker.parserWorkerCount, 0)
    tracker.parserWorkerCount = 3
    tracker.reset()
    assert.equal(tracker.parserWorkerCount, 0)
  })
})

describe('parser worker budget through --configFilePath', function () {
  this.timeout(60000)
  let root: string
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'yasa-workers-'))
    mkdirSync(join(root, 'source'))
    for (let i = 0; i < 10; i++) {
      writeFileSync(join(root, 'source', `add${i}.js`), `function add${i}(a, b) { return a + b }\nadd${i}(2, 3)\n`)
    }
  })
  afterEach(() => rmSync(root, { recursive: true, force: true }))

  function scan(name: string, totalMB: unknown, ...options: string[]) {
    const report = join(root, name)
    const config = join(root, 'settings.json')
    writeFileSync(config, JSON.stringify({ workerCount: 0, parserWorkerBudget: { totalMB, perWorkerMB: 512 } }))
    const result = spawnSync(
      process.execPath,
      [
        '-r',
        'tsx/cjs',
        'src/main.ts',
        '--sourcePath',
        join(root, 'source'),
        '--language',
        'javascript',
        '--dumpCG',
        '--report',
        report,
        '--configFilePath',
        config,
        ...options,
      ],
      { cwd: resolve(__dirname, '..'), encoding: 'utf8', timeout: 25000 }
    )
    if (result.error) throw result.error
    assert.equal(result.status, 0, result.stderr + result.stdout)
    const summary = JSON.parse(readFileSync(join(report, 'scan_summary.json'), 'utf8'))
    assert.equal(summary.fileCount, 10)
    const graph = JSON.parse(readFileSync(join(report, 'callgraph.json'), 'utf8'))
    assert.equal(Object.keys(graph.nodes).length, 10)
    return { ...result, graph, workers: summary.parallelWorkers }
  }

  it('does not carry a previous configuration file budget into the next scan', () => {
    writeFileSync(
      join(root, 'first.json'),
      JSON.stringify({ workerCount: 0, parserWorkerBudget: { totalMB: 1024, perWorkerMB: 512 } })
    )
    writeFileSync(join(root, 'second.json'), '{}')
    const script = `
      const assert = require('node:assert/strict')
      const { initAnalyzer } = require(process.argv[1])
      const config = require(process.argv[2])
      const run = file => initAnalyzer(null, [
        '--sourcePath', 'source/add0.js', '--language', 'javascript', '--dumpAST',
        '--report', 'ast.json', '--configFilePath', file
      ])
      ;(async () => {
        await run('first.json')
        assert.equal(config.parserWorkerBudget.totalMB, 1024)
        await run('second.json')
        assert.equal(config.parserWorkerBudget, undefined)
      })().catch(error => { console.error(error); process.exitCode = 1 })
    `
    const result = spawnSync(
      process.execPath,
      [
        '-r',
        require.resolve('tsx/cjs'),
        '-e',
        script,
        require.resolve('../src/interface/starter'),
        require.resolve('../src/config'),
      ],
      { cwd: root, encoding: 'utf8', timeout: 25000 }
    )
    if (result.error) throw result.error
    assert.equal(result.status, 0, result.stderr + result.stdout)
  })

  it('runs one worker at the threshold and preserves the call graph when parsing inline', () => {
    const pooled = scan('pooled', 512)
    assert.equal(pooled.workers, 1)
    assert.match(pooled.stdout, /Work time: W0:\d+ms/)
    const inline = scan('inline', 511)
    assert.equal(inline.workers, 0)
    assert.doesNotMatch(inline.stdout, /Work time:/)
    assert.deepEqual(inline.graph, pooled.graph)
  })

  it('reports zero workers on a warm AST cache even if the project is large enough', () => {
    const args = ['--intermediate-dir', join(root, 'cache'), '--incremental', 'true']
    const cold = scan('cold', 512, ...args)
    const warm = scan('warm', 512, ...args)
    assert.equal(cold.workers, 1)
    assert.equal(warm.workers, 0)
    assert.doesNotMatch(warm.stdout, /Work time:/)
    assert.deepEqual(warm.graph, cold.graph)
  })

  it('warns and parses inline instead of launching an unconstrained pool for invalid input', () => {
    const malformed = scan('invalid', '512')
    assert.match(malformed.stderr, /parserWorkerBudget requires positive integer/)
    assert.equal(malformed.workers, 0)
    assert.doesNotMatch(malformed.stdout, /Work time:/)
  })

  it('keeps a positive manual worker count independent of the auto budget', () => {
    const manual = scan('manual', 1, '--workerCount', '1')
    assert.equal(manual.workers, 1)
    assert.match(manual.stdout, /manually configured/)
    assert.match(manual.stdout, /Work time: W0:\d+ms/)
  })
})
