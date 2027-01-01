import assert from 'assert'
import { spawnSync } from 'child_process'
import fs from 'fs'
import os from 'os'
import path from 'path'
import {
  applyIncrementalEntrypointAllowlist,
  completeIncrementalRun,
  tryCompleteIncrementalConsumerRun,
} from '../src/incremental/incremental-manager'

function write(file: string, data: unknown): void {
  fs.writeFileSync(file, JSON.stringify(data))
}

function read(file: string) {
  return JSON.parse(fs.readFileSync(file, 'utf8'))
}

const entry = { filePath: 'app.ts', functionName: 'handler', type: 'http', funcLocStart: 1, funcLocEnd: 5, attribute: 'GET' }
const epKey = 'app.ts|handler|http|1|5|GET'

function sarif(ruleId: string) {
  return { version: '2.1.0', runs: [{ results: [{ ruleId, entrypoint: { epKey } }] }] }
}

describe('incremental consumer with a reused output directory', () => {
  let root: string
  let cacheDir: string
  let report: string
  let output: string
  let impactEntrypointFile: string

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'consumer-reuse-'))
    cacheDir = path.join(root, 'cache')
    report = path.join(root, 'head')
    output = path.join(report, 'incremental')
    impactEntrypointFile = path.join(root, 'impact.json')
    const base = path.join(root, 'base')
    const baseline = { cacheDir, mode: 'baseline' as const }
    applyIncrementalEntrypointAllowlist([entry], baseline, root, base)
    write(path.join(base, 'report.sarif'), sarif('base'))
    completeIncrementalRun(baseline, root, base)
  })

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true })
  })

  function previousRun(): void {
    write(impactEntrypointFile, { allowlistKeys: [epKey] })
    const config = { cacheDir, impactEntrypointFile }
    applyIncrementalEntrypointAllowlist([entry], config, root, report)
    write(path.join(report, 'report.sarif'), sarif('previous'))
    completeIncrementalRun(config, root, report)
  }

  function consume() {
    write(impactEntrypointFile, { allowlistKeys: [] })
    return tryCompleteIncrementalConsumerRun({ cacheDir, impactEntrypointFile }, root, report)
  }

  it('only keeps the baseline results when this run has no selected entrypoint', () => {
    previousRun()
    const result = consume()
    assert.deepStrictEqual(result, { completed: true, finalFindings: 1 })
    assert.deepStrictEqual(read(path.join(report, 'report.sarif')).runs[0].results, sarif('base').runs[0].results)
    assert.strictEqual(read(path.join(output, 'incremental-summary.json')).counts.selectedFindings, 0)
    assert.strictEqual(read(path.join(output, 'findings-index.json')).findings.length, 1)
    assert.deepStrictEqual(read(path.join(output, 'selected-rerun-report.sarif')).runs[0].results, [])
  })

  it('does not read an interrupted previous selection or its stale index', () => {
    previousRun()
    fs.writeFileSync(path.join(output, 'selected-rerun-report.sarif'), '{')
    fs.writeFileSync(path.join(output, 'findings-index.json'), '{')
    assert.deepStrictEqual(consume(), { completed: true, finalFindings: 1 })
  })

  it('does not report skipped entrypoints from an earlier analysis', () => {
    previousRun()
    write(path.join(report, 'entrypoint-metrics.json'), [{ epKey, skipped: true, skipReason: 'previous' }])
    consume()
    const summary = read(path.join(output, 'incremental-summary.json'))
    assert.strictEqual(summary.skippedEntrypoints.count, 0)
    const index = read(path.join(cacheDir, 'incremental-index.json'))
    const run = index.runs[read(path.join(output, 'incremental-input.json')).runId]
    assert.strictEqual(run.skippedEntrypoints, 0)
    assert.strictEqual(run.entrypointMetrics, undefined)
  })

  it('does not publish a previous merge when the baseline report is no longer available', () => {
    previousRun()
    fs.unlinkSync(path.join(root, 'base', 'report.sarif'))
    fs.unlinkSync(path.join(report, 'report.sarif'))
    const result = consume()
    assert.strictEqual(result.completed, false)
    assert.strictEqual(result.finalFindings, 0)
    assert.match(result.error ?? '', /baseline SARIF/)
    assert.strictEqual(fs.existsSync(path.join(report, 'report.sarif')), false)
  })

  it('keeps a fresh analysis report when the consumer cannot merge without the baseline', () => {
    previousRun()
    fs.unlinkSync(path.join(root, 'base', 'report.sarif'))
    write(impactEntrypointFile, { allowlistKeys: [epKey] })
    const config = { cacheDir, impactEntrypointFile }
    const candidates = [entry, { ...entry, functionName: 'other' }]
    const selected = applyIncrementalEntrypointAllowlist(candidates, config, root, report)
    assert.deepStrictEqual(selected, [entry])
    assert.strictEqual(read(path.join(output, 'entrypoint-allowlist.json')).fullHead, false)
    write(path.join(report, 'report.sarif'), sarif('fresh'))
    completeIncrementalRun(config, root, report)
    assert.deepStrictEqual(read(path.join(report, 'report.sarif')), sarif('fresh'))
    assert.strictEqual(read(path.join(cacheDir, 'incremental-index.json')).lastOutput, undefined)
  })

  it('leaves the selected report intact when a real rerun is required', () => {
    previousRun()
    const result = tryCompleteIncrementalConsumerRun({ cacheDir, impactEntrypointFile }, root, report)
    assert.strictEqual(result.completed, false)
    assert.deepStrictEqual(read(path.join(output, 'selected-rerun-report.sarif')), sarif('previous'))
  })

  it('refreshes the entrypoint list and does not index the previous scan summary', () => {
    previousRun()
    write(path.join(report, 'scan_summary.json'), { stale: true })
    write(path.join(output, 'entrypoints.json'), { entryPoints: [{ ...entry, functionName: 'stale' }] })
    write(path.join(output, 'selected-rerun-summary.json'), { stale: true })
    assert.deepStrictEqual(consume(), { completed: true, finalFindings: 1 })
    const index = read(path.join(cacheDir, 'incremental-index.json'))
    const run = index.runs[read(path.join(output, 'incremental-input.json')).runId]
    assert.strictEqual(run.kind, 'output')
    assert.strictEqual(run.scanSummary, undefined)
    assert.deepStrictEqual(read(path.resolve(cacheDir, run.entrypoints)).entryPoints, [{ ...entry, epKey }])
    assert.strictEqual(read(path.resolve(cacheDir, index.lastOutput.selectedRerunSummary)).stale, undefined)
  })

  it('excludes deleted entrypoints from the index on the no-analysis path', () => {
    const shifted = 'app.ts|handler|http|3|7|GET'
    write(impactEntrypointFile, { epChanges: [{ epKey: shifted, status: 'deleted', reasons: [], rerun: false, fallbackLevel: 'L0' }] })
    const result = tryCompleteIncrementalConsumerRun({ cacheDir, impactEntrypointFile }, root, report)
    assert.deepStrictEqual(result, { completed: true, finalFindings: 0 })
    assert.deepStrictEqual(read(path.join(output, 'entrypoints.json')).entryPoints, [])
  })

  it('rejects incomplete baseline documents and non-array results', () => {
    const baseSarif = path.join(root, 'base', 'report.sarif')
    const tool = { driver: { name: 'yasa' } }
    const runs = [null, {}, { tool: {} }, { tool, results: {} }, { tool, results: null }, { results: [null] }]
    for (const invalid of ['{', 'null', '{}', ...runs.map((run) => JSON.stringify({ version: '2.1.0', runs: [run] }))]) {
      fs.writeFileSync(baseSarif, invalid)
      const result = consume()
      assert.strictEqual(result.completed, false)
      assert.match(result.error ?? '', /baseline SARIF/)
      assert.strictEqual(fs.existsSync(path.join(report, 'report.sarif')), false)
    }
  })

  it('accepts empty SARIF runs, empty results and a tool with omitted results', () => {
    const tool = { driver: { name: 'yasa' } }
    for (const runs of [[], [{ results: [] }], [{ tool }]]) {
      write(path.join(root, 'base', 'report.sarif'), { version: '2.1.0', runs })
      assert.deepStrictEqual(consume(), { completed: true, finalFindings: 0 })
      assert.deepStrictEqual(read(path.join(report, 'report.sarif')).runs[0].results, [])
    }
    assert.deepStrictEqual(read(path.join(report, 'report.sarif')).runs[0].tool, tool)
  })

  it('rebuilds a damaged derived index from the baseline report', () => {
    const file = path.join(root, 'base', 'incremental', 'findings-index.json')
    const { findingId, sarifResultIndex } = read(file).findings[0]
    const partial = JSON.stringify({ schemaVersion: 1, findings: [{ findingId, sarifResultIndex }] })
    for (const invalid of ['{', 'null', '{}', '{"findings":[null]}', partial]) {
      fs.writeFileSync(file, invalid)
      assert.deepStrictEqual(consume(), { completed: true, finalFindings: 1 })
      assert.strictEqual(read(path.join(output, 'findings-index.json')).findings[0].entrypointKey, epKey)
    }
  })

  it('does not mask I/O errors as an invalid derived index', () => {
    const file = path.join(root, 'base', 'incremental', 'findings-index.json')
    fs.unlinkSync(file)
    fs.mkdirSync(file)
    assert.throws(consume, { code: 'EISDIR' })
  })

  it('does not assume a baseline index record has a usable SARIF path', () => {
    const file = path.join(cacheDir, 'incremental-index.json')
    const index = read(file)
    delete index.runs[index.latestBase].sarif
    write(file, index)
    assert.match(consume().error ?? '', /baseline SARIF/)
  })

  it('signals an unavailable baseline instead of falling through to analysis with an empty list', () => {
    fs.unlinkSync(path.join(cacheDir, 'incremental-index.json'))
    const result = consume()
    assert.strictEqual(result.completed, false)
    assert.match(result.error ?? '', /baseline SARIF/)
    assert.strictEqual(fs.existsSync(path.join(cacheDir, 'incremental-index.json')), false)
  })

  for (const kind of ['missing', 'invalid']) {
    it('returns a report error from the CLI when the baseline is ' + kind, function () {
      this.timeout(30000)
      previousRun()
      const source = path.join(root, 'source')
      fs.mkdirSync(source)
      fs.writeFileSync(path.join(source, 'input.js'), 'const greeting = "hi"\n')
      const baseSarif = path.join(root, 'base', 'report.sarif')
      if (kind === 'missing') fs.unlinkSync(baseSarif)
      else write(baseSarif, {})
      const previous = read(path.join(report, 'report.sarif'))
      const index = read(path.join(cacheDir, 'incremental-index.json'))
      write(impactEntrypointFile, { allowlistKeys: [] })
      const cli = spawnSync(process.execPath, [
        '-r', require.resolve('tsx/cjs'), path.resolve(__dirname, '../src/main.ts'),
        '--sourcePath', source, '--language', 'javascript', '--workerCount', '1', '--report', report,
        '--checkerPackIds', 'taint-flow-javascript-default', '--ruleConfigFile', path.resolve(__dirname, '../ruleconfig_test.json'),
        '--incrementalCache', cacheDir, '--impactEntrypointFile', impactEntrypointFile,
      ], { encoding: 'utf8', timeout: 25000 })
      assert.ifError(cli.error)
      assert.strictEqual(cli.status, 13)
      assert.match(cli.stdout + cli.stderr, /baseline SARIF/)
      const current = read(path.join(cacheDir, 'incremental-index.json'))
      assert.deepStrictEqual(current.runs, index.runs)
      assert.strictEqual(current.latestBase, index.latestBase)
      assert.strictEqual(current.lastOutput, undefined)
      assert.deepStrictEqual(read(path.join(report, 'report.sarif')), previous)
    })
  }

  it('never republishes an old merge after a full rerun with no SARIF output', () => {
    previousRun()
    fs.unlinkSync(path.join(report, 'report.sarif'))
    completeIncrementalRun({ cacheDir, impactEntrypointFile }, root, report)
    assert.strictEqual(read(path.join(cacheDir, 'incremental-index.json')).lastOutput, undefined)
    assert.strictEqual(fs.existsSync(path.join(report, 'report.sarif')), false)
  })

  it('never uses an old selection after a partial rerun with no SARIF output', () => {
    previousRun()
    const config = { cacheDir, impactEntrypointFile }
    applyIncrementalEntrypointAllowlist([entry, { ...entry, functionName: 'other' }], config, root, report)
    fs.unlinkSync(path.join(report, 'report.sarif'))
    completeIncrementalRun(config, root, report)
    assert.strictEqual(read(path.join(cacheDir, 'incremental-index.json')).lastOutput, undefined)
    assert.strictEqual(fs.existsSync(path.join(report, 'report.sarif')), false)
  })
})
