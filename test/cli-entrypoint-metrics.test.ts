import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

const flag = '--dumpEntrypointMetrics'
const filename = 'entrypoint-metrics.json'

describe('CLI entrypoint metrics', function () {
  this.timeout(60000)
  let cwd: string
  let metrics: string

  beforeEach(() => {
    cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-metrics-'))
    fs.mkdirSync(path.join(cwd, 'toy'))
    fs.writeFileSync(path.join(cwd, 'toy/demo.js'), 'function hello(name){ return name; }\nmodule.exports = { hello };\n')
    metrics = path.join(cwd, 'report', filename)
  })

  afterEach(() => fs.rmSync(cwd, { recursive: true, force: true }))

  function scan(names: string[], options: string[], status = 0) {
    const entrypoints = names.map(functionName => ({ filePath: 'demo.js', functionName }))
    fs.writeFileSync(path.join(cwd, 'rules.json'), JSON.stringify([{ checkerIds: ['callchain_js'], entrypoints }]))
    const child = spawnSync(process.execPath, [
      '-r', require.resolve('tsx/cjs'), path.resolve(__dirname, '../src/main.ts'), 'toy',
      '--analyzer', 'JavaScriptAnalyzer', '--checkerPackIds', 'callchain-js', '--ruleConfigFile', 'rules.json',
      '--entrypointMode', 'ONLY_CUSTOM', '--report', 'report', ...options,
    ], { cwd, encoding: 'utf8', timeout: 25000 })
    if (child.error) throw child.error
    assert.strictEqual(child.status, status, 'unexpected report exit code: ' + child.status + '\n' + child.stderr)
  }

  function read(file: string) {
    return JSON.parse(fs.readFileSync(file, 'utf8'))
  }

  it('leaves metrics disabled with and without performance logging', () => {
    for (const options of [[], ['--enablePerformanceLogging']]) {
      scan(['hello'], options)
      assert.strictEqual(read(path.join(cwd, 'report/scan_summary.json')).entryPointCount, 1)
      assert.ok(!fs.existsSync(metrics))
    }
  })

  it('exports executed and skipped entries without internal diagnostics', () => {
    scan(['hello', 'hello'], [flag])
    assert.ok(fs.existsSync(metrics), 'missing entrypoint metrics')
    const rows = read(metrics)
    assert.strictEqual(rows.length, 2)
    assert.strictEqual(read(path.join(cwd, 'report/scan_summary.json')).entryPointCount, 2)
    for (const [index, row] of rows.entries()) {
      const keys = ['index', 'epKey', 'file', 'function', 'type', 'durationMs', 'skipped']
      if (index === 1) keys.push('skipReason')
      assert.deepStrictEqual(Object.keys(row).sort(), keys.sort())
      assert.strictEqual(row.index, index)
      assert.ok(row.epKey.includes('demo.js'))
      assert.strictEqual(row.file, 'demo.js')
      assert.strictEqual(row.function, 'hello')
      assert.strictEqual(row.type, 'function')
      assert.ok(Number.isFinite(row.durationMs) && row.durationMs >= 0)
      assert.strictEqual(row.skipped, index === 1)
    }
    assert.strictEqual(rows[1].skipReason, 'duplicate-runtime-entrypoint')
  })

  it('replaces previous metrics when no entrypoint matches', () => {
    fs.mkdirSync(path.dirname(metrics))
    fs.writeFileSync(metrics, '[{"skipped":true}]')
    scan(['missing'], [flag])
    assert.strictEqual(read(path.join(cwd, 'report/scan_summary.json')).entryPointCount, 0)
    assert.deepStrictEqual(read(metrics), [], 'stale entrypoint metrics')
  })

  it('ignores an earlier export when the incremental consumer skips analysis', () => {
    scan(['hello', 'hello'], [flag])
    assert.ok(fs.existsSync(metrics), 'missing initial export')
    const previous = read(metrics)
    assert.strictEqual(previous[1].skipped, true)
    fs.writeFileSync(path.join(cwd, 'impact.json'), JSON.stringify({ schemaVersion: 1, allowlist: [] }))
    scan(['hello'], ['--incrementalCache', 'cache', '--impactEntrypointFile', 'impact.json'])
    const summary = read(path.join(cwd, 'report/incremental/incremental-summary.json'))
    assert.strictEqual(summary.skippedEntrypoints.count, 0, 'stale skip count on incremental reuse')
    const runs = read(path.join(cwd, 'cache/incremental-index.json')).runs
    const output = Object.values<{ kind: string; skippedEntrypoints: number }>(runs).find(run => run.kind === 'output')
    assert.strictEqual(output?.skippedEntrypoints, 0)
    assert.deepStrictEqual(read(metrics), previous)
  })

  it('returns the report error code on write failure', () => {
    fs.mkdirSync(metrics, { recursive: true })
    scan(['hello'], [flag], 13)
    assert.ok(fs.statSync(metrics).isDirectory())
  })
})
