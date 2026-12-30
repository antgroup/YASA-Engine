import assert from 'assert'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { spawnSync } from 'child_process'
import { describe, it } from 'mocha'

const repo = path.resolve(__dirname, '..')
const ruleConfig = path.join(repo, 'test/javascript/rule_config.json')

function runCase(source: string, extraArgs: string[]) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-ci-gate-'))
  const input = path.join(dir, 'fixture.js')
  const report = path.join(dir, 'report')
  fs.writeFileSync(input, source, 'utf8')
  try {
    const result = spawnSync(process.execPath, [
      '--require', require.resolve('tsx/cjs'), path.join(repo, 'src/main.ts'),
      '--sourcePath', input, '--language', 'javascript', '--ruleConfigFile', ruleConfig,
      '--checkerIds', 'taint_flow_test', '--report', report, ...extraArgs,
    ], { cwd: repo, encoding: 'utf8', timeout: 30000, maxBuffer: 8 * 1024 * 1024 })
    assert.ifError(result.error)
    assert.strictEqual(result.signal, null)
    const output = path.join(report, 'report.sarif')
    const sarif = fs.existsSync(output) ? JSON.parse(fs.readFileSync(output, 'utf8')) : null
    const count = sarif?.runs?.reduce((n: number, run: { results?: unknown[] }) => n + (run.results?.length || 0), 0) ?? 0
    return { status: result.status, count, reportExists: fs.existsSync(output) }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

// The symbolic source and sink are harmless test markers, not executable attacks.
const positive = `function sample(__taint_src) { __taint_sink(__taint_src); }
function __taint_sink(value) { return value; }
sample('fixture');`
const negative = positive.replace('__taint_sink(__taint_src)', "__taint_sink('constant')")

describe('CI security exit code', function () {
  this.timeout(35000)

  it('preserves default exit code and the report when a finding is present', () => {
    const result = runCase(positive, [])
    assert.strictEqual(result.status, 0)
    assert.strictEqual(result.count, 1)
    assert.ok(result.reportExists)
  })

  it('returns 1 with the complete output report when the gate is enabled', () => {
    const result = runCase(positive, ['--failOnFindings'])
    assert.strictEqual(result.status, 1)
    assert.strictEqual(result.count, 1)
    assert.ok(result.reportExists)
  })

  it('returns 0 when the gate is enabled and no findings exist', () => {
    const result = runCase(negative, ['--failOnFindings'])
    assert.strictEqual(result.status, 0)
    assert.strictEqual(result.count, 0)
  })

  it('rejects AST-only mode instead of treating it as a successful security scan', () => {
    assert.strictEqual(runCase(positive, ['--failOnFindings', '--dumpAST']).status, 10)
  })

  it('rejects incremental finding-cache mode rather than silently passing', () => {
    assert.strictEqual(runCase(positive, ['--failOnFindings', '--incrementalCache', 'unused-cache']).status, 10)
  })

  it('preserves configuration-error exit codes', () => {
    assert.strictEqual(runCase(positive, ['--failOnFindings', '--language', 'invalid']).status, 10)
  })
})
