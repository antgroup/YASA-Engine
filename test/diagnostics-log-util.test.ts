import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

// Run the log writer in a child so its cached file descriptor closes before cleanup.
function checkReport(reportDir: string, projectPath: string, single: boolean, expected: string): void {
  const script = `
    const Config = require('./src/config')
    const { logScanInit, logScanSummary } = require('./src/util/diagnostics-log-util')
    const [reportDir, maindir, single] = process.argv.slice(1)
    Object.assign(Config, { reportDir, maindir, single: single === 'true' })
    logScanInit(null)
    logScanSummary({ options: {} }, null, 100, 200)
  `
  execFileSync(process.execPath, ['-r', 'tsx/cjs', '-e', script, reportDir, projectPath, String(single)], {
    cwd: path.resolve(__dirname, '..'),
  })

  const summary = JSON.parse(fs.readFileSync(path.join(reportDir, 'scan_summary.json'), 'utf8'))
  assert.strictEqual(summary.projectPath, projectPath)
  assert.strictEqual(summary.projectName, expected)
  const log = fs.readFileSync(path.join(reportDir, 'yasa-diagnostics-log.txt'), 'utf8')
  const entries = log
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line))
  assert.deepStrictEqual(
    entries.map((entry) => [entry.log_key, entry.string2]),
    [
      ['scan_init', expected],
      ['scan_summary', expected],
    ]
  )
}

describe('diagnostic project names', () => {
  for (const { name, suffix, single, expected } of [
    { name: 'payments.v2', suffix: '/', single: false, expected: 'payments.v2' },
    { name: 'payments.v3', suffix: '', single: false, expected: 'payments.v3' },
    { name: 'lib.core', suffix: '\\', single: false, expected: 'lib.core' },
    { name: 'app.test.js', suffix: '', single: true, expected: 'app.test' },
  ]) {
    it(`reports ${name}${suffix} as ${expected}`, () => {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-diagnostics-'))
      try {
        const source = path.join(root, name)
        if (single) fs.writeFileSync(source, '')
        else fs.mkdirSync(source)
        checkReport(path.join(root, 'report'), source + suffix, single, expected)
      } finally {
        fs.rmSync(root, { recursive: true, force: true })
      }
    })
  }
})
