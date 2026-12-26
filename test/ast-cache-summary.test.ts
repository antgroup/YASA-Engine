import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { after, before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

// Run successive scans together, isolated from the test runner's Config and open log files.
async function scanProject() {
  const { execute } = require('../src/interface/starter')
  const scan = (report: string, mode = 'true') =>
    execute(null, [
      'project',
      '--language',
      'typescript',
      '--dumpCG',
      '--workerCount',
      '1',
      '--intermediate-dir',
      path.resolve('cache'),
      '--incremental',
      mode,
      '--report',
      report,
    ])

  fs.mkdirSync('project')
  fs.writeFileSync('project/a.ts', 'export const a = 1')
  fs.writeFileSync('project/b.js', 'const b = 2')
  fs.writeFileSync('project/empty.js', '')
  await scan('cold')
  await scan('warm')
  fs.writeFileSync('project/a.ts', 'export const a = 3')
  await scan('edited')

  const entries = JSON.parse(fs.readFileSync('cache/ast-cache-list.json', 'utf8'))
  const b = entries.find((entry: { path: string }) => path.basename(entry.path) === 'b.js')
  fs.unlinkSync(path.join('cache', b.jsonFile))
  await scan('missing')
  await scan('rebuilt')
  await scan('forced', 'force')
  await scan('disabled', 'false')
}

if (require.main === module) {
  scanProject().catch((error) => {
    console.error(error)
    process.exitCode = 1
  })
} else {
  describe('AST cache in scan_summary.json', function () {
    let cwd: string
    before(function () {
      this.timeout(60000)
      cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-ast-cache-'))
      execFileSync(process.execPath, ['-r', require.resolve('tsx/cjs'), __filename], { cwd, timeout: 50000 })
    })

    after(() => {
      if (cwd) fs.rmSync(cwd, { recursive: true, force: true })
    })

    function summary(report: string) {
      return JSON.parse(fs.readFileSync(path.join(cwd, report, 'scan_summary.json'), 'utf8'))
    }

    it('counts only non-empty inputs and reports hits for the current scan', () => {
      assert.strictEqual(summary('cold').fileCount, 3)
      assert.deepStrictEqual(summary('cold').astCache, { status: 'read', hits: 0, total: 2 })
      assert.deepStrictEqual(summary('warm').astCache, { status: 'read', hits: 2, total: 2 })
    })

    it('distinguishes same-length edits and missing entries from a fully warm cache', () => {
      assert.deepStrictEqual(summary('edited').astCache, { status: 'read', hits: 1, total: 2 })
      assert.deepStrictEqual(summary('missing').astCache, { status: 'read', hits: 1, total: 2 })
      assert.deepStrictEqual(summary('rebuilt').astCache, { status: 'read', hits: 2, total: 2 })
    })

    it('does not carry hits into forced or disabled scans', () => {
      assert.deepStrictEqual(summary('forced').astCache, { status: 'forced' })
      assert.deepStrictEqual(summary('disabled').astCache, { status: 'disabled' })
    })
  })
}
