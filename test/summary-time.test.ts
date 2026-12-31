import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { after, before, describe, it } from 'mocha'

// Use one short-lived process so the cached log descriptor is closed before cleanup.
if (require.main === module) {
  const config = require('../src/config')
  const { logScanSummary } = require('../src/util/diagnostics-log-util')
  function record(name: string, total: number | null, start?: number | Date, end?: number | Date) {
    config.reportDir = path.join(process.argv[2], name)
    let samples = 0
    const getTimings = () => ({ total: samples++ ? 120000 : total, preProcess: 77 })
    logScanSummary({}, { getTimings }, start, end)
  }
  record('zero-start', 9000, 0, 2000)
  record('zero-duration', 0)
  record('start-only', 4000, new Date(1000))
  record('end-only', 3000, undefined, 8000)
  record('measured', 2000)
  record('missing', null)
  record('explicit', 1000, new Date(8000), new Date(15000))
} else {
  describe('scan summary timing', function () {
    let root: string
    before(function () {
      this.timeout(10000)
      root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-time-'))
      execFileSync(process.execPath, ['--require', require.resolve('tsx/cjs'), __filename, root], {
        env: { ...process.env, TZ: 'UTC' },
        timeout: 8000,
      })
    })
    after(() => fs.rmSync(root, { recursive: true, force: true }))

    function check(name: string, duration: number, start?: number | null) {
      const read = (file: string) => JSON.parse(fs.readFileSync(path.join(root, name, file), 'utf8'))
      const summary = read('scan_summary.json')
      const log = read('yasa-diagnostics-log.txt')
      const local = (iso: string | null) => iso && iso.slice(0, 19).replace('T', ' ')
      assert.equal(summary.totalTimeMs, duration)
      assert.equal(summary.parseMs, 77)
      assert.equal(log.number1, duration)
      assert.equal(log.date1, local(summary.scanStartTime))
      assert.equal(log.date2, local(summary.scanEndTime))
      assert.equal(JSON.parse(log.string3).scanStartTime, summary.scanStartTime)
      if (start === null) {
        assert.equal(summary.scanStartTime, null)
        assert.equal(summary.scanEndTime, null)
      } else {
        const actualStart = Date.parse(summary.scanStartTime)
        if (start !== undefined) assert.equal(actualStart, start)
        assert.equal(Date.parse(summary.scanEndTime) - actualStart, duration)
      }
    }

    it('retains an explicit Unix epoch start', () => check('zero-start', 2000, 0))
    it('distinguishes zero elapsed time from missing timing data', () => check('zero-duration', 0))
    it('anchors elapsed time to a supplied Date start', () => check('start-only', 4000, 1000))
    it('anchors elapsed time to a supplied numeric end', () => check('end-only', 3000, 5000))
    it('uses the same live tracker sample for both files', () => check('measured', 2000))
    it('does not fabricate timestamps when no measurement exists', () => check('missing', 0, null))
    it('prefers both explicit times over the tracker total', () => check('explicit', 7000, 8000))
  })
}
