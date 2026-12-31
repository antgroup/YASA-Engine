import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { after, before, describe, it } from 'mocha'

if (require.main === module) {
  const config = require('../src/config')
  const { initAnalyzer } = require('../src/interface/starter')
  const { logScanSummary } = require('../src/util/diagnostics-log-util')
  const root = process.argv[2]
  const flag = '--reportResourceUsage'
  // Stop parsing at the version option. No input project or analysis is needed.
  async function parse(...args: string[]) {
    const exit = process.exit
    const stop = new Error('version printed')
    process.exit = ((code: number) => {
      assert.equal(code, 0)
      throw stop
    }) as typeof process.exit
    try {
      await assert.rejects(initAnalyzer(null, [...args, '--version']), (err) => err === stop)
    } finally {
      process.exit = exit
    }
  }
  function save(name: string) {
    config.reportDir = path.join(root, name)
    logScanSummary({}, null, 1000, 2000)
  }
  async function exercise() {
    await parse(flag)
    save('enabled')
    await parse()
    save('default')
    const file = path.join(root, 'options.json')
    fs.writeFileSync(file, JSON.stringify({ reportResourceUsage: true }))
    await parse('--configFilePath', file)
    const usage = process.resourceUsage()
    process.resourceUsage = () => ({ ...usage, maxRSS: 2048, userCPUTime: 1250, systemCPUTime: 0 })
    save('config')
    process.resourceUsage = () => {
      throw new Error('unavailable')
    }
    save('unavailable')
  }
  exercise().catch((error) => {
    console.error(error)
    process.exitCode = 1
  })
} else {
  describe('opt-in process resources in summaries', () => {
    let root: string
    before(function () {
      this.timeout(20000)
      root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-resources-'))
      execFileSync(process.execPath, ['--require', require.resolve('tsx/cjs'), __filename, root], {
        cwd: root,
        timeout: 15000,
      })
    })
    after(() => fs.rmSync(root, { recursive: true, force: true }))
    function read(name: string, file = 'scan_summary.json') {
      return JSON.parse(fs.readFileSync(path.join(root, name, file), 'utf8'))
    }
    it('reports current RSS and V8 heap in bytes when requested by CLI', () => {
      const usage = read('enabled').processResources
      assert.ok(usage.rssBytes > 0)
      assert.ok(usage.heapUsedBytes > 0 && usage.heapUsedBytes <= usage.heapTotalBytes)
    })
    it('shares one snapshot between the summary JSON and the diagnostics entry', () => {
      const log = read('enabled', 'yasa-diagnostics-log.txt')
      const usage = JSON.parse(log.string3).processResources
      assert.ok(usage)
      assert.deepEqual(usage, read('enabled').processResources)
    })
    it('leaves subsequent invocations unchanged by default', () => {
      assert.equal('processResources' in read('default'), false)
    })
    it('accepts config opt-in and preserves units and zero CPU counters', () => {
      const usage = read('config').processResources
      assert.equal(usage.peakRssBytes, 2048 * 1024)
      assert.equal(usage.userCpuMicros, 1250)
      assert.equal(usage.systemCpuMicros, 0)
    })
    it('keeps the summary and memory snapshot when system counters are unavailable', () => {
      const summary = read('unavailable')
      assert.equal(summary.totalTimeMs, 1000)
      assert.ok(summary.processResources.rssBytes > 0)
      assert.equal('peakRssBytes' in summary.processResources, false)
    })
  })
}
