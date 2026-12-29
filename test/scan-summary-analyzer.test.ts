import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { after, before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

// Keep successive scans in one process without leaking Config or log handles into Mocha.
async function scan() {
  const { execute, initAnalyzer } = require('../src/interface/starter')
  const { logScanSummary } = require('../src/util/diagnostics-log-util')
  const config = require('../src/config')
  fs.mkdirSync('project/app/controller', { recursive: true })
  fs.mkdirSync('project/config')
  fs.writeFileSync('project/package.json', '{"dependencies":{"egg-bin":"1.0.0"}}')
  fs.writeFileSync('project/tsconfig.json', '{"compilerOptions":{"baseUrl":"./app"}}')
  fs.writeFileSync('project/app/controller/entry.ts', 'export function hello() { return 42 }')
  fs.writeFileSync('project/config/config.default.ts', 'export default {}')

  const args = ['project', '--language', 'javascript', '--dumpAllCG', '--report']
  await execute(null, [...args, 'auto'])
  await execute(null, [...args, 'override', '--analyzer', 'JavaScriptAnalyzer'])

  fs.writeFileSync('choice.json', '{"analyzer":"EggAnalyzer"}')
  const egg = await initAnalyzer(null, [...args, 'configured', '--configFilePath', 'choice.json'])
  assert.ok(egg instanceof require('../src/engine/analyzer/javascript/egg/egg-analyzer'))
  config.analyzer = 'JavaScriptAnalyzer'
  logScanSummary(egg, null)
  config.reportDir = path.resolve('missing')
  logScanSummary({ options: config }, null)
  config.reportDir = path.resolve('unregistered')
  logScanSummary({ analyzerName: 'EggAnalyzer' }, null)
}

if (require.main === module) {
  scan().catch(error => {
    console.error(error)
    process.exitCode = 1
  })
} else {
  describe('scan summary analyzer', () => {
    let cwd: string
    before(function () {
      this.timeout(60000)
      cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-summary-'))
      execFileSync(process.execPath, ['-r', require.resolve('tsx/cjs'), __filename], { cwd, timeout: 50000 })
    })

    after(() => {
      if (cwd) fs.rmSync(cwd, { recursive: true, force: true })
    })

    function read(report: string) {
      const dir = path.join(cwd, report)
      const summary = JSON.parse(fs.readFileSync(path.join(dir, 'scan_summary.json'), 'utf8'))
      const lines = fs.readFileSync(path.join(dir, 'yasa-diagnostics-log.txt'), 'utf8').trim().split('\n')
      const entry = JSON.parse(lines[lines.length - 1])
      assert.strictEqual(entry.log_key, 'scan_summary')
      const logged = JSON.parse(entry.string3)
      assert.strictEqual(logged.analyzerName, summary.analyzerName)
      return summary
    }

    it('reports the detected Egg analyzer', () => {
      const summary = read('auto')
      assert.strictEqual(summary.language, 'javascript')
      assert.strictEqual(summary.analyzerName, 'EggAnalyzer')
    })

    it('reports the public name of the explicit override for the same project', () => {
      const summary = read('override')
      assert.strictEqual(summary.language, 'javascript')
      assert.strictEqual(summary.analyzerName, 'JavaScriptAnalyzer')
    })

    it('keeps the configured instance name after shared options change', () => {
      assert.strictEqual(read('configured').analyzerName, 'EggAnalyzer')
    })

    it('omits the name when only shared options are available', () => {
      assert.ok(!('analyzerName' in read('missing')))
    })

    it('ignores an analyzerName property on an unregistered object', () => {
      assert.ok(!('analyzerName' in read('unregistered')))
    })
  })
}
