import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('CLI --entrypointMode', function () {
  this.timeout(30000)
  let cwd: string
  let report: string

  beforeEach(() => {
    cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-entrypoint-mode-'))
    report = path.join(cwd, 'report')
    fs.mkdirSync(path.join(cwd, 'toy'))
    fs.writeFileSync(path.join(cwd, 'toy/demo.js'), 'function hello(name) { return name }\nmodule.exports = { hello }\n')
  })

  afterEach(() => fs.rmSync(cwd, { recursive: true, force: true }))

  function scan(...args: string[]) {
    const child = spawnSync(process.execPath, [
      '-r', require.resolve('tsx/cjs'), path.resolve(__dirname, '../src/main.ts'),
      'toy', '--analyzer', 'JavaScriptAnalyzer', '--checkerPackIds', 'callchain-js',
      '--dumpCG', '--report', report, ...args,
    ], { cwd, encoding: 'utf8', timeout: 25000 })
    assert.ifError(child.error)
    return { status: child.status, log: child.stdout + child.stderr }
  }

  function checkRejected(...args: string[]) {
    const { status, log } = scan(...args)
    assert.strictEqual(status, 10)
    assert.match(log, /EntrypointMode must be BOTH\/SELF_COLLECT\/ONLY_CUSTOM/)
    assert.doesNotMatch(log, /EntrypointMode set:|Analysis analyzer:/)
  }

  it('preserves an existing report on an invalid mode', () => {
    fs.mkdirSync(report)
    const summary = path.join(report, 'scan_summary.json')
    const previous = '{"previous":true}\n'
    fs.writeFileSync(summary, previous)
    checkRejected('--entrypointMode', 'OTHER')
    assert.deepStrictEqual(fs.readdirSync(report), ['scan_summary.json'])
    assert.strictEqual(fs.readFileSync(summary, 'utf8'), previous)
  })

  for (const arg of ['--entrypointMode=other', '--entrypointMode=', '--entrypointMode=both']) {
    it(`rejects ${arg} before creating the report`, () => {
      checkRejected(arg)
      assert.ok(!fs.existsSync(report))
    })
  }

  it('leaves a missing argument to the option parser', () => {
    const { status, log } = scan('--entrypointMode')
    assert.strictEqual(status, 1)
    assert.match(log, /--entrypointMode <mode>.*argument missing/)
    assert.ok(!fs.existsSync(report))
  })

  for (const mode of ['BOTH', 'SELF_COLLECT', 'ONLY_CUSTOM', undefined]) {
    it(`runs with ${mode ?? 'the default mode'}`, () => {
      const { status, log } = mode ? scan('--entrypointMode', mode) : scan()
      assert.strictEqual(status, 0, log)
      if (mode) assert.ok(log.includes(`EntrypointMode set: ${mode}`))
      assert.ok(fs.existsSync(path.join(report, 'scan_summary.json')))
    })
  }
})
