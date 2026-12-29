import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('CLI --analyzer', function () {
  this.timeout(30000)
  let cwd: string
  let report: string

  beforeEach(() => {
    cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-analyzer-id-'))
    report = path.join(cwd, 'report')
    fs.mkdirSync(path.join(cwd, 'toy'))
    fs.writeFileSync(path.join(cwd, 'toy/app.js'), 'function greet(x) { return x }\ngreet(1)\n')
  })

  afterEach(() => fs.rmSync(cwd, { recursive: true, force: true }))

  function scan(...args: string[]) {
    const child = spawnSync(process.execPath, [
      '-r', require.resolve('tsx/cjs'), path.resolve(__dirname, '../src/main.ts'),
      'toy', '--language', 'javascript', '--checkerIds', 'callgraph', '--report', report, ...args,
    ], { cwd, encoding: 'utf8', timeout: 25000 })
    assert.ifError(child.error)
    return { status: child.status, log: child.stdout + child.stderr }
  }

  for (const args of [['--analyzer', 'AbsentAnalyzer'], ['--analyzer=AbsentAnalyzer'], ['--analyzer=constructor']]) {
    it(`rejects ${args.join(' ')} as a configuration error`, () => {
      const { status, log } = scan(...args)
      assert.strictEqual(status, 10)
      assert.match(log, /analyzer set failed/)
      assert.doesNotMatch(log, /Analysis analyzer:/)
      assert.ok(!fs.existsSync(path.join(report, 'scan_summary.json')))
    })
  }

  it('keeps previous findings when the analyzer is unknown', () => {
    fs.mkdirSync(report)
    const previous = '{"previous":true}\n'
    const findings = path.join(report, 'findings.json')
    fs.writeFileSync(findings, previous)
    scan('--analyzer', 'AbsentAnalyzer')
    assert.ok(fs.existsSync(findings), 'removed previous findings')
    assert.strictEqual(fs.readFileSync(findings, 'utf8'), previous)
  })

  for (const args of [[], ['--analyzer=JavaScriptAnalyzer']]) {
    it(`runs with ${args[0] ?? 'automatic selection'} and clears stale findings`, () => {
      fs.mkdirSync(report)
      const stale = path.join(report, 'findings-stale.json')
      fs.writeFileSync(stale, 'old')
      const { status, log } = scan(...args)
      assert.strictEqual(status, 0, log)
      assert.match(log, /Analysis analyzer: JavaScriptAnalyzer/)
      assert.ok(!fs.existsSync(stale))
      assert.ok(fs.existsSync(path.join(report, 'scan_summary.json')))
    })
  }
})
