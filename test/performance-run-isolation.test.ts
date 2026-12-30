import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

const { PerformanceTracker } = require('../src/util/performance-tracker')

describe('Performance tracking across runs', () => {
  it('ignores an unfinished timer from the previous run, even when the stage name is reused', () => {
    const tracker = new PerformanceTracker()
    const previous = tracker.record('parse')
    previous.start()
    tracker.reset()

    const current = tracker.record('parse')
    current.start()
    previous.end()
    assert.deepStrictEqual(tracker.getTimings(), {})
    current.end()
    assert.strictEqual(typeof tracker.getTimings().parse, 'number')
  })

  it('keeps accumulated stages when the analyzer calls start again in the same run', () => {
    const tracker = new PerformanceTracker()
    tracker.start()
    tracker.record('parse', 17)
    tracker.start()
    tracker.record('parse', 4)
    assert.strictEqual(tracker.getTimings().parse, 21)
  })

  it('reports each scan separately and omits the previous overview on AST export', function () {
    this.timeout(30000)
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-performance-'))
    try {
      fs.writeFileSync(path.join(dir, 'sample.js'), 'const value = 42\nmodule.exports = value\n')
      // Keep process-wide CLI state isolated, but run all three calls in the same process.
      const script = `
        const { execute } = require('./src/interface/starter')
        const path = require('path')
        const file = name => path.join(process.argv[1], name)
        const args = ['--sourcePath', file('sample.js'), '--language', 'javascript',
          '--checkerIds', 'callgraph', '--workerCount', '1']
        async function run() {
          for (const report of ['first', 'second']) {
            await execute(null, [...args, '--report', file(report)])
            console.log('---end-scan---')
          }
          await execute(null, [...args, '--dumpAST', '--report', file('ast.json')])
        }
        run().catch(err => { console.error(err); process.exitCode = 1 })
      `
      const result = spawnSync(process.execPath, ['-r', require.resolve('tsx/cjs'), '-e', script, dir], {
        cwd: path.resolve(__dirname, '..'),
        encoding: 'utf8',
        timeout: 25000,
      })
      if (result.error) throw result.error
      assert.strictEqual(result.status, 0, result.stderr + result.stdout)
      const [first, second, ast] = result.stdout.split('---end-scan---')
      for (const [index, output] of [first, second].entries()) {
        const report = path.join(dir, index === 0 ? 'first' : 'second', 'scan_summary.json')
        const summary = JSON.parse(fs.readFileSync(report, 'utf8'))
        assert.match(output, /Analysis Overview/)
        const completed = output.match(/Execution completed, cost: (\d+)ms/)
        assert.ok(completed, 'each scan should complete its own total timer')
        assert.strictEqual(summary.totalTimeMs, Number(completed[1]))
      }
      assert.strictEqual(JSON.parse(fs.readFileSync(path.join(dir, 'ast.json'), 'utf8')).type, 'CompileUnit')
      assert.match(ast, /Begin execution/)
      assert.doesNotMatch(ast, /Analysis Overview|preProcess cost/)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})
