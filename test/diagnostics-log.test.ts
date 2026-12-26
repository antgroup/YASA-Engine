import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

const start = Date.UTC(2025, 0, 1)
const rules = { example: 'report-only-marker' }

function readReport(dir: string) {
  const read = (name: string) => fs.readFileSync(path.join(dir, name), 'utf8')
  const log = read('yasa-diagnostics-log.txt')
  const entries = log
    .trimEnd()
    .split('\n')
    .map((line) => JSON.parse(line))
  const summary = JSON.parse(read('scan_summary.json'))
  return { log, entries, summary }
}

// The logger keeps its file descriptor open and reads the shared Config on each write.
if (require.main === module) {
  const Config = require('../src/config')
  const { logScanSummary } = require('../src/util/diagnostics-log-util')
  function scan(dir: string, project: string, sessions: object[] = []) {
    Config.reportDir = dir
    const analyzer = { options: { sourcePath: project }, callSummarySessions: sessions }
    logScanSummary(analyzer, null, start, start + 40)

    // Check each summary before the next scan overwrites it.
    const { entries, summary } = readReport(dir)
    const entry = entries[entries.length - 1]
    const logged = JSON.parse(entry.string3)
    assert.strictEqual(entry.log_key, 'scan_summary')
    assert.strictEqual(entry.string2, project)
    assert.strictEqual(summary.projectName, project)
    assert.ok(!('ruleConfig' in logged))
    for (const key of [
      'projectName',
      'yasaVersion',
      'scanStartTime',
      'scanEndTime',
      'totalTimeMs',
      'fileCount',
      'lineCount',
      'findingCount',
      'callSummaryEffectiveness',
    ]) {
      assert.deepStrictEqual(logged[key], summary[key], key)
    }
  }

  switch (process.argv[2]) {
    case 'directories':
      scan('report A', 'first')
      scan(path.resolve('B'), 'second')
      scan('report A', 'third')
      break
    case 'config':
      fs.writeFileSync('rules.json', JSON.stringify(rules))
      Config.ruleConfigFile = path.resolve('rules.json')
      scan('report', 'demo')
      break
    case 'sessions':
      scan('report', 'active', [
        { lastStats: { calls: 4, hits: 3 } },
        { lastStats: { calls: 0, hits: 0 } },
        { lastStats: { calls: 2, hits: 1 } },
      ])
      scan('report', 'empty')
      break
  }
} else {
  function run(scenario: string, ...dirs: string[]) {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-report-'))
    try {
      execFileSync(process.execPath, ['-r', require.resolve('tsx/cjs'), __filename, scenario], { cwd, timeout: 10000 })
      return dirs.map((dir) => readReport(path.join(cwd, dir)))
    } finally {
      fs.rmSync(cwd, { recursive: true, force: true })
    }
  }

  describe('Scan reports', function () {
    this.timeout(15000)

    it('appends to the right log and replaces only the latest summary when switching directories', () => {
      const [a, b] = run('directories', 'report A', 'B')
      assert.deepStrictEqual(
        a.entries.map((entry) => entry.string2),
        ['first', 'third']
      )
      assert.deepStrictEqual(
        b.entries.map((entry) => entry.string2),
        ['second']
      )
    })

    it('keeps rule configuration out of the log while sharing the scan summary', () => {
      const [{ log, entries, summary }] = run('config', 'report')
      assert.strictEqual(entries.length, 1)
      const [entry] = entries
      assert.deepStrictEqual(summary.ruleConfig, rules)
      assert.ok(!log.includes(rules.example))
      assert.strictEqual(summary.scanStartTime, new Date(start).toISOString())
      assert.strictEqual(summary.scanEndTime, new Date(start + 40).toISOString())
      assert.strictEqual(summary.totalTimeMs, 40)
      assert.strictEqual(entry.number1, summary.totalTimeMs)
    })

    it('preserves session order and resets hit rates for an empty scan', () => {
      const [{ entries, summary }] = run('sessions', 'report')
      assert.strictEqual(entries.length, 2)
      const { primary, additional } = JSON.parse(entries[0].string3).callSummaryEffectiveness
      assert.deepStrictEqual(
        [primary, ...additional].map((stats) => stats.hitRate),
        [0.75, 0, 0.5]
      )
      const empty = summary.callSummaryEffectiveness
      assert.strictEqual(empty.primary.calls, 0)
      assert.strictEqual(empty.primary.hits, 0)
      assert.strictEqual(empty.primary.hitRate, 0)
      assert.deepStrictEqual(empty.additional, [])
    })
  })
}
