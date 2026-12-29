import * as assert from 'assert'
import * as path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')

const Config = require('../../src/config')

// Run the JS parser, module resolver and registered checker without installing
// scheduling packages or starting timers.
function analyze(source: string, file = 'jobs.js') {
  const analyzer = new JsAnalyzer({
    checkerIds: ['js_scheduled_job_entrypoints'],
    checkerPackIds: [],
    printers: [],
    language: 'javascript',
  })
  analyzer.preProcess4SingleFile(source, path.resolve(file))
  analyzer.startAnalyze()
  return analyzer
}

describe('js_scheduled_job_entrypoints', function () {
  this.timeout(20000)
  let previous: { analyzer: string; entryPointMode: string }

  beforeEach(() => {
    previous = { analyzer: Config.analyzer, entryPointMode: Config.entryPointMode }
    Config.analyzer = 'JavaScriptAnalyzer'
    Config.entryPointMode = 'BOTH'
  })

  afterEach(() => {
    Object.assign(Config, previous)
  })

  it('resolves ES default and named imports and deduplicates aliases of the same handler', () => {
    const { entryPoints } = analyze(
      `import cron, { createTask as defer } from 'node-cron'
function report(): void {}
const alias = report
cron.schedule('0 9 * * *', alias)
cron.schedule('0 8 * * *', report)
defer('0 2 * * *', () => report)`,
      'reports.ts'
    )
    assert.deepStrictEqual(
      entryPoints.map((e) => [e.attribute, e.funcLocStart]),
      [
        ['node-cron.schedule', 2],
        ['node-cron.createTask', 6],
      ]
    )
    assert.strictEqual(entryPoints[0].functionName, 'report')
    assert.strictEqual(entryPoints[0].filePath, path.resolve('reports.ts'))
    // The inline function returns report, but it is itself the scheduled entry.
    assert.strictEqual(entryPoints[1].entryPointSymVal.ast.node.loc.start.line, 6)
  })

  it('distinguishes a named job from an unnamed date job with a completion callback', () => {
    const { entryPoints } = analyze(`const { scheduleJob: plan } = require('node-schedule')
function nightly() {}
function complete() {}
const when = new Date()
plan(when, nightly, complete)
plan('summary', when, () => {}, complete)
plan('0 * * * *', () => {})`)
    assert.deepStrictEqual(
      entryPoints.map((e) => e.funcLocStart),
      [2, 6, 7]
    )
    assert.ok(entryPoints.every((e) => e.attribute === 'node-schedule.scheduleJob'))
  })

  it('preserves the origin of a shared handler registered through different APIs in SELF_COLLECT', () => {
    Config.entryPointMode = 'SELF_COLLECT'
    const { entryPoints } = analyze(`import * as scheduler from 'node-schedule'
const { schedule: every } = require('node-cron')
const refresh = () => {}
scheduler.scheduleJob('0 7 * * *', refresh)
every('0 8 * * *', refresh)`)
    assert.deepStrictEqual(
      entryPoints.map((e) => [e.attribute, e.functionName]),
      [
        ['node-schedule.scheduleJob', 'refresh'],
        ['node-cron.schedule', 'refresh'],
      ]
    )
  })

  it('collects only onTick for CronJob constructors and object-based factories', () => {
    const { entryPoints } = analyze(`import { CronJob as Job } from 'cron'
function cleanup() {}
const config = { cronTime: '0 1 * * *', onTick() {}, onComplete: cleanup }
Job.from(config)
Job.from({ cronTime: '0 2 * * *', onTick: () => {}, onComplete: cleanup })
new Job('0 3 * * *', () => cleanup(), cleanup)`)
    assert.deepStrictEqual(
      entryPoints.map((e) => [e.attribute, e.funcLocStart]),
      [
        ['cron.CronJob.from', 3],
        ['cron.CronJob.from', 5],
        ['cron.CronJob', 6],
      ]
    )
  })

  it('keeps different inline handlers on one line as executable function entries', async () => {
    const analyzer = analyze(`const cron = require('node-cron')
cron.schedule('0 1 * * *', () => 1); cron.schedule('0 2 * * *', () => 2)`)
    const entries = analyzer.entryPoints
    assert.strictEqual(entries.length, 2)
    const columns = entries.map((e) => e.entryPointSymVal.ast.node.loc.start.column)
    assert.notStrictEqual(columns[0], columns[1])
    await analyzer.symbolInterpret()
    const metrics = analyzer.getEntryPointMetrics()
    assert.deepStrictEqual(
      metrics.map((m) => [m.type, m.skipped]),
      [
        ['function', false],
        ['function', false],
      ]
    )
  })

  it('ignores shadowed receivers, unrelated packages, file tasks and incomplete options', () => {
    const { entryPoints } = analyze(`const cron = require('node-cron')
function work() {}
function setup(cron) { cron.schedule('0 2 * * *', work) }
setup({ schedule() {} })
require('other-cron').schedule('0 1 * * *', work)
cron.schedule('0 3 * * *', './worker.js')
require('cron').CronJob.from({ onTick: work })
require('cron').CronJob.from({ cronTime: '0 * * * *', onComplete: work })
require('node-schedule').rescheduleJob('old', work)`)
    assert.deepStrictEqual(entryPoints, [])
  })

  it('respects ONLY_CUSTOM even when a registration can be resolved', () => {
    Config.entryPointMode = 'ONLY_CUSTOM'
    const { entryPoints } = analyze(`require('node-cron').schedule('* * * * *', () => {})`)
    assert.deepStrictEqual(entryPoints, [])
  })
})
