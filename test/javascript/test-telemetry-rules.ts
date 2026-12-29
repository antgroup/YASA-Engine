import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { before, describe, it } from 'mocha'

// Parsed as source only. Only annotated lines should appear in the SARIF report.
const inputs = {
  'jobs.js': `const { trace: tracer } = require('@opentelemetry/api')
const { channel: open } = require('node:diagnostics_channel')
const { performance: clock } = require('perf_hooks')
const job = process.argv[2]
const span = tracer.getActiveSpan()
span?.setAttribute('job.name', job) // expect OpenTelemetrySpanAttribute
span.setAttribute(job, 'fixed')
span.setAttribute('job.name', job, 'extra')
const jobs = open('batch.job:done')
jobs.publish({ job }) // expect NodejsDiagnosticMessage
jobs.publish('fixed')
jobs.publish(job, 'extra')
clock.mark(job, { startTime: 0 }) // expect NodejsPerformanceMarkName
clock.mark('batch', { detail: job })
clock.measure(job)
const local = { setAttribute() {}, publish() {}, mark() {} }
local.setAttribute('job.name', job)
local.publish(job)
local.mark(job)`,
  'metrics.ts': `import * as api from '@opentelemetry/api'
import { channel as create } from 'diagnostics_channel'
import { performance as timer } from 'node:perf_hooks'
import other from 'other-tools'
export function record(flag: boolean) {
  const name: string = process.argv[2]
  api.trace.getActiveSpan()?.setAttribute('job.name', name) // expect OpenTelemetrySpanAttribute
  const span = api.trace.getActiveSpan()
  if (span) span.setAttribute('batch.name', name) // expect OpenTelemetrySpanAttribute
  ;(flag ? null : span.setAttribute)('attr', name)
  create('queue').publish(name) // expect NodejsDiagnosticMessage
  create(name).publish('fixed')
  timer.mark(name) // expect NodejsPerformanceMarkName
  timer.mark('fixed')
  other.trace.getActiveSpan()?.setAttribute('job.name', name)
  other.channel('queue').publish(name)
  other.performance.mark(name)
}`,
  'defaults.js': `import api from '@opentelemetry/api'
import dc from 'node:diagnostics_channel'
import hooks from 'node:perf_hooks'
const label = process.argv[2]
api.trace.getActiveSpan()?.setAttribute('job', label) // expect OpenTelemetrySpanAttribute
dc.channel('work:done').publish(label) // expect NodejsDiagnosticMessage
hooks.performance.mark(label) // expect NodejsPerformanceMarkName
api.trace.getActiveSpan()?.setAttribute(label, 'fixed')
dc.channel('work:done').subscribe(label)
hooks.performance.clearMarks(label)`,
}

type Finding = {
  sinkInfo: { sinkAttribute: string[]; sinkRule: string }
  locations: { physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } } }[]
}

describe('Node.js telemetry RuleConfig', function () {
  this.timeout(60000)
  const root = path.resolve(__dirname, '../..')
  const config = path.join(root, 'resource/example-rule-config/rule_config_js_telemetry.json')
  let findings: Finding[]

  before(() => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-telemetry-'))
    const src = path.join(dir, 'src')
    const report = path.join(dir, 'report')
    fs.mkdirSync(src)
    for (const [file, code] of Object.entries(inputs)) {
      fs.writeFileSync(path.join(src, file), code)
    }
    // Run the CLI in isolation so the project's global rule cache cannot leak across suites.
    execFileSync(
      process.execPath,
      [
        '--require',
        'tsx/cjs',
        'src/main.ts',
        '--language',
        'javascript',
        '--analyzer',
        'JavaScriptAnalyzer',
        '--checkerIds',
        'taint_flow_js_input',
        '--ruleConfigFile',
        config,
        '--sourcePath',
        src,
        '--report',
        report,
        '--workerCount',
        '1',
      ],
      { cwd: root, timeout: 50000 }
    )
    findings = JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8')).runs[0].results
  })

  for (const [file, code] of Object.entries(inputs)) {
    it(`reports only the expected arguments on the imported APIs in ${file}`, () => {
      const expected = code.split('\n').flatMap((line, index) => {
        const match = line.match(/\/\/ expect (\w+)$/)
        return match ? [[index + 1, match[1]]] : []
      })
      const actual = findings.flatMap(({ locations, sinkInfo }) => {
        const { artifactLocation, region } = locations[0].physicalLocation
        return path.basename(artifactLocation.uri) === file ? [[region.startLine, ...sinkInfo.sinkAttribute]] : []
      })
      assert.deepStrictEqual(
        actual.sort((a, b) => Number(a[0]) - Number(b[0])),
        expected
      )
    })
  }

  it('identifies the matched regex in each finding', () => {
    const rules: { attribute: string; fregex: string }[] = JSON.parse(fs.readFileSync(config, 'utf8'))[0].sinks
      .FuncCallTaintSink
    for (const { sinkInfo } of findings) {
      const rule = rules.find((item) => item.attribute === sinkInfo.sinkAttribute[0])
      assert.ok(rule)
      assert.strictEqual(sinkInfo.sinkRule, rule.fregex)
    }
  })
})
