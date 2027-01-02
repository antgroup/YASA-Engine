import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import RedactedSarif from '../src/util/redacted-sarif'
import type { SarifLog, SarifResult } from '../src/util/incremental-findings'

const primary = 'report.sarif'
const copy = 'report.redacted.sarif'
const marker = 'private-text'
const coordinates = { startLine: 5, startColumn: 2, endLine: 7, endColumn: 8 }
const project = path.resolve(__dirname, '..')

function location(uri: string) {
  return {
    physicalLocation: {
      artifactLocation: { uri, uriBaseId: marker },
      region: { ...coordinates, snippet: { text: marker, affectedNodeName: marker } },
      nodeHash: marker,
    },
    properties: { label: marker },
  }
}

function record(ruleId = 'STYLE-01'): SarifResult {
  const a = location(`file:///workspace/${marker}/title.js`)
  const b = location(`C:\\${marker}\\body.ts`)
  const thread = {
    locations: [a, b, b].map((step) => ({ location: step, properties: { detail: marker } })),
  }
  return {
    ruleId,
    message: { text: marker },
    level: 'warning',
    locations: [a],
    codeFlows: [{ threadFlows: [thread, thread] }, { threadFlows: [thread] }],
    properties: { message: marker },
    entrypoint: { filePath: marker },
    sinkInfo: { name: marker },
    callstack: [marker],
  }
}

function report(...results: SarifResult[]): SarifLog {
  return { version: '2.1.0', runs: [{ results, graphs: [marker], tool: { driver: { name: marker } } }] }
}

describe('redacted SARIF export', function () {
  this.timeout(30000)
  let root: string
  let dir: string

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-redacted-'))
    dir = path.join(root, 'output')
    fs.mkdirSync(dir)
  })

  afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

  function write(file: string, value: unknown) {
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.writeFileSync(file, JSON.stringify(value))
  }

  function read() {
    const raw = fs.readFileSync(path.join(dir, copy), 'utf8')
    assert.ok(!raw.includes(marker))
    const log = JSON.parse(raw)
    assert.equal(log.version, '2.1.0')
    assert.deepEqual(log.runs[0].tool, { driver: { name: 'yasa' } })
    return log.runs[0].results as SarifResult[]
  }

  function cli(settings: object, args: string[] = [], preload?: string) {
    const source = path.join(root, 'src')
    fs.mkdirSync(source, { recursive: true })
    fs.writeFileSync(path.join(source, 'title.js'), 'export const title = "Hello"')
    const config = path.join(root, 'config.json')
    write(config, settings)
    return spawnSync(
      process.execPath,
      [
        '-r',
        'tsx/cjs',
        ...(preload ? ['-r', preload] : []),
        'src/main.ts',
        '--language',
        'javascript',
        '--dumpCG',
        '--sourcePath',
        source,
        '--configFilePath',
        config,
        '--report',
        dir,
        ...args,
      ],
      { cwd: project, encoding: 'utf8', timeout: 25000 }
    )
  }

  it('preserves coordinates, flow ordering and repeated URIs without copying arbitrary objects', () => {
    const source = report(record())
    const before = JSON.stringify(source)
    const output = new RedactedSarif(dir)
    output.include(source)
    output.publish()
    const [result] = read()
    assert.equal(JSON.stringify(source), before)
    assert.equal(result.ruleId, 'STYLE-01')
    assert.equal(result.level, 'warning')
    assert.deepEqual(result.locations, [
      { physicalLocation: { artifactLocation: { uri: 'artifact-1' }, region: coordinates } },
    ])
    const names = result.codeFlows?.map((flow) =>
      flow.threadFlows?.map((thread) =>
        thread.locations?.map((item) => item.location?.physicalLocation?.artifactLocation?.uri)
      )
    )
    const expected = ['artifact-1', 'artifact-2', 'artifact-2']
    assert.deepEqual(names, [[expected, expected], [expected]])
  })

  it('drops unrecognized levels, path-like IDs, synthetic coordinates and malformed coordinate fields', () => {
    const output = new RedactedSarif(dir)
    output.include(
      report(
        {
          ruleId: '/tmp/' + marker,
          level: marker,
          locations: [
            {},
            {
              physicalLocation: {
                artifactLocation: { uri: marker },
                region: { startLine: 0, endLine: -1 },
              },
            },
          ],
        },
        {
          rule: { id: 'LABEL.2' },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: marker },
                region: { startLine: 7, startColumn: marker as unknown as number },
              },
            },
          ],
        }
      )
    )
    output.publish()
    const [first, second] = read()
    assert.equal(first.ruleId, undefined)
    assert.equal(first.level, undefined)
    assert.equal(first.locations?.[1].physicalLocation?.region, undefined)
    assert.equal(second.ruleId, 'LABEL.2')
    assert.deepEqual(second.locations?.[0].physicalLocation?.region, { startLine: 7 })
  })

  it('uses the published merge instead of any selected-rerun results', () => {
    const output = new RedactedSarif(dir)
    output.include(report(record('before')))
    output.onMerged(report(record('after')))
    output.publish()
    assert.deepEqual(
      read().map((item) => item.ruleId),
      ['after']
    )
  })

  it('does not substitute an empty or partial report for a failed merge', () => {
    const output = new RedactedSarif(dir)
    output.include(report(record()))
    output.onMerged(null)
    assert.throws(() => output.publish(), /No valid merged SARIF/)
    assert.deepEqual(fs.readdirSync(dir), [])
  })

  it('never overwrites a destination created asynchronously and cleans up staging files', () => {
    const output = new RedactedSarif(dir)
    fs.writeFileSync(path.join(dir, copy), marker)
    assert.throws(() => output.publish(), { code: 'EEXIST' })
    assert.deepEqual(fs.readdirSync(dir), [copy])
    assert.equal(fs.readFileSync(path.join(dir, copy), 'utf8'), marker)
  })

  it('does not publish a partial file after a projection error', () => {
    const output = new RedactedSarif(dir)
    output.include(report(record(), { locations: marker as unknown as [] }))
    assert.throws(() => output.publish())
    assert.deepEqual(fs.readdirSync(dir), [])
  })

  it('refuses to follow a link between primary and redacted paths', function () {
    if (process.platform === 'win32') this.skip()
    fs.symlinkSync(copy, path.join(dir, primary))
    assert.throws(() => new RedactedSarif(dir), /regular report/)
    assert.ok(!fs.existsSync(path.join(dir, copy)))
  })

  it('rejects existing incremental output rather than including an old merge', () => {
    fs.mkdirSync(path.join(dir, 'incremental'))
    assert.throws(() => new RedactedSarif(dir, true), /fresh report directory/)
  })

  it('leaves the CLI default unchanged and does not copy an old report on an empty scan', () => {
    const original = JSON.stringify(report(record()))
    fs.writeFileSync(path.join(dir, primary), original)
    const off = cli({})
    assert.equal(off.status, 0, off.stderr)
    assert.ok(!fs.existsSync(path.join(dir, copy)))
    const on = cli({ emitRedactedSarif: true })
    assert.equal(on.status, 0, on.stderr)
    assert.deepEqual(read(), [])
    assert.equal(fs.readFileSync(path.join(dir, primary), 'utf8'), original)
  })

  it('exits with configuration and output errors for a non-boolean or an occupied destination', () => {
    assert.equal(cli({ emitRedactedSarif: 'false' }).status, 10)
    fs.writeFileSync(path.join(dir, copy), marker)
    assert.equal(cli({ emitRedactedSarif: true }).status, 13)
    assert.equal(fs.readFileSync(path.join(dir, copy), 'utf8'), marker)
  })

  it('uses actual output strategies for two memory flushes and a last live batch', () => {
    // Supply deterministic layout notices in place of analysis in an isolated CLI process.
    const fixture = path.join(root, 'layout.cjs')
    fs.writeFileSync(
      fixture,
      `
      const config = require(process.cwd() + '/src/config')
      const { flushFindingsToReport } = require(process.cwd() + '/src/engine/analyzer/common/memory-guard/entrypoint-memory-guard')
      const Js = require(process.cwd() + '/src/engine/analyzer/javascript/common/js-analyzer')
      Js.prototype.analyzeProject = async function () {
        const manager = this.getCheckerManager().resultManager
        for (const line of [5, 8, 10]) {
          const sourcefile = '/example/${marker}/title.js'
          manager.findings.taintflow = [{
            sourcefile, format: { line: 'layout' }, type: 'layout', desc: '${marker}',
            node: { loc: { sourcefile, start: { line, column: 3 }, end: { line, column: 9 } }, _prettyPrint: '${marker}' },
            severity: 1, matchedSanitizerTags: [], trace: [{ str: '${marker}' }]
          }]
          if (line !== 10) flushFindingsToReport(manager, config)
        }
        return true
      }
    `
    )
    const on = cli({ emitRedactedSarif: true }, [], fixture)
    assert.equal(on.status, 0, on.stderr)
    assert.deepEqual(
      read().map((item) => item.locations?.[0].physicalLocation?.region?.startLine),
      [5, 8, 10]
    )
    assert.match(fs.readFileSync(path.join(dir, primary), 'utf8'), /private-text/)
  })

  it('writes the current incremental consumer merge even when the analyzer does not run', () => {
    const cache = path.join(root, 'cache')
    const base = path.join(cache, 'base')
    const impact = path.join(root, 'impact.json')
    write(impact, { schemaVersion: 1, epChanges: [] })
    write(path.join(base, primary), report(record()))
    write(path.join(base, 'entrypoints.json'), { schemaVersion: 1, entryPoints: [] })
    write(path.join(cache, 'incremental-index.json'), {
      schemaVersion: 1,
      project: 'src',
      latestBase: 'base',
      runs: {
        base: {
          runId: 'base',
          kind: 'base',
          commit: 'base',
          sourcePath: 'src',
          reportDir: 'base',
          dataflowDb: 'base/dataflow.db',
          sarif: 'base/report.sarif',
          findingIndex: 'base/index.json',
          entrypoints: 'base/entrypoints.json',
          scanSummary: 'base/scan_summary.json',
        },
      },
    })
    const on = cli({ emitRedactedSarif: true }, ['--incrementalCache', cache, '--impactEntrypointFile', impact])
    assert.equal(on.status, 0, on.stderr)
    assert.deepEqual(
      read().map((item) => item.ruleId),
      ['STYLE-01']
    )
    assert.match(fs.readFileSync(path.join(dir, primary), 'utf8'), /private-text/)
  })
})
