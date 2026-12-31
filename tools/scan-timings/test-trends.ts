import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import compareScans from './compare'
import { readSummary } from './summary'
import trends from './trends'

describe('YASA timing history', function timingHistory() {
  this.timeout(20000)
  let root: string
  const project = { projectName: 'sample', language: 'js' }
  const total = 'totalTimeMs'
  const stage = 'parseMs'
  const windowFlag = '--window'
  const metricFlag = '--metric'
  const name = 'scan_summary.json'
  const timestamp = (second: number) => new Date(Date.UTC(2026, 0, 1, 0, 0, second)).toISOString()
  const write = (second: number, totalTimeMs: number, extras: Record<string, unknown> = {}) => {
    const dir = join(root, `run ${100 - second}`)
    mkdirSync(dir, { recursive: true })
    const file = join(dir, name)
    writeFileSync(
      file,
      `\uFEFF${JSON.stringify({ ...project, scanStartTime: timestamp(second), totalTimeMs, ...extras })}`
    )
    return file
  }
  const run = (...args: string[]) => {
    const result = spawnSync(
      process.execPath,
      ['-r', require.resolve('tsx/cjs'), require.resolve('./trends'), ...args],
      {
        cwd: root,
        encoding: 'utf8',
        timeout: 10000,
      }
    )
    assert.ifError(result.error)
    return result
  }
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'yasa-history-'))
  })
  afterEach(() => rmSync(root, { recursive: true, force: true }))

  it('reads the same durations in argument order for pairs and time order for history', () => {
    const early = write(1, 100, { parseMs: 0, fileCount: 2 })
    const late = write(2, 125, { parseMs: 15, fileCount: 3 })
    const pair = compareScans(readSummary(late, 'baseline'), readSummary(early, 'current'))
    const history = trends([late, early], stage, 2)
    assert.equal(pair.timings[0].deltaMs, -25)
    assert.equal(pair.timings[1].deltaMs, -15)
    assert.deepEqual(
      history.series.map((row) => row.durationMs),
      [0, 15]
    )
    assert.equal(history.series[1].rollingMedianMs, 7.5)
    assert.deepEqual(pair.changedContext, ['fileCount'])
    assert.deepEqual(history.changedContext, pair.changedContext)
  })

  it('keeps the input requirements specific to each command', () => {
    const early = write(1, 100, { projectName: undefined, language: undefined })
    const late = write(2, 125, { projectName: undefined, language: undefined })
    const pair = () => compareScans(readSummary(early, 'baseline'), readSummary(late, 'current'))
    assert.equal(pair().status, 'report')
    assert.throws(() => trends([early, late], total, 2), /projectName/)
    write(1, 100, { totalTimeMs: undefined, parseMs: 0 })
    write(2, 125, { totalTimeMs: undefined, parseMs: 10 })
    assert.equal(trends([early, late], stage, 2).stats.medianMs, 5)
    assert.throws(() => pair(), /baseline.totalTimeMs/)
  })

  it('uses UTC chronology, not argument order, folder names or copy time', () => {
    const last = write(3, 110)
    const first = write(1, 100, { scanStartTime: '2026-01-01T00:00:01Z' })
    const middle = write(2, 1500)
    const report = trends([last, first, middle], total, 3)
    assert.deepEqual(report.series, [
      { scanStartTime: timestamp(1), durationMs: 100, rollingMedianMs: null },
      { scanStartTime: timestamp(2), durationMs: 1500, rollingMedianMs: null },
      { scanStartTime: timestamp(3), durationMs: 110, rollingMedianMs: 110 },
    ])
    assert.deepEqual(report.stats, { count: 3, minMs: 100, medianMs: 110, p95Ms: 1500, maxMs: 1500 })
  })

  it('applies the window to consecutive scans, including even windows and zero values', () => {
    const inputs = [0, 1, 20, 40, 5].map((ms, i) => write(i, ms))
    const readings = (size: number) => trends(inputs, total, size).series.map((point) => point.rollingMedianMs)
    assert.deepEqual(readings(1), [0, 1, 20, 40, 5])
    assert.deepEqual(readings(2), [null, 0.5, 10.5, 30, 22.5])
    assert.deepEqual(readings(3), [null, null, 1, 20, 20])
    assert.deepEqual(readings(6), [null, null, null, null, null])
  })

  it('computes the nearest-rank 95th percentile independently from the maximum', () => {
    const files = Array.from({ length: 20 }, (_, i) => write(i, 20 - i))
    assert.deepEqual(trends(files, total, 4).stats, { count: 20, minMs: 1, medianMs: 10.5, p95Ms: 19, maxMs: 20 })
  })

  it('reads nested archives, ignores unrelated files and deduplicates overlapping inputs', () => {
    const first = write(1, 5)
    const second = write(2, 9)
    const copy = join(root, 'renamed.json')
    writeFileSync(copy, JSON.stringify({ ...project, scanStartTime: timestamp(3), totalTimeMs: 40 }))
    writeFileSync(join(root, 'noise.json'), 'not JSON')
    assert.deepEqual(trends([root, first, second, root], total, 2), trends([first, second], total, 2))
    assert.equal(trends([root, copy], total, 2).stats.count, 3)
    assert.throws(() => trends([first, first], total, 1), /distinct/)
  })

  it('rejects copies sharing a scan start time even with a different timestamp precision', () => {
    write(0, 2)
    write(1, 3, { scanStartTime: '2026-01-01T00:00:00Z' })
    assert.throws(() => trends([root], total, 1), /Duplicate/)
  })

  it('tracks a named stage and never imputes a missing sample as zero', () => {
    write(1, 30, { parseMs: 0 })
    write(2, 40, { parseMs: 20 })
    assert.equal(trends([root], stage, 2).stats.medianMs, 10)
    write(3, 40)
    assert.throws(() => trends([root], stage, 2), /parseMs/)
  })

  it('reports changing settings without echoing configuration values or paths', () => {
    write(1, 100, { ruleConfig: { a: 1, b: 2 }, fileCount: 2, projectPath: 'private-dir' })
    write(2, 100, { ruleConfig: { b: 2, a: 1 }, fileCount: 2, projectPath: 'private-dir' })
    assert.deepEqual(trends([root], total, 3).changedContext, [])
    write(3, 140, { ruleConfig: { name: 'private-rule' }, fileCount: 4, parallelWorkers: 2 })
    const result = trends([root], total, 3)
    assert.deepEqual(result.changedContext, ['projectPath', 'parallelWorkers', 'fileCount', 'ruleConfig'])
    assert.doesNotMatch(JSON.stringify(result), /private-/)
    assert.match(run(root).stdout, /Scan context varies: projectPath, parallelWorkers, fileCount, ruleConfig/)
  })

  it('rejects unidentifiable history even when both summaries omit the same field', () => {
    const inputs = [root]
    for (const key of ['projectName', 'language']) {
      for (const value of [undefined, null, false, 3, '  ']) {
        write(1, 10, { [key]: value })
        write(2, 20, { [key]: value })
        assert.throws(() => trends(inputs, total, 1), /Missing or invalid/)
      }
    }
  })

  it('prevents combining different projects or languages', () => {
    const inputs = [root]
    write(1, 10)
    for (const extra of [
      { projectName: 'other', language: 'js' },
      { projectName: 'sample', language: 'go' },
    ]) {
      write(2, 20, extra)
      assert.throws(() => trends(inputs, total, 1), /projectName|language/)
    }
  })

  it('fails on unavailable or impossible dates and unsupported durations', () => {
    const inputs = [root]
    write(1, 5)
    for (const scanStartTime of [
      undefined,
      null,
      1,
      'yesterday',
      '2026-02-30T12:00:00Z',
      '2026-01-01T24:00:00Z',
      '2026-01-01T11:00:00',
    ]) {
      write(2, 30, { scanStartTime })
      assert.throws(() => trends(inputs, total, 2), /scanStartTime/)
    }
    for (const totalTimeMs of [undefined, null, '10', -1, 1.3, Number.MAX_SAFE_INTEGER + 1]) {
      write(2, 10, { totalTimeMs })
      assert.throws(() => trends(inputs, total, 2), /totalTimeMs/)
    }
  })

  it('shows a valid chart even for all-zero timings', () => {
    write(0, 0)
    write(1, 0)
    const output = run(root, windowFlag, '2')
    assert.equal(output.status, 0, output.stderr)
    assert.match(output.stdout, /2 scans.*median 0.*p95 0/)
    assert.match(output.stdout, /00:00:01.000Z\s+0\s+0\s+-/)
    assert.doesNotMatch(output.stdout, /NaN|Infinity/)
  })

  it('prints a single machine-readable report without rewriting the files', () => {
    const a = write(1, 80, { parseMs: 11 })
    const b = write(2, 100, { parseMs: 14 })
    const initial = [a, b].map((file) => readFileSync(file))
    const output = run('--json', b, a, windowFlag, '2', metricFlag, stage)
    assert.equal(output.status, 0, output.stderr)
    assert.equal(output.stderr, '')
    assert.deepEqual(JSON.parse(output.stdout), trends([root], stage, 2))
    assert.deepEqual(
      [a, b].map((file) => readFileSync(file)),
      initial
    )
  })

  it('distinguishes bad arguments and incomplete archives from an empty report', () => {
    const empty = join(root, 'empty')
    mkdirSync(empty)
    write(1, 20)
    write(2, 60)
    for (const args of [
      [],
      [root, empty],
      [root, 'missing'],
      [root, metricFlag, 'ruleConfig'],
      [root, windowFlag, '0'],
      [root, windowFlag, '1.2'],
      [root, windowFlag, '2e1'],
    ]) {
      const output = run('--json', ...args)
      assert.equal(output.status, 2)
      assert.equal(output.stdout, '')
      assert.ok(output.stderr)
    }
    assert.equal(run('--help').status, 0)
  })

  it('rejects a malformed summary without printing partial JSON or file contents', () => {
    write(1, 100)
    const other = write(2, 200)
    for (const invalid of ['{"private-rule":', '[]', 'null']) {
      writeFileSync(other, invalid)
      const output = run(root, '--json')
      assert.equal(output.status, 2)
      assert.equal(output.stdout, '')
      assert.doesNotMatch(output.stderr, /private-rule|yasa-history-/)
    }
  })
})
