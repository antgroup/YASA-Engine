import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import compareScans from './compare'

describe('scan timing comparison', () => {
  it('compares end-to-end and nested stages independently without double counting', () => {
    const a = { totalTimeMs: 200, parseMs: 150, parseCodeMs: 120 }
    const b = { totalTimeMs: 100, parseMs: 90, parseCodeMs: 60 }
    const result = compareScans(a, b)
    assert.equal(result.status, 'report')
    assert.deepEqual(
      result.timings.map(({ metric, deltaMs, deltaPct }) => [metric, deltaMs, deltaPct]),
      [
        ['totalTimeMs', -100, -50],
        ['parseMs', -60, -40],
        ['parseCodeMs', -60, -50],
      ]
    )
  })

  it('distinguishes absent stages from zeroes and accepts a zero baseline', () => {
    const { timings } = compareScans({ totalTimeMs: 0, parseMs: 0 }, { totalTimeMs: 8, preloadMs: 1 })
    assert.deepEqual(timings, [
      { metric: 'totalTimeMs', baselineMs: 0, currentMs: 8, deltaMs: 8, deltaPct: null },
      { metric: 'parseMs', baselineMs: 0, currentMs: null, deltaMs: null, deltaPct: null },
      { metric: 'preloadMs', baselineMs: null, currentMs: 1, deltaMs: null, deltaPct: null },
    ])
  })

  it('uses an absolute noise floor even when the baseline is zero', () => {
    const zero = { totalTimeMs: 0 }
    const small = { totalTimeMs: 2 }
    assert.equal(compareScans(zero, zero, { maxIncreasePct: 10 }).status, 'pass')
    assert.equal(compareScans(zero, small, { maxIncreasePct: 10 }).status, 'regression')
    assert.equal(compareScans(zero, small, { maxIncreasePct: 10, maxIncreaseMs: 2 }).status, 'pass')
  })

  it('requires both configured limits to be strictly exceeded', () => {
    const limits = { maxIncreaseMs: 50, maxIncreasePct: 10 }
    const check = (a: number, b: number) => compareScans({ totalTimeMs: a }, { totalTimeMs: b }, limits).status
    assert.equal(check(100, 150), 'pass')
    assert.equal(check(1000, 1100), 'pass')
    assert.equal(check(1000, 1101), 'regression')
    assert.equal(check(100, 90), 'pass')
  })

  it('compares decimal percentages at the boundary before display rounding', () => {
    const run = (time: number) => compareScans({ totalTimeMs: 100000 }, { totalTimeMs: time }, { maxIncreasePct: 0.57 })
    assert.equal(run(100570).status, 'pass')
    assert.equal(run(100571).status, 'regression')
    assert.equal(compareScans({ totalTimeMs: 1000 }, { totalTimeMs: 1323 }, { maxIncreasePct: 32.3 }).status, 'pass')
    assert.equal(
      compareScans({ totalTimeMs: 5000 }, { totalTimeMs: 5057 }, { maxIncreaseMs: 50, maxIncreasePct: 1.14 }).status,
      'pass'
    )
  })

  it('does not gate on a slower stage if total time is unchanged', () => {
    const before = { totalTimeMs: 120, parseMs: 12 }
    const after = { totalTimeMs: 120, parseMs: 90 }
    assert.equal(compareScans(before, after, { maxIncreaseMs: 0 }).status, 'pass')
  })

  it('flags workload changes without copying project details, configuration or unknown fields', () => {
    const common = { totalTimeMs: 40, language: 'js', projectPath: 'private-root', extra: 'private-value' }
    const a = { ...common, fileCount: 2, ruleConfig: { a: 1, b: 2 } }
    const b = { ...common, fileCount: 3, ruleConfig: { b: 2, a: 1 } }
    assert.deepEqual(compareScans(a, b).changedContext, ['fileCount'])
    const c = { ...b, yasaVersion: '0.3.3', language: 'java', ruleConfig: { key: 'private-rule' } }
    const result = compareScans(a, c)
    assert.deepEqual(result.changedContext, ['yasaVersion', 'language', 'fileCount', 'ruleConfig'])
    assert.ok(!JSON.stringify(result).includes('private-'))
  })

  it('rejects invalid totals and stages instead of treating them as zeroes', () => {
    const valid = { totalTimeMs: 20 }
    for (const totalTimeMs of [undefined, null, -1, '1', 1.2, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
      assert.throws(() => compareScans({ totalTimeMs }, valid), /baseline.totalTimeMs/)
    }
    assert.throws(() => compareScans(valid, { ...valid, parseMs: -4 }), /current.parseMs/)
  })
})

describe('compare:scans CLI', function compareCLI() {
  this.timeout(15000)
  let cwd: string
  const base = 'baseline summary.json'
  const msFlag = '--max-increase-ms'
  const pctFlag = '--max-increase-pct'
  const current = 'current.json'
  const write = (file: string, value: string) => writeFileSync(join(cwd, file), value)
  const run = (...args: string[]) => {
    const result = spawnSync(
      process.execPath,
      ['-r', require.resolve('tsx/cjs'), require.resolve('./compare'), ...args],
      {
        cwd,
        encoding: 'utf8',
        timeout: 10000,
      }
    )
    assert.ifError(result.error)
    return result
  }

  beforeEach(() => {
    cwd = mkdtempSync(join(tmpdir(), 'yasa-compare-'))
    write(base, '\uFEFF{"totalTimeMs":100,"parallelWorkers":1}')
    write(current, '{"totalTimeMs":125,"parallelWorkers":2}')
  })
  afterEach(() => rmSync(cwd, { recursive: true, force: true }))

  it('prints a table and reports changes without a budget or file edits', () => {
    const result = run(base, current)
    assert.equal(result.status, 0, result.stderr)
    assert.match(result.stdout, /totalTimeMs\s+100\s+125\s+25\s+25\.00%/)
    assert.match(result.stdout, /Scan context changed: parallelWorkers/)
    assert.match(result.stdout, /Status: report/)
    assert.equal(readFileSync(join(cwd, current), 'utf8'), '{"totalTimeMs":125,"parallelWorkers":2}')
  })

  it('emits one JSON object even when the comparison fails the CI budget', () => {
    const result = run('--json', base, current, msFlag, '20', pctFlag, '10')
    assert.equal(result.status, 1)
    assert.equal(result.stderr, '')
    const json = JSON.parse(result.stdout)
    assert.equal(json.schemaVersion, 1)
    assert.equal(json.status, 'regression')
    assert.deepEqual(json.limits, { maxIncreaseMs: 20, maxIncreasePct: 10 })
    assert.deepEqual(json.changedContext, ['parallelWorkers'])
    assert.equal(json.timings[0].deltaPct, 25)
  })

  it('shows the unrounded percentage used by the limit and explains a zero baseline', () => {
    write(base, '{"totalTimeMs":100000}')
    write(current, '{"totalTimeMs":110001}')
    const result = run(base, current, pctFlag, '10')
    assert.equal(result.status, 1)
    assert.match(result.stdout, /10\.001%/)
    assert.match(result.stdout, /Allowed increase: 10%/)
    write(base, '{"totalTimeMs":0}')
    const zero = run(base, current, pctFlag, '10')
    assert.equal(zero.status, 1)
    assert.match(zero.stdout, /percentage limit alone allows 0 ms at a zero baseline/)
  })

  it('keeps large timing and percentage columns separate', () => {
    write(base, '{"totalTimeMs":1}')
    write(current, '{"totalTimeMs":864000000}')
    assert.match(run(base, current).stdout, /863999999\s+86399999900\.00%/)
  })

  it('accepts equality and respects an explicit zero budget', () => {
    assert.equal(run(base, current, pctFlag, '25').status, 0)
    assert.equal(run(base, current, msFlag, '0').status, 1)
  })

  it('rejects unreadable or malformed inputs without reporting a partial result', () => {
    for (const text of ['{"private-config":', '[]', 'null', '{"totalTimeMs":"private-config"}']) {
      write(current, text)
      const result = run(base, current, '--json')
      assert.equal(result.status, 2)
      assert.equal(result.stdout, '')
      assert.match(result.stderr, /current/)
      assert.doesNotMatch(result.stderr, /private-config/)
    }
    assert.equal(run('missing.json', current).status, 2)
  })

  it('rejects invalid options and missing or excess arguments', () => {
    for (const args of [
      [base],
      [base, current, base],
      [base, current, '--unknown'],
      [base, current, msFlag, '0', msFlag, '50'],
      [base, current, msFlag, '-1'],
      [base, current, pctFlag, '20%'],
    ]) {
      const result = run(...args)
      assert.equal(result.status, 2)
      assert.equal(result.stdout, '')
      assert.ok(result.stderr)
    }
    assert.equal(run('--help').status, 0)
  })
})
