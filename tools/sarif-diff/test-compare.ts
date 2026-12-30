import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import compareReports from './compare'

const lint = 'LINT001'
const title = 'Remove trailing whitespace'
const file = 'src/sample.ts'
const item = (uri = file, startLine = 3, startColumn: number | null = 0) => ({
  message: { text: title },
  locations: [
    {
      physicalLocation: {
        artifactLocation: { uri },
        region: {
          startLine,
          startColumn: startColumn === null ? undefined : startColumn,
          snippet: { text: 'private snippet' },
        },
      },
    },
  ],
})
const run = (results: unknown[], name = 'yasa') => ({ tool: { driver: { name } }, results })
const version = '2.1.0'
const report = (...results: unknown[]) => ({ version, runs: [run(results)] })
const count = (a: unknown[], b: unknown[]) => compareReports(report(...a), report(...b)).counts
const empty = report()

describe('saved YASA reports', () => {
  it('pairs duplicate occurrences in order, including results without rule IDs', () => {
    const a = item()
    const b = item(file, 5)
    const res = compareReports(report(a, a, b), report(b, a, b))
    assert.deepEqual(res.counts, { baseline: 3, current: 3, added: 1, retained: 2, absent: 1 })
    assert.deepEqual(
      res.retained.map((pair) => [pair.baseline.result, pair.current.result]),
      [
        [2, 0],
        [0, 1],
      ]
    )
    assert.equal(res.added[0].result, 2)
    assert.equal(res.absent[0].result, 1)
    assert.equal(res.absent[0].ruleId, null)
  })

  it('uses rule ID or nested rule ID before the message text', () => {
    const a = { ...item(), ruleId: lint }
    const b = { ...item(), rule: { id: lint }, message: { text: 'Reworded hint' } }
    assert.equal(count([a], [b]).retained, 1)
    assert.equal(count([a], [{ ...a, ruleId: 'LINT002' }]).retained, 0)
    assert.equal(count([a], [{ ...item(), message: { text: lint } }]).retained, 0)
    assert.equal(count([item()], [{ ...item(), message: { text: 'Use one space' } }]).retained, 0)
  })

  it('resolves a rule index against its own run before matching by title', () => {
    const indexed = (id: string) => ({
      tool: { driver: { name: 'yasa', rules: [{ id }] } },
      results: [{ ...item(), ruleIndex: 0 }],
    })
    const a = { version, runs: [indexed(lint), indexed('LINT002')] }
    const b = report({ ...item(), ruleId: 'LINT002' })
    const res = compareReports(a, b)
    assert.equal(res.retained[0].baseline.run, 1)
    assert.equal(res.absent[0].ruleId, lint)
    assert.throws(() => compareReports(report({ ...item(), ruleIndex: 3 }), empty), /Unresolved rule/)
    assert.equal(count([{ ...item(), ruleIndex: -1 }], [item()]).retained, 1)
  })

  it('uses every run, ignores ordering and keeps different producers separate', () => {
    const main = run([item()])
    const extra = run([item()], 'other')
    const a = { version, runs: [main, extra] }
    const b = { version, runs: [extra, main, main] }
    const res = compareReports(a, b)
    assert.deepEqual(
      res.retained.map((pair) => pair.baseline.run),
      [1, 0]
    )
    assert.equal(res.added[0].run, 2)
    assert.equal(res.added[0].result, 0)
  })

  it('handles file URI encoding, drive letter case and both path separators', () => {
    const previous = [item('c:\\Code\\a b.js'), item('./src/sample.ts'), item('/demo/示例.ts')]
    const next = [item('file:///C:/Code/a%20b.js'), item('src\\sample.ts'), item('file:///demo/%E7%A4%BA%E4%BE%8B.ts')]
    assert.equal(count(previous, next).retained, 3)
    const pair = compareReports(report(previous[0]), report(next[0])).retained[0]
    assert.equal(pair.baseline.uri, 'c:\\Code\\a b.js')
    assert.equal(pair.current.uri, 'file:///C:/Code/a%20b.js')
  })

  it('does not merge different folders, case, base IDs or positions', () => {
    const a = item()
    const otherBase = {
      ...a,
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: file, uriBaseId: 'EXAMPLE' },
            region: { startLine: 3, startColumn: 0 },
          },
        },
      ],
    }
    for (const b of [
      item('test/sample.ts'),
      item('src/Sample.ts'),
      item(file, 4),
      item(file, 3, 1),
      item(file, 3, null),
      otherBase,
    ]) {
      assert.equal(count([a], [b]).retained, 0)
    }
    assert.equal(count([item(file, 0)], [item(file, 0)]).retained, 1)
  })

  it('keeps inputs intact and omits messages, snippets and opaque metadata from the output', () => {
    const row = { ...item(), properties: { unknown: 'secret field' }, codeFlows: [{ other: 'secret trace' }] }
    const a = report(row)
    const snapshot = JSON.stringify(a)
    const out = JSON.stringify(compareReports(a, a))
    assert.equal(JSON.stringify(a), snapshot)
    assert.ok(!out.includes(title))
    assert.doesNotMatch(out, /private snippet|secret/)
  })

  it('accepts explicit empty arrays in either report', () => {
    assert.equal(count([], [item()]).added, 1)
    assert.equal(count([item()], []).absent, 1)
    assert.deepEqual(compareReports(empty, empty).counts, { baseline: 0, current: 0, added: 0, retained: 0, absent: 0 })
  })

  it('requires an explicit SARIF version and completed runs', () => {
    assert.throws(() => compareReports({ runs: [run([])] }, empty), /2\.1\.0/)
    const complete = { version, runs: [{ ...run([item()]), invocations: [{ executionSuccessful: true }] }] }
    assert.equal(compareReports(complete, report(item())).counts.retained, 1)
  })

  it('rejects missing results and unsuccessful invocations even in later runs', () => {
    for (const bad of [
      null,
      [],
      {},
      { version: '2.0.0', runs: [run([])] },
      { version, runs: [] },
      { version, runs: [{}] },
      { version, runs: [{ results: null }] },
      { version, runs: [run([item()]), { results: [], invocations: [{ executionSuccessful: false }] }] },
    ]) {
      assert.throws(() => compareReports(empty, bad), /current/)
    }
  })

  it('rejects rows without a usable identity, path or start position', () => {
    for (const invalid of [
      null,
      {},
      { ...item(), message: {} },
      { ...item(), ruleId: 2 },
      { ...item(), ruleId: null },
      { ...item(), locations: [] },
      item('  '),
      item(file, -1),
      item(file, 1.2),
      item(file, 2, -3),
    ]) {
      assert.throws(() => compareReports(report(invalid), empty), /baseline\.runs\[0\].results\[0\]/)
    }
  })
})

describe('compare:reports CLI', function compareCLI() {
  this.timeout(15000)
  let cwd: string
  const base = 'before scan.sarif'
  const current = 'after.sarif'
  const json = '--json'
  const gate = '--fail-on-added'
  const before = `\uFEFF${JSON.stringify(report(item(), item(file, 4)))}`
  const after = JSON.stringify(report(item(), item(file, 7)))
  const invoke = (...args: string[]) => {
    const result = spawnSync(
      process.execPath,
      ['-r', require.resolve('tsx/cjs'), require.resolve('./compare'), ...args],
      { cwd, encoding: 'utf8', timeout: 10000 }
    )
    assert.ifError(result.error)
    return result
  }
  beforeEach(() => {
    cwd = mkdtempSync(join(tmpdir(), 'yasa-diff-'))
    writeFileSync(join(cwd, base), before)
    writeFileSync(join(cwd, current), after)
  })
  afterEach(() => rmSync(cwd, { recursive: true, force: true }))

  it('prints counts and zero-based run/result references without modifying the reports', () => {
    const result = invoke(base, current)
    assert.equal(result.status, 0, result.stderr)
    assert.match(result.stdout, /Added: 1\s+Retained: 1\s+Absent: 1/)
    assert.match(result.stdout, /\+ \[0:1\].*:7:0/)
    assert.match(result.stdout, /= \[0:0\] -> \[0:0\].*:3:0/)
    assert.match(result.stdout, /- \[0:1\].*:4:0/)
    assert.equal(readFileSync(join(cwd, base), 'utf8'), before)
    assert.equal(readFileSync(join(cwd, current), 'utf8'), after)
  })

  it('emits one JSON object when the optional gate fails and passes without additions', () => {
    const result = invoke(json, base, current, gate)
    assert.equal(result.status, 1)
    assert.equal(result.stderr, '')
    const value = JSON.parse(result.stdout)
    assert.equal(value.schemaVersion, 1)
    assert.deepEqual(value.counts, { baseline: 2, current: 2, added: 1, retained: 1, absent: 1 })
    assert.equal(value.added[0].line, 7)
    writeFileSync(join(cwd, current), JSON.stringify(empty))
    assert.equal(invoke(base, current, gate).status, 0)
  })

  it('escapes control characters in text and preserves the original strings in parsed JSON', () => {
    const uri = 'src/\u001b[31m\n\u009bmessage\u2028demo.ts'
    const ruleId = 'LINT\u202e002'
    writeFileSync(join(cwd, current), JSON.stringify(report({ ...item(uri), ruleId })))
    const plain = invoke(base, current)
    assert.equal(plain.status, 0)
    assert.equal(plain.stdout.trim().split('\n').length, 5)
    assert.ok(!plain.stdout.includes(uri))
    for (const code of [27, 155, 8232, 8238]) assert.ok(!plain.stdout.includes(String.fromCharCode(code)))
    assert.ok(!plain.stdout.includes(ruleId))
    const result = invoke(base, current, json)
    assert.equal(JSON.parse(result.stdout).added[0].uri, uri)
    assert.equal(JSON.parse(result.stdout).added[0].ruleId, ruleId)
  })

  it('rejects bad files without leaking input text or emitting a partial report', () => {
    for (const bad of ['{"private snippet":', '{"runs":[{}]}', JSON.stringify(report(item(), null))]) {
      writeFileSync(join(cwd, current), bad)
      const result = invoke(base, current, json, gate)
      assert.equal(result.status, 2)
      assert.equal(result.stdout, '')
      assert.match(result.stderr, /current/)
      assert.doesNotMatch(result.stderr, /private snippet/)
    }
    assert.equal(invoke('missing.sarif', current).status, 2)
  })

  it('checks command arguments and supports help', () => {
    for (const args of [[base], [base, current, current], [base, current, '--unknown']]) {
      const result = invoke(...args)
      assert.equal(result.status, 2)
      assert.equal(result.stdout, '')
    }
    assert.equal(invoke('--help').status, 0)
  })
})
