import assert from 'assert'
import fs from 'fs'
import os from 'os'
import path from 'path'
import {
  applyIncrementalEntrypointAllowlist,
  completeIncrementalRun,
  tryCompleteIncrementalConsumerRun,
  type IncrementalMode,
} from '../src/incremental/incremental-manager'

const entries = ['a', 'b', 'c'].map((name) => ({
  filePath: name + '.ts', functionName: 'handle', type: 'http', attribute: 'GET', funcLocStart: 1, funcLocEnd: 8,
}))
const keys = entries.map((ep) => ep.filePath + '|handle|http|1|8|GET')

function change(index: number, status: string, reason: string, rerun = true) {
  return { epKey: keys[index], status, reasons: [reason], rerun, fallbackLevel: 'L0' }
}

describe('rerun selection from a standalone incremental change file', () => {
  let root: string

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'impact-selection-'))
  })

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true })
  })

  function select(input: object, mode: IncrementalMode = 'auto') {
    const impactEntrypointFile = path.join(root, 'ep-changes.json')
    fs.writeFileSync(impactEntrypointFile, JSON.stringify({ schemaVersion: 1, ...input }))
    const config = { cacheDir: path.join(root, 'cache'), impactEntrypointFile, mode }
    return applyIncrementalEntrypointAllowlist(entries, config, root, path.join(root, 'report'))
  }

  it('replays added and modified changes while respecting rerun=false', () => {
    const selected = select({
      epChanges: [change(0, 'modified', 'body'), change(1, 'added', 'new'), change(2, 'modified', 'skip', false)],
    })
    assert.deepStrictEqual(selected, entries.slice(0, 2))
  })

  it('unions distinct reasons for one entrypoint and records a unique selection count', () => {
    select({ epChanges: [change(0, 'modified', 'body'), change(0, 'modified', 'call'), change(0, 'modified', 'body')] })
    const output = path.join(root, 'report', 'incremental')
    const allowlist = JSON.parse(fs.readFileSync(path.join(output, 'entrypoint-allowlist.json'), 'utf8'))
    assert.deepStrictEqual(allowlist.reasonsByEpKey[keys[0]], ['body', 'call'])
    const audit = fs.readFileSync(path.join(output, 'audit-log.jsonl'), 'utf8').trim().split('\n').map((line) => JSON.parse(line))
    assert.strictEqual(audit.find((row) => row.event === 'impact_entrypoint_file_loaded').selected, 1)
  })

  it('can replay a safe modified entrypoint in ep-only mode', () => {
    const selected = select({ epChanges: [change(1, 'modified', 'call')] }, 'ep-only')
    assert.deepStrictEqual(selected, [entries[1]])
  })

  it('respects both forms of explicit allowlist, including an empty one', () => {
    const epChanges = [change(0, 'modified', 'body')]
    assert.deepStrictEqual(select({ epChanges, allowlistKeys: [keys[1]] }), [entries[1]])
    assert.deepStrictEqual(select({ epChanges, allowlist: [{ epKey: keys[2] }] }), [entries[2]])
    assert.deepStrictEqual(select({ epChanges, allowlistKeys: [] }), [])
    assert.deepStrictEqual(select({ epChanges, allowlist: [] }), [])
  })

  it('does not turn deletion, gap or unknown records into requested entrypoints', () => {
    const selected = select({
      epChanges: [change(0, 'deleted', 'removed'), change(1, 'no_ep_impact', 'gap'), change(2, 'unknown', 'unknown')],
    })
    assert.deepStrictEqual(selected, [])
    assert.throws(() => select({ epChanges: [change(1, 'added', 'new')] }, 'ep-only'), /ep-only fail fast/)
  })

  function prepareMerge(input: object) {
    const cacheDir = path.join(root, 'cache')
    const base = path.join(root, 'base')
    const report = path.join(root, 'report')
    const impactEntrypointFile = path.join(root, 'ep-changes.json')
    const baseline = { cacheDir, mode: 'baseline' as const }
    applyIncrementalEntrypointAllowlist(entries, baseline, root, base)
    const results = keys.map((epKey, i) => ({ ruleId: 'base-' + i, entrypoint: { epKey } }))
    fs.writeFileSync(path.join(base, 'report.sarif'), JSON.stringify({ version: '2.1.0', runs: [{ results }] }))
    completeIncrementalRun(baseline, root, base)
    fs.writeFileSync(impactEntrypointFile, JSON.stringify({ schemaVersion: 1, ...input }))
    return { config: { cacheDir, impactEntrypointFile }, report }
  }

  function checkMerge(report: string, expected: string[]) {
    const read = (file: string) => JSON.parse(fs.readFileSync(path.join(report, file), 'utf8'))
    const results = read('report.sarif').runs[0].results
    const index = read('incremental/findings-index.json')
    assert.deepStrictEqual(results.map((result: { ruleId: string }) => result.ruleId), expected)
    assert.deepStrictEqual(index.findings.map((item: { ruleId: string }) => item.ruleId), expected)
    const counts = read('incremental/incremental-summary.json').counts
    assert.strictEqual(counts.finalFindings, expected.length)
    return counts
  }

  it('keeps modified findings on the no-analysis path and still resolves deleted entries', () => {
    const { config, report } = prepareMerge({
      epChanges: [change(0, 'modified', 'skip', false), change(2, 'deleted', 'removed', false)],
    })
    const result = tryCompleteIncrementalConsumerRun(config, root, report)
    assert.deepStrictEqual(result, { completed: true, finalFindings: 2 })
    const counts = checkMerge(report, ['base-0', 'base-1'])
    assert.strictEqual(counts.removedModified, 0)
    assert.strictEqual(counts.resolvedDeleted, 1)
  })

  it('preserves all findings when an explicit empty list overrides a requested rerun', () => {
    const { config, report } = prepareMerge({ allowlistKeys: [], epChanges: [change(0, 'modified', 'body')] })
    assert.strictEqual(tryCompleteIncrementalConsumerRun(config, root, report).completed, true)
    checkMerge(report, ['base-0', 'base-1', 'base-2'])
  })

  it('replaces only actual reruns when the explicit list disagrees with the change flags', () => {
    const { config, report } = prepareMerge({
      allowlist: [{ epKey: keys[0] }, { epKey: keys[2] }],
      epChanges: [change(0, 'modified', 'skip', false), change(1, 'modified', 'body'), change(2, 'modified', 'absent')],
    })
    const selected = applyIncrementalEntrypointAllowlist(entries.slice(0, 2), config, root, report)
    assert.deepStrictEqual(selected, [entries[0]])
    const results = [{ ruleId: 'fresh-0', entrypoint: { epKey: keys[0] } }]
    fs.writeFileSync(path.join(report, 'report.sarif'), JSON.stringify({ version: '2.1.0', runs: [{ results }] }))
    completeIncrementalRun(config, root, report)
    const counts = checkMerge(report, ['base-1', 'base-2', 'fresh-0'])
    assert.strictEqual(counts.removedModified, 1)
    assert.strictEqual(counts.selectedFindings, 1)
  })
})
