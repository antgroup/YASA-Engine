import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('trace-accuracy-all', function () {
  this.timeout(15000)
  let dir: string
  const script = path.resolve(__dirname, 'trace-accuracy-all.ts')

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-accuracy-'))
  })

  afterEach(() => fs.rmSync(dir, { recursive: true, force: true }))

  function run(...args: string[]) {
    const result = spawnSync(process.execPath, ['-r', require.resolve('tsx/cjs'), script, ...args], {
      cwd: dir,
      encoding: 'utf8',
      timeout: 10000,
    })
    if (result.error) throw result.error
    return result
  }

  function write(name: string, hits: boolean[]) {
    const file = path.join(dir, name)
    fs.mkdirSync(path.dirname(file), { recursive: true })
    const hop = (snippet: object) => ({ location: { physicalLocation: { region: { snippet } } } })
    const results = hits.map((hit) => {
      const locations = [hop({ affectedNodeName: 'value' }), hop({ text: hit ? 'print(value)' : 'print(other)' })]
      return { codeFlows: [{ threadFlows: [{ locations }] }] }
    })
    fs.writeFileSync(file, JSON.stringify({ version: '2.1.0', runs: [{ results }] }))
  }

  it('weights by hop count and counts an overlapping directory and file only once', () => {
    write('a/first.sarif', [true])
    write('a/sub dir/second.sarif.json', [false, false, false])
    fs.writeFileSync(path.join(dir, 'a', 'scan_summary.json'), '{}')
    const result = run('a', 'a/first.sarif')
    assert.strictEqual(result.status, 0, result.stderr)
    assert.match(result.stdout, /Total findings: 4/)
    assert.match(result.stdout, /Accuracy: 1\/4 = 25\.00%/)
  })

  it('uses report by default and preserves the no-evaluable-hops result', () => {
    write('report/report.sarif', [])
    const result = run()
    assert.strictEqual(result.status, 0, result.stderr)
    assert.match(result.stdout, /Accuracy: N\/A/)
  })

  it('reports invalid input by filename without printing a partial total', () => {
    write('ok.sarif', [true])
    fs.writeFileSync(path.join(dir, 'bad.sarif'), '{invalid')
    const result = run('ok.sarif', 'bad.sarif')
    assert.strictEqual(result.status, 1)
    assert.match(result.stderr, /bad\.sarif/)
    assert.doesNotMatch(result.stdout, /Total findings/)
  })

  it('rejects JSON without a SARIF runs array', () => {
    fs.writeFileSync(path.join(dir, 'other.sarif'), '{}')
    const result = run('other.sarif')
    assert.strictEqual(result.status, 1)
    assert.match(result.stderr, /other\.sarif.*runs/)
  })

  it('distinguishes an empty directory from a report with no findings', () => {
    const result = run('.')
    assert.strictEqual(result.status, 1)
    assert.match(result.stderr, /No SARIF files/)
  })
})
