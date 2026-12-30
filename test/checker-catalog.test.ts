import * as assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as path from 'node:path'
import * as os from 'node:os'
import { afterEach, beforeEach, describe, it } from 'mocha'

describe('built-in checker catalog validation', () => {
  const script = path.resolve(__dirname, '../scripts/check-checkers.js')
  const checker = { checkerId: 'demo', checkerPath: 'impl.ts' }
  const pack = { checkerPackId: 'sample', checkerIds: ['demo'] }
  let root: string
  let catalog: string
  function write(checkers: unknown, packs: unknown) {
    fs.writeFileSync(path.join(catalog, 'checker-config.json'), JSON.stringify(checkers))
    fs.writeFileSync(path.join(catalog, 'checker-pack-config.json'), JSON.stringify(packs))
  }
  function run(...args: string[]) {
    const result = spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', cwd: root })
    assert.ifError(result.error)
    return result
  }
  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'checker catalog '))
    catalog = path.join(root, 'resource', 'checker')
    fs.mkdirSync(catalog, { recursive: true })
    fs.mkdirSync(path.join(root, 'src'))
    fs.writeFileSync(path.join(root, 'src', 'impl.ts'), 'throw new Error("do not load checkers")')
  })
  afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

  it('checks the shipped catalog regardless of working directory', () => {
    const result = run()
    assert.equal(result.status, 0, result.stderr)
    assert.match(result.stdout, /[1-9]\d* checkers, [1-9]\d* packs/)
  })
  it('allows a checker in multiple packs without loading its implementation', () => {
    write([checker], [pack, { ...pack, checkerPackId: 'second' }])
    const result = run(root)
    assert.equal(result.status, 0, result.stderr)
  })
  it('identifies duplicate declarations in both files', () => {
    write([checker, checker], [pack, pack])
    const result = run(root)
    assert.equal(result.status, 1)
    assert.match(result.stderr, /checker-config\.json\[1\].*duplicate checkerId "demo"/)
    assert.match(result.stderr, /checker-pack-config\.json\[1\].*duplicate checkerPackId "sample"/)
  })
  it('includes the pack and member index for repeated and unknown references', () => {
    write([checker], [{ ...pack, checkerIds: ['demo', 'demo', 'missing'] }])
    const result = run(root)
    assert.equal(result.status, 1)
    assert.match(result.stderr, /sample.*checkerIds\[1\].*duplicate.*"demo"/)
    assert.match(result.stderr, /sample.*checkerIds\[2\].*unknown.*"missing"/)
  })
  it('checks implementation files and rejects directories', () => {
    write(
      [
        { ...checker, checkerPath: 'absent.ts' },
        { checkerId: 'dir', checkerPath: '.' },
      ],
      [pack]
    )
    const result = run(root)
    assert.equal(result.status, 1)
    assert.match(result.stderr, /demo.*absent\.ts/)
    assert.match(result.stderr, /dir.*checkerPath/)
  })
  it('reports malformed rows and non-array member lists', () => {
    write([null, { ...checker, checkerId: '  ' }], [{ ...pack, checkerIds: 'demo' }])
    const result = run(root)
    assert.equal(result.status, 1)
    assert.match(result.stderr, /checker-config\.json\[0\]/)
    assert.match(result.stderr, /checker-config\.json\[1\].*checkerId/)
    assert.match(result.stderr, /sample.*checkerIds.*array/)
  })
  it('flags empty catalogs and blank pack members', () => {
    write([], [{ ...pack, checkerIds: [' '] }])
    const result = run(root)
    assert.equal(result.status, 1)
    assert.match(result.stderr, /checker-config\.json.*non-empty array/)
    assert.match(result.stderr, /sample.*checkerIds\[0\].*invalid/)
  })
  it('requires a source-relative implementation path', () => {
    write([{ ...checker, checkerPath: '../resource/checker/checker-config.json' }], [pack])
    const result = run(root)
    assert.equal(result.status, 1)
    assert.match(result.stderr, /demo.*checkerPath/)
  })
  it('reports invalid JSON and invalid top-level structures together', () => {
    write([], {})
    fs.writeFileSync(path.join(catalog, 'checker-config.json'), '{')
    const result = run(root)
    assert.equal(result.status, 1)
    assert.match(result.stderr, /checker-config\.json.*JSON/)
    assert.match(result.stderr, /checker-pack-config\.json.*array/)
  })
})
