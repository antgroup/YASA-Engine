import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'

const first = 'a'.repeat(32) + '.json'
const second = 'b'.repeat(32) + '.json'
const secret = 'PRIVATE_SOURCE_TEXT'

function noop(type: string, column = 37) {
  return {
    type: 'Noop',
    loc: { sourcefile: '/' + secret, start: { line: 2, column } },
    _meta: { origin: { type, raw: secret } },
  }
}

describe('AST gap summary', function () {
  this.timeout(10000)
  let dir: string
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ast gaps-'))
  })
  afterEach(() => fs.rmSync(dir, { recursive: true, force: true }))

  function write(name: string, data: unknown) {
    fs.writeFileSync(path.join(dir, name), JSON.stringify(data))
  }

  function run(files: unknown, status = 0) {
    write('astList.json', files)
    const args = ['-r', 'tsx/cjs', path.join(__dirname, 'gaps.ts'), dir]
    const result = spawnSync(process.execPath, args, { encoding: 'utf8' })
    assert.strictEqual(result.status, status, result.stderr)
    assert.ok(!result.stdout.includes(secret) && !result.stderr.includes(secret))
    if (status === 0) return JSON.parse(result.stdout)
    assert.strictEqual(result.stdout, '')
    assert.match(result.stderr, /Invalid AST report/)
  }

  it('counts one source position across repeated branches and manifest entries', () => {
    const node = noop('Import')
    write(first, { type: 'CompileUnit', body: [node, { nested: node }], _meta: { copy: noop('Other') } })
    write(second, { type: 'CompileUnit', body: [] })
    const result = run([first, first, second])
    assert.strictEqual(result.files, 2)
    assert.deepStrictEqual(result.review, [
      { type: 'Import', count: 1, missingLocation: 0, examples: [{ file: first, line: 2, column: 37 }] },
    ])
  })

  it('keeps files and syntax kinds distinct and separates type-only declarations', () => {
    write(first, { type: 'CompileUnit', body: [noop('TSTypeAliasDeclaration'), noop('Import'), noop('JSXElement')] })
    write(second, { type: 'CompileUnit', body: [noop('Import')] })
    const result = run([first, second])
    assert.strictEqual(result.typeOnly.length, 1)
    assert.strictEqual(result.typeOnly[0].type, 'TSTypeAliasDeclaration')
    assert.strictEqual(result.review.length, 2)
    assert.strictEqual(result.review[0].count, 2)
    assert.strictEqual(result.review[1].type, 'JSXElement')
  })

  it('keeps unknown origins and unlocated occurrences out of located counts', () => {
    const node = noop('Import')
    write(first, {
      type: 'CompileUnit',
      body: [{ ...node, loc: null }, { ...node, loc: { start: { line: 1 } } }, { type: 'Noop', loc: node.loc }, { type: 'Noop' }],
    })
    const result = run([first])
    assert.deepStrictEqual(result.review, [{ type: 'Import', count: 0, missingLocation: 2, examples: [] }])
    assert.strictEqual(result.missingOrigin.count, 1)
    assert.strictEqual(result.missingOrigin.missingLocation, 1)
  })

  it('limits examples without truncating counts or dropping column zero', () => {
    write(first, { type: 'CompileUnit', body: Array.from({ length: 12 }, (_, i) => noop('Import', i)) })
    const [group] = run([first]).review
    assert.strictEqual(group.count, 12)
    assert.strictEqual(group.examples.length, 5)
    assert.strictEqual(group.examples[0].column, 0)
  })

  it('ignores unlisted files and treats an empty list as an empty report', () => {
    write(first, noop('Import'))
    const result = run([])
    assert.strictEqual(result.files, 0)
    assert.deepStrictEqual(result.review, [])
    assert.deepStrictEqual(result.typeOnly, [])
  })

  it('rejects malformed or out-of-directory input without leaking source or partial output', () => {
    write(first, noop('Import'))
    fs.writeFileSync(path.join(dir, second), '{ "' + secret + '"')
    run([first, second], 1)
    run(['../' + first], 1)
    run({ files: [first] }, 1)
  })
})
