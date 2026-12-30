import * as assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'

describe('explicit --configFilePath', function () {
  this.timeout(30000)
  let root: string
  let report: string
  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-config-'))
    fs.writeFileSync(path.join(root, 'app.js'), 'const answer = 42\n')
    report = path.join(root, 'ast.json')
  })
  afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

  function run(entry: 'main' | 'client', ...args: string[]) {
    const result = spawnSync(
      process.execPath,
      [
        '-r',
        require.resolve('tsx/cjs'),
        path.resolve(__dirname, '../src/' + entry + '.ts'),
        ...args,
        '--sourcePath',
        'app.js',
        '--language',
        'javascript',
        '--report',
        report,
      ],
      { cwd: root, encoding: 'utf8', timeout: 25000 }
    )
    assert.ifError(result.error)
    return { status: result.status, output: result.stdout + result.stderr }
  }

  for (const [label, contents] of [
    ['missing', undefined],
    ['invalid JSON', '{"dumpAST":'],
    ['array', '[]'],
    ['null', 'null'],
    ['string', '"text"'],
  ] as const) {
    it('rejects the configuration before creating output (' + label + ')', () => {
      if (contents !== undefined) fs.writeFileSync(path.join(root, 'custom.json'), contents)
      const result = run('main', '--configFilePath', 'custom.json', '--dumpAST')
      assert.equal(result.status, 10, result.output)
      assert.match(result.output, /--configFilePath.*custom\.json/)
      assert.equal(fs.existsSync(report), false)
    })
  }

  it('preserves the configuration error in the interactive client', () => {
    const result = run('client', '--configFilePath', 'missing.json')
    assert.equal(result.status, 10, result.output)
    assert.match(result.output, /--configFilePath.*missing\.json/)
    assert.equal(fs.existsSync(report), false)
  })

  it('accepts a relative path and applies the configuration', () => {
    fs.writeFileSync(path.join(root, 'my config.json'), JSON.stringify({ dumpAST: true }))
    const result = run('main', '--configFilePath', 'my config.json')
    assert.equal(result.status, 0, result.output)
    assert.match(fs.readFileSync(report, 'utf8'), /CompileUnit/)
  })

  it('allows the implicit config.json to be absent', () => {
    const result = run('main', '--dumpAST')
    assert.equal(result.status, 0, result.output)
    assert.match(fs.readFileSync(report, 'utf8'), /CompileUnit/)
  })
})
