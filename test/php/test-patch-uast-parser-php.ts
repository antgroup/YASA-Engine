import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('patch-uast-parser-php', () => {
  let root: string
  let script: string
  let parser: string
  let manifest: string

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-patch-'))
    script = path.join(root, 'scripts', 'patch-uast-parser-php.js')
    fs.mkdirSync(path.dirname(script))
    fs.copyFileSync(path.resolve(__dirname, '../../scripts/patch-uast-parser-php.js'), script)

    const pkg = path.join(root, 'node_modules', '@ant-yasa', 'uast-parser-php')
    manifest = path.join(pkg, 'package.json')
    parser = path.join(pkg, 'dist', 'src', 'parser.js')
    fs.mkdirSync(path.dirname(parser), { recursive: true })
    fs.writeFileSync(manifest, JSON.stringify({ version: '1.2.3' }))
  })

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true })
  })

  function runPatch(expectedStatus: number) {
    const result = spawnSync(process.execPath, [script], { cwd: root, encoding: 'utf8' })
    if (result.error) throw result.error
    assert.strictEqual(result.status, expectedStatus, result.stderr || result.stdout)
    return result
  }

  const wasm = 'tree-sitter-php/tree-sitter-php.wasm'
  const patched = "require('path').join(__dirname, '..', '..', '..', '..', 'tree-sitter-php', 'tree-sitter-php.wasm')"

  for (const expression of [`require.resolve('${wasm}')`, `require.resolve( "${wasm}" )`]) {
    it(`patches ${expression} once and skips a second run`, () => {
      const prefix = '// α\r\nmodule.exports = '
      const suffix = ';\r\n// 末尾\r\n'
      fs.writeFileSync(parser, prefix + expression + suffix)

      runPatch(0)
      const first = fs.readFileSync(parser)
      assert.deepStrictEqual(first, Buffer.from(prefix + patched + suffix))

      assert.match(runPatch(0).stdout, /already patched/)
      assert.deepStrictEqual(fs.readFileSync(parser), first)
    })
  }

  it('reports a missing parser without creating it', () => {
    const before = fs.readFileSync(manifest)
    assert.match(runPatch(1).stderr, /target file not found: .*parser\.js/)
    assert.ok(!fs.existsSync(parser))
    assert.deepStrictEqual(fs.readFileSync(manifest), before)
  })

  it('leaves the parser intact when package.json is missing', () => {
    const input = `require.resolve('${wasm}')`
    fs.writeFileSync(parser, input)
    fs.unlinkSync(manifest)

    assert.match(runPatch(1).stderr, /package\.json not found/)
    assert.strictEqual(fs.readFileSync(parser, 'utf8'), input)
    assert.ok(!fs.existsSync(manifest))
  })

  it('reports the dependency version and preserves an unfamiliar loader', () => {
    const input = "require.resolve('tree-sitter-php/other.wasm')"
    fs.writeFileSync(parser, input)
    const before = fs.readFileSync(manifest)

    const { stderr } = runPatch(1)
    assert.match(stderr, /original pattern not found/)
    assert.match(stderr, /uast-parser-php@1\.2\.3/)
    assert.strictEqual(fs.readFileSync(parser, 'utf8'), input)
    assert.deepStrictEqual(fs.readFileSync(manifest), before)
  })
})
