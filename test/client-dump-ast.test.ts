import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { tmpdir } from 'os'
import { join } from 'path'

describe('client --dumpAST', function () {
  this.timeout(30000)
  let cwd: string
  let source: string
  let report: string

  beforeEach(() => {
    cwd = fs.mkdtempSync(join(tmpdir(), 'yasa-client-ast-'))
    source = join(cwd, 'sample.js')
    report = join(cwd, 'output.json')
    fs.writeFileSync(source, 'const answer = 42\n')
  })

  afterEach(() => fs.rmSync(cwd, { recursive: true, force: true }))

  function dump(args: string[] = [], preload: string[] = []) {
    const result = spawnSync(process.execPath, [
      '--require', require.resolve('tsx/cjs'), ...preload, join(__dirname, '../src/client.ts'),
      '--sourcePath', source, '--dumpAST', '--report', report, ...args,
    ], { cwd, encoding: 'utf8', timeout: 25000 })
    assert.ifError(result.error)
    assert.ok(!result.stdout.includes('Yasa initialization is complete'))
    return result
  }

  for (const mode of ['', '--singleCommand']) {
    it('writes the AST and exits in ' + (mode || 'default') + ' mode', () => {
      const result = dump(mode ? [mode] : [])
      const ast = JSON.parse(fs.readFileSync(report, 'utf8'))
      assert.strictEqual(ast.type, 'CompileUnit')
      assert.strictEqual(ast.body[0].id.name, 'answer')
      assert.strictEqual(result.status, 0)
    })
  }

  it('preserves a nonzero host status after writing the AST', () => {
    const host = join(cwd, 'host.cjs')
    fs.writeFileSync(host, 'process.exitCode = 17\n')
    const result = dump([], ['--require', host])
    assert.strictEqual(JSON.parse(fs.readFileSync(report, 'utf8')).type, 'CompileUnit')
    assert.strictEqual(result.status, 17)
  })

  it('reports a missing AST as a parse failure', () => {
    const preload = join(cwd, 'empty-parser.cjs')
    const parser = require.resolve('../src/engine/parser/parser')
    fs.writeFileSync(preload, 'require(' + JSON.stringify(parser) + ').parseSingleFile = () => null\n')
    const result = dump([], ['--require', preload])
    assert.strictEqual(result.status, 12)
    assert.strictEqual(fs.readFileSync(report, 'utf8'), '')
  })

  it('keeps the no-valid-source status for an empty input', () => {
    source = join(cwd, 'empty.js')
    fs.mkdirSync(source)
    const result = dump(['--single'])
    assert.ok((result.stdout + result.stderr).includes('no valid source file'))
    assert.strictEqual(result.status, 11)
  })
})
