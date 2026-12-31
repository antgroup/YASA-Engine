import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { afterEach, beforeEach, describe, it } from 'mocha'

const ROOT = path.resolve(__dirname, '../..')
const Parser = require('../../src/engine/parser/parser')

describe('PHP single-file dumpAST initialization (#162)', function () {
  this.timeout(60000)
  let directory: string
  let source: string

  beforeEach(function () {
    directory = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-dump-'))
    source = path.join(directory, 'example.php')
    fs.writeFileSync(source, '<?php function greet($name) { return "Hello " . $name; } echo greet("YASA");')
  })

  afterEach(function () {
    fs.rmSync(directory, { recursive: true, force: true })
  })

  function dump(report?: string): string {
    const args = ['--sourcePath', source, '--dumpAST', '--language', 'php', '--single']
    if (report) args.push('--report', report)
    // A fresh process is essential: another PHP test may already have initialized WASM.
    const script = `
      const { execute } = require('./src/interface/starter')
      execute(null, ${JSON.stringify(args)}).catch(error => { console.error(error); process.exitCode = 1 })
    `
    const result = spawnSync(process.execPath, ['-r', require.resolve('tsx/cjs'), '-e', script], {
      cwd: ROOT,
      encoding: 'utf8',
      timeout: 50000,
    })
    assert.ifError(result.error)
    assert.strictEqual(result.status, 0, `${result.stdout}\n${result.stderr}`)
    assert.ok(!`${result.stdout}${result.stderr}`.includes('PHP parser 未初始化'))
    return result.stdout
  }

  it('writes a CompileUnit JSON report on a cold parser', function () {
    const report = path.join(directory, 'reports', 'ast.json')
    dump(report)
    const ast = JSON.parse(fs.readFileSync(report, 'utf8'))
    assert.strictEqual(ast.type, 'CompileUnit')
    assert.ok(Array.isArray(ast.body) && ast.body.length > 0)
  })

  it('prints a CompileUnit through the console callback on a cold parser', function () {
    const output = dump()
    const line = output.split(/\r?\n/).find((value) => value.startsWith('{"type":"CompileUnit"'))
    assert.ok(line, `Console AST callback was not invoked: ${output}`)
    const ast = JSON.parse(line!)
    assert.strictEqual(ast.type, 'CompileUnit')
    assert.ok(Array.isArray(ast.body) && ast.body.length > 0)
  })

  it('allows repeated and concurrent initialization', async function () {
    await Promise.all([Parser.ensureParserInitialized('php'), Parser.ensureParserInitialized('php')])
    await Parser.ensureParserInitialized('php')
    assert.strictEqual(Parser.parseSingleFile(source, { language: 'php' }).type, 'CompileUnit')
  })

  it('requires no initialization for synchronous parsers or an omitted language', async function () {
    await Parser.ensureParserInitialized()
    await Parser.ensureParserInitialized('javascript')
  })
})
