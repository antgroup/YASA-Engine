import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { after, before, describe, it } from 'mocha'

/* eslint-disable @typescript-eslint/no-require-imports */
const Parser = require('../../src/engine/parser/parser')
/* eslint-enable @typescript-eslint/no-require-imports */

const WORKSPACE_ROOT = path.resolve(__dirname, '../..')
const TSX_CLI = path.resolve(WORKSPACE_ROOT, 'node_modules', 'tsx', 'dist', 'cli.mjs')
const MAIN_TS = path.resolve(WORKSPACE_ROOT, 'src', 'main.ts')

describe('PHP --dumpAST Regression Tests (#162)', function () {
  this.timeout(30000)

  let tmpDir: string
  let phpFile: string

  before(function () {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-dump-ast-'))
    phpFile = path.join(tmpDir, 'demo.php')
    fs.writeFileSync(phpFile, '<?php\nfunction f($x) { return system($x); }\n', 'utf-8')
  })

  after(function () {
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('should dump single PHP file AST in a cold-start CLI process with --language php', function () {
    const outFile = path.join(tmpDir, 'out-explicit.json')
    const result = spawnSync(
      process.execPath,
      [TSX_CLI, MAIN_TS, '--sourcePath', phpFile, '--language', 'php', '--dumpAST', '--report', outFile],
      { cwd: WORKSPACE_ROOT, encoding: 'utf-8' }
    )

    assert.strictEqual(result.status, 0, `CLI exited with ${result.status}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`)
    assert.ok(fs.existsSync(outFile), 'AST output file should exist')
    const raw = fs.readFileSync(outFile, 'utf-8')
    assert.ok(raw.length > 0, 'AST output file should not be empty')
    const ast = JSON.parse(raw)
    assert.strictEqual(ast.type, 'CompileUnit')
  })

  it('should dump single PHP file AST when language is auto-detected from .php extension', function () {
    const outFile = path.join(tmpDir, 'out-auto.json')
    const result = spawnSync(
      process.execPath,
      [TSX_CLI, MAIN_TS, '--sourcePath', phpFile, '--dumpAST', '--report', outFile],
      { cwd: WORKSPACE_ROOT, encoding: 'utf-8' }
    )

    assert.strictEqual(result.status, 0, `CLI exited with ${result.status}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`)
    const ast = JSON.parse(fs.readFileSync(outFile, 'utf-8'))
    assert.strictEqual(ast.type, 'CompileUnit')
  })

  it('should expose idempotent Parser.ensureInitialized for PHP and no-op for other/unknown languages', async function () {
    await Parser.ensureInitialized('javascript')
    await Parser.ensureInitialized(undefined)
    await Parser.ensureInitialized('unknown-lang')

    await Parser.ensureInitialized('php')
    await Parser.ensureInitialized('php')

    const ast = Parser.parseSingleFile(phpFile, { language: 'php', sourcefile: phpFile })
    assert.ok(ast && ast.type === 'CompileUnit', 'Expected CompileUnit AST from PHP parseSingleFile')
  })
})
