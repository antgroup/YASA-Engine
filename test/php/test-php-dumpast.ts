import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it, before, after } from 'mocha'
import * as assert from 'assert'
const { execute } = require('../../src/interface/starter')
const Config = require('../../src/config')

function resetConfig(): void {
  Config.dumpCG = false
  Config.dumpAllCG = false
  Config.dumpAST = false
  Config.dumpAllAST = false
  Config.single = false
  Config.checkerIds = []
  Config.checkerPackIds = []
  Config.ruleConfigFile = ''
  Config.reportDir = ''
  Config.ASTFileOutput = undefined
  Config.language = undefined
  Config.uastSDKPath = undefined
}

describe('PHP --dumpAST parser initialization', function () {
  this.timeout(30000)

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-dumpast-'))
  const sourceFile = path.join(tmpDir, 'sample.php')
  const outputFile = path.join(tmpDir, 'ast.json')

  before(function () {
    fs.writeFileSync(sourceFile, "<?php\nfunction f($x) { return system($x); }\n")
  })

  after(function () {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  })

  it('should export single-file AST for PHP without manual parser initialization', async function () {
    resetConfig()
    await execute(null, [sourceFile, '--language', 'php', '--dumpAST', '--report', outputFile])

    assert.ok(fs.existsSync(outputFile), 'AST output file was not generated')
    const ast = JSON.parse(fs.readFileSync(outputFile, 'utf-8'))
    assert.strictEqual(ast.type, 'CompileUnit')
    assert.ok(
      JSON.stringify(ast).includes('FunctionDefinition'),
      'exported AST does not contain the PHP function definition'
    )
    assert.ok(
      JSON.stringify(ast).includes('/sample.php'),
      'exported AST does not contain the PHP source file location'
    )
  })
})