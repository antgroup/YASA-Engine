import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { tmpdir } from 'os'
import { join } from 'path'

describe('CLI --report', function () {
  this.timeout(30000)
  let cwd: string
  let target: string

  beforeEach(() => {
    cwd = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), 'yasa-report-')))
    target = join(cwd, 'my output')
    fs.writeFileSync(join(cwd, 'sample.js'), 'const value = 1\n')
  })

  afterEach(() => fs.rmSync(cwd, { recursive: true, force: true }))

  function run(args: string[], entry = 'main.ts') {
    const result = spawnSync(process.execPath, [
      '--require', require.resolve('tsx/cjs'), join(__dirname, '../src', entry),
      '--sourcePath', join(cwd, 'sample.js'), '--single', '--workerCount', '0', ...args,
    ], { cwd, encoding: 'utf8', timeout: 25000 })
    assert.ifError(result.error)
    return result
  }

  it('preserves a file passed as the report directory', () => {
    fs.writeFileSync(target, 'keep this file')
    const result = run(['--report', target])
    assert.strictEqual(result.status, 10)
    assert.ok((result.stdout + result.stderr).includes('--report must be a directory: ' + target))
    assert.strictEqual(fs.readFileSync(target, 'utf8'), 'keep this file')
  })

  for (const entry of ['main.ts', 'client.ts']) {
    it('preserves a non-empty directory passed to --dumpAST via ' + entry, () => {
      fs.mkdirSync(target)
      const marker = join(target, 'findings-old.json')
      fs.writeFileSync(marker, 'keep this report')
      const result = run(['--report=my output', '--dumpAST', '--incrementalCache', 'cache'], entry)
      assert.strictEqual(result.status, 10)
      assert.ok((result.stdout + result.stderr).includes('--report must be a file for --dumpAST: ' + target))
      assert.deepStrictEqual(fs.readdirSync(target), ['findings-old.json'])
      assert.strictEqual(fs.readFileSync(marker, 'utf8'), 'keep this report')
      assert.ok(!fs.existsSync(join(cwd, 'report')))
      assert.ok(!fs.existsSync(join(cwd, 'cache')))
    })
  }

  it('writes a single-file AST to an existing file', () => {
    fs.writeFileSync(target, 'old output')
    assert.strictEqual(run(['--dumpAST', '--report', target]).status, 0)
    assert.strictEqual(JSON.parse(fs.readFileSync(target, 'utf8')).type, 'CompileUnit')
  })

  it('cleans old findings but keeps unrelated files in a report directory', () => {
    fs.mkdirSync(target)
    fs.writeFileSync(join(target, 'findings-old.json'), '{}')
    fs.writeFileSync(join(target, 'keep.txt'), 'keep')
    assert.strictEqual(run(['--report', target]).status, 0)
    assert.ok(!fs.existsSync(join(target, 'findings-old.json')))
    assert.strictEqual(fs.readFileSync(join(target, 'keep.txt'), 'utf8'), 'keep')
  })
})
