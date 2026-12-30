import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('incremental mode validation', function () {
  this.timeout(20000)
  let cwd: string

  beforeEach(() => {
    cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-incremental-mode-'))
    fs.writeFileSync(path.join(cwd, 'sample.js'), 'const answer = 42\n')
  })

  afterEach(() => {
    fs.rmSync(cwd, { recursive: true, force: true })
  })

  function run(entry: string, args: string[]) {
    const script = path.resolve(__dirname, '../src', entry)
    const result = spawnSync(process.execPath, ['-r', require.resolve('tsx/cjs'), script, ...args], {
      cwd,
      encoding: 'utf8',
      timeout: 15000,
    })
    if (result.error) throw result.error
    return { status: result.status, output: result.stdout + result.stderr }
  }

  for (const entry of ['main.ts', 'client.ts']) {
    it(`reports a misspelled --incrementalMode as a configuration error in ${entry}`, () => {
      const result = run(entry, ['--sourcePath', 'sample.js', '--incrementalMode', 'autoo', '--report', 'out'])
      assert.strictEqual(result.status, 10, result.output)
      assert.ok(result.output.includes('--incrementalMode must be baseline|auto|full-on-fallback|ep-only, got autoo'))
      assert.ok(!fs.existsSync(path.join(cwd, 'out')))
    })
  }

  it('rejects an invalid mode from JSON before preparing the cache', () => {
    const config = { incrementalMode: 'invalid', incrementalCache: path.join(cwd, 'cache') }
    fs.writeFileSync(path.join(cwd, 'settings.json'), JSON.stringify(config))
    const result = run('main.ts', ['--configFilePath', 'settings.json', '--sourcePath', 'sample.js'])
    assert.strictEqual(result.status, 10, result.output)
    assert.ok(result.output.includes('--incrementalMode'))
    assert.ok(result.output.includes('got invalid'))
    assert.ok(!fs.existsSync(config.incrementalCache))
  })

  it('allows an explicit valid mode', () => {
    const result = run('main.ts', [
      '--incrementalMode=auto',
      '--sourcePath',
      'sample.js',
      '--dumpAST',
      '--report',
      'ast.json',
    ])
    assert.strictEqual(result.status, 0, result.output)
    assert.ok(fs.statSync(path.join(cwd, 'ast.json')).size > 0)
  })
})
