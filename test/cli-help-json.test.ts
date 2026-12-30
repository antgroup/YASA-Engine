import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

interface HelpOption {
  long: string | null
  short: string | null
  flags: string
  group: string
  description: string
  value: 'none' | 'required' | 'optional'
}

describe('CLI --help-json', function () {
  this.timeout(30000)
  let cwd: string

  beforeEach(() => {
    cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-cli-help-'))
  })

  afterEach(() => {
    fs.rmSync(cwd, { recursive: true, force: true })
  })

  function run(args: string[], entry = 'main.ts'): string {
    const script = path.resolve(__dirname, '../src', entry)
    const result = spawnSync(process.execPath, ['-r', require.resolve('tsx/cjs'), script, ...args], {
      cwd,
      encoding: 'utf8',
      timeout: 15000,
    })
    if (result.error) throw result.error
    assert.strictEqual(result.status, 0, result.stdout + result.stderr)
    return result.stdout
  }

  it('lists the public options from text help once, including the built-in help flag', () => {
    const data = JSON.parse(run(['--help-json']))
    assert.strictEqual(data.schemaVersion, 1)
    assert.strictEqual(data.name, 'yasa2')
    assert.strictEqual(data.version, run(['--version']).trim().split('\n').pop())
    const options: HelpOption[] = data.options
    const names = options.map((option) => option.long)
    const text = run(['--help'])
    const visible = Array.from(text.matchAll(/^  (?:-\w, )?(--[\w-]+)(?: <[^>]+>)? {2,}/gm), (match) => match[1])
    assert.deepStrictEqual(names, visible)
    assert.strictEqual(new Set(names).size, names.length)
    assert.ok(names.includes('--help-json'))
    assert.ok(options.every((option) => option.group && option.description && text.includes(option.flags)))
    assert.ok(options.some((o) => o.long === '--help' && o.short === '-h' && o.value === 'none'))
    assert.ok(options.some((o) => o.long === '--sourcePath' && o.value === 'required' && o.group === '常用扫描'))
    assert.ok(!names.includes('--dataflowLruDiag'))
    assert.ok(options.some((o) => o.long === '--version' && o.short === '-V'))
  })

  it('skips config, scanning and client startup even with other arguments', () => {
    fs.writeFileSync(path.join(cwd, 'config.json'), '{invalid')
    const args = ['--sourcePath', 'missing.js', '--report', 'out', '--help-json']
    const data = JSON.parse(run(args))
    assert.deepStrictEqual(JSON.parse(run(args, 'client.ts')), data)
    assert.ok(!fs.existsSync(path.join(cwd, 'out')))
    assert.ok(!fs.existsSync(path.join(cwd, 'report')))
  })

  it('ignores --help-json after the end of options', () => {
    fs.writeFileSync(path.join(cwd, 'sample.js'), 'const item = 1\n')
    run(['--sourcePath', 'sample.js', '--dumpAST', '--report', 'ast.json', '--', '--help-json'])
    assert.strictEqual(JSON.parse(fs.readFileSync(path.join(cwd, 'ast.json'), 'utf8')).type, 'CompileUnit')
  })

  for (const entry of ['main.ts', 'client.ts']) {
    it('treats --help-json as a required report value in ' + entry, () => {
      fs.writeFileSync(path.join(cwd, 'app.js'), 'const item = 1\n')
      const args = ['--sourcePath', 'app.js', '--dumpAST', '--report', '--help-json']
      if (entry === 'client.ts') args.unshift('--singleCommand')
      run(args, entry)
      const result = fs.readFileSync(path.join(cwd, '--help-json'), 'utf8')
      assert.strictEqual(JSON.parse(result).type, 'CompileUnit')
    })
  }

  it('recognizes a later help flag even when a required value is a literal separator', () => {
    const data = JSON.parse(run(['--report', '--', '--help-json']))
    assert.strictEqual(data.schemaVersion, 1)
    assert.ok(!fs.existsSync(path.join(cwd, '--')))
  })

  it('still recognizes a help flag after an attached option value or a consumed help token', () => {
    for (const args of [
      ['--report=out', '--help-json'],
      ['--report', '--help-json', '--help-json'],
    ]) {
      assert.strictEqual(JSON.parse(run(args)).schemaVersion, 1)
    }
  })

  it('uses a literal --help-json as the configuration file name', () => {
    fs.writeFileSync(path.join(cwd, 'app.js'), 'const item = 2\n')
    fs.writeFileSync(path.join(cwd, '--help-json'), JSON.stringify({ dumpAST: true }))
    run(['--sourcePath', 'app.js', '--configFilePath', '--help-json', '--report', 'ast.json'])
    assert.strictEqual(JSON.parse(fs.readFileSync(path.join(cwd, 'ast.json'), 'utf8')).type, 'CompileUnit')
  })
})
