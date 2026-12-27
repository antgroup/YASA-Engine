import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('CLI --listCheckerPacks', function () {
  this.timeout(30000)
  let cwd: string

  beforeEach(() => {
    cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-packs-'))
  })

  afterEach(() => fs.rmSync(cwd, { recursive: true, force: true }))

  function run(...args: string[]) {
    const main = path.resolve(__dirname, '../src/main.ts')
    const result = spawnSync(process.execPath, ['-r', require.resolve('tsx/cjs'), main, ...args], {
      cwd, encoding: 'utf8', timeout: 25000,
    })
    if (result.error) throw result.error
    assert.strictEqual(result.status, 0, `expected exit 0, got ${result.status}\n${result.stderr || result.stdout}`)
    return result.stdout.replace(/\r\n/g, '\n')
  }

  it('documents the query in help without printing the list', () => {
    const help = run('--listCheckerPacks', '--help')
    assert.match(help, /^\s*--listCheckerPacks\s/m, 'missing query option in help')
    assert.doesNotMatch(help, /^Checker packs:/m)
  })

  it('lists the installed packs in ID order with distinct known checker counts', () => {
    const output = run('--listCheckerPacks')
    const checkers = require('../resource/checker/checker-config.json') as { checkerId: string }[]
    const packs = require('../resource/checker/checker-pack-config.json') as { checkerPackId: string; checkerIds: string[] }[]
    const known = new Set(checkers.map(c => c.checkerId))
    const groups = new Map(packs.map(p => [p.checkerPackId, p.checkerIds]))
    const lines = [...groups.keys()].sort().map(id => {
      const count = [...known].filter(checker => groups.get(id)!.includes(checker)).length
      return `${id}\t${count}`
    })
    assert.ok(output.endsWith([`Checker packs: ${groups.size}`, ...lines, ''].join('\n')))
  })

  it('skips project configuration and report setup even with scan options', () => {
    fs.writeFileSync(path.join(cwd, 'config.json'), 'invalid JSON')
    const output = run('--sourcePath', 'missing', '--report', 'out', '--listCheckerPacks')
    assert.match(output, /^Checker packs: \d+$/m)
    assert.doesNotMatch(output, /loading the configuration file failed|no such file or directory|Source path:/)
    assert.ok(!fs.existsSync(path.join(cwd, 'out')))
  })
})
