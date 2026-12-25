import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import { tmpdir } from 'os'
import { join } from 'path'

describe('YASA_VERSION', function () {
  this.timeout(10000)
  const buildDate = '20260101'
  const commitHash = 'abc1234'
  let base: string

  // The module reads build-version.json once at startup. Keep the real build untouched.
  function readVersion(metadata?: string): string {
    const dir = fs.mkdtempSync(join(tmpdir(), 'yasa-version-'))
    try {
      const file = join(dir, 'util', 'constant.ts')
      fs.mkdirSync(join(dir, 'util'))
      fs.copyFileSync(join(__dirname, '../src/util/constant.ts'), file)
      if (metadata !== undefined) fs.writeFileSync(join(dir, 'build-version.json'), metadata)
      return execFileSync(process.execPath, [
        '--require', require.resolve('tsx/cjs'), '-p', 'require(process.argv[1]).YASA_VERSION', file,
      ], { encoding: 'utf8' }).trim()
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  }

  before(() => {
    base = readVersion()
    assert.ok(base && !base.includes('(build'))
  })

  for (const metadata of [
    {}, { buildDate }, { commitHash }, { buildDate: '', commitHash }, { buildDate, commitHash: '' },
    { buildDate: '  ', commitHash }, { buildDate, commitHash: '\t' },
    { buildDate: 20260101, commitHash }, { buildDate, commitHash: null },
  ]) {
    it(`falls back to the base version for ${JSON.stringify(metadata)}`, () => {
      assert.strictEqual(readVersion(JSON.stringify(metadata)), base)
    })
  }

  it('falls back to the base version for malformed JSON', () => {
    assert.strictEqual(readVersion('{'), base)
  })

  for (const hash of [commitHash, 'unknown']) {
    it(`preserves complete build metadata with commit ${hash}`, () => {
      const version = readVersion(JSON.stringify({ buildDate, commitHash: hash }))
      assert.strictEqual(version, `${base} (build ${buildDate}, commit ${hash})`)
    })
  }
})
