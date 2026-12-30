import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'mocha'
import { YASA_VERSION } from '../src/util/constant'

function invoke(entry: string, args: string[], config?: string) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa version '))
  try {
    if (config) fs.writeFileSync(path.join(cwd, 'config.json'), config)
    const file = path.resolve(__dirname, '../src', entry + '.ts')
    const run = spawnSync(process.execPath, ['--require', require.resolve('tsx/cjs'), file, ...args], {
      cwd,
      encoding: 'utf8',
      timeout: 20000,
    })
    if (run.error) throw run.error
    assert.equal(run.status, 0, run.stderr)
    return { stdout: run.stdout, stderr: run.stderr }
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true })
  }
}

describe('standalone CLI version', function () {
  this.timeout(25000)
  for (const entry of ['main', 'client']) {
    for (const flag of ['--version', '-V']) {
      it(entry + ' prints only the build version for ' + flag, () => {
        const result = invoke(entry, [flag])
        assert.equal(result.stdout, YASA_VERSION + '\n')
        assert.equal(result.stderr, '')
      })
    }
  }
  it('does not parse an unrelated invalid working-directory configuration', () => {
    assert.deepEqual(invoke('main', ['--version'], '{'), { stdout: YASA_VERSION + '\n', stderr: '' })
  })
  it('keeps help precedence when both options are present', () => {
    assert.ok(invoke('main', ['--version', '--help']).stdout.includes('常用示例'))
  })
})
