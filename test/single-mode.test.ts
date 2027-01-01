import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

async function checkInputMode(dir: string) {
  const { initAnalyzer } = require('../src/interface/starter')
  const config = require('../src/config')
  const file = path.join(dir, 'entry.ts')
  fs.writeFileSync(file, 'export const value = 1')
  const init = (...args: string[]) =>
    initAnalyzer(null, [...args, '--language', 'javascript', '--report', path.join(dir, 'report')])

  const first = await init(dir)
  assert.ok(first)
  const directoryPath = config.maindir
  assert.ok(await init('--sourcePath', file))
  assert.strictEqual(config.single, true)

  process.exitCode = 7
  const last = await init(dir)
  assert.ok(last, 'directory initialization failed after a file')
  assert.strictEqual(last.constructor, first.constructor)
  assert.strictEqual(config.maindir, directoryPath)
  assert.ok(!config.single)
  assert.strictEqual(process.exitCode, 7)

  // A directory with an explicit single-file flag still fails language detection.
  assert.strictEqual(await init('--single', '--sourcePath', dir), null)
  assert.strictEqual(config.single, true)
  assert.strictEqual(process.exitCode, 10)

  assert.ok(await init('--sourcePath', dir))
  assert.ok(!config.single)
  assert.strictEqual(process.exitCode, 10)

  fs.writeFileSync(path.join(dir, 'config.json'), JSON.stringify({ single: true }))
  assert.strictEqual(await init(dir), null)
  assert.strictEqual(config.single, true)
}

if (require.main === module) {
  // Only run fixtures inside the temporary directory created by the parent test.
  if (process.env.YASA_MODE_TEST_DIR !== process.cwd()) throw new Error('Run this test via Mocha')
  checkInputMode(process.cwd()).then(
    () => {
      process.exitCode = 0
    },
    error => {
      console.error(error)
      process.exitCode = 1
    }
  )
} else {
  describe('CLI input mode', () => {
    it('reselects directory mode after a file', function () {
      this.timeout(30000)
      // Isolate the shared CLI configuration and exit status from other suites.
      const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-mode-'))
      try {
        const child = spawnSync(process.execPath, ['-r', require.resolve('tsx/cjs'), __filename], {
          cwd,
          env: { ...process.env, YASA_MODE_TEST_DIR: fs.realpathSync(cwd) },
          encoding: 'utf8',
          timeout: 25000,
        })
        if (child.error) throw child.error
        assert.strictEqual(child.status, 0, child.stderr || child.stdout)
      } finally {
        fs.rmSync(cwd, { recursive: true, force: true })
      }
    })
  })
}
