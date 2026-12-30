import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

const managerPath = require.resolve('../src/engine/analyzer/common/checker-manager')
const CheckerManager = require(managerPath)

describe('Checker paths in nested checkouts', () => {
  for (const [parent, entry] of [
    ['src', 'src'],
    ['src', 'dist'],
    ['dist', 'dist'],
    ['dist', 'src'],
  ]) {
    it(`resolves the project root for ${parent}/YASA-Engine/${entry}/main`, () => {
      const root = path.join(path.parse(process.cwd()).root, 'workspace', parent, 'YASA-Engine')
      const main = path.join(root, entry, entry === 'src' ? 'main.ts' : 'main.js')
      assert.strictEqual(CheckerManager.resolveProjectRootFromMainFile(main, false), root)
    })
  }

  it('prefers the source checker for a source entry point below a dist directory', function () {
    this.timeout(15000)
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-checker-path-'))
    try {
      const root = path.join(tmp, 'dist', 'YASA-Engine')
      const src = path.join(root, 'src', 'checker', 'sample.ts')
      const dist = path.join(root, 'dist', 'checker', 'sample.js')
      for (const file of [src, dist]) {
        fs.mkdirSync(path.dirname(file), { recursive: true })
        fs.writeFileSync(file, '')
      }

      // Give Node a real main filename without changing the test runner's require.main.
      const entry = path.join(root, 'src', 'main.cjs')
      fs.writeFileSync(entry, "process.stdout.write(require(process.argv[2]).resolveCheckerPath('checker/sample.ts'))")
      const result = execFileSync(process.execPath, ['-r', require.resolve('tsx/cjs'), entry, managerPath], {
        encoding: 'utf8',
        timeout: 10000,
      })
      assert.strictEqual(result, src)
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('keeps the packaged fallback when the entry point has no src or dist marker', () => {
    const root = path.join(path.parse(process.cwd()).root, 'snapshot', 'yasa')
    const main = path.join(root, 'bin', 'main.js')
    assert.strictEqual(CheckerManager.resolveProjectRootFromMainFile(main, true), root)
  })
})
