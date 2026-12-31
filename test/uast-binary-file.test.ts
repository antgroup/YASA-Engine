import * as assert from 'assert'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { tmpdir } from 'os'
import { join } from 'path'
import { resolveUastBinaryPath } from '../src/util/file-util'

for (const binaryName of ['uast4go', 'uast4py'] as const) {
  describe(`resolveUastBinaryPath ${binaryName}`, () => {
    let root: string
    let devPath: string

    beforeEach(() => {
      root = fs.mkdtempSync(join(tmpdir(), 'yasa-sdk-'))
      devPath = join(root, binaryName)
    })

    afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

    it('rejects a nested SDK directory without falling back to a development file', () => {
      const uastSDKPath = join(root, 'sdk')
      const candidate = join(uastSDKPath, binaryName, binaryName)
      const options = { binaryName, uastSDKPath, devPath }
      fs.writeFileSync(devPath, '')
      fs.mkdirSync(candidate, { recursive: true })
      assert.strictEqual(resolveUastBinaryPath(options), null)

      fs.rmdirSync(candidate)
      fs.writeFileSync(candidate, '')
      assert.strictEqual(resolveUastBinaryPath(options), candidate)
    })

    it('requires a file at the development path', () => {
      fs.mkdirSync(devPath)
      assert.strictEqual(resolveUastBinaryPath({ binaryName, devPath }), null)

      fs.rmdirSync(devPath)
      fs.writeFileSync(devPath, '')
      assert.strictEqual(resolveUastBinaryPath({ binaryName, devPath }), devPath)
    })
  })
}
