import * as assert from 'assert'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { resolveUastBinaryPath } from '../src/util/file-util'

function marker(file: string): string {
  fs.mkdirSync(dirname(file), { recursive: true })
  fs.writeFileSync(file, 'marker', { mode: 0o600 })
  return file
}

for (const binaryName of ['uast4go', 'uast4py'] as const) {
  describe('resolveUastBinaryPath ' + binaryName, () => {
    const other = binaryName === 'uast4go' ? 'uast4py' : 'uast4go'
    let root: string
    let sdk: string
    let devPath: string

    beforeEach(() => {
      root = fs.mkdtempSync(join(tmpdir(), 'yasa-sdk-'))
      sdk = join(root, '解析器 SDK')
      devPath = marker(join(root, 'dev', binaryName))
    })

    afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

    it('prefers an explicit file with a custom name', () => {
      const file = marker(join(sdk, 'custom parser'))
      assert.strictEqual(resolveUastBinaryPath({ binaryName, devPath, uastSDKPath: file }), file)
    })

    it('selects the requested binary from a shared SDK directory', () => {
      marker(join(sdk, other, other))
      const file = marker(join(sdk, binaryName, binaryName))
      assert.strictEqual(resolveUastBinaryPath({ binaryName, devPath, uastSDKPath: sdk }), file)
    })

    it('rejects a directory containing only the other parser without falling back', () => {
      marker(join(sdk, other, other))
      assert.strictEqual(resolveUastBinaryPath({ binaryName, devPath, uastSDKPath: sdk }), null)
    })

    it('does not fall back when an explicit path is missing', () => {
      assert.strictEqual(resolveUastBinaryPath({ binaryName, devPath, uastSDKPath: sdk }), null)
    })

    it('uses the development binary for an empty SDK path', () => {
      assert.strictEqual(resolveUastBinaryPath({ binaryName, devPath, uastSDKPath: '' }), devPath)
    })

    it('uses the development binary when the SDK path is omitted', () => {
      assert.strictEqual(resolveUastBinaryPath({ binaryName, devPath }), devPath)
    })

    it('returns null when neither path is available', () => {
      fs.unlinkSync(devPath)
      assert.strictEqual(resolveUastBinaryPath({ binaryName, devPath }), null)
    })
  })
}
