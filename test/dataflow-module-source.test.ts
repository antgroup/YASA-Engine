import assert from 'assert'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { collectProjectSourceFiles } from '../src/dataflow/source-files'

describe('dataflow module sources', () => {
  it('collects mjs and cjs contents while respecting source filters', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-modules-'))
    try {
      const esm = path.join(root, 'index.mjs')
      const cjs = path.join(root, 'index.cjs')
      const content = 'export default "示例"\r\n'
      fs.writeFileSync(esm, content)
      fs.writeFileSync(cjs, '')
      fs.writeFileSync(path.join(root, 'index.mjs.map'), '{}')
      fs.mkdirSync(path.join(root, 'dist'))
      fs.writeFileSync(path.join(root, 'dist', 'bundle.cjs'), 'generated')

      const files = collectProjectSourceFiles(root)
      assert.strictEqual(files.get(esm), content, 'missing ESM source')
      assert.strictEqual(files.get(cjs), '')
      assert.strictEqual(files.size, 2)
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })
})
