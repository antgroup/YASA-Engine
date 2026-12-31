import * as assert from 'assert'
import { describe, it } from 'mocha'

const { flowLocationSourceFile, parseFlowLocation } = require('../src/util/source-location')

describe('flow location parser', () => {
  it('extracts the complete source file for CLI flow maps', () => {
    const windowsFile = String.raw`C:\work\project\demo.ts`
    assert.deepStrictEqual(parseFlowLocation(`${windowsFile}:12:3:12:18`), {
      sourcefile: windowsFile,
      startLine: 12,
      startColumn: 3,
      endLine: 12,
      endColumn: 18,
    })
    assert.strictEqual(flowLocationSourceFile(`${windowsFile}:12:3:12:18`), windowsFile)
    assert.strictEqual(flowLocationSourceFile('/work/a:b/demo.ts:12:3:12:18'), '/work/a:b/demo.ts')
  })

  it('rejects incomplete or non-numeric coordinates', () => {
    assert.strictEqual(parseFlowLocation('src/demo.ts:12:3:12'), null)
    assert.strictEqual(parseFlowLocation('src/demo.ts:12:3:12:nope'), null)
    assert.strictEqual(parseFlowLocation('src/demo.ts:12:3:12:'), null)
    assert.strictEqual(parseFlowLocation(':12:3:12:18'), null)
  })
})
