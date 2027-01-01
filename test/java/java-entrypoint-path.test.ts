import * as assert from 'assert'
import * as path from 'path'
import { describe, it } from 'mocha'

const JavaChecker = require('../../src/checker/taint/java/java-taint-abstract-checker')

function matches(sourcefile: string, filePath: string, packageName = 'demo.Service'): number {
  const owner = {
    logicalQid: 'demo.Service',
    ast: { node: { loc: { sourcefile } } },
    members: new Map([['handle', { vtype: 'fclos' }]]),
  }
  const analyzer = { classMap: new Map([['demo.Service', 1]]), symbolTable: new Map([[1, owner]]) }
  const checker = Object.create(JavaChecker.prototype)
  return checker.resolveAllMatchingEntryPoints({ filePath, packageName }, analyzer, 'handle').length
}

describe('Java entrypoint paths', () => {
  const file = path.resolve('src', 'demo', 'Service.java')

  it('matches slash-separated rules against native paths', () => {
    assert.strictEqual(matches(file, '/demo/Service.java'), 1)
    assert.strictEqual(matches(file, file.split(path.sep).join('/')), 1)
    assert.strictEqual(matches(file, 'demo/Service.java'), 1)
  })

  it('treats backslashes as separators only on Windows', () => {
    const expected = process.platform === 'win32' ? 1 : 0
    assert.strictEqual(matches('/src/demo/Service.java', 'demo\\Service.java'), expected)
    assert.strictEqual(matches('/src/demo\\Service.java', 'demo/Service.java'), expected)
    assert.strictEqual(matches('/src/demo\\Service.java', 'demo\\Service.java'), 1)
  })

  it('rejects partial directory and filename suffixes', () => {
    assert.strictEqual(matches('/src/notdemo/Service.java', 'demo/Service.java'), 0)
    assert.strictEqual(matches(file, 'vice.java'), 0)
    assert.strictEqual(matches(file, 'Service.java'), 1)
  })

  it('keeps directory, case and owner constraints', () => {
    assert.strictEqual(matches(file, file), 1)
    assert.strictEqual(matches(file, '/other/Service.java'), 0)
    assert.strictEqual(matches(file, '/demo/service.java'), 0)
    assert.strictEqual(matches(file, file, 'demo.Other'), 0)
  })
})
