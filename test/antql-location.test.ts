import * as assert from 'assert'
import * as path from 'path'
import { describe, it } from 'mocha'

const {
  convertQLLocationStringToUastLocation,
  convertQLLocationStringListToUastLocation,
  convertUastLocationToString,
  findUastLocationInList,
} = require('../src/checker/antql/util/location-util')

describe('AntQL source locations', () => {
  const range = { start: { line: 12, column: 3 }, end: { line: 14, column: 9 } }

  it('keeps a Windows drive letter and all four coordinates', () => {
    const sourcefile = 'C:\\project\\demo.ts'
    assert.deepStrictEqual(convertQLLocationStringToUastLocation(`${sourcefile}:12:3:14:9`), { sourcefile, ...range })
  })

  it('matches a serialized location without confusing files on different drives', () => {
    const loc = { sourcefile: 'D:/project/demo.ts', ...range }
    const serialized = convertUastLocationToString(loc)
    assert.strictEqual(serialized, 'D:/project/demo.ts:12:3:14:8')
    const other = 'C:/project/demo.ts:12:3:14:8'
    assert.strictEqual(findUastLocationInList(loc, [other, serialized]), serialized)
  })

  it('preserves embedded colons when a prefix is supplied', () => {
    const relative = 'src/a:b:c.ts'
    const prefix = path.join('workspace', 'project') + path.sep
    const sourcefile = path.join(prefix, relative)
    const text = `${relative}:12:3:14:9`
    assert.deepStrictEqual(convertQLLocationStringListToUastLocation([text], prefix), [{ sourcefile, ...range }])
    const loc = { sourcefile: prefix + relative, ...range }
    assert.strictEqual(findUastLocationInList(loc, [text], prefix), text)
  })

  it('retains line matching and one-column tolerance for ordinary relative paths', () => {
    const loc = { sourcefile: 'demo.ts', ...range }
    const expected = 'demo.ts:12:2:14:8'
    assert.strictEqual(findUastLocationInList(loc, ['demo.ts:11:3:14:9', 'demo.ts:12:1:14:9', expected]), expected)
  })
})
