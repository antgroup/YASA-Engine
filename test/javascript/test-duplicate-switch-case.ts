import * as assert from 'assert'
import { describe, it } from 'mocha'
import type { CompileUnit } from '../../src/types/uast'

const { parseSingleFile } = require('../../src/engine/parser/javascript/js-ast-builder')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const Checker = require('../../src/checker/quality/js-duplicate-switch-case-checker')

function check(files: Record<string, string>) {
  const manager = new ResultManager()
  const fileManager: Record<string, { astNode: CompileUnit }> = {}
  const sourceCodeCache = new Map<string, string[]>()
  for (const [sourcefile, code] of Object.entries(files)) {
    fileManager[sourcefile] = { astNode: parseSingleFile(code, { sourcefile }) }
    sourceCodeCache.set(sourcefile, code.split('\n'))
  }
  new Checker(manager).triggerAtStartOfAnalyze({ fileManager, sourceCodeCache })
  return manager.getFindings().quality
}

describe('js_duplicate_switch_case', () => {
  it('reports each duplicate once and points to the first case in an exported TS function', () => {
    const results = check({
      'days.ts': `export function days(n: number) {
  switch (n) {
    case 0x7: return 'week'
    case 6 + 1: return 'again'
    default: return 'other'
    case 7: return 'also'
  }
}`,
    })
    assert.strictEqual(results.length, 2)
    for (const [index, result] of results.entries()) {
      assert.strictEqual(result.checkerId, 'js_duplicate_switch_case')
      assert.strictEqual(result.sourcefile, 'days.ts')
      assert.deepStrictEqual(result.firstCase, { line: 3, column: 10 })
      assert.deepStrictEqual(result.start, { line: index === 0 ? 4 : 6, column: 10 })
    }
  })

  it('uses strict equality for numbers, strings, booleans and null, including signed zero', () => {
    const results = check({
      'values.js': `switch (x) {
        case 0: case false: case '0': case null:
        case -0: case null: case false:
        case 1: case '1': case true: case 'true':
      }`,
    })
    assert.strictEqual(results.length, 3)
    for (const result of results) {
      assert.strictEqual(result.firstCase.line, 2)
      assert.strictEqual(result.start.line, 3)
    }
  })

  it('compares cooked strings and constant expressions without running application code', () => {
    const results = check({
      'labels.js': "switch (x) { case 'abc': case '\\x61bc': case `abc`: case 'a' + 'bc': case 8: case 2 ** 3: }",
    })
    assert.strictEqual(results.length, 4)
  })

  it('keeps fall-through groups, nested switches, sibling switches and files independent', () => {
    const results = check({
      'a.js': `switch (x) {
        case 1: case 2:
          switch (y) {
            case 1: case 2: case 1: break
          }
      }
      switch (z) { case 1: break }`,
      'b.js': 'switch (x) { case 1: case 1: break }',
    })
    assert.strictEqual(results.length, 2)
    assert.strictEqual(results[0].firstCase.line, 4)
    assert.strictEqual(results[1].sourcefile, 'b.js')
  })

  it('does not compare raw template escapes with cooked string values', () => {
    assert.deepStrictEqual(
      check({
        'templates.js': "switch (x) { case `\\x61`: case '\\\\x61': case `a${value}`: case `a${value}`: }",
      }),
      []
    )
  })

  it('skips dynamic expressions, regex objects, bigint literals and NaN', () => {
    assert.deepStrictEqual(
      check({
        'dynamic.js': `switch (x) {
        case next(): case next(): case obj.id: case obj.id:
        case a: case a: case x++: case x++:
        case /abc/: case /abc/: case 'abc':
        case 1n: case 1: case '1':
        case 0 / 0: case 0 / 0: default: break
      }`,
      }),
      []
    )
  })
})
