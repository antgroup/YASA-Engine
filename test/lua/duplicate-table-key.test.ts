import * as assert from 'assert'
import { describe, it } from 'mocha'
import { parseSingleFile } from '../../src/engine/parser/lua/lua-ast-builder'

const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const Checker = require('../../src/checker/quality/lua-duplicate-table-key-checker')

type Finding = {
  checkerId: string
  sourcefile: string
  key: string | number | boolean
  start: { line: number; column: number }
  firstKey: { line: number; column: number }
}

function check(code: string): Finding[] {
  const sourcefile = 'jobs.lua'
  const manager = new ResultManager()
  const astNode = parseSingleFile(code, { sourcefile })
  assert.ok(astNode)
  new Checker(manager).triggerAtStartOfAnalyze({ fileManager: { [sourcefile]: { astNode } } })
  return manager.getFindings().quality
}

describe('lua_duplicate_table_key', () => {
  it('reports each repetition against the original key, including escapes and concatenation', () => {
    const findings = check(String.raw`local t = {
  name = 'a',
  ["n\x61me"] = 'b',
  ['na' .. 'me'] = 'c'
}`)
    assert.strictEqual(findings.length, 2)
    for (const [index, result] of findings.entries()) {
      assert.strictEqual(result.checkerId, 'lua_duplicate_table_key')
      assert.strictEqual(result.sourcefile, 'jobs.lua')
      assert.strictEqual(result.key, 'name')
      assert.deepStrictEqual(result.firstKey, { line: 2, column: 3 })
      assert.deepStrictEqual(result.start, { line: 3 + index, column: 4 })
    }
  })

  it('counts only list fields when assigning implicit keys', () => {
    const findings = check(`return {
  [2] = 'second', tag = true, 'one',
  'two', [1.0] = 'first', 'three'
}`)
    assert.deepStrictEqual(
      findings.map((f) => f.key),
      [2, 1]
    )
    assert.deepStrictEqual(findings[0].firstKey, { line: 2, column: 4 })
    assert.deepStrictEqual(findings[0].start, { line: 3, column: 3 })
    assert.deepStrictEqual(findings[1].firstKey, { line: 2, column: 31 })
  })

  it('matches numeric equivalents and keeps booleans and strings distinct', () => {
    const results = check(`return {
      [0] = 1, [false] = 2, ["0"] = 3, ["false"] = 4, [true] = 5,
      [0x10] = 6, [1] = 7, [-0] = 8, [false] = 9, [16.0] = 10, [true] = 11,
      [-2.5] = 12, [-25e-1] = 13
    }`)
    assert.deepStrictEqual(
      results.map((f) => f.key),
      [0, false, 16, true, -2.5]
    )
  })

  it('checks each nested table and function body independently', () => {
    const results = check(`local function build()
      local rows = { name = "one", child = { name = "two", name = "three" } }
      return { name = rows.name }
    end`)
    assert.deepStrictEqual(
      results.map((f) => f.key),
      ['name']
    )
  })

  it('does not infer values for computed names, calls, nil or imprecise numbers', () => {
    assert.deepStrictEqual(
      check(`return {
      id = 0, [id] = 1, [id] = 2, [record.id] = 3, [record.id] = 4,
      [getKey()] = 5, [getKey()] = 6, [nil] = 7, [nil] = 8,
      [9007199254740992] = 9, [9007199254740993] = 10,
      [1e400] = 11, [2e400] = 12
    }`),
      []
    )
  })

  it('does not count an expanding final call or varargs as a guaranteed element', () => {
    const results = check(`local function rows(...)
      local a = { [1] = 1, ... }
      local b = { [1] = 1, read() }
      local c = { [1] = 1, read(), more = true }
      return { [1] = 1, (read()) }
    end`)
    assert.deepStrictEqual(
      results.map((f) => f.start.line),
      [4, 5]
    )
  })

  it('compares decoded UTF-8 keys without confusing single bytes with multibyte strings', () => {
    const results = check(String.raw`return { ["é"] = 1, ["\xE9"] = 2, ["\xC3\xA9"] = 3 }`)
    assert.deepStrictEqual(
      results.map((f) => f.key),
      ['é']
    )
  })
})
