import { strict as assert } from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const { processVisitArray } = require('../../src/engine/analyzer/javascript/common/builtins/array-builtins')
const { FunctionValue } = require('../../src/engine/analyzer/common/value/function')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const ASTManager = require('../../src/engine/analyzer/common/ast-manager')
const { getGlobalASTManager, setGlobalASTManager } = require('../../src/util/global-registry')
const parser = require('../../src/engine/parser/parser')

describe('Array visitor arguments', () => {
  let previous: unknown
  beforeEach(() => {
    previous = getGlobalASTManager()
    setGlobalASTManager(new ASTManager())
  })
  afterEach(() => {
    setGlobalASTManager(previous)
  })

  const callback = new FunctionValue('', { sid: 'visit' })

  function visit(array: any, execute = processVisitArray) {
    const analyzer = Object.create(JsAnalyzer.prototype)
    analyzer.executeCall = (_node: any, fn: any, _state: any, _scope: any, info: any) => {
      assert.equal(fn, callback)
      return info.callArgs.args.map((arg: any) => arg.value)
    }
    return execute.call(analyzer, { parent: array }, [callback], {}, { arguments: [] }, {})
  }

  it('keeps the original array and numeric indices across gaps', () => {
    const array = new ObjectValue('', { sid: 'items' })
    const item = new FunctionValue('', { sid: 'element' })
    for (const key of ['7', '2', '02', 'label', '-1', '4294967295']) array.setFieldValue(key, item)
    const calls = visit(array)
    assert.equal(calls.length, 2, 'indexed elements')
    assert.deepEqual(calls.map((args: any[]) => args[1].value), [2, 7])
    for (const [value, index, original] of calls) {
      assert.equal(value, item)
      assert.equal(index.literalType, 'number')
      assert.equal(original, array)
    }
  })

  function literal(method: string) {
    const file = 'visit.js'
    const cache = new Map([[file, [`[null,,3].${method}(visit)`]]])
    const node = parser.parseSingleFile(file, { language: 'javascript' }, cache).body[0].expression.callee.object
    const analyzer = Object.create(JsAnalyzer.prototype)
    analyzer.processInstruction = analyzer.processLiteral
    return analyzer.processObjectExpression(new ObjectValue('', { sid: 'scope' }), node, {})
  }

  it('visits explicit null but skips the literal hole for each shared method', () => {
    for (const method of ['forEach', 'some', 'every']) {
      const array = literal(method)
      const execute = array.members.get('prototype')?.members.get(method)?.runtime?.execute
      assert.equal(execute, processVisitArray, 'literal visitor')
      const calls = visit(array, execute)
      assert.deepEqual(calls.map(([v, i]: any[]) => [v.value, i.value]), [[null, 0], [3, 2]])
    }
  })

  it('leaves empty arrays and unrelated literal methods alone', () => {
    assert.deepEqual(visit(new ObjectValue('', { sid: 'empty' })), [])
    assert.ok(!literal('map').members.get('prototype'))
  })
})
