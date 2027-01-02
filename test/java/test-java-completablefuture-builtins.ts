import * as assert from 'assert'
import { describe, it } from 'mocha'

const CompletableFuture = require('../../src/engine/analyzer/java/common/builtins/completablefuture-builtins')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const { FunctionValue } = require('../../src/engine/analyzer/common/value/function')
const { UndefinedValue } = require('../../src/engine/analyzer/common/value/undefine')

function createTaintedValue(sid: string, qid: string) {
  const val = new ObjectValue('', { sid, qid })
  val.taint.addTag('JAVA_INPUT')
  val.taint.addTraceToTag('JAVA_INPUT', { tag: 'SOURCE: ', file: 'AsyncService.java', line: 24 })
  val.taint.markSource()
  return val
}

describe('Java CompletableFuture builtins', function () {
  it('CompletableFuture constructor initializes _result when _this is provided', function () {
    const future = new ObjectValue('', { sid: 'cf', qid: 'cf' })
    const tainted = createTaintedValue('seed', 'seed')

    const initialized = CompletableFuture.CompletableFuture(future, [tainted], {}, {}, {})

    assert.strictEqual(initialized, future)
    assert.strictEqual(future.value._result, tainted)
    assert.deepStrictEqual(future.getMisc('thenFuncsWithContext'), [])
  })

  it('CompletableFuture.join returns computed callback result instead of UndefinedValue', function () {
    const future = new ObjectValue('', { sid: 'cf', qid: 'cf' })
    const tainted = createTaintedValue('computed', 'computed')
    const callback = new FunctionValue('', { sid: 'thenFn', qid: 'thenFn' })
    const callNode = { type: 'CallExpression' }

    future.setMisc('thenFuncsWithContext', [
      {
        scope: { qid: 'scope', value: {} },
        node: callNode,
        fclos: callback,
        state: {},
        argvalues: [],
        callsiteNode: callNode,
      },
    ])

    const analyzer = {
      buildCallArgs: (_node: any, args: any[]) => args,
      executeCall: () => tainted,
    }

    const result = CompletableFuture.join.call(
      analyzer,
      { getThisObj: () => future },
      [],
      {},
      callNode,
      { qid: 'scope', value: {} }
    )

    assert.strictEqual(result, tainted)
    assert.strictEqual(result.taint.isTainted, true)
    assert.deepStrictEqual(result.taint.getTags(), ['JAVA_INPUT'])
  })

  it('CompletableFuture.join returns stored _result from supplyAsync/constructor', function () {
    const future = new ObjectValue('', { sid: 'cf', qid: 'cf' })
    const tainted = createTaintedValue('supplied', 'supplied')
    future.value._result = tainted
    future.setMisc('thenFuncsWithContext', [])

    const analyzer = {
      buildCallArgs: (_node: any, args: any[]) => args,
      executeCall: () => new UndefinedValue(),
    }

    const result = CompletableFuture.join.call(
      analyzer,
      { getThisObj: () => future },
      [],
      {},
      { type: 'CallExpression' },
      { qid: 'scope', value: {} }
    )

    assert.strictEqual(result, tainted)
    assert.strictEqual(result.taint.isTainted, true)
  })

  it('CompletableFuture.get falls back to callback result when _result is UndefinedValue (vtype=undefine)', function () {
    const future = new ObjectValue('', { sid: 'cf', qid: 'cf' })
    const undefResult = new UndefinedValue()
    assert.strictEqual(undefResult.vtype, 'undefine')
    future.value._result = undefResult

    const tainted = createTaintedValue('transformed', 'transformed')
    const callback = new FunctionValue('', { sid: 'applyFn', qid: 'applyFn' })
    const callNode = { type: 'CallExpression' }

    future.setMisc('thenFuncsWithContext', [
      {
        scope: { qid: 'scope', value: {} },
        node: callNode,
        fclos: callback,
        state: {},
        argvalues: [],
        callsiteNode: callNode,
      },
    ])

    const analyzer = {
      buildCallArgs: (_node: any, args: any[]) => args,
      executeCall: () => tainted,
    }

    const result = CompletableFuture.get.call(
      analyzer,
      { getThisObj: () => future },
      [],
      {},
      callNode,
      { qid: 'scope', value: {} }
    )

    assert.strictEqual(result, tainted)
    assert.strictEqual(result.taint.isTainted, true)
  })
})
