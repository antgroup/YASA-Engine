import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const Analyzer = require('../../src/engine/analyzer/common/analyzer')
const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager')
const globalRegistry = require('../../src/util/global-registry')
const { tryExecuteFirstArgCallee } = require('../../src/engine/analyzer/python/common/callgraph/first-arg-callee-resolver')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const { FunctionValue } = require('../../src/engine/analyzer/common/value/function')

function createMockFunc(name: string, paramNames: string[], boundThis?: any) {
  const fdef = {
    type: 'FunctionDefinition',
    id: { type: 'Identifier', name },
    parameters: paramNames.map((p) => ({
      type: 'VariableDeclaration',
      id: { type: 'Identifier', name: p },
    })),
    _meta: { nodehash: `hash_${name}` },
  }
  const fn: any = new FunctionValue('', { sid: name, qid: name })
  fn.fdef = fdef
  if (boundThis !== undefined) {
    fn._this = boundThis
  }
  return fn
}

function makeCallNode(objectName: string, methodName: string, argCount: number, names?: Array<string | undefined>) {
  const node: any = {
    type: 'CallExpression',
    callee: {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: objectName },
      property: { type: 'Identifier', name: methodName },
    },
    arguments: Array.from({ length: argCount }, (_, i) => ({ type: 'Identifier', name: `arg${i}` })),
  }
  if (names) {
    node.names = names
  }
  return node
}

describe('Python first-arg-callee-resolver', function () {
  let prevSymbolTable: any

  beforeEach(function () {
    prevSymbolTable = globalRegistry.getGlobalSymbolTable()
    globalRegistry.setGlobalSymbolTable(new SymbolTableManager())
  })

  afterEach(function () {
    globalRegistry.setGlobalSymbolTable(prevSymbolTable)
  })

  it('run_in_executor drops the executor argument before callee and passes tail args to callee', function () {
    const loopObj = new ObjectValue('', { sid: 'loop', qid: 'loop' })
    const executorArg = new ObjectValue('', { sid: 'executor', qid: 'executor' })
    const taintedCmd = new ObjectValue('', { sid: 'user_cmd', qid: 'user_cmd' })
    taintedCmd.taint.addTag('PYTHON_INPUT')
    taintedCmd.taint.markSource()
    const extraArg = new ObjectValue('', { sid: 'extra', qid: 'extra' })

    const runCmd = createMockFunc('run_cmd', ['cmd', 'extra'])
    const node = makeCallNode('loop', 'run_in_executor', 4)
    const argvalues = [executorArg, runCmd, taintedCmd, extraArg]
    const callInfo = {
      callArgs: {
        receiver: loopObj,
        node,
        args: argvalues.map((value, index) => ({
          index,
          value,
          node: node.arguments[index],
          kind: 'positional',
        })),
      },
      callsiteNode: node,
    }

    let capturedCallInfo: any
    const analyzer = Object.create(Analyzer.prototype)
    analyzer.executeCall = (_node: any, _fclos: any, _state: any, _scope: any, ci: any) => {
      capturedCallInfo = ci
    }

    const handled = tryExecuteFirstArgCallee(analyzer, {}, node, {}, {}, argvalues, callInfo)
    assert.strictEqual(handled, true)
    assert.strictEqual(capturedCallInfo.callArgs.args.length, 2)
    assert.strictEqual(capturedCallInfo.callArgs.args[0].index, 0)
    assert.strictEqual(capturedCallInfo.callArgs.args[0].value, taintedCmd)
    assert.strictEqual(capturedCallInfo.callArgs.args[1].index, 1)
    assert.strictEqual(capturedCallInfo.callArgs.args[1].value, extraArg)

    const bound = analyzer.bindCallArgs(node, runCmd, runCmd.fdef, capturedCallInfo)
    assert.strictEqual(bound.params[0].name, 'cmd')
    assert.strictEqual(bound.params[0].value, taintedCmd)
    assert.strictEqual(bound.params[1].name, 'extra')
    assert.strictEqual(bound.params[1].value, extraArg)
  })

  it('binds callee method receiver instead of scheduler receiver (asyncio / loop)', function () {
    const asyncioMod = new ObjectValue('', { sid: 'asyncio', qid: 'asyncio' })
    const serviceInstance = new ObjectValue('', { sid: 'svc', qid: 'svc' })
    const payload = new ObjectValue('', { sid: 'payload', qid: 'payload' })
    const methodFclos = createMockFunc('handle', ['self', 'data'], serviceInstance)

    const node = makeCallNode('asyncio', 'to_thread', 2)
    const argvalues = [methodFclos, payload]
    const callInfo = {
      callArgs: {
        receiver: asyncioMod,
        node,
        args: argvalues.map((value, index) => ({
          index,
          value,
          node: node.arguments[index],
          kind: 'positional',
        })),
      },
      callsiteNode: node,
    }

    let capturedCallInfo: any
    const analyzer = Object.create(Analyzer.prototype)
    analyzer.executeCall = (_node: any, _fclos: any, _state: any, _scope: any, ci: any) => {
      capturedCallInfo = ci
    }

    const handled = tryExecuteFirstArgCallee(analyzer, {}, node, {}, {}, argvalues, callInfo)
    assert.strictEqual(handled, true)
    assert.strictEqual(capturedCallInfo.callArgs.receiver, serviceInstance)

    const bound = analyzer.bindCallArgs(node, methodFclos, methodFclos.fdef, capturedCallInfo)
    assert.strictEqual(bound.params[0].name, 'self')
    assert.strictEqual(bound.params[0].value, serviceInstance)
    assert.strictEqual(bound.params[1].name, 'data')
    assert.strictEqual(bound.params[1].value, payload)
  })

  it('does not leak scheduler object as receiver for unbound top-level functions', function () {
    const asyncioMod = new ObjectValue('', { sid: 'asyncio', qid: 'asyncio' })
    const payload = new ObjectValue('', { sid: 'payload', qid: 'payload' })
    const fnFclos = createMockFunc('fetch', ['url'])

    const node = makeCallNode('asyncio', 'to_thread', 2)
    const argvalues = [fnFclos, payload]
    const callInfo = {
      callArgs: {
        receiver: asyncioMod,
        node,
        args: argvalues.map((value, index) => ({
          index,
          value,
          node: node.arguments[index],
          kind: 'positional',
        })),
      },
      callsiteNode: node,
    }

    let capturedCallInfo: any
    const analyzer = Object.create(Analyzer.prototype)
    analyzer.executeCall = (_node: any, _fclos: any, _state: any, _scope: any, ci: any) => {
      capturedCallInfo = ci
    }

    const handled = tryExecuteFirstArgCallee(analyzer, {}, node, {}, {}, argvalues, callInfo)
    assert.strictEqual(handled, true)
    assert.strictEqual(capturedCallInfo.callArgs.receiver, undefined)
  })

  it('preserves keyword argument metadata while reindexing functools.partial tail arguments', function () {
    const functoolsMod = new ObjectValue('', { sid: 'functools', qid: 'functools' })
    const posVal = new ObjectValue('', { sid: 'pos', qid: 'pos' })
    const kwVal = new ObjectValue('', { sid: 'kw', qid: 'kw' })
    const fnFclos = createMockFunc('worker', ['a', 'flag'])

    const node = makeCallNode('functools', 'partial', 3, [undefined, undefined, 'flag'])
    const argvalues = [fnFclos, posVal, kwVal]
    const callInfo = {
      callArgs: {
        receiver: functoolsMod,
        node,
        args: [
          { index: 0, value: fnFclos, node: node.arguments[0], kind: 'positional' },
          { index: 1, value: posVal, node: node.arguments[1], kind: 'positional' },
          { index: 2, value: kwVal, node: node.arguments[2], kind: 'keyword', name: 'flag' },
        ],
      },
      callsiteNode: node,
    }

    let capturedCallInfo: any
    const analyzer = Object.create(Analyzer.prototype)
    analyzer.executeCall = (_node: any, _fclos: any, _state: any, _scope: any, ci: any) => {
      capturedCallInfo = ci
    }

    const handled = tryExecuteFirstArgCallee(analyzer, {}, node, {}, {}, argvalues, callInfo)
    assert.strictEqual(handled, true)
    assert.strictEqual(capturedCallInfo.callArgs.args.length, 2)
    assert.strictEqual(capturedCallInfo.callArgs.args[0].index, 0)
    assert.strictEqual(capturedCallInfo.callArgs.args[1].index, 1)
    assert.strictEqual(capturedCallInfo.callArgs.args[1].kind, 'keyword')
    assert.strictEqual(capturedCallInfo.callArgs.args[1].name, 'flag')
  })
})
