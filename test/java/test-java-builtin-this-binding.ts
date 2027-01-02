import * as assert from 'assert'
import { describe, it } from 'mocha'

const Queue = require('../../src/engine/analyzer/java/common/builtins/queue-builtins')
const ExecutorService = require('../../src/engine/analyzer/java/common/builtins/executorservice-builtins')
const Timer = require('../../src/engine/analyzer/java/common/builtins/timer-builtins')
const List = require('../../src/engine/analyzer/java/common/builtins/list-builtins')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const { FunctionValue } = require('../../src/engine/analyzer/common/value/function')
const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager')

function createTaintedValue(sid: string, qid: string) {
  const val = new ObjectValue('', { sid, qid })
  val.taint.addTag('JAVA_INPUT')
  val.taint.addTraceToTag('JAVA_INPUT', { tag: 'SOURCE: ', file: 'Demo.java', line: 10 })
  val.taint.markSource()
  return val
}

describe('Java builtin static delegation this-binding', function () {
  it('Queue.offer preserves analyzer this-binding and enqueues tainted element', function () {
    const symbolTable = new SymbolTableManager()
    const analyzer = { symbolTable }

    const queue = new ObjectValue('', { sid: 'queue', qid: 'queue' })
    Queue.Queue(queue, [], {}, {}, {})
    const tainted = createTaintedValue('input', 'input')

    assert.doesNotThrow(() => {
      Queue.offer.call(analyzer, { getThisObj: () => queue }, [tainted], {}, { type: 'CallExpression' }, {})
    })

    const polled = Queue.poll.call(analyzer, { getThisObj: () => queue }, [], {}, { type: 'CallExpression' }, {})
    assert.strictEqual(polled?.taint?.isTainted, true)
    assert.deepStrictEqual(polled.taint.getTags(), ['JAVA_INPUT'])
  })

  it('ExecutorService.invokeAny preserves analyzer this-binding and executes Callable tasks', function () {
    const executed: any[] = []
    const analyzer = {
      symbolTable: new SymbolTableManager(),
      buildCallArgs: (_node: any, args: any[]) => args,
      executeCall: (_node: any, fclos: any) => {
        executed.push(fclos)
      },
    }

    const callableObj = new ObjectValue('', { sid: 'task', qid: 'task' })
    const callMethod = new FunctionValue('', { sid: 'call', qid: 'task.call' })
    callableObj.members.set('call', callMethod)

    const taskList = new ObjectValue('', { sid: 'tasks', qid: 'tasks' })
    List.List(taskList, [], {}, {}, {})
    List.add.call(analyzer, { getThisObj: () => taskList }, [callableObj], {}, { type: 'CallExpression' }, {})

    assert.doesNotThrow(() => {
      ExecutorService.invokeAny.call(
        analyzer,
        { getThisObj: () => ({}) },
        [taskList],
        { callstack: [], callsites: [] },
        { type: 'CallExpression' },
        {}
      )
    })

    assert.strictEqual(executed.length, 1)
    assert.strictEqual(executed[0], callMethod)
  })

  it('Timer.scheduleAtFixedRate preserves analyzer this-binding and invokes TimerTask.run', function () {
    const executed: any[] = []
    const analyzer = {
      buildCallArgs: (_node: any, args: any[]) => args,
      executeCall: (_node: any, fclos: any) => {
        executed.push(fclos)
      },
    }

    const timerTask = new ObjectValue('', { sid: 'timerTask', qid: 'timerTask' })
    const runMethod = new FunctionValue('', { sid: 'run', qid: 'timerTask.run' })
    timerTask.members.set('run', runMethod)

    Timer.scheduleAtFixedRate.call(
      analyzer,
      { getThisObj: () => ({}) },
      [timerTask],
      { callstack: [], callsites: [] },
      { type: 'CallExpression' },
      {}
    )

    assert.strictEqual(executed.length, 1)
    assert.strictEqual(executed[0], runMethod)
  })

  it('List.spliterator preserves analyzer this-binding when cloning symbol-table referenced elements', function () {
    const { RAW_TARGET } = require('../../src/engine/analyzer/common/value/symbols')
    const symbolTable = new SymbolTableManager()

    const tainted = createTaintedValue('payload', 'payload')
    const uuid = 'symuuid_spliterator_payload'
    let symbolTableLookups = 0
    const stubSymbolTable = {
      get(id: string) {
        if (id === uuid) {
          symbolTableLookups++
          return tainted
        }
        return symbolTable.get(id)
      },
      has(id: string) {
        return id === uuid || symbolTable.has(id)
      },
      calculateUUID: symbolTable.calculateUUID.bind(symbolTable),
    }

    const wrapper: any = {
      vtype: 'object',
      sid: 'wrapper',
      qid: 'items.0',
      _qid: 'items.0',
      _field: { [RAW_TARGET]: { inner: uuid } },
      taint: { clear() {} },
      clone() {
        return { ...this, _field: this._field, taint: this.taint }
      },
    }

    const list = new ObjectValue('', { sid: 'items', qid: 'items' })
    List.List(list, [], {}, {}, {})
    list.value[0] = wrapper
    list.length = 1

    let spliterator: any
    assert.doesNotThrow(() => {
      spliterator = List.spliterator.call(
        { symbolTable: stubSymbolTable },
        { getThisObj: () => list },
        [],
        {},
        { type: 'CallExpression', loc: { sourcefile: 'Demo.java', start: { line: 1, column: 1 }, end: { line: 1, column: 10 } } },
        { sid: '<test>' }
      )
    })

    assert.strictEqual(symbolTableLookups, 1)
    assert.strictEqual(spliterator.getMisc('precise'), false)
    const buffer = spliterator.getMisc('buffer')
    assert.ok(Array.isArray(buffer) && buffer.length === 1)
    assert.strictEqual(buffer[0]?.sid, 'wrapper')
  })
})
