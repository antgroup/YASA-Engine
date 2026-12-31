import { strict as assert } from 'node:assert'
import { describe, it } from 'mocha'
import { DataflowWriterContext, getCurrentWriterContext } from '../src/engine/analyzer/common/dataflow-writer-context'
import {
  getCurrentExecutorResultBuffer,
  getCurrentExecutorWriterContext,
} from '../src/engine/analyzer/common/entrypoint/entrypoint-executor'
import { runWithExecutorContext } from '../src/engine/analyzer/common/entrypoint/executor-context'
import { createEmptyLocalResultBuffer } from '../src/engine/analyzer/common/local-result-buffer'
import Unit = require('../src/engine/analyzer/common/value/unit')

const config = require('../src/config')
const {
  createCallsiteContext,
  runWithCallsiteContext,
  pushCallsiteFrame,
  getCurrentCallsiteId,
} = require('../src/engine/analyzer/common/entrypoint/current-entrypoint')

function createContext() {
  return { writerContext: new DataflowWriterContext(), resultBuffer: createEmptyLocalResultBuffer() }
}

describe('entry point writer context', () => {
  it('restores the outer writer and result buffer when a nested scope throws', () => {
    const outer = createContext()
    const inner = createContext()
    assert.equal(getCurrentWriterContext(), undefined)
    runWithExecutorContext(outer, () => {
      assert.equal(getCurrentWriterContext(), outer.writerContext)
      assert.equal(getCurrentExecutorResultBuffer(), outer.resultBuffer)
      assert.throws(() => {
        runWithExecutorContext(inner, () => {
          assert.equal(getCurrentWriterContext(), inner.writerContext)
          assert.equal(getCurrentExecutorResultBuffer(), inner.resultBuffer)
          throw new Error('inner failed')
        })
      }, /inner failed/)
      assert.equal(getCurrentWriterContext(), outer.writerContext)
      assert.equal(getCurrentExecutorWriterContext(), outer.writerContext)
      assert.equal(getCurrentExecutorResultBuffer(), outer.resultBuffer)
    })
    assert.equal(getCurrentWriterContext(), undefined)
    assert.equal(getCurrentExecutorResultBuffer(), undefined)
  })

  it('keeps asynchronous work bound to its originating executor', async () => {
    const contexts = [createContext(), createContext()]
    await Promise.all(contexts.map((context) =>
      runWithExecutorContext(context, async () => {
        await Promise.resolve()
        assert.equal(getCurrentWriterContext(), context.writerContext)
        assert.equal(getCurrentExecutorResultBuffer(), context.resultBuffer)
      }),
    ))
    assert.equal(getCurrentWriterContext(), undefined)
  })

  it('reads the active call site for each new unit and respects explicit overrides', () => {
    const previous = config.dataflowDb
    try {
      const options = { qid: 'orders.price', sid: 'price', vtype: 'object', _skipRegister: true }
      config.dataflowDb = true
      runWithCallsiteContext(createCallsiteContext(), () => {
        pushCallsiteFrame('orders.js:3')
        const first = new Unit(options)
        assert.equal(first._callsite, getCurrentCallsiteId())
        pushCallsiteFrame('helper.js:8')
        const second = new Unit(options)
        assert.notEqual(second._callsite, first._callsite)
        assert.equal(second._callsite, getCurrentCallsiteId())
        assert.equal(new Unit({ ...options, _callsite: 'explicit' })._callsite, 'explicit')
        config.dataflowDb = false
        assert.equal(new Unit(options)._callsite, null)
      })
    } finally {
      config.dataflowDb = previous
    }
  })
})
