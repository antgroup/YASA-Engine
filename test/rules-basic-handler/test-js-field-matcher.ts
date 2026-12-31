import { strict as assert } from 'node:assert'
import { describe, it } from 'mocha'

const JsChecker = require('../../src/checker/taint/js/js-taint-checker')
const EggChecker = require('../../src/checker/taint/js/egg-taint-checker')
const ExpressChecker = require('../../src/checker/taint/js/express/express-taint-checker')

describe('JavaScript field rule matching', () => {
  for (const Checker of [JsChecker, EggChecker, ExpressChecker]) {
    it(`resolves a call once per rule list in ${Checker.name}`, () => {
      const checker = Object.create(Checker.prototype)
      const rules = [{ fsig: 'orders.read' }, { fsig: 'orders.list' }, { fsig: 'orders.create' }]
      checker.checkerRuleConfigContent = { sinks: { FuncCallTaintSink: rules } }
      const seen: string[] = []
      checker.getObj = (fn: { qid: string }) => {
        seen.push(fn.qid)
        return fn.qid
      }
      const node = { callee: { type: 'MemberAccess', property: { name: 'print' } } }
      for (const qid of ['label.print', 'price.print']) {
        checker.checkByFieldMatch(node, { qid }, undefined, {})
      }
      assert.deepEqual(seen, ['label.print', 'price.print'])
    })
  }

  it('accepts the source or resolved method name and keeps receiver boundaries', () => {
    const { createFieldMatcher } = require('../../src/checker/taint/js/field-matcher')
    const matches = createFieldMatcher('alias', 'store.orders(id).read')
    assert.ok(matches('orders.alias'))
    assert.ok(matches('orders.read'))
    assert.ok(matches('store.*'))
    assert.ok(matches('store.orders.read'))
    assert.ok(matches('orders'))
    assert.ok(!matches('orders.write'))
    assert.ok(!matches('order.read'))
    assert.ok(!matches('tore.orders.read'))
  })

  it('preserves unqualified calls and skips unresolved names', () => {
    const { createFieldMatcher } = require('../../src/checker/taint/js/field-matcher')
    assert.ok(createFieldMatcher('print', 'logger')('logger.log'))
    assert.ok(createFieldMatcher('read', 'orders.read')('orders'))
    assert.ok(!createFieldMatcher('read', undefined)('orders.read'))
  })
})
