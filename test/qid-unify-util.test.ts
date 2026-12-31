import * as assert from 'assert'
import { describe, it } from 'mocha'

import { Graph } from '../src/util/graph'

const {
  qidUnifyForQL: forQL,
  qidUnifyByRemoveAngleAndPrefix: forEngine,
  removeInstanceFromString,
  removeParenthesesFromString,
} = require('../src/util/qid-unify-util')

describe('QidUnifyUtil', () => {
  it('converts path segments to dotted names only for AntQL', () => {
    const qid = '/src/services/orders.find'
    assert.strictEqual(forQL(qid), 'src.services.orders.find')
    assert.strictEqual(forEngine(qid), qid)
    assert.strictEqual(forQL('net/http.Client.Do'), 'net.http.Client.Do')
  })

  it('maps Egg application and context receivers to their AntQL aliases', () => {
    const app = { vtype: 'object', qid: 'Egg.Application.router.get' }
    const ctx = { vtype: 'object', qid: 'Egg.Context.request.body' }
    assert.strictEqual(forQL(app), 'app.router.get')
    assert.strictEqual(forQL(ctx), 'ctx.request.body')
    assert.strictEqual(forEngine(app), app.qid)
    assert.strictEqual(forEngine(ctx), ctx.qid)
  })

  it('removes nested arguments without losing later calls or fields', () => {
    const qid = '/lib/store.open(path.join(root, dir)).read(decode(key)).size'
    assert.strictEqual(removeParenthesesFromString(qid), '/lib/store.open.read.size')
    assert.strictEqual(forQL(qid), 'lib.store.open.read.size')
    assert.strictEqual(forEngine(qid), qid)
  })

  it('removes a Python syslib_from prefix but preserves a member with the same name', () => {
    for (const normalize of [forQL, forEngine]) {
      assert.strictEqual(normalize('<global>.syslib_from.json.loads'), 'json.loads')
      const member = 'pkg.syslib_from.json.loads'
      assert.strictEqual(normalize(member), member)
    }
  })

  it('resolves manager-qualified names to the same package member', () => {
    for (const root of ['packageManager', 'moduleManager', 'fileManager']) {
      const qid = `<global>.${root}.orders.Cart.total`
      assert.strictEqual(forEngine(qid), 'orders.Cart.total')
      assert.strictEqual(forQL(qid), 'orders.Cart.total')
    }
  })

  it('drops redundant block scopes but keeps unrelated _scope members', () => {
    const qid = 'calc.calc_scope.<block_18_4_34_51>.user_scope.price'
    assert.strictEqual(forEngine(qid), 'calc.user_scope.price')
    assert.strictEqual(forQL(qid), 'calc.user_scope.price')
  })

  it('keeps named members across file blocks, temporaries and object literals', () => {
    const qid = '<fileblock_1_30>.settings.__tmp7__.<object_8_12>.theme'
    assert.strictEqual(forEngine(qid), 'settings.theme')
    assert.strictEqual(forQL(qid), 'settings.theme')
  })

  it('returns an empty QID for missing values and symbols without a qualified name', () => {
    for (const normalize of [forQL, forEngine]) {
      assert.strictEqual(normalize(undefined), '')
      assert.strictEqual(normalize({ vtype: 'symbol', sid: 'item' }), '')
    }
  })

  it('uses the short symbol id only for symbols in synthetic scopes', () => {
    const qid = 'orders.<block_2_1_4_2>.item'
    const symbol = { vtype: 'symbol', sid: 'item', qid }
    for (const normalize of [forQL, forEngine]) {
      assert.strictEqual(normalize(symbol), 'item')
      assert.strictEqual(normalize({ ...symbol, vtype: 'object' }), 'orders.item')
      assert.strictEqual(normalize({ ...symbol, qid: 'orders.item' }), 'orders.item')
    }
  })

  it('leaves primitive and uninitialized values opaque to both normalizers', () => {
    const qid = '<global>.items.get(1)'
    for (const vtype of ['primitive', 'uninitialized']) {
      assert.strictEqual(forQL({ vtype, qid }), qid)
      assert.strictEqual(forEngine({ vtype, qid }), qid)
    }
    assert.strictEqual(forQL({ vtype: 'object', qid }), 'items.get')
    assert.strictEqual(forEngine({ vtype: 'object', qid }), 'items.get(1)')
  })

  it('recognizes nested AST location markers on multiple instances', () => {
    const qid = 'Job<instance_<astloc_seq_7>_endtag>.writer<instance_<astloc_seq_8>_endtag>.write'
    assert.strictEqual(forEngine(qid), 'Job.writer.write')
    assert.strictEqual(forQL(qid), 'Job.writer.write')
  })

  it('limits removeInstanceFromString to instance and copy tags', () => {
    const qid =
      '<global>.Cart<instance_cart_1_2_3_4_1_endtag><copied_element_2_endtag>.total<cloned_12345678_0042_endtag>'
    assert.strictEqual(removeInstanceFromString(qid), '<global>.Cart.total<cloned_12345678_0042_endtag>')
    assert.strictEqual(forEngine(qid), 'Cart.total')
    assert.strictEqual(forQL(qid), 'Cart.total')
  })
})

describe('QID normalization in the call graph', () => {
  it('merges method instances without merging methods on other classes', () => {
    const graph = new Graph()
    graph.addNode('shop.Cart<instance_cart_1_2_3_4_1_endtag>.total', {})
    graph.addNode('shop.Cart<instance_cart_5_2_7_4_2_endtag>.total', {})
    graph.addNode('shop.Invoice.total', {})
    assert.strictEqual(graph.nodes.size, 2)
    assert.ok(graph.nodes.has('shop.Cart.total'))
    assert.ok(graph.nodes.has('shop.Invoice.total'))
  })

  it('preserves overloads that share a single AntQL lookup name', () => {
    const graph = new Graph()
    const byId = graph.addNode('Store.find(int)', {})
    const byName = graph.addNode('Store.find(String)', {})
    assert.strictEqual(byId.id, 'Store.find(int)')
    assert.strictEqual(byName.id, 'Store.find(String)')
    assert.strictEqual(forQL(byId.id), 'Store.find')
    assert.strictEqual(forQL(byName.id), 'Store.find')
  })
})
