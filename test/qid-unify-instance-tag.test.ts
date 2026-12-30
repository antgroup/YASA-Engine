import assert from 'node:assert/strict'
import { describe, it } from 'mocha'
import QidUnifyUtil from '../src/util/qid-unify-util'

describe('QidUnifyUtil tag cleanup', () => {
  it('strips instance tags whose file name contains dots', () => {
    const qid = 'pkg.OrderService<instance_order.controller_1_2_3_4_5_endtag>.create'
    assert.equal(QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(qid), 'pkg.OrderService.create')
  })

  it('strips copied and cloned tags containing dots', () => {
    const qid = 'pkg.OrderService<instance_order.test_1_2_endtag>.create<copied_a.b_1_endtag><cloned_1.2_endtag>'
    assert.equal(QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(qid), 'pkg.OrderService.create')
  })

  it('keeps ordinary qualified names unchanged', () => {
    const qid = 'pkg.OrderService.create'
    assert.equal(QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(qid), qid)
  })
})
