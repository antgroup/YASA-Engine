import assert from 'node:assert/strict'
import { describe, it } from 'mocha'
import { getFilePathProperties } from '../src/util/loader'

describe('module path properties', () => {
  it('maps nested Windows paths to the same properties as POSIX paths', () => {
    const windows = 'user_admin\\order-history\\ListItems.ts'
    const posix = 'user_admin/order-history/ListItems.ts'
    for (const caseStyle of ['lower', 'upper', 'camel'] as const) {
      assert.deepEqual(getFilePathProperties(windows, { caseStyle }), getFilePathProperties(posix, { caseStyle }))
    }
    assert.deepEqual(getFilePathProperties(windows, { caseStyle: 'lower' }), ['userAdmin', 'orderHistory', 'listItems'])
  })

  it('accepts mixed separators and preserves dots before the extension', () => {
    assert.deepEqual(getFilePathProperties('app/service\\user.v2.js', { caseStyle: 'upper' }), [
      'App',
      'Service',
      'User.v2',
    ])
  })

  it('still validates each path component', () => {
    assert.throws(() => getFilePathProperties('lib\\bad name\\index.js', { caseStyle: 'lower' }), /naming convention/)
  })

  it('passes the original path to custom case handlers', () => {
    const file = 'api\\get-user.js'
    assert.deepEqual(getFilePathProperties(file, { caseStyle: (input) => [input] }), [file])
  })
})
