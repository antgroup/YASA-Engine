import { strict as assert } from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const Initializer = require('../../src/engine/analyzer/javascript/common/js-initializer')
const { UndefinedValue } = require('../../src/engine/analyzer/common/value/undefine')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const { FunctionValue } = require('../../src/engine/analyzer/common/value/function')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const ASTManager = require('../../src/engine/analyzer/common/ast-manager')
const registry = require('../../src/util/global-registry')
const parser = require('../../src/engine/parser/parser')

describe('Object.assign', () => {
  let previous: unknown
  beforeEach(() => {
    previous = registry.getGlobalASTManager()
    registry.setGlobalASTManager(new ASTManager())
  })
  afterEach(() => {
    registry.setGlobalASTManager(previous)
  })

  function object(code = '{}') {
    const cache = new Map([['demo.js', [`(${code})`]]])
    const ast = parser.parseSingleFile('demo.js', { language: 'javascript' }, cache).body[0].expression
    return new ObjectValue('', { sid: 'box', ast })
  }

  function assign(...args: any[]) {
    const scope = new ObjectValue('', { sid: 'global' })
    Initializer.introduceGlobalBuiltin(scope)
    const method = scope.members.get('Object').members.get('assign')
    assert.ok(method?.runtime?.execute, 'Object.assign registration')
    return method.runtime.execute(method, args)
  }

  it('returns the target and copies dotted keys without cloning nested values', () => {
    const target = object()
    const source = object("{'a.b': {}, enabled: false}")
    const child = object()
    const flag = new PrimitiveValue('', 'false', false, 'boolean')
    source.setFieldValue(['a.b'], child)
    source.setFieldValue('enabled', flag)
    assert.equal(assign(target, source), target)
    assert.equal(target.members.get('a.b'), child)
    assert.equal(target.members.has('a'), false)
    assert.equal(target.members.get('enabled'), flag)
  })

  it('overwrites left to right and preserves unrelated members', () => {
    const target = object()
    const first = object()
    const last = object()
    const old = new FunctionValue('', { sid: 'old' })
    const latest = new FunctionValue('', { sid: 'latest' })
    target.setFieldValue('keep', old)
    first.setFieldValue('go', old)
    first.setFieldValue('other', latest)
    last.setFieldValue('go', latest)
    const nil = new PrimitiveValue('', 'null', null, 'null')
    assert.equal(assign(target, first, nil, new UndefinedValue(), last), target)
    assert.equal(target.members.get('go'), latest)
    assert.equal(target.members.get('keep'), old)
    assert.equal(target.members.get('other'), latest)
    assert.equal(first.members.get('go'), old)
    assert.equal(assign(target), target)
  })

  it('avoids partial writes for unsupported sources and targets', () => {
    const source = object()
    source.setFieldValue('go', new FunctionValue('', { sid: 'go' }))
    for (const code of ['[]', '{get x(){return 1}}', '{[key]: 1}', '{__proto__: null}']) {
      const target = object()
      const unsupported = object(code)
      assert.equal(assign(target, source, unsupported).vtype, 'undefine')
      assert.equal(target.members.has('go'), false)
      assert.equal(assign(unsupported, source).vtype, 'undefine')
      assert.equal(unsupported.members.has('go'), false)
    }
  })
})
