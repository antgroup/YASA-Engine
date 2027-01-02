import { strict as assert } from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const { processReflectSet, processReflectGet } = require('../../src/engine/analyzer/javascript/common/builtins/reflect-builtins')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const { FunctionValue } = require('../../src/engine/analyzer/common/value/function')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const ASTManager = require('../../src/engine/analyzer/common/ast-manager')
const registry = require('../../src/util/global-registry')
const parser = require('../../src/engine/parser/parser')

describe('Reflect.set on object literals', () => {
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

  const key = (name: string) => new PrimitiveValue('', name, name, 'string')
  const set = (...args: unknown[]) => processReflectSet({}, args, {}, {}, {})
  const get = (box: unknown, name: string) => processReflectGet({}, [box, key(name)], {}, {}, {})

  it('preserves callable values and replaces only the selected property', () => {
    const box = object()
    const old = new FunctionValue('', { sid: 'old' })
    const cb = new FunctionValue('', { sid: 'cb' })
    box.setFieldValue('other', old)
    set(box, key('go'), old)
    const result = set(box, key('go'), cb)
    assert.equal(box.members.get('go'), cb, 'stored callback')
    assert.equal(get(box, 'go'), cb)
    assert.equal(get(box, 'other'), old)
    assert.equal(result.literalType, 'boolean')
    assert.equal(result.value, true)
  })

  it('writes a dotted key as one property and preserves false', () => {
    const box = object()
    const value = new PrimitiveValue('', 'false', false, 'boolean')
    const result = set(box, key('a.b'), value)
    assert.equal(get(box, 'a.b'), value, 'literal key')
    assert.equal(box.members.has('a'), false)
    assert.equal(result.value, true)
  })

  it('keeps the existing fallback for receivers and accessors', () => {
    const value = new FunctionValue('', { sid: 'cb' })
    const box = object()
    assert.equal(set(box, key('go'), value, object()), box)
    const setter = object('{set go(v) {}}')
    assert.equal(set(setter, key('go'), value), setter)
    assert.equal(set(box, key('missing')), undefined)
    assert.equal(get(box, 'missing'), null)
  })
})
