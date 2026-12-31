/**
 * Go source 规则 Identifier 裸调用的 calleeType 匹配单元测试。
 *
 * 回归点：同包裸函数调用（如 Save(dataDir, &Config{})）不能命中带接收者类型
 * （如 *gorm.DB）的 source 规则；真正的 receiver 方法调用、可解析包路径的包级
 * 函数以及通配符规则仍需正常命中。
 */
import { describe, it, beforeEach, afterEach } from 'mocha'
import * as assert from 'assert'

const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const {
  introduceFuncArgTaintByRuleConfig,
  introduceTaintAtFuncCallReturnValue,
} = require('../../src/checker/taint/common-kit/source-util')

const SOURCE_FILE = '/tmp/go-source-calletype/main.go'

// Go parser 对 `*gorm.DB` 注入的类型 AST：
//   PointerType { element: MemberAccess { object: Identifier "gorm", property: Identifier "DB" } }
const GORM_DB_POINTER_AST = {
  type: 'PointerType',
  element: {
    type: 'MemberAccess',
    object: { type: 'Identifier', name: 'gorm' },
    property: { type: 'Identifier', name: 'DB' },
  },
}

function loc(line = 1): any {
  return { sourcefile: SOURCE_FILE, start: { line, column: 1 }, end: { line, column: 10 } }
}

function identifier(name: string, line = 1): any {
  return { type: 'Identifier', name, loc: loc(line) }
}

function member(object: any, propertyName: string, line = 1): any {
  return { type: 'MemberAccess', object, property: identifier(propertyName, line), loc: loc(line) }
}

function call(callee: any, line = 1): any {
  return { type: 'CallExpression', callee, arguments: [], loc: loc(line) }
}

function makeValue(name: string): any {
  const node = identifier(name)
  return new PrimitiveValue('', name, name, 'string', 'Identifier', loc(), node)
}

function makeCallInfo(...values: any[]): any {
  return {
    callArgs: {
      args: values.map((value, index) => ({ index, value, kind: 'positional' })),
    },
  }
}

function makePackageScope(sid: string, name: string, qid?: string): any {
  return {
    vtype: 'package',
    sid,
    name,
    qid: qid ?? `<global>.packageManager.${sid}`,
  }
}

function makeGoFunctionFclos(sid: string, pkg: any, extra: Record<string, any> = {}): any {
  return {
    vtype: 'fclos',
    sid,
    qid: `${pkg.qid}.${sid}`,
    parent: pkg,
    ...extra,
  }
}

function makeGormReceiver(): any {
  return {
    vtype: 'symbol',
    sid: 'db',
    rtype: GORM_DB_POINTER_AST,
  }
}

function makeGormMethodFclos(receiver: any, methodName = 'Save'): any {
  return {
    vtype: 'symbol',
    sid: methodName,
    parent: receiver,
    object: receiver,
    rtype: { type: undefined, definiteType: GORM_DB_POINTER_AST, vagueType: methodName },
  }
}

function hasSourceMark(value: any): boolean {
  return Boolean(value?.taint?.hasTags?.()) || Boolean(value?.taint?.hasTraces?.())
}

const MAIN_PACKAGE = makePackageScope('example.com/app', 'main')

describe('Go source Identifier 裸调用 calleeType 匹配', () => {
  const originalLanguage = Config.language

  beforeEach(() => {
    Config.language = 'golang'
    BasicRuleHandler.setPreprocessReady(true)
  })

  afterEach(() => {
    Config.language = originalLanguage
  })

  it('正例：*gorm.DB Save 规则不匹配同包裸函数 Save(dataDir)', () => {
    const dataDir = makeValue('dataDir')
    const fclos = makeGoFunctionFclos('Save', MAIN_PACKAGE)
    const rules = [{ fsig: 'Save', calleeType: '*gorm.DB', args: ['0'], kind: 'GO_INPUT' }]

    introduceFuncArgTaintByRuleConfig(undefined, call(identifier('Save'), 22), makeCallInfo(dataDir), rules, fclos)

    assert.strictEqual(hasSourceMark(dataDir), false)
  })

  it('负样本：db.Save(input) 的 MemberAccess 调用仍命中 *gorm.DB Save 规则', () => {
    const input = makeValue('input')
    const receiver = makeGormReceiver()
    const fclos = makeGormMethodFclos(receiver)
    const rules = [{ fsig: 'Save', calleeType: '*gorm.DB', args: ['0'], kind: 'GO_INPUT' }]

    introduceFuncArgTaintByRuleConfig(
      receiver,
      call(member(identifier('db'), 'Save'), 28),
      makeCallInfo(input),
      rules,
      fclos
    )

    assert.strictEqual(hasSourceMark(input), true)
  })

  it('正例：*gorm.DB ReadFile 返回规则不匹配同包裸函数 ReadFile(path)', () => {
    const content = makeValue('content')
    const fclos = makeGoFunctionFclos('ReadFile', MAIN_PACKAGE)
    const rules = [{ fsig: 'ReadFile', calleeType: '*gorm.DB', values: ['0'], kind: 'GO_INPUT' }]

    introduceTaintAtFuncCallReturnValue(fclos, call(identifier('ReadFile'), 43), content, rules)

    assert.strictEqual(hasSourceMark(content), false)
  })

  it('负样本：db.Save(input) 的返回值仍命中 *gorm.DB 返回规则', () => {
    const ret = makeValue('ret')
    const receiver = makeGormReceiver()
    const fclos = makeGormMethodFclos(receiver)
    const rules = [{ fsig: 'Save', calleeType: '*gorm.DB', values: ['0'], kind: 'GO_INPUT' }]

    introduceTaintAtFuncCallReturnValue(fclos, call(member(identifier('db'), 'Save'), 28), ret, rules)

    assert.strictEqual(hasSourceMark(ret), true)
  })

  it('负样本：使用 *gorm.DB 接收者的绑定方法值仍命中 *gorm.DB 规则', () => {
    const input = makeValue('input')
    const receiver = makeGormReceiver()
    const fclos = makeGormMethodFclos(receiver)
    const rules = [{ fsig: 'Save', calleeType: '*gorm.DB', args: ['0'], kind: 'GO_INPUT' }]

    introduceFuncArgTaintByRuleConfig(undefined, call(identifier('Save'), 50), makeCallInfo(input), rules, fclos)

    assert.strictEqual(hasSourceMark(input), true)
  })

  it('负样本：包路径规则 encoding/json Unmarshal 仍命中同包解析出的包级函数', () => {
    const data = makeValue('data')
    const fclos = makeGoFunctionFclos('Unmarshal', makePackageScope('encoding/json', 'json'))
    const rules = [{ fsig: 'Unmarshal', calleeType: 'encoding/json', args: ['0'], kind: 'GO_INPUT' }]

    introduceFuncArgTaintByRuleConfig(undefined, call(identifier('Unmarshal'), 30), makeCallInfo(data), rules, fclos)

    assert.strictEqual(hasSourceMark(data), true)
  })

  it('正例：encoding/xml 规则不匹配 encoding/json 包函数 Unmarshal', () => {
    const data = makeValue('data')
    const fclos = makeGoFunctionFclos('Unmarshal', makePackageScope('encoding/json', 'json'))
    const rules = [{ fsig: 'Unmarshal', calleeType: 'encoding/xml', args: ['0'], kind: 'GO_INPUT' }]

    introduceFuncArgTaintByRuleConfig(undefined, call(identifier('Unmarshal'), 30), makeCallInfo(data), rules, fclos)

    assert.strictEqual(hasSourceMark(data), false)
  })

  it('正例：带包名的包路径规则 http 匹配 net/http 包级函数 ParseCookie', () => {
    const ret = makeValue('ret')
    const fclos = makeGoFunctionFclos('ParseCookie', makePackageScope('net/http', 'http'))
    const rules = [{ fsig: 'ParseCookie', calleeType: 'http', values: ['0'], kind: 'GO_INPUT' }]

    introduceTaintAtFuncCallReturnValue(fclos, call(identifier('ParseCookie'), 36), ret, rules)

    assert.strictEqual(hasSourceMark(ret), true)
  })

  it('负样本：io/ioutil 返回规则不匹配 os 包函数 ReadFile', () => {
    const ret = makeValue('ret')
    const fclos = makeGoFunctionFclos('ReadFile', makePackageScope('os', 'os'))
    const rules = [{ fsig: 'ReadFile', calleeType: 'io/ioutil', values: ['0'], kind: 'GO_INPUT' }]

    introduceTaintAtFuncCallReturnValue(fclos, call(identifier('ReadFile'), 40), ret, rules)

    assert.strictEqual(hasSourceMark(ret), false)
  })

  it('正例：qid 还原的本地子包路径 github.com/foo/bar/internal/config 可命中', () => {
    const data = makeValue('data')
    const pkg = makePackageScope(
      '%dir_config',
      'config',
      '<global>.packageManager.github.com/foo/bar.%dir_internal.%dir_config'
    )
    const fclos = makeGoFunctionFclos('Unmarshal', pkg)
    const rules = [
      { fsig: 'Unmarshal', calleeType: 'github.com/foo/bar/internal/config', args: ['0'], kind: 'GO_INPUT' },
    ]

    introduceFuncArgTaintByRuleConfig(undefined, call(identifier('Unmarshal'), 48), makeCallInfo(data), rules, fclos)

    assert.strictEqual(hasSourceMark(data), true)
  })

  it('正例：未知接收者类型 http.Header 不匹配同包裸函数 Get', () => {
    const ret = makeValue('ret')
    const fclos = makeGoFunctionFclos('Get', MAIN_PACKAGE)
    const rules = [{ fsig: 'Get', calleeType: 'http.Header', values: ['0'], kind: 'GO_INPUT' }]

    introduceTaintAtFuncCallReturnValue(fclos, call(identifier('Get'), 52), ret, rules)

    assert.strictEqual(hasSourceMark(ret), false)
  })

  it('通配符与空 calleeType 保持原有匹配（同包裸函数仍命中）', () => {
    const dataWildcard = makeValue('dataWildcard')
    const fclos = makeGoFunctionFclos('Save', MAIN_PACKAGE)
    introduceFuncArgTaintByRuleConfig(
      undefined,
      call(identifier('Save'), 60),
      makeCallInfo(dataWildcard),
      [{ fsig: 'Save', calleeType: '*', args: ['0'], kind: 'GO_INPUT' }],
      fclos
    )
    assert.strictEqual(hasSourceMark(dataWildcard), true)

    const dataEmpty = makeValue('dataEmpty')
    introduceFuncArgTaintByRuleConfig(
      undefined,
      call(identifier('Save'), 61),
      makeCallInfo(dataEmpty),
      [{ fsig: 'Save', calleeType: '', args: ['0'], kind: 'GO_INPUT' }],
      fclos
    )
    assert.strictEqual(hasSourceMark(dataEmpty), true)
  })

  it('非 Go 语言保持原有仅按函数名匹配的行为', () => {
    Config.language = 'java'
    const data = makeValue('data')
    const fclos = makeGoFunctionFclos('Save', MAIN_PACKAGE)
    const rules = [{ fsig: 'Save', calleeType: '*gorm.DB', args: ['0'], kind: 'GO_INPUT' }]

    introduceFuncArgTaintByRuleConfig(undefined, call(identifier('Save'), 70), makeCallInfo(data), rules, fclos)

    assert.strictEqual(hasSourceMark(data), true)
  })
})
