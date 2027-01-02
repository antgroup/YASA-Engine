/**
 * JS/Express/Egg/Go Checker triggerAtIdentifier 克隆污点回写与 GoAnalyzer 去重回归测试
 *
 * 覆盖问题：
 * 1. JsTaintChecker / EggTaintChecker / ExpressTaintChecker / GoHttpTaintChecker 调用
 *    IntroduceTaint.introduceTaintAtIdentifier(...) 时未将返回的克隆实例回写到 info.res，
 *    导致全局标识符源在第二行读取时丢失独立 SOURCE 位置。
 * 2. GoAnalyzer.processIdentifier 在调用 super.processIdentifier（内部已执行 checkAtIdentifier）后
 *    又以临时对象 `{ res }` 重复触发第二次 checkAtIdentifier 并忽略 info.res 变更。
 */
import { describe, it } from 'mocha'
import * as assert from 'assert'

const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const { SymbolValue } = require('../../src/engine/analyzer/common/value/symbolic')
const JsTaintChecker = require('../../src/checker/taint/js/js-taint-checker')
const EggTaintChecker = require('../../src/checker/taint/js/egg-taint-checker')
const ExpressTaintChecker = require('../../src/checker/taint/js/express/express-taint-checker')
const GoHttpTaintChecker = require('../../src/checker/taint/go/go-http-taint-checker')
const GoAnalyzer = require('../../src/engine/analyzer/golang/common/go-analyzer')
const Analyzer = require('../../src/engine/analyzer/common/analyzer')

function makeIdNode(name: string, file: string, line: number): any {
  return {
    type: 'Identifier',
    name,
    loc: {
      sourcefile: file,
      start: { line, column: 1 },
      end: { line, column: 1 + name.length },
    },
  }
}

function makeDummyAnalyzer(): any {
  const table = new Map<string, any>()
  return {
    symbolTable: {
      get: (k: string) => table.get(k),
      set: (k: string, v: any) => table.set(k, v),
      register: (v: any) => {
        if (v?.uuid) table.set(v.uuid, v)
      },
    },
  }
}

describe('triggerAtIdentifier cloned value writeback & GoAnalyzer deduplication', function () {
  const origPreprocessReady = BasicRuleHandler.getPreprocessReady()
  const origAnalyzer = Config.analyzer

  afterEach(function () {
    BasicRuleHandler.setPreprocessReady(origPreprocessReady)
    Config.analyzer = origAnalyzer
  })

  for (const spec of [
    { name: 'JsTaintChecker', Ctor: JsTaintChecker, analyzerName: 'JavaScriptAnalyzer', tag: 'JS_INPUT' },
    { name: 'EggTaintChecker', Ctor: EggTaintChecker, analyzerName: 'EggAnalyzer', tag: 'EGG_INPUT' },
    { name: 'ExpressTaintChecker', Ctor: ExpressTaintChecker, analyzerName: 'JavaScriptAnalyzer', tag: 'EXPRESS_INPUT' },
    { name: 'GoHttpTaintChecker', Ctor: GoHttpTaintChecker, analyzerName: 'GoAnalyzer', tag: 'GO_INPUT' },
  ]) {
    it(`${spec.name} writes back cloned taint value to info.res on distinct-line global identifier reads`, function () {
      BasicRuleHandler.setPreprocessReady(true)
      Config.analyzer = spec.analyzerName

      const checker = new spec.Ctor({})
      checker.sourceScope.value = [
        { path: 'cookie', kind: spec.tag, scopeFile: 'all', scopeFunc: 'all', locStart: 'all', locEnd: 'all' },
      ]

      const analyzer = makeDummyAnalyzer()
      const sym = new SymbolValue('global.cookie', { sid: 'cookie', qid: 'global.cookie' })
      const info1 = { res: sym }
      checker.triggerAtIdentifier(analyzer, { ast: {} }, makeIdNode('cookie', '/app.js', 5), {}, info1)
      assert.strictEqual(info1.res.taint.getTrace(spec.tag)?.[0]?.line, 5)

      const info2 = { res: info1.res }
      checker.triggerAtIdentifier(analyzer, { ast: {} }, makeIdNode('cookie', '/app.js', 20), {}, info2)
      assert.notStrictEqual(info2.res, info1.res, `${spec.name} must write cloned instance back to info.res`)
      assert.strictEqual(info2.res.taint.getTrace(spec.tag)?.[0]?.line, 20)
      assert.strictEqual(info1.res.taint.getTrace(spec.tag)?.[0]?.line, 5)
    })
  }

  it('GoAnalyzer.processIdentifier delegates to super.processIdentifier without duplicate checkAtIdentifier', function () {
    const origSuper = Analyzer.prototype.processIdentifier
    let superCalls = 0
    let extraCheckCalls = 0
    const updatedVal = new SymbolValue('req_clone', { sid: 'req', qid: 'req_clone' })
    Analyzer.prototype.processIdentifier = function () {
      superCalls++
      return updatedVal
    }
    try {
      const fakeGo = Object.create(GoAnalyzer.prototype)
      fakeGo.checkerManager = {
        checkAtIdentifier: () => {
          extraCheckCalls++
        },
      }
      const res = fakeGo.processIdentifier({ qid: 'main' }, makeIdNode('req', '/main.go', 12), {})
      assert.strictEqual(superCalls, 1)
      assert.strictEqual(extraCheckCalls, 0, 'GoAnalyzer must not invoke checkAtIdentifier a second time')
      assert.strictEqual(res, updatedVal, 'GoAnalyzer must preserve info.res returned by super.processIdentifier')
    } finally {
      Analyzer.prototype.processIdentifier = origSuper
    }
  })
})
