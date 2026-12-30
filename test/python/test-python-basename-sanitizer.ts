import { describe, it, before, after } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'

const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const { SymbolValue } = require('../../src/engine/analyzer/common/value/symbolic')
const { addElementToBuffer } = require('../../src/engine/analyzer/java/common/builtins/buffer')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')
const PythonDefaultTaintChecker = require('../../src/checker/taint/python/python-default-taint-checker')
const TestTaintChecker = require('../../src/checker/taint/test-taint-checker')

const RULE_CONFIG_PATH = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_python.json')
const SOURCE_FILE = '/tmp/python-basename-sanitizer/example.py'

type AstNode = {
  type: string
  [key: string]: any
}

const BASENAME_SANITIZERS = [
  { id: 'PY_SANITIZER_BASENAME', fsig: 'os.path.basename' },
  { id: 'PY_SANITIZER_BASENAME_POSIX', fsig: 'posixpath.basename' },
  { id: 'PY_SANITIZER_BASENAME_NT', fsig: 'ntpath.basename' },
]
const SANITIZER_IDS = BASENAME_SANITIZERS.map((sanitizer) => sanitizer.id)
const PATH_TRAVERSAL_SINK_FSIGS = [
  'open',
  'pathlib.Path.write_text',
  'shutil.move',
  'os.rename',
  'os.remove',
  'Flask.send_from_directory',
  'aiofiles.open',
]

let originalRuleConfigFile: string
let originalTraceStrategy: string | undefined
let pythonRuleBlock: any

function loc(line: number): Record<string, any> {
  return { sourcefile: SOURCE_FILE, start: { line, column: 0 }, end: { line, column: 0 } }
}

function identifier(name: string, line = 1): AstNode {
  return { type: 'Identifier', name, loc: loc(line) }
}

function literal(value: string, line = 1): AstNode {
  return { type: 'Literal', value, loc: loc(line) }
}

function member(object: AstNode, name: string, line = 1): AstNode {
  return { type: 'MemberAccess', object, property: identifier(name, line), computed: false, loc: loc(line) }
}

function call(callee: AstNode, args: AstNode[], line = 1): AstNode {
  return { type: 'CallExpression', callee, arguments: args, loc: loc(line) }
}

function buildMemberChain(fsig: string, line = 1): AstNode {
  return fsig.split('.').reduce(
    (current: AstNode | null, segment: string) => {
      return current ? member(current, segment, line) : identifier(segment, line)
    },
    null as AstNode | null
  ) as AstNode
}

function makeStringValue(name: string): any {
  return new SymbolValue('<test>', { sid: name, qid: name })
}

function makeSource(tagName: string, line: number): any {
  const sourceNode = member(member(identifier('request', line), 'args', line), 'name', line)
  const source = new SymbolValue('<test>', { sid: 'name', qid: 'name', ast: sourceNode })
  IntroduceTaint.markTaintSource(source, { path: sourceNode, kind: tagName })
  return source
}

function applyBasename(source: any, fsig: string, line: number): any {
  const callNode = call(buildMemberChain(fsig, line), [identifier('name', line)], line)
  const callInfo = { callArgs: { args: [{ index: 0, value: source, kind: 'positional' }] } }
  const fclos = { qid: fsig, sid: fsig }
  const ret = makeStringValue(`${fsig}(name)`)
  ret.taint.markSource()
  addElementToBuffer(ret, source)
  ret.setMisc('pass-in', [source])
  const allSanitizers = SanitizerChecker.findAllSanitizers()
  SanitizerChecker.checkAddOrDeleteFunctionCallSanitizer(allSanitizers, callNode, fclos, ret, callInfo, null, [])
  return ret
}

function joinWithValue(value: any, line: number): any {
  const ret = makeStringValue(`os.path.join(BASE, value)@${line}`)
  ret.taint.markSource()
  addElementToBuffer(ret, value)
  ret.setMisc('pass-in', [value])
  return ret
}

function makeOpenSink(value: any, line: number): { node: AstNode; fclos: any; callInfo: any } {
  return {
    node: call(identifier('open', line), [value, literal('w', line)], line),
    fclos: { qid: '<builtin>.open', sid: '<builtin>.open' },
    callInfo: { callArgs: { args: [{ index: 0, value, kind: 'positional' }] } },
  }
}

function describeMatchedIds(findings: any[]): string[][] {
  return findings.map((finding) => (finding.matchedSanitizerTags || []).map((tag: any) => tag.id).sort())
}

describe('Python basename sanitizer', () => {
  before(() => {
    originalRuleConfigFile = Config.ruleConfigFile
    originalTraceStrategy = Config.taintTraceOutputStrategy
    Config.ruleConfigFile = RULE_CONFIG_PATH
    Config.taintTraceOutputStrategy = 'full'
    BasicRuleHandler.initRules()
    BasicRuleHandler.setPreprocessReady(true)
    SanitizerChecker.sanitizerMap = undefined
    SanitizerChecker.matchSanitizerResultMap.clear()
    const rules = BasicRuleHandler.getRules()
    assert.ok(Array.isArray(rules) && rules.length === 1, 'rule_config_python.json should contain one rule block')
    pythonRuleBlock = rules[0]
  })

  after(() => {
    Config.ruleConfigFile = originalRuleConfigFile
    Config.taintTraceOutputStrategy = originalTraceStrategy
  })

  it('declares basename sanitizers and binds them to Python path traversal sinks', () => {
    const ruleConfig = JSON.parse(fs.readFileSync(RULE_CONFIG_PATH, 'utf8'))
    assert.ok(Array.isArray(ruleConfig) && ruleConfig.length === 1)
    const block = ruleConfig[0]
    assert.ok(Array.isArray(block.sanitizers), 'sanitizers should be a flat array')
    const sanitizersById = new Map(block.sanitizers.map((sanitizer: any) => [sanitizer.id, sanitizer]))
    assert.strictEqual(block.sanitizers.length, BASENAME_SANITIZERS.length)
    for (const expected of BASENAME_SANITIZERS) {
      const sanitizer: any = sanitizersById.get(expected.id)
      assert.ok(sanitizer, `missing sanitizer ${expected.id}`)
      assert.strictEqual(sanitizer.fsig, expected.fsig)
      assert.strictEqual(sanitizer.sanitizerType, 'FunctionCallSanitizer')
      assert.strictEqual(sanitizer.sanitizerScenario, 'SANITIZER.FILTER_BY_FUNCTIONCALL')
    }

    const sinks = block.sinks.FuncCallTaintSink
    const pathSinks = sinks.filter((sink: any) => sink.attribute === 'PythonPathTraversal')
    assert.deepStrictEqual(pathSinks.map((sink: any) => sink.fsig).sort(), [...PATH_TRAVERSAL_SINK_FSIGS].sort())
    for (const sink of pathSinks) {
      assert.deepStrictEqual(
        [...sink.sanitizerIds].sort(),
        [...SANITIZER_IDS].sort(),
        `unexpected sanitizerIds on ${sink.fsig}`
      )
    }
    for (const sink of sinks.filter((item: any) => item.attribute !== 'PythonPathTraversal')) {
      assert.strictEqual(sink.sanitizerIds, undefined, `non-path sink ${sink.fsig} should not list basename sanitizers`)
    }
  })

  it('matches the three basename call forms and leaves other path calls unmatched', () => {
    const allSanitizers = SanitizerChecker.findAllSanitizers()
    const callInfo = { callArgs: { args: [{ index: 0, value: makeStringValue('name'), kind: 'positional' }] } }
    for (const expected of BASENAME_SANITIZERS) {
      const node = call(buildMemberChain(expected.fsig, 10), [identifier('name', 10)], 10)
      const matched = SanitizerChecker.findMatchedSanitizerOfFunctionCall(
        allSanitizers,
        node,
        { qid: expected.fsig },
        null,
        callInfo
      )
      assert.deepStrictEqual(
        matched.map((sanitizer: any) => sanitizer.id),
        [expected.id]
      )
    }
    for (const fsig of ['os.path.join', 'os.path.dirname', 'pathlib.Path.resolve', 'basename']) {
      const callee = fsig.includes('.') ? buildMemberChain(fsig, 11) : identifier(fsig, 11)
      const node = call(callee, [identifier('name', 11)], 11)
      const matched = SanitizerChecker.findMatchedSanitizerOfFunctionCall(
        allSanitizers,
        node,
        { qid: fsig },
        null,
        callInfo
      )
      assert.strictEqual(matched.length, 0, `${fsig} should not be treated as a basename sanitizer`)
    }
  })

  it('marks production path traversal findings as sanitized only when basename is applied', () => {
    const runProductionChecker = (flowValue: any, line: number): any[] => {
      const checker = new PythonDefaultTaintChecker(new ResultManager())
      const rule = checker.checkerRuleConfigContent.sinks.FuncCallTaintSink.find((item: any) => item.fsig === 'open')
      assert.ok(rule, 'open path traversal sink rule should be loaded')
      const sink = makeOpenSink(flowValue, line)
      const matched = checker.findArgsAndAddNewFinding(sink.node, sink.callInfo, sink.fclos, rule, { callstack: [] })
      assert.strictEqual(matched, true)
      return checker.resultManager.getFindings().taintflow || []
    }

    for (const expected of BASENAME_SANITIZERS) {
      const source = makeSource('PYTHON_INPUT', 5)
      const sanitized = applyBasename(source, expected.fsig, 10)
      // Mimic the analyzer materializing language tags on intermediate call results.
      sanitized.taint.addTag('PYTHON_INPUT')
      const joined = joinWithValue(sanitized, 12)
      joined.taint.addTag('PYTHON_INPUT')
      const findings = runProductionChecker(joined, 20)
      assert.strictEqual(findings.length, 1)
      assert.deepStrictEqual(describeMatchedIds(findings), [[expected.id]])
    }

    const rawFindings = runProductionChecker(joinWithValue(makeSource('PYTHON_INPUT', 6), 13), 21)
    assert.strictEqual(rawFindings.length, 1)
    assert.deepStrictEqual(describeMatchedIds(rawFindings), [[]])
  })

  it('deduplicates sanitizer tags inherited across multiple tainted parent values', () => {
    const source = makeSource('PYTHON_INPUT', 5)
    const sanitized = applyBasename(source, 'os.path.basename', 10)
    sanitized.taint.addTag('PYTHON_INPUT')
    const joined = joinWithValue(sanitized, 12)
    joined.taint.addTag('PYTHON_INPUT')
    const checker = new PythonDefaultTaintChecker(new ResultManager())
    const rule = checker.checkerRuleConfigContent.sinks.FuncCallTaintSink.find((item: any) => item.fsig === 'open')
    const sink = makeOpenSink(joined, 20)
    const args = BasicRuleHandler.prepareArgs(sink.callInfo, sink.fclos, rule)
    const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
    const results = SanitizerChecker.findTagAndMatchedSanitizer(
      sink.node,
      sink.fclos,
      args,
      null,
      'PYTHON_INPUT',
      true,
      sanitizers
    )
    assert.ok(Array.isArray(results) && results.length > 1, 'expected multiple tainted nodes in the value graph')
    for (const result of results) {
      assert.deepStrictEqual(
        result.matchedSanitizerTags.map((tag: any) => tag.id),
        ['PY_SANITIZER_BASENAME']
      )
    }
  })

  it('suppresses sanitized findings while keeping unsanitized ones in the rule regression checker', () => {
    const runRegressionChecker = (flowValue: any, line: number): any[] => {
      const resultManager = new ResultManager()
      const checker = new TestTaintChecker(resultManager)
      checker.checkerRuleConfigContent = { ...pythonRuleBlock, checkerIds: ['taint_flow_test'] }
      const sink = makeOpenSink(flowValue, line)
      checker.checkSinkAtFunctionCall(sink.node, sink.fclos, sink.callInfo, { callstack: [] })
      return resultManager.getFindings().taintflow || []
    }

    for (const expected of BASENAME_SANITIZERS) {
      const testSource = makeSource('TEST', 5)
      const sanitized = applyBasename(testSource, expected.fsig, 10)
      assert.strictEqual(runRegressionChecker(joinWithValue(sanitized, 12), 20).length, 0)
    }

    const rawFindings = runRegressionChecker(joinWithValue(makeSource('TEST', 6), 13), 21)
    assert.strictEqual(rawFindings.length, 1)
    assert.deepStrictEqual(describeMatchedIds(rawFindings), [[]])
  })
})
