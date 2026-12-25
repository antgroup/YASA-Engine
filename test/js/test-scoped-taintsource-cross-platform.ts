import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
const { execute } = require('../../src/interface/starter')
const Config = require('../../src/config')
const CommonUtil = require('../../src/util/common-util')
const SourceUtil = require('../../src/checker/taint/common-kit/source-util')
const MemberSource = require('../../src/checker/taint/js/source-util-for-egg')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')

// Fixtures are parsed by YASA, never imported or executed as JavaScript.
async function scan(single: boolean, scopeFunc: string, checker = 'taint_flow_js_input', sourcePath = 'input') {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-scoped-source-'))
  const target = path.join(root, 'target.js')
  const code = `const child_process = require('child_process');
function vulnerableHandler(input) {
  child_process.exec(${sourcePath});
}
function safeHandler(input) {
  child_process.exec(${sourcePath});
}
module.exports = { vulnerableHandler, safeHandler };
`
  try {
    fs.writeFileSync(target, code, 'utf8')
    const rules = path.join(root, 'rules.json')
    const sources = [{ path: sourcePath, scopeFile: '/target.js', scopeFunc }]
    if (scopeFunc === 'all') sources.push({ path: 'other', scopeFile: 'target.js', scopeFunc })
    fs.writeFileSync(rules, JSON.stringify([{
      checkerIds: [checker],
      entrypoints: ['vulnerableHandler', 'safeHandler'].map(functionName => ({ filePath: '/target.js', functionName })),
      sources: { TaintSource: sources },
      sinks: { FuncCallTaintSink: [{ fsig: 'child_process.exec', args: ['0'] }] },
    }]), 'utf8')
    Object.assign(Config, { single: false, dumpCG: false, dumpAllCG: false, dumpAST: false, dumpAllAST: false,
      checkerIds: [], checkerPackIds: [], ruleConfigFile: '', language: undefined, analyzer: undefined,
      reportDir: '', entryPointMode: 'ONLY_CUSTOM' })
    const findings = await execute(null, [single ? target : root, ...(single ? ['--single'] : []),
      '--language', 'javascript', '--checkerIds', checker, '--ruleConfigFile', rules,
      '--entrypointMode', 'ONLY_CUSTOM', '--report', path.join(root, 'report')])
    return findings?.taintflow || []
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
}

describe('Cross-platform scoped TaintSource', function () {
  this.timeout(120000)
  for (const single of [false, true]) {
    it(`introduces a function source only in vulnerableHandler (${single ? 'single' : 'directory'})`, async () => {
      const findings = await scan(single, 'vulnerableHandler')
      assert.strictEqual(findings.length, 1)
      assert.strictEqual(findings[0].node?.loc?.start?.line ?? findings[0].loc?.start?.line, 3)
    })
  }
  it('fills every file-scoped rule after revisiting an already resolved rule', () => {
    const oldPrefix = Config.maindirPrefix
    try {
      Config.maindirPrefix = 'C:\\project'
      const sourceScope = { complete: false, fillLineValues: [], value: [
        { path: 'input', scopeFile: '/target.js', scopeFunc: 'all', locStart: 'all', locEnd: 'all' },
        { path: 'other', scopeFile: 'target.js', scopeFunc: 'all' },
      ] }
      CommonUtil.fillSourceScope({ ast: { node: { id: { name: 'handler' }, name: 'handler',
        loc: { sourcefile: 'C:\\project\\target.js', start: { line: 1 }, end: { line: 5 } } } } }, sourceScope)
      assert.strictEqual(sourceScope.value[1].locStart, 'all')
      assert.strictEqual(sourceScope.value[1].locEnd, 'all')
    } finally { Config.maindirPrefix = oldPrefix }
  })
  it('introduces a file source in both functions', async () => {
    assert.strictEqual((await scan(false, 'all')).length, 2)
  })
  it('resolves function scopes for Express', async () => {
    assert.strictEqual((await scan(false, 'vulnerableHandler', 'taint_flow_express_input')).length, 1)
  })
  it('respects function and file scopes for member sources', async () => {
    assert.strictEqual((await scan(true, 'vulnerableHandler', 'taint_flow_js_input', 'input.value')).length, 1)
  })
  for (const [prefix, file, scoped] of [
    ['C:\\project', 'C:\\project\\nested\\target.js', 'nested/target.js'],
    ['C:/project', 'C:/project/nested/target.js', '/nested/target.js'],
    ['/project', '/project/nested/target.js', 'target.js'],
    ['C:\\project\\target.js', 'C:\\project\\target.js', '/target.js'],
    ['/project/target.js', '/project/target.js', 'target.js'],
  ]) {
    it(`normalizes ${file} with scope ${scoped}`, () => {
      const oldPrefix = Config.maindirPrefix
      try {
        Config.maindirPrefix = prefix
        const sourceScope = { complete: false, fillLineValues: [], value: [
          { path: 'input', scopeFile: scoped, scopeFunc: 'handler' },
        ] }
        CommonUtil.fillSourceScope({ ast: { node: { id: { name: 'handler' },
          loc: { sourcefile: file, start: { line: 2 }, end: { line: 6 } } } } }, sourceScope)
        assert.strictEqual(sourceScope.value[0].locStart, 2)
      } finally { Config.maindirPrefix = oldPrefix }
    })
  }
  it('does not match a different basename or directory suffix', () => {
    assert.strictEqual(CommonUtil.matchesScopedSourceFile('C:\\project\\not-target.js', '/target.js'), false)
    assert.strictEqual(CommonUtil.matchesScopedSourceFile('C:/project/notnested/target.js', 'nested/target.js'), false)
  })
  it('guards missing sourcefile in both identifier branches and member sources', () => {
    BasicRuleHandler.setPreprocessReady(true)
    for (const [locStart, locEnd, scopeFunc] of [['all', 'all', 'all'], [1, 5, 'handler']]) {
      const value = new PrimitiveValue('', 'input', 'input', 'string')
      const scope = [{ path: 'input', kind: 'JS_INPUT', scopeFile: '/target.js', scopeFunc, locStart, locEnd }]
      SourceUtil.introduceTaintAtIdentifier(null, {}, { name: 'input', loc: { start: { line: 2 }, end: { line: 2 } } }, value, scope)
      assert.strictEqual(value.taint.containsTag('JS_INPUT'), false)
      const member = new PrimitiveValue('', 'input.value', 'input.value', 'string')
      MemberSource.introduceTaintAtMemberAccess(member, [{ ...scope[0], path: 'input.value' }], { loc: {} })
      assert.strictEqual(member.taint.containsTag('JS_INPUT'), false)
    }
  })
})
