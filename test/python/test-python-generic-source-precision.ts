import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { beforeEach, describe, it } from 'mocha'

const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const Unit = require('../../src/engine/analyzer/common/value/unit')
const Config = require('../../src/config')
const { execute } = require('../../src/interface/starter')

const RULE_CONFIG_PATH = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_python.json')
const FIXTURE_DIR = path.join(__dirname, 'generic-source-precision-cases')
const UAST_BINARY_PATH = path.join(__dirname, '../../deps/uast4py/uast4py')

type SourceRule = {
  fsig?: string
  path?: string
  args?: string[]
  values?: string[]
  scopeFile?: string
  scopeFunc?: string
  kind?: string[]
}

type RuleConfig = {
  checkerIds: string[]
  sources: {
    FuncCallArgTaintSource: SourceRule[]
    FuncCallReturnValueTaintSource: SourceRule[]
    TaintSource: SourceRule[]
  }
}

type TaintValue = {
  sid: string
  qid: string
  taint: {
    containsTag(tag: string): boolean
  }
}

type SarifResult = {
  sinkInfo?: { sinkRule?: string; sinkAttribute?: string[] }
  locations?: Array<{ physicalLocation?: { artifactLocation?: { uri?: string }; region?: { startLine?: number } } }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: Array<{ location?: { physicalLocation?: { region?: { snippet?: { text?: string } } } } }>
    }>
  }>
}

function loadRuleConfig(): RuleConfig {
  const parsed = JSON.parse(fs.readFileSync(RULE_CONFIG_PATH, 'utf8'))
  assert.ok(Array.isArray(parsed), 'rule_config_python.json must be a JSON array')
  const config = parsed.find((entry: RuleConfig) => entry.checkerIds?.includes('taint_flow_python_input'))
  assert.ok(config, 'taint_flow_python_input rule config must exist')
  return config
}

function withSourceKind(rules: SourceRule[]): any[] {
  return rules.map((rule) => ({ ...rule, kind: ['PYTHON_INPUT'] }))
}

function buildTaintSourceScope(rules: SourceRule[]): any[] {
  return withSourceKind(rules).map((rule) => ({
    ...rule,
    locStart: 'all',
    locEnd: 'all',
  }))
}

function makeCall(parts: string[]): any {
  let callee: any = { type: 'Identifier', name: parts[0] }
  for (let i = 1; i < parts.length; i++) {
    callee = {
      type: 'MemberAccess',
      object: callee,
      property: { type: 'Identifier', name: parts[i] },
    }
  }
  return {
    type: 'CallExpression',
    callee,
    loc: { sourcefile: '/repo/app.py', start: { line: 1, column: 1 }, end: { line: 1, column: 40 } },
  }
}

function makeCallInfo(values: any[]): any {
  return {
    callArgs: {
      args: values.map((value, index) => ({ index, value, kind: 'positional' })),
    },
  }
}

function makeValue(sid: string, qid = sid): TaintValue {
  return new Unit({ vtype: 'symbol', sid, qid })
}

function makeIdentifier(name: string): any {
  return {
    type: 'Identifier',
    name,
    loc: { sourcefile: '/repo/app.py', start: { line: 1, column: 1 }, end: { line: 1, column: 2 } },
  }
}

function uniqueFindings(results: SarifResult[]): Array<{ file: string; line?: number; rule: string; attr: string }> {
  const byKey = new Map<string, { file: string; line?: number; rule: string; attr: string }>()
  for (const result of results) {
    const uri = result.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? ''
    const file = path.basename(uri)
    const line = result.locations?.[0]?.physicalLocation?.region?.startLine
    const rule = result.sinkInfo?.sinkRule ?? ''
    const attr = (result.sinkInfo?.sinkAttribute ?? []).join(',')
    byKey.set(`${file}:${line}:${rule}:${attr}`, { file, line, rule, attr })
  }
  return Array.from(byKey.values()).sort(
    (a, b) => a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0) || a.rule.localeCompare(b.rule)
  )
}

describe('Python generic taint source precision', function () {
  beforeEach(function () {
    BasicRuleHandler.setPreprocessReady(true)
  })

  describe('rule config', function () {
    it('drops unqualified get/execute argument sources and generic path/value identifier sources', function () {
      const config = loadRuleConfig()
      const argFsigs = config.sources.FuncCallArgTaintSource.map((rule) => rule.fsig)
      assert.ok(!argFsigs.includes('get'), 'generic get argument source must be removed')
      assert.ok(!argFsigs.includes('execute'), 'generic execute argument source must be removed')
      assert.ok(argFsigs.includes('set'), 'unrelated existing argument sources stay unchanged')

      const taintPaths = config.sources.TaintSource.map((rule) => rule.path)
      assert.ok(!taintPaths.includes('path'), 'generic path identifier source must be removed')
      assert.ok(!taintPaths.includes('value'), 'generic value identifier source must be removed')
      assert.ok(taintPaths.includes('flask.request'), 'framework request sources stay unchanged')
    })

    it('keeps framework request getter rules as return value sources', function () {
      const config = loadRuleConfig()
      const fsigs = config.sources.FuncCallReturnValueTaintSource.map((rule) => rule.fsig)
      for (const container of ['args', 'form', 'headers', 'cookies', 'files', 'values', 'json']) {
        assert.ok(fsigs.includes(`request.${container}.get`), `missing request.${container}.get`)
        assert.ok(fsigs.includes(`flask.request.${container}.get`), `missing flask.request.${container}.get`)
      }
    })
  })

  describe('source matching', function () {
    it('does not mark arguments of local dict.get or connection.execute as sources', function () {
      const config = loadRuleConfig()
      const rules = withSourceKind(config.sources.FuncCallArgTaintSource)

      const getArg = makeValue('key')
      IntroduceTaint.introduceFuncArgTaintByRuleConfig(
        { vtype: 'symbol', sid: 'settings', qid: '<global>.settings' },
        makeCall(['settings', 'get']),
        makeCallInfo([getArg]),
        rules
      )
      assert.strictEqual(getArg.taint.containsTag('PYTHON_INPUT'), false)

      const executeArg = makeValue('sql')
      IntroduceTaint.introduceFuncArgTaintByRuleConfig(
        { vtype: 'symbol', sid: 'connection', qid: '<global>.connection' },
        makeCall(['connection', 'execute']),
        makeCallInfo([executeArg]),
        rules
      )
      assert.strictEqual(executeArg.taint.containsTag('PYTHON_INPUT'), false)

      // 保留的 set 规则仍会命中，证明上面的否定结果不是因为匹配逻辑整体失效。
      const setKey = makeValue('key')
      const setValue = makeValue('value')
      IntroduceTaint.introduceFuncArgTaintByRuleConfig(
        { vtype: 'symbol', sid: 'headers', qid: '<global>.headers' },
        makeCall(['headers', 'set']),
        makeCallInfo([setKey, setValue]),
        rules
      )
      assert.strictEqual(setKey.taint.containsTag('PYTHON_INPUT'), true)
      assert.strictEqual(setValue.taint.containsTag('PYTHON_INPUT'), true)
    })

    it('marks only framework request getter return values, not local .get() results', function () {
      const config = loadRuleConfig()
      const rules = withSourceKind(config.sources.FuncCallReturnValueTaintSource)

      for (const prefix of ['request', 'flask.request']) {
        for (const container of ['args', 'form', 'headers', 'cookies', 'files', 'values', 'json']) {
          const ret = makeValue('result')
          IntroduceTaint.introduceTaintAtFuncCallReturnValue(
            null,
            makeCall([...prefix.split('.'), container, 'get']),
            ret,
            rules
          )
          assert.strictEqual(
            ret.taint.containsTag('PYTHON_INPUT'),
            true,
            `${prefix}.${container}.get should be a source`
          )
        }
      }

      const localRet = makeValue('result')
      IntroduceTaint.introduceTaintAtFuncCallReturnValue(null, makeCall(['settings', 'get']), localRet, rules)
      assert.strictEqual(localRet.taint.containsTag('PYTHON_INPUT'), false)
    })

    it('does not mark identifiers named path or value as sources', function () {
      const config = loadRuleConfig()
      const sourceScope = buildTaintSourceScope(config.sources.TaintSource)

      for (const name of ['path', 'value']) {
        const res = makeValue(name)
        IntroduceTaint.introduceTaintAtIdentifier(null, null, makeIdentifier(name), res, sourceScope)
        assert.strictEqual(res.taint.containsTag('PYTHON_INPUT'), false, `${name} must not be a source by name`)
      }

      // 保留的通用路径与框架路径仍能命中。
      const headers = makeValue('headers')
      IntroduceTaint.introduceTaintAtIdentifier(null, null, makeIdentifier('headers'), headers, sourceScope)
      assert.strictEqual(headers.taint.containsTag('PYTHON_INPUT'), true)

      const flaskRequest = makeValue('request', '<global>.flask.request')
      IntroduceTaint.introduceTaintAtIdentifier(null, null, makeIdentifier('request'), flaskRequest, sourceScope)
      assert.strictEqual(flaskRequest.taint.containsTag('PYTHON_INPUT'), true)
    })
  })

  describe('python scanner integration', function () {
    it('reports framework request flows but no local get/execute/path/value findings', async function () {
      if (!fs.existsSync(UAST_BINARY_PATH)) {
        this.skip()
        return
      }
      this.timeout(60000)
      const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-python-source-precision-'))
      const configSnapshot = {
        checkerIds: Array.isArray(Config.checkerIds) ? [...Config.checkerIds] : Config.checkerIds,
        checkerPackIds: Array.isArray(Config.checkerPackIds) ? [...Config.checkerPackIds] : Config.checkerPackIds,
        ruleConfigFile: Config.ruleConfigFile,
        maindir: Config.maindir,
        maindirPrefix: Config.maindirPrefix,
        reportDir: Config.reportDir,
        analyzer: Config.analyzer,
        language: Config.language,
        entryPointMode: Config.entryPointMode,
        single: Config.single,
      }
      try {
        await execute(null, [
          FIXTURE_DIR,
          '--ruleConfigFile',
          RULE_CONFIG_PATH,
          '--report',
          reportDir,
          '--analyzer',
          'PythonAnalyzer',
          '--checkerPackIds',
          'taint-flow-python-default',
          '--uastSDKPath',
          path.join(__dirname, '../../deps'),
        ])
        const reportPath = path.join(reportDir, 'report.sarif')
        assert.ok(fs.existsSync(reportPath), 'expected SARIF report with framework request findings')
        const sarif = JSON.parse(fs.readFileSync(reportPath, 'utf8'))
        const results: SarifResult[] = sarif.runs?.flatMap((run: any) => run.results ?? []) ?? []
        const findings = uniqueFindings(results)

        for (const file of [
          'local_dict_get.py',
          'local_connection_execute.py',
          'local_attribute_path.py',
          'local_comprehension_value.py',
        ]) {
          assert.deepStrictEqual(
            findings.filter((finding) => finding.file === file),
            [],
            `${file} must not produce findings`
          )
        }

        const flaskGetters = findings.filter((finding) => finding.file === 'flask_request_getters.py')
        assert.deepStrictEqual(
          flaskGetters.map((finding) => [finding.rule, finding.line, finding.attr]),
          [
            ['open', 7, 'PythonPathTraversal'],
            ['open', 13, 'PythonPathTraversal'],
            ['open', 19, 'PythonPathTraversal'],
            ['requests.get', 25, 'PythonSSRF'],
            ['cursor.execute', 30, 'PythonSqlInjection'],
          ]
        )

        const flaskModule = findings.filter((finding) => finding.file === 'flask_module_request.py')
        assert.deepStrictEqual(
          flaskModule.map((finding) => [finding.rule, finding.line, finding.attr]),
          [['open', 6, 'PythonPathTraversal']]
        )

        const requestParam = findings.filter((finding) => finding.file === 'framework_request_param.py')
        assert.deepStrictEqual(
          requestParam.map((finding) => [finding.rule, finding.line, finding.attr]),
          [
            ['open', 9, 'PythonPathTraversal'],
            ['open', 15, 'PythonPathTraversal'],
          ]
        )
        assert.strictEqual(findings.length, 8)
      } finally {
        Object.assign(Config, configSnapshot)
        fs.rmSync(reportDir, { recursive: true, force: true })
      }
    })
  })
})
