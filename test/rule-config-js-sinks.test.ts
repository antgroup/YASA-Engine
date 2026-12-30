import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { describe, it } from 'mocha'

const config = require('../src/config')
const Analyzer = require('../src/engine/analyzer/javascript/common/js-analyzer')

const RULE_CONFIG_PATH = path.resolve(__dirname, '../resource/example-rule-config/rule_config_js.json')
const FIXTURE_FILE = '/tmp/rule-config-js-sinks-fixture.js'

type FuncCallTaintSink = {
  args: Array<string | number>
  attribute?: string
  fsig: string
}

type JsRuleConfig = {
  checkerIds: string[]
  sources: {
    TaintSource: Array<{ path: string }>
  }
  sinks: {
    FuncCallTaintSink: FuncCallTaintSink[]
  }
}

type Finding = {
  ruleName: string
}

function loadJsRuleConfig(): JsRuleConfig {
  const ruleConfigs = JSON.parse(fs.readFileSync(RULE_CONFIG_PATH, 'utf8')) as JsRuleConfig[]
  assert.ok(Array.isArray(ruleConfigs))
  const jsRuleConfig = ruleConfigs.find((ruleConfig) => ruleConfig.checkerIds?.includes('taint_flow_js_input'))
  assert.ok(jsRuleConfig, 'rule_config_js.json 应包含 taint_flow_js_input 配置')
  return jsRuleConfig
}

async function analyzeJavaScript(code: string): Promise<Finding[]> {
  config.analyzer = 'JavaScriptAnalyzer'
  config.language = 'javascript'
  config.entryPointMode = 'BOTH'
  config.checkerIds = ['taint_flow_js_input']
  config.ruleConfigFile = RULE_CONFIG_PATH

  const analyzer = new Analyzer({
    ...config,
    analyzer: 'JavaScriptAnalyzer',
    language: 'javascript',
    checkerIds: ['taint_flow_js_input'],
    checkers: { taint_flow_js_input: true },
    mode: { intra: true },
    sanity: true,
    ruleConfigFile: RULE_CONFIG_PATH,
  })
  const result = await analyzer.analyzeSingleFile(code, FIXTURE_FILE)
  return ((result && result.taintflow) || []) as Finding[]
}

describe('JavaScript example rule config sinks', () => {
  it('keeps JSON.stringify out of NodejsDeserializationGadget while other sinks remain', () => {
    const ruleConfig = loadJsRuleConfig()
    const sinks = ruleConfig.sinks.FuncCallTaintSink
    assert.ok(Array.isArray(sinks) && sinks.length > 0)

    assert.equal(
      sinks.some((sink) => sink.fsig === 'JSON.stringify'),
      false,
      'JSON.stringify 不应再出现在 FuncCallTaintSink 中'
    )
    assert.deepEqual(
      sinks
        .filter((sink) => sink.attribute === 'NodejsDeserializationGadget')
        .map((sink) => sink.fsig)
        .sort(),
      ['YAML.stringify', 'msgpack.encode']
    )

    const attributesOf = (fsig: string): Array<string | undefined> =>
      sinks.filter((sink) => sink.fsig === fsig).map((sink) => sink.attribute)

    assert.deepEqual(
      sinks.find((sink) => sink.fsig === 'node-serialize.unserialize'),
      {
        args: ['0'],
        attribute: 'NodejsModuleDeserialize',
        fsig: 'node-serialize.unserialize',
      }
    )
    assert.ok(attributesOf('eval').includes('NodejsExec'))
    assert.ok(attributesOf('child_process.exec').includes('NodejsExec'))
    assert.ok(attributesOf('child_process.exec').includes('NodejsCommandInjection'))
    assert.ok(attributesOf('dangerouslySetInnerHTML').includes('NodejsXSS'))
    assert.ok(attributesOf('v-html').includes('NodejsXSS'))
    assert.ok(attributesOf('[innerHTML]').includes('NodejsXSS'))
    assert.ok(attributesOf('res.send').includes('NodejsResponseWrite'))

    assert.ok(
      ruleConfig.sources.TaintSource.some((source) => source.path === 'JSON.parse'),
      'JSON.parse source 不在本次改动范围内'
    )
  })

  it('does not report JSON.stringify serialization as a deserialization gadget', async function () {
    this.timeout(60000)
    const findings = await analyzeJavaScript(`
function persist() {
  const value = localStorage.getItem('preference')
  localStorage.setItem('preference', JSON.stringify(value))
  console.log(JSON.stringify(JSON.parse(value ?? '[]')))
  const quote = (entry) => JSON.stringify(entry)
  return quote(value)
}
`)
    const serializationFindings = findings.filter(
      (finding) =>
        finding.ruleName.includes('JSON.stringify') || finding.ruleName.includes('NodejsDeserializationGadget')
    )
    assert.deepEqual(
      serializationFindings,
      [],
      `JSON.stringify 不应命中 NodejsDeserializationGadget，实际：${JSON.stringify(serializationFindings)}`
    )
  })

  it('keeps eval and the remaining serialization-gadget sinks reporting', async function () {
    this.timeout(60000)
    const findings = await analyzeJavaScript(`
function run() {
  const value = localStorage.getItem('command')
  eval(value)
  YAML.stringify(value)
  msgpack.encode(value)
}
`)
    const ruleNames = findings.map((finding) => finding.ruleName)

    assert.ok(
      ruleNames.some((name) => name.startsWith('eval\n') && name.includes('NodejsExec')),
      `eval 应继续命中 NodejsExec，实际：${JSON.stringify(ruleNames)}`
    )
    assert.ok(
      ruleNames.some((name) => name.startsWith('YAML.stringify\n') && name.includes('NodejsDeserializationGadget')),
      `YAML.stringify 应保持原有 sink 行为，实际：${JSON.stringify(ruleNames)}`
    )
    assert.ok(
      ruleNames.some((name) => name.startsWith('msgpack.encode\n') && name.includes('NodejsDeserializationGadget')),
      `msgpack.encode 应保持原有 sink 行为，实际：${JSON.stringify(ruleNames)}`
    )
    assert.equal(
      ruleNames.some((name) => name.startsWith('JSON.stringify')),
      false
    )
  })
})
