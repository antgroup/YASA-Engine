import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { describe, it } from 'mocha'

const config = require('../src/config')
const Analyzer = require('../src/engine/analyzer/javascript/common/js-analyzer')

const RULE_CONFIG_PATH = path.resolve(__dirname, '../resource/example-rule-config/rule_config_js.json')
const FIXTURE_FILE = '/tmp/rule-config-js-ssrf-sinks-fixture.js'

type SinkRule = {
  args: Array<string | number>
  attribute?: string
  fsig: string
}

type JsRuleConfig = {
  checkerIds: string[]
  sinks: {
    FuncCallTaintSink: SinkRule[]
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

function names(findings: Finding[]): string {
  return findings.map((finding) => finding.ruleName.split('\n')[0]).join(', ')
}

describe('JS SSRF sinks only inspect the URL argument', () => {
  it('narrows wide NodejsSSRF sink rules to the URL argument', () => {
    const sinks = loadJsRuleConfig().sinks.FuncCallTaintSink
    for (const fsig of ['fetch', 'node-fetch', 'request', 'http.request', 'axios.get', 'axios.post']) {
      const matches = sinks.filter((sink) => sink.attribute === 'NodejsSSRF' && sink.fsig === fsig)
      assert.ok(matches.length > 0, `缺少 ${fsig} 的 NodejsSSRF 规则`)
      for (const rule of matches) {
        assert.deepEqual(rule.args, ['0'], `${fsig} 的 NodejsSSRF 应只检查 URL 参数 args[0]`)
      }
    }
  })

  it('does not report fetch options (headers/body) carrying tainted values', async function () {
    this.timeout(60000)
    const findings = await analyzeJavaScript(`
function send() {
  const token = process.env.API_TOKEN
  return fetch('https://api.example.com/v1/items', {
    method: 'POST',
    headers: { Authorization: token },
    body: token,
  })
}
`)
    const ssrf = findings.filter((finding) => finding.ruleName.includes('fetch') && finding.ruleName.includes('NodejsSSRF'))
    assert.deepEqual(ssrf, [], `fetch 的 options 参数不应报 NodejsSSRF，实际：${names(findings)}`)
  })

  it('still reports a tainted fetch URL', async function () {
    this.timeout(60000)
    const findings = await analyzeJavaScript(`
function send(target) {
  const url = process.env.TARGET_URL
  return fetch(url, { method: 'GET' })
}
`)
    const ssrf = findings.filter((finding) => finding.ruleName.includes('fetch') && finding.ruleName.includes('NodejsSSRF'))
    assert.ok(ssrf.length > 0, `fetch 的 URL 参数被污点化时仍应报出，实际：${names(findings)}`)
  })
})
