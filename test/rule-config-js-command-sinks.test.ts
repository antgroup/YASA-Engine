import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { describe, it } from 'mocha'

const config = require('../src/config')
const Analyzer = require('../src/engine/analyzer/javascript/common/js-analyzer')

const RULE_CONFIG_PATH = path.resolve(__dirname, '../resource/example-rule-config/rule_config_js.json')
const FIXTURE_FILE = '/tmp/rule-config-js-command-sinks-fixture.js'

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

describe('JS command execution sinks only inspect the command argument', () => {
  it('only binds the command argument for child_process and shelljs command-injection sinks', () => {
    const sinks = loadJsRuleConfig().sinks.FuncCallTaintSink
    const expectedArgs: Record<string, string[]> = {
      'child_process.exec': ['0'],
      'child_process.spawn': ['0', '1'],
      'child_process.execSync': ['0'],
      'shelljs.exec': ['0'],
    }
    for (const [fsig, args] of Object.entries(expectedArgs)) {
      const rule = sinks.find((sink) => sink.attribute === 'NodejsCommandInjection' && sink.fsig === fsig)
      assert.ok(rule, `缺少 ${fsig} 的 NodejsCommandInjection 规则`)
      assert.deepEqual(rule.args, args, `${fsig} 的 NodejsCommandInjection 应只检查 command/args 参数，不包含 options`)
    }
  })

  it('does not report spawn option objects (env/cwd/stdio) carrying tainted values', async function () {
    this.timeout(60000)
    const findings = await analyzeJavaScript(`
const { spawn } = require('child_process')
function run(command, args) {
  const env = process.env
  return spawn(command, args, { cwd: process.cwd(), env, stdio: 'pipe' })
}
`)
    const commandInjection = findings.filter((finding) => finding.ruleName.includes('child_process.spawn'))
    assert.deepEqual(commandInjection, [], `spawn 的 options 参数不应报命令注入，实际：${names(findings)}`)
  })

  it('does not report execSync options carrying tainted values', async function () {
    this.timeout(60000)
    const findings = await analyzeJavaScript(`
const { execSync } = require('child_process')
function run() {
  return execSync('git status', { cwd: process.env.HOME, env: process.env })
}
`)
    const commandInjection = findings.filter((finding) => finding.ruleName.includes('child_process.execSync'))
    assert.deepEqual(commandInjection, [], `execSync 的 options 参数不应报命令注入，实际：${names(findings)}`)
  })

  it('still reports a tainted spawn command', async function () {
    this.timeout(60000)
    const findings = await analyzeJavaScript(`
const { spawn } = require('child_process')
function run() {
  const command = process.env.SHELL
  return spawn(command, [], { stdio: 'pipe' })
}
`)
    const commandInjection = findings.filter(
      (finding) => finding.ruleName.startsWith('child_process.spawn') && finding.ruleName.includes('NodejsCommandInjection')
    )
    assert.ok(commandInjection.length > 0, `spawn 的 command 参数被污点化时仍应报出，实际：${names(findings)}`)
  })

  it('still reports tainted spawn args array passed as the second argument', async function () {
    this.timeout(60000)
    const findings = await analyzeJavaScript(`
const { spawn } = require('child_process')
function run() {
  const arg = process.env.ARGS
  return spawn('/usr/bin/env', [arg], { stdio: 'pipe' })
}
`)
    const commandInjection = findings.filter(
      (finding) => finding.ruleName.startsWith('child_process.spawn') && finding.ruleName.includes('NodejsCommandInjection')
    )
    assert.ok(commandInjection.length > 0, `spawn 的 args 数组仍应保留命令注入检出，实际：${names(findings)}`)
  })

  it('still reports a tainted execSync command', async function () {
    this.timeout(60000)
    const findings = await analyzeJavaScript(`
const { execSync } = require('child_process')
function run() {
  const command = process.env.SHELL
  return execSync(command)
}
`)
    const commandInjection = findings.filter(
      (finding) => finding.ruleName.startsWith('child_process.execSync') && finding.ruleName.includes('NodejsCommandInjection')
    )
    assert.ok(commandInjection.length > 0, `execSync 的 command 参数被污点化时仍应报出，实际：${names(findings)}`)
  })
})
