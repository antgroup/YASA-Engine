import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { execute } = require('../../src/interface/starter')
const Config = require('../../src/config')

const RULE_CONFIG_PATH = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_python.json')
const FIXTURE_DIR = path.join(__dirname, 'template-sink-args-cases')
const UAST_BINARY_PATH = path.join(__dirname, '../../deps/uast4py/uast4py')

type SinkRule = {
  args?: Array<string | number>
  attribute?: string
  fsig?: string
  includeReceiver?: boolean
}

type SarifResult = {
  sinkInfo?: { sinkRule?: string; sinkAttribute?: string[] }
  locations?: Array<{ physicalLocation?: { region?: { startLine?: number } } }>
}

type Finding = {
  line: number
  rule: string
  attribute: string
}

function loadPythonRuleConfig(): { sinks: { FuncCallTaintSink: SinkRule[] } } {
  const parsed = JSON.parse(fs.readFileSync(RULE_CONFIG_PATH, 'utf8'))
  assert.ok(Array.isArray(parsed), 'rule_config_python.json must be a JSON array')
  const config = parsed.find((entry: any) => entry.checkerIds?.includes('taint_flow_python_input'))
  assert.ok(config, 'taint_flow_python_input rule config must exist')
  return config
}

function collectFindings(results: SarifResult[]): Finding[] {
  const byKey = new Map<string, Finding>()
  for (const result of results) {
    const line = result.locations?.[0]?.physicalLocation?.region?.startLine ?? -1
    const rule = result.sinkInfo?.sinkRule ?? ''
    const attribute = (result.sinkInfo?.sinkAttribute ?? []).join(',')
    byKey.set(`${line}:${rule}:${attribute}`, { line, rule, attribute })
  }
  return Array.from(byKey.values()).sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule))
}

describe('Python template injection sink argument precision', function () {
  it('binds Template.render to the template receiver and django render to the template name argument', function () {
    const sinks = loadPythonRuleConfig().sinks.FuncCallTaintSink
    const templateRenderRules = sinks.filter(
      (rule) => rule.attribute === 'PythonTemplateInjection' && rule.fsig === 'Template.render'
    )
    assert.ok(templateRenderRules.length > 0, 'expected Template.render PythonTemplateInjection rules')
    for (const rule of templateRenderRules) {
      assert.deepStrictEqual(rule.args, [], 'Template.render must not treat context arguments as the template source')
      assert.strictEqual(rule.includeReceiver, true, 'Template.render must inspect the Template instance receiver')
    }

    const djangoRenderRules = sinks.filter(
      (rule) => rule.attribute === 'PythonTemplateInjection' && rule.fsig === 'django.shortcuts.render'
    )
    assert.ok(djangoRenderRules.length > 0, 'expected django.shortcuts.render PythonTemplateInjection rule')
    for (const rule of djangoRenderRules) {
      assert.deepStrictEqual(rule.args, ['1'], 'django.shortcuts.render receives the template name as its second argument')
      assert.notStrictEqual(rule.includeReceiver, true)
    }
  })

  it('reports tainted template sources but not tainted render context values', async function () {
    this.timeout(90000)
    if (!fs.existsSync(UAST_BINARY_PATH)) {
      this.skip()
      return
    }
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-python-template-sink-'))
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
      const sarifPath = path.join(reportDir, 'report.sarif')
      assert.ok(fs.existsSync(sarifPath), 'expected SARIF report for the template fixture')
      const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
      const results: SarifResult[] = sarif.runs?.flatMap((run: any) => run.results ?? []) ?? []
      assert.deepStrictEqual(collectFindings(results), [
        { line: 19, rule: 'Template.render', attribute: 'PythonTemplateInjection' },
        { line: 25, rule: 'Template.render', attribute: 'PythonTemplateInjection' },
        { line: 35, rule: 'django.shortcuts.render', attribute: 'PythonTemplateInjection' },
      ])
    } finally {
      Object.assign(Config, configSnapshot)
      fs.rmSync(reportDir, { recursive: true, force: true })
    }
  })
})
