import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { execute } = require('../../src/interface/starter')
const Config = require('../../src/config')

const RULE_CONFIG_PATH = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_python.json')
const FIXTURE_DIR = path.join(__dirname, 'command-sink-args-cases')
const UAST_BINARY_PATH = path.join(__dirname, '../../deps/uast4py/uast4py')

type SinkRule = {
  args?: Array<string | number>
  attribute?: string
  fsig?: string
  keywordNames?: string[]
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

describe('Python command execution sink argument precision', function () {
  it('selects only the command argument for subprocess.Popen and asyncio.create_subprocess_shell', function () {
    const sinks = loadPythonRuleConfig().sinks.FuncCallTaintSink
    const popenRules = sinks.filter(
      (rule) => rule.attribute === 'PythonCommandInjection' && rule.fsig === 'subprocess.Popen'
    )
    assert.ok(popenRules.length > 0, 'expected subprocess.Popen PythonCommandInjection rule')
    for (const rule of popenRules) {
      assert.deepStrictEqual(rule.args, ['0'], 'subprocess.Popen must only inspect its command argument')
      assert.ok(rule.keywordNames?.includes('args'), 'subprocess.Popen must also inspect the args keyword argument')
      assert.ok(!rule.keywordNames?.includes('env'), 'Popen env option must not be inspected as a command')
    }

    const asyncioShellRules = sinks.filter(
      (rule) => rule.attribute === 'PythonCommandInjection' && rule.fsig === 'asyncio.create_subprocess_shell'
    )
    assert.ok(asyncioShellRules.length > 0, 'expected asyncio.create_subprocess_shell PythonCommandInjection rule')
    for (const rule of asyncioShellRules) {
      assert.deepStrictEqual(rule.args, ['0'], 'create_subprocess_shell must only inspect its cmd argument')
      assert.ok(rule.keywordNames?.includes('cmd'), 'create_subprocess_shell must also inspect the cmd keyword argument')
    }
  })

  it('reports tainted commands but ignores tainted env and cwd options', async function () {
    this.timeout(90000)
    if (!fs.existsSync(UAST_BINARY_PATH)) {
      this.skip()
      return
    }
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-python-command-sink-'))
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
      assert.ok(fs.existsSync(sarifPath), 'expected SARIF report for the command fixture')
      const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
      const results: SarifResult[] = sarif.runs?.flatMap((run: any) => run.results ?? []) ?? []
      assert.deepStrictEqual(collectFindings(results), [
        { line: 18, rule: 'subprocess.Popen', attribute: 'PythonCommandInjection' },
        { line: 23, rule: 'subprocess.Popen', attribute: 'PythonCommandInjection' },
        { line: 28, rule: 'subprocess.Popen', attribute: 'PythonCommandInjection' },
        { line: 33, rule: 'asyncio.create_subprocess_shell', attribute: 'PythonCommandInjection' },
        { line: 38, rule: 'asyncio.create_subprocess_shell', attribute: 'PythonCommandInjection' },
      ])
    } finally {
      Object.assign(Config, configSnapshot)
      fs.rmSync(reportDir, { recursive: true, force: true })
    }
  })
})
