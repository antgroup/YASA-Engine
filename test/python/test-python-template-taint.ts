import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { execute } = require('../../src/interface/starter') as {
  execute: (context: unknown, args: string[], printer?: (...args: unknown[]) => void) => Promise<unknown>
}
const { recordFindingStr } = require('../test-utils') as {
  recordFindingStr: () => { clearResult: () => void; printAndAppend: (...args: unknown[]) => void }
}

describe('Python dynamic template injection checker', function () {
  it('flags tainted template source but not tainted template context', async function () {
    this.timeout(30000)
    const fixtureDir = path.join(__dirname, 'template-injection-cases')
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-python-template-'))
    const baseConfig = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/example-rule-config/rule_config_python_template.json'), 'utf8')
    )
    baseConfig[0].entrypoints = [
      'vuln_render_string',
      'vuln_jinja_template',
      'vuln_mako_template',
      'safe_render_template',
      'safe_jinja_template',
    ].map((functionName) => ({ attribute: 'HTTP', filePath: '/app.py', functionName }))
    const ruleConfigFile = path.join(reportDir, 'rule_config.json')
    fs.writeFileSync(ruleConfigFile, JSON.stringify(baseConfig), 'utf8')
    const recorder = recordFindingStr()
    recorder.clearResult()

    await execute(
      null,
      [
        fixtureDir,
        '--ruleConfigFile',
        ruleConfigFile,
        '--report',
        reportDir,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerIds',
        'taint_flow_python_template_input',
        '--entrypointMode',
        'ONLY_CUSTOM',
        '--uastSDKPath',
        path.join(__dirname, '../../deps'),
      ],
      recorder.printAndAppend
    )

    const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8')) as any
    const results = sarif.runs?.flatMap((run: any) => run.results ?? []) ?? []
    const functionNames = [...new Set(results.map((r: any) => r.entrypoint?.functionName))].sort()
    assert.deepStrictEqual(functionNames, ['vuln_jinja_template', 'vuln_mako_template', 'vuln_render_string'])
    assert.ok(results.every((r: any) => r.sinkInfo?.sinkAttribute?.includes('PythonTemplateInjection')))
  })
})
