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

describe('JS template injection rule argument precision', function () {
  it('does not flag tainted template context, but flags tainted template source', async function () {
    this.timeout(90000)
    const fixtureDir = path.join(__dirname, 'template-context-cases')
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-js-template-'))
    const baseConfig = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/example-rule-config/rule_config_js.json'), 'utf8')
    )
    baseConfig[0].entrypoints = ['safeRender', 'vulnerableRender', 'safePugRender'].map((functionName) => ({
      attribute: 'HTTP',
      filePath: '/app.js',
      functionName,
    }))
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
        'JavaScriptAnalyzer',
        '--checkerIds',
        'taint_flow_js_input',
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
    assert.deepStrictEqual(functionNames, ['vulnerableRender'])
  })
})
