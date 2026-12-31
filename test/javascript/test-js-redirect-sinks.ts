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

describe('JavaScript redirect sink rules', function () {
  it('defines redirect sinks with the target at argument zero', function () {
    const config = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/example-rule-config/rule_config_js.json'), 'utf8')
    )
    const redirectRules = config[0].sinks.FuncCallTaintSink.filter(
      (rule: any) => rule.attribute === 'NodejsOpenRedirect'
    )
    assert.deepStrictEqual(redirectRules.map((rule: any) => rule.fsig).sort(), [
      'ctx.redirect',
      'h.redirect',
      'reply.redirect',
      'res.location',
      'res.redirect',
      'response.redirect',
    ])
    for (const rule of redirectRules) {
      assert.deepStrictEqual(rule.args, ['0'])
    }
  })

  it('flags tainted redirect targets and ignores constant redirects', async function () {
    if (process.platform === 'win32') {
      this.skip()
    }
    this.timeout(90000)
    const fixtureDir = path.join(__dirname, 'redirect-cases')
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-js-redirect-'))
    const baseConfig = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/example-rule-config/rule_config_js.json'), 'utf8')
    )
    baseConfig[0].entrypoints = ['redirect', 'safeRedirect', 'locationHeader', 'koaRedirect'].map((functionName) => ({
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
    const functionNames = [...new Set(results.map((result: any) => result.entrypoint?.functionName))].sort()
    assert.deepStrictEqual(functionNames, ['koaRedirect', 'locationHeader', 'redirect'])
  })
})
