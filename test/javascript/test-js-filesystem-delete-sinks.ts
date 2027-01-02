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

const EXPECTED_SINKS = [
  'fs.promises.rm',
  'fs.promises.rmdir',
  'fs.promises.unlink',
  'fs.rimraf',
  'fs.rm',
  'fs.rmSync',
  'fs.rmdir',
  'fs.rmdirSync',
  'fs.unlink',
  'fs.unlinkSync',
]

describe('JavaScript filesystem delete sink rules', function () {
  it('binds deletion targets to argument zero', function () {
    const config = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/example-rule-config/rule_config_js.json'), 'utf8')
    )
    const rules = config[0].sinks.FuncCallTaintSink.filter(
      (rule: any) => rule.attribute === 'NodejsPathTraversal' && EXPECTED_SINKS.includes(rule.fsig)
    )
    assert.deepStrictEqual(rules.map((rule: any) => rule.fsig).sort(), EXPECTED_SINKS)
    for (const rule of rules) {
      assert.deepStrictEqual(rule.args, ['0'])
    }
  })

  it('flags tainted deletion targets and ignores a constant target', async function () {
    this.timeout(90000)
    const fixtureDir = path.join(__dirname, 'filesystem-delete-cases')
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-js-filesystem-delete-'))
    const ruleConfigFile = path.join(__dirname, '../../resource/example-rule-config/rule_config_js.json')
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
        '--uastSDKPath',
        path.join(__dirname, '../../deps'),
      ],
      recorder.printAndAppend
    )

    const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8')) as any
    const results = sarif.runs?.flatMap((run: any) => run.results ?? []) ?? []
    const sinkRules = [...new Set(results.map((result: any) => result.sinkInfo?.sinkRule))].sort()
    assert.deepStrictEqual(sinkRules, EXPECTED_SINKS)

    const fixtureLines = fs.readFileSync(path.join(fixtureDir, 'app.js'), 'utf8').split(/\r?\n/)
    const safeLine = fixtureLines.findIndex((line) => line.includes('SAFE_TARGET')) + 1
    assert.ok(safeLine > 0)
    assert.strictEqual(
      results.some((result: any) => result.locations?.[0]?.physicalLocation?.region?.startLine === safeLine),
      false
    )
  })
})
