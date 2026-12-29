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

describe('PHP ruleconfig custom entrypoint', function () {
  it('executes function entrypoints from ONLY_CUSTOM rule config', async function () {
    this.timeout(30000)
    const fixtureDir = path.join(__dirname, 'custom-entrypoint-cases')
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-custom-ep-'))
    const baseConfig = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/example-rule-config/rule_config_php.json'), 'utf8')
    )
    baseConfig[0].entrypoints = [{ attribute: 'HTTP', filePath: '/app.php', functionName: 'custom_entrypoint' }]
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
        'PhpAnalyzer',
        '--checkerIds',
        'taint_flow_php_input',
        '--entrypointMode',
        'ONLY_CUSTOM',
        '--uastSDKPath',
        path.join(__dirname, '../../deps'),
      ],
      recorder.printAndAppend
    )

    const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8')) as any
    const results = sarif.runs?.flatMap((run: any) => run.results ?? []) ?? []
    assert.strictEqual(results.length, 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'custom_entrypoint')
    assert.ok(results[0].sinkInfo?.sinkAttribute?.includes('PhpCodeInjection'))
  })
})
