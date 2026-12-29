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

describe('PHP dynamic template injection checker', function () {
  it('flags tainted Twig/Blade template compilation but not static template rendering', async function () {
    this.timeout(30000)
    const fixtureDir = path.join(__dirname, 'template-injection-cases')
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-template-'))
    const baseConfig = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/example-rule-config/rule_config_php_template.json'), 'utf8')
    )
    baseConfig[0].entrypoints = ['vuln_twig_create', 'vuln_blade_render', 'vuln_blade_compile', 'safe_twig_render'].map(
      (functionName) => ({ attribute: 'HTTP', filePath: '/app.php', functionName })
    )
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
        'taint_flow_php_template_input',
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
    assert.deepStrictEqual(functionNames, ['vuln_blade_compile', 'vuln_blade_render', 'vuln_twig_create'])
    assert.ok(results.every((r: any) => r.sinkInfo?.sinkAttribute?.includes('PhpTemplateInjection')))
  })
})
