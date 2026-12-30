import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { execute } = require('../../src/interface/starter') as {
  execute: (context: unknown, args: string[], printer: (...args: unknown[]) => void) => Promise<unknown>
}
const { recordFindingStr } = require('../test-utils') as {
  recordFindingStr: () => { clearResult: () => void; printAndAppend: (...args: unknown[]) => void }
}

type SarifResult = {
  entrypoint?: { filePath?: string; functionName?: string; type?: string }
  sinkInfo?: { sinkRule?: string }
}

describe('Hertz framework end-to-end integration', function () {
  it('collects Hertz route entrypoints and reports tainted request-source flows only', async function () {
    this.timeout(120000)
    const fixtureDir = path.join(__dirname, 'hertz-cases')
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-hertz-integration-'))
    const recorder = recordFindingStr()
    recorder.clearResult()

    await execute(
      null,
      [
        fixtureDir,
        '--ruleConfigFile',
        path.join(__dirname, '../../resource/example-rule-config/rule_config_go.json'),
        '--report',
        reportDir,
        '--analyzer',
        'GoAnalyzer',
        '--checkerIds',
        'hertz-entrypoint-collect-checker,taint_flow_go_input',
        '--uastSDKPath',
        path.join(__dirname, '../../deps'),
      ],
      recorder.printAndAppend
    )

    const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8')) as {
      runs?: Array<{ results?: SarifResult[] }>
    }
    const results = sarif.runs?.flatMap((run) => run.results ?? []) ?? []
    const findingKeys = [
      ...new Set(
        results.map(
          (result) =>
            `${result.entrypoint?.filePath}::${result.entrypoint?.functionName}::${result.sinkInfo?.sinkRule}`
        )
      ),
    ].sort()
    assert.deepStrictEqual(findingKeys, [
      '/main.go::paramHandler::Command',
      '/main.go::queryHandler::Command',
    ])
    assert.ok(!findingKeys.some((key) => key.includes('safeHandler')))
    assert.ok(results.every((result) => result.entrypoint?.type === 'functionCall'))
  })
})
