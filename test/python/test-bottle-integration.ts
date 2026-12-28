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
  sinkInfo?: { sinkRule?: string; sinkAttribute?: string[] }
}

describe('Bottle framework end-to-end integration', function () {
  it('collects decorator and cross-file callback entrypoints and finds only tainted flows', async function () {
    this.timeout(30000)
    const fixtureDir = path.join(__dirname, 'bottle-cases')
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-bottle-integration-'))
    const recorder = recordFindingStr()
    recorder.clearResult()

    await execute(
      null,
      [
        fixtureDir,
        '--ruleConfigFile',
        path.join(__dirname, '../../resource/example-rule-config/rule_config_python.json'),
        '--report',
        reportDir,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerIds',
        'taint_flow_python_bottle_input',
        '--uastSDKPath',
        path.join(__dirname, '../../deps'),
      ],
      recorder.printAndAppend
    )

    const summary = JSON.parse(fs.readFileSync(path.join(reportDir, 'scan_summary.json'), 'utf8')) as {
      entryPointCount?: number
    }
    assert.strictEqual(summary.entryPointCount, 6)

    const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8')) as {
      runs?: Array<{ results?: SarifResult[] }>
    }
    const results = sarif.runs?.flatMap((run) => run.results ?? []) ?? []
    const entryKeys = [
      ...new Set(results.map((result) => `${result.entrypoint?.filePath}::${result.entrypoint?.functionName}`)),
    ].sort()
    assert.deepStrictEqual(entryKeys, [
      '/app.py::decorator_route',
      '/app.py::plain_route',
      '/handlers.py::inspect_user',
      '/handlers.py::login',
      '/handlers.py::run_cmd',
      '/handlers.py::save_file',
    ])
    assert.ok(!entryKeys.some((key) => key.includes('decoy') || key.includes('safe_handler')))
    const findingKeys = [
      ...new Set(
        results.map(
          (result) => `${result.entrypoint?.filePath}::${result.entrypoint?.functionName}::${result.sinkInfo?.sinkRule}`
        )
      ),
    ].sort()
    assert.deepStrictEqual(findingKeys, [
      '/app.py::decorator_route::os.system',
      '/app.py::plain_route::eval',
      '/handlers.py::inspect_user::open',
      '/handlers.py::login::os.system',
      '/handlers.py::run_cmd::os.system',
      '/handlers.py::save_file::os.system',
    ])
    assert.ok(results.every((result) => result.entrypoint?.type === 'functionCall'))
  })
})
