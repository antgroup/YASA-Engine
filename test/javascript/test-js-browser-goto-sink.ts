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

describe('JavaScript headless browser page.goto SSRF/LFI sink rule', function () {
  const ruleConfigPath = path.join(__dirname, '../../resource/example-rule-config/rule_config_js.json')

  it('registers page.goto as a NodejsSSRF sink limited to argument zero', function () {
    const config = JSON.parse(fs.readFileSync(ruleConfigPath, 'utf8'))
    const matched = config[0].sinks.FuncCallTaintSink.filter(
      (rule: any) => rule.fsig === 'page.goto' && rule.attribute === 'NodejsSSRF'
    )
    assert.strictEqual(matched.length, 1)
    assert.deepStrictEqual(matched[0].args, ['0'])
  })

  it('flags tainted URL in argument zero and ignores tainted options in argument one', async function () {
    this.timeout(90000)
    const fixtureDir = path.join(__dirname, 'browser-goto-ssrf-cases')
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-js-goto-'))
    const reportDir = path.join(tempDir, 'report')
    const customRulePath = path.join(tempDir, 'rule_config.json')
    const recorder = recordFindingStr()
    recorder.clearResult()

    try {
      const baseConfig = JSON.parse(fs.readFileSync(ruleConfigPath, 'utf8'))
      baseConfig[0].entrypoints = [
        {
          attribute: 'HTTP',
          filePath: 'app.js',
          functionName: 'navigateTaintedUrl',
        },
        {
          attribute: 'HTTP',
          filePath: 'app.js',
          functionName: 'navigateSafeConstantUrl',
        },
      ]
      fs.writeFileSync(customRulePath, JSON.stringify(baseConfig, null, 2), 'utf8')

      await execute(
        null,
        [
          fixtureDir,
          '--language',
          'javascript',
          '--checkerPackIds',
          'taint-flow-express',
          '--ruleConfigFile',
          customRulePath,
          '--entrypointMode',
          'ONLY_CUSTOM',
          '--report',
          reportDir,
        ],
        recorder.printAndAppend
      )

      const sarifPath = path.join(reportDir, 'report.sarif')
      assert.ok(fs.existsSync(sarifPath), 'expected report.sarif to be generated')
      const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
      const results = sarif.runs?.[0]?.results || []
      const hitLines = new Set<number>(
        results
          .map((res: any) => res.locations?.[0]?.physicalLocation?.region?.startLine)
          .filter((ln: unknown): ln is number => typeof ln === 'number')
      )

      // Positive: navigateTaintedUrl at line 3 passes tainted URL as arg 0
      assert.ok(hitLines.has(3), `expected page.goto at line 3 to be flagged, got lines: ${Array.from(hitLines)}`)
      // Negative: navigateSafeConstantUrl at line 8 passes constant URL as arg 0 and tainted timeout in arg 1
      assert.ok(!hitLines.has(8), `did not expect page.goto at line 8 to be flagged`)
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true })
    }
  })
})
