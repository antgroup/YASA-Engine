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

const EXPECTED_RULES: Record<string, string[]> = {
  'codecs.open': ['0'],
  'io.open': ['0'],
  'shutil.copy': ['0', '1'],
  'shutil.copy2': ['0', '1'],
  'shutil.copyfile': ['0', '1'],
}

describe('Python stdlib path traversal sink rules', function () {
  const ruleConfigPath = path.join(__dirname, '../../resource/example-rule-config/rule_config_python.json')

  it('registers codecs.open, io.open, and shutil.copy* sinks with exact path arguments', function () {
    const config = JSON.parse(fs.readFileSync(ruleConfigPath, 'utf8'))
    const sinks = config[0].sinks.FuncCallTaintSink

    for (const [fsig, expectedArgs] of Object.entries(EXPECTED_RULES)) {
      const matched = sinks.filter((rule: any) => rule.fsig === fsig && rule.attribute === 'PythonPathTraversal')
      assert.strictEqual(matched.length, 1, `expected exactly one PythonPathTraversal rule for ${fsig}`)
      assert.deepStrictEqual(matched[0].args, expectedArgs, `unexpected args for ${fsig}`)
    }
  })

  it('detects tainted path arguments and ignores non-path encoding argument', async function () {
    this.timeout(90000)
    const fixtureDir = path.join(__dirname, 'stdlib-path-traversal-cases')
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-stdlib-path-'))
    const recorder = recordFindingStr()
    recorder.clearResult()

    try {
      await execute(
        null,
        [
          fixtureDir,
          '--language',
          'python',
          '--checkerPackIds',
          'taint-flow-python-default',
          '--ruleConfigFile',
          ruleConfigPath,
          '--uastSDKPath',
          path.join(__dirname, '../../deps'),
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

      // Positive cases: codecs.open (11), io.open (16), shutil.copy (21), shutil.copy2 (26), shutil.copyfile (31)
      assert.ok(hitLines.has(11), `expected codecs.open at line 11 to be flagged, got lines: ${Array.from(hitLines)}`)
      assert.ok(hitLines.has(16), `expected io.open at line 16 to be flagged, got lines: ${Array.from(hitLines)}`)
      assert.ok(hitLines.has(21), `expected shutil.copy at line 21 to be flagged, got lines: ${Array.from(hitLines)}`)
      assert.ok(hitLines.has(26), `expected shutil.copy2 at line 26 to be flagged, got lines: ${Array.from(hitLines)}`)
      assert.ok(hitLines.has(31), `expected shutil.copyfile at line 31 to be flagged, got lines: ${Array.from(hitLines)}`)

      // Negative case: safe_codecs_encoding (36) only taints encoding=enc, not path arg 0
      assert.ok(!hitLines.has(36), `did not expect safe_codecs_encoding at line 36 to be flagged`)
    } finally {
      fs.rmSync(reportDir, { recursive: true, force: true })
    }
  })
})
