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

describe('Java MyBatis ${} SQL injection checker', function () {
  it('flags ${} in mapper XML and annotations, but not #{} parameter bindings', async function () {
    this.timeout(90000)
    const fixtureDir = path.join(__dirname, 'mybatis-cases')
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-java-mybatis-'))
    const recorder = recordFindingStr()
    recorder.clearResult()

    await execute(
      null,
      [
        fixtureDir,
        '--report',
        reportDir,
        '--analyzer',
        'JavaAnalyzer',
        '--checkerIds',
        'taint_flow_java_mybatis_input',
        '--entrypointMode',
        'ONLY_CUSTOM',
      ],
      recorder.printAndAppend
    )

    const sarifPath = path.join(reportDir, 'report.sarif')
    assert.ok(fs.existsSync(sarifPath), 'report.sarif should be generated')
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as any
    const results = sarif.runs?.flatMap((run: any) => run.results ?? []) ?? []
    assert.strictEqual(results.length, 2)
    assert.ok(results.every((r: any) => r.sinkInfo?.sinkAttribute?.includes('JavaMyBatisSqlInjection')))
    const fileNames = results.map((r: any) => path.basename(r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? ''))
    assert.deepStrictEqual(fileNames.sort(), ['UserMapper.java', 'UserMapper.xml'])
  })
})
