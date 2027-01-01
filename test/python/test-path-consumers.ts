import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

describe('Python path consumers', function () {
  it('stops visiting path operands when the entrypoint memory guard trips', function () {
    const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer')
    const analyzer = Object.create(PythonAnalyzer.prototype)
    analyzer.loadLibFuncTagPropagationRule = () => []
    let probes = 0
    analyzer.shouldAbortExecutionForMemory = () => ++probes === 2
    const unread = { get taint() { throw new Error('read an operand after abort') } }
    const { res } = analyzer.processLibFuncTagPropagation(
      { callee: { type: 'Identifier' }, _meta: { nodehash: 'fixture' } },
      { vtype: 'symbol', qid: '<global>.pathlib.Path' },
      { callArgs: { args: [{ value: {} }, { value: unread }] } }, {}, {}
    )
    assert.strictEqual(probes, 2)
    assert.strictEqual(res.vtype, 'undefine')
  })

  it('preserves path taint across resolve and checks the path at each consumer', function () {
    this.timeout(35000)
    const root = path.resolve(__dirname, '../..')
    const report = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-path-consumers-'))
    try {
      execFileSync(process.execPath, [
        '--max-old-space-size=384', '--require', 'tsx/cjs', 'src/main.ts',
        '--sourcePath', path.join(__dirname, 'path-consumer-cases'),
        '--language', 'python', '--checkerIds', 'taint_flow_python_input',
        '--ruleConfigFile', 'resource/example-rule-config/rule_config_python.json',
        '--uastSDKPath', path.join(root, 'deps'), '--report', report,
      ], { cwd: root, timeout: 30000, killSignal: 'SIGKILL', stdio: 'pipe' })
      const sarif = JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8'))
      const locations = new Set(sarif.runs[0].results.map((result: any) => {
        assert.deepStrictEqual(result.sinkInfo.sinkAttribute, ['PythonPathTraversal'])
        return [result.locations[0].physicalLocation.region.startLine, result.sinkInfo.sinkRule].join(' ')
      }))
      assert.deepStrictEqual(locations, new Set([
        '9 open', '14 aiohttp.web.FileResponse', '19 aiohttp.web_fileresponse.FileResponse',
        '24 pathlib.Path.open', '35 pathlib.Path.open', '39 aiohttp.web.FileResponse',
      ]))
    } finally {
      fs.rmSync(report, { recursive: true, force: true })
    }
  })
})
