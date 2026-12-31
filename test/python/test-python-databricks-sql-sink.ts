import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

describe('Python Databricks SQL sink rule', function () {
  const config = JSON.parse(
    fs.readFileSync(
      path.join(__dirname, '../../resource/example-rule-config/rule_config_python.json'),
      'utf8'
    )
  )
  const rules = config[0].sinks.FuncCallTaintSink.filter(
    (rule: any) => rule.fsig === 'statement_execution.execute_statement'
  )

  it('registers the Databricks Statement Execution API as a SQL sink once', function () {
    assert.strictEqual(rules.length, 1)
    assert.strictEqual(rules[0].attribute, 'PythonSqlInjection')
  })

  it('limits the rule to argument zero', function () {
    assert.deepStrictEqual(rules[0].args, ['0'])
  })

  it('reports input in statement but ignores input bound through parameters', function () {
    this.timeout(60000)
    const root = path.resolve(__dirname, '../..')
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-databricks-'))
    try {
      const source = path.join(temp, 'src')
      const report = path.join(temp, 'report')
      const ruleFile = path.join(temp, 'rules.json')
      fs.mkdirSync(source)
      // Static fixture only. No Python code or Databricks client is executed.
      fs.writeFileSync(path.join(source, 'sample.py'), [
        'def direct(client, text):',
        '    client.statement_execution.execute_statement(statement=text, warehouse_id="demo")',
        '',
        'def bound(client, text):',
        '    client.statement_execution.execute_statement(statement="SELECT :p", parameters=[text], warehouse_id="demo")',
        '',
      ].join('\n'))
      const functions = ['direct', 'bound']
      const filePath = '/sample.py'
      fs.writeFileSync(ruleFile, JSON.stringify([{
        checkerIds: ['taint_flow_python_input'],
        entrypoints: functions.map(functionName => ({ filePath, functionName, attribute: 'HTTP' })),
        sources: {
          TaintSource: functions.map(scopeFunc => ({ scopeFile: filePath, scopeFunc, path: 'text' })),
        },
        sinks: { FuncCallTaintSink: rules },
      }]))
      execFileSync(process.execPath, [
        '--require', 'tsx/cjs', 'src/main.ts',
        '--sourcePath', source, '--language', 'python',
        '--checkerPackIds', 'taint-flow-python-default',
        '--ruleConfigFile', ruleFile, '--entrypointMode', 'ONLY_CUSTOM',
        '--report', report,
      ], { cwd: root, timeout: 55000 })

      const summary = JSON.parse(fs.readFileSync(path.join(report, 'scan_summary.json'), 'utf8'))
      assert.strictEqual(summary.entryPointCount, 2)
      assert.strictEqual(summary.findingCount, 1)
      const sarif = JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8'))
      const results = sarif.runs[0].results
      assert.strictEqual(results.length, 1)
      assert.strictEqual(results[0].entrypoint.functionName, 'direct')
      assert.strictEqual(results[0].sinkInfo.sinkRule, rules[0].fsig)
    } finally {
      fs.rmSync(temp, { recursive: true, force: true })
    }
  })
})
