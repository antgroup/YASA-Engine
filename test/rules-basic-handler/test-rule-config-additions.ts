import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { describe, it } from 'mocha'

const CONFIG_DIR = path.resolve(__dirname, '../../resource/example-rule-config')

function loadSinks(fileName: string): any[] {
  const config = JSON.parse(fs.readFileSync(path.join(CONFIG_DIR, fileName), 'utf8'))
  return config[0].sinks.FuncCallTaintSink
}

function findSink(fileName: string, fsig: string, attribute?: string): any {
  return loadSinks(fileName).find(
    (rule: any) => rule.fsig === fsig && (attribute === undefined || rule.attribute === attribute)
  )
}

describe('RuleConfig additions', function () {
  it('registers five new source/sink rules with precise argument positions', function () {
    assert.deepStrictEqual(findSink('rule_config_python.json', 'marshal.loads', 'PythonDeserialization')?.args, ['0'])
    assert.deepStrictEqual(
      findSink('rule_config_python.json', 'subprocess.check_output', 'PythonCommandInjection')?.args,
      ['0']
    )
    assert.deepStrictEqual(findSink('rule_config_js.json', 'fs.readFile', 'NodejsPathTraversal')?.args, ['0'])
    assert.deepStrictEqual(findSink('rule_config_php.json', 'mysqli_real_query', 'PhpSqlInjection')?.args, ['1'])
    const goRule = findSink('rule_config_go.json', 'ReadFile', 'GoPathTraversal')
    assert.deepStrictEqual(goRule?.args, ['0'])
    assert.strictEqual(goRule?.calleeType, 'os')
  })

})
