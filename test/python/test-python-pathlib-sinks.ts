import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { describe, it } from 'mocha'

describe('Python pathlib sink rules', function () {
  it('covers pathlib filesystem read, write and directory operations', function () {
    const config = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/example-rule-config/rule_config_python.json'), 'utf8')
    )
    const rules = config[0].sinks.FuncCallTaintSink.filter(
      (rule: any) => rule.attribute === 'PythonPathTraversal' && String(rule.fsig).startsWith('pathlib.Path.')
    )
    assert.deepStrictEqual(rules.map((rule: any) => rule.fsig).sort(), [
      'pathlib.Path.mkdir',
      'pathlib.Path.read_bytes',
      'pathlib.Path.read_text',
      'pathlib.Path.rmdir',
      'pathlib.Path.unlink',
      'pathlib.Path.write_bytes',
      'pathlib.Path.write_text',
    ])
  })
})
