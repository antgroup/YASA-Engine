import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { describe, it } from 'mocha'

describe('JavaScript filesystem sink rules', function () {
  it('binds filesystem path arguments to argument zero', function () {
    const config = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/example-rule-config/rule_config_js.json'), 'utf8')
    )
    const rules = config[0].sinks.FuncCallTaintSink.filter(
      (rule: any) =>
        rule.attribute === 'NodejsPathTraversal' &&
        [
          'fs.promises.readFile',
          'fs.promises.writeFile',
          'fs.promises.appendFile',
          'fs.createWriteStream',
          'fs.open',
          'fs.copyFile',
        ].includes(rule.fsig)
    )
    assert.deepStrictEqual(rules.map((rule: any) => rule.fsig).sort(), [
      'fs.copyFile',
      'fs.createWriteStream',
      'fs.open',
      'fs.promises.appendFile',
      'fs.promises.readFile',
      'fs.promises.writeFile',
    ])
    for (const rule of rules) {
      assert.deepStrictEqual(rule.args, ['0'])
    }
  })
})
