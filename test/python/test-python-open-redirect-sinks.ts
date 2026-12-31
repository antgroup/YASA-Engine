import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { describe, it } from 'mocha'

describe('Python open redirect sink rules', function () {
  it('defines redirect sinks with the destination at argument zero', function () {
    const config = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/example-rule-config/rule_config_python.json'), 'utf8')
    )
    const redirectRules = config[0].sinks.FuncCallTaintSink.filter(
      (rule: any) => rule.attribute === 'PythonOpenRedirect'
    )
    assert.deepStrictEqual(redirectRules.map((rule: any) => rule.fsig).sort(), [
      'django.http.HttpResponsePermanentRedirect',
      'django.http.HttpResponseRedirect',
      'django.shortcuts.redirect',
      'fastapi.responses.RedirectResponse',
      'flask.redirect',
      'starlette.responses.RedirectResponse',
    ])
    for (const rule of redirectRules) {
      assert.deepStrictEqual(rule.args, ['0'])
    }
  })
})
