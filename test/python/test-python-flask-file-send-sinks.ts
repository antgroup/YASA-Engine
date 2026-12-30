/**
 * Flask 的两个文件发送调用要能匹配到 PythonPathTraversal sink。
 *
 * 示例规则里写的是 "Flask.send_from_directory"，而引擎按 import 解析出的被调名是
 * flask.send_from_directory（from flask import send_from_directory 与 flask.send_from_directory
 * 两种写法都解析到这个名字），大写开头的 fsig 两种写法都匹配不到；send_file 则完全没有规则。
 * agentscope studio 的 CVE-2024-8438（/api/file → send_file(request.args.get("path"))）因此不会被报出。
 */
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it, after } from 'mocha'
import * as assert from 'assert'

const { execute } = require('../../src/interface/starter')

type SarifResult = {
  entrypoint?: { attribute?: string; functionName?: string }
  sinkInfo?: { sinkRule?: string; sinkAttribute?: string[] }
  locations?: Array<{ physicalLocation?: { region?: { startLine?: number } } }>
}

describe('Flask send_from_directory / send_file 是 PythonPathTraversal sink', function () {
  this.timeout(120000)
  const reportDirs: string[] = []
  after(() => {
    reportDirs.forEach((dir) => fs.rmSync(dir, { recursive: true, force: true }))
  })

  const SOURCE = `import os
import flask
from flask import Flask, request, send_file, send_from_directory

app = Flask(__name__)


@app.route("/download/<path:name>")
def download(name):
    return send_from_directory("/var/www/files", name)


@app.route("/download2/<path:name>")
def download2(name):
    return flask.send_from_directory("/var/www/files", name)


@app.route("/file/<path:name>")
def file(name):
    return send_file(os.path.join("/var/www/files", name))
`

  it('三种写法各报一条 HTTP 入口的流', async () => {
    const sourceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-python-flask-file-send-src-'))
    fs.writeFileSync(path.join(sourceDir, 'views.py'), SOURCE)
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-python-flask-file-send-report-'))
    reportDirs.push(reportDir)

    await execute(
      null,
      [
        sourceDir,
        '--language',
        'python',
        '--checkerPackIds',
        'taint-flow-python-default',
        '--ruleConfigFile',
        path.join(__dirname, '../../resource/example-rule-config/rule_config_python.json'),
        '--report',
        reportDir,
        '--uastSDKPath',
        path.join(__dirname, '../../deps'),
        '--workerCount',
        '1',
      ],
      () => {}
    )
    fs.rmSync(sourceDir, { recursive: true, force: true })

    const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8')) as {
      runs?: Array<{ results?: SarifResult[] }>
    }
    const results = (sarif.runs?.flatMap((run) => run.results ?? []) ?? []).filter(
      (result) => result.entrypoint?.attribute === 'HTTP'
    )
    const summarize = (result: SarifResult): string =>
      `${result.locations?.[0]?.physicalLocation?.region?.startLine}:${result.sinkInfo?.sinkRule}:${result.entrypoint?.functionName}`
    assert.deepStrictEqual(
      results.map(summarize).sort(),
      [
        '10:flask.send_from_directory:download',
        '15:flask.send_from_directory:download2',
        '20:flask.send_file:file',
      ],
      '修复前 send_from_directory 两种写法都匹配不到（fsig 写成 Flask.send_from_directory），send_file 没有规则'
    )
    assert.ok(results.every((result) => result.sinkInfo?.sinkAttribute?.includes('PythonPathTraversal')))
  })
})
