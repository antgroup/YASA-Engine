import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { parseSingleFile } = require('../../src/engine/parser/python/python-ast-builder')
const {
  findFlaskEntryPointAndSource,
} = require('../../src/engine/analyzer/python/flask/entrypoint-collector/flask-default-entrypoint')
const {
  findFastApiEntryPointAndSource,
} = require('../../src/engine/analyzer/python/fastapi/entrypoint-collector/fastapi-entrypoint')
const { execute } = require('../../src/interface/starter')

const sdkPath = process.env.UAST4PY_PATH || path.join(__dirname, '../../deps')
const fixtures = path.join(__dirname, 'flask-provenance-cases')

function collect(sources: Record<string, string>) {
  const files = Object.fromEntries(
    Object.entries(sources).map(([name, code]) => [
      path.join(fixtures, name),
      parseSingleFile(code, { uastSDKPath: sdkPath }),
    ])
  )
  assert.ok(Object.values(files).every(Boolean), 'Python UAST parsing must succeed')
  return {
    flask: findFlaskEntryPointAndSource(files, fixtures),
    fastapi: findFastApiEntryPointAndSource(files, fixtures),
  }
}

function routeNames(result: any): string[] {
  return result.flask.flaskEntryPointArray.map((entry: any) => entry.functionName).sort()
}

describe('Flask route receiver provenance', function () {
  this.timeout(60000)

  it('ignores same-named decorators in a non-Flask module', function () {
    const result = collect({
      'standalone.py': `
class Registry:
    def route(self, path):
        return lambda f: f
registry = Registry()
@registry.route('/demo')
def callback(value):
    return value
`,
    })
    assert.deepStrictEqual(routeNames(result), [])
    assert.deepStrictEqual(result.flask.flaskEntryPointSourceArray, [])
  })

  it('recognizes imported aliases, Blueprint and nested app factories without registering a local decoy', function () {
    const result = collect({
      'mixed.py': `
import flask as web
from flask import Blueprint as BP
app = web.Flask(__name__)
bp = BP('demo', __name__)
alias = app
class Registry:
    def get(self, path):
        return lambda f: f
registry = Registry()
@alias.get('/real/<value>')
def real(value):
    return value
@bp.route('/blue/<value>')
def blue(value):
    return value
@registry.get('/decoy/<value>')
def decoy(value):
    return value
def create_app():
    inner = web.Flask(__name__)
    @inner.route('/nested/<value>')
    def nested(value):
        return value
    return inner
`,
    })
    assert.deepStrictEqual(routeNames(result), ['blue', 'nested', 'real'])
    assert.ok(result.flask.flaskEntryPointSourceArray.every((source: any) => source.scopeFunc !== 'decoy'))
  })

  it('does not classify FastAPI as Flask, and retains the FastAPI collector result', function () {
    const result = collect({
      'fastapi.py': `
from flask import Flask
from fastapi import FastAPI, APIRouter
flask_app = Flask(__name__)
api = FastAPI()
router = APIRouter()
@api.get('/api')
def api_route(value):
    return value
@router.get('/router')
def router_route(value):
    return value
@flask_app.get('/flask')
def flask_route(value):
    return value
`,
    })
    assert.deepStrictEqual(routeNames(result), ['flask_route'])
    assert.deepStrictEqual(result.fastapi.fastApiEntryPointArray.map((entry: any) => entry.functionName).sort(), [
      'api_route',
      'router_route',
    ])
  })

  it('preserves cross-file imported apps and rejects reassigned local receivers', function () {
    const result = collect({
      'app_module.py': 'from flask import Flask\napp = Flask(__name__)\n',
      'routes.py': `
from app_module import app
@app.route('/imported/<value>')
def imported(value):
    return value
class Registry:
    pass
app = Registry()
@app.get('/fake/<value>')
def fake(value):
    return value
`,
    })
    assert.deepStrictEqual(routeNames(result), ['imported'])
  })

  it('preserves unresolved external apps, wrapper attributes and late-bound global apps', function () {
    const result = collect({
      'external.py': `
from external_package import app
@app.route('/external/<value>')
def external(value):
    return value
`,
      'wrapper.py': `
from flask import Flask
class Holder:
    pass
holder = Holder()
holder.app = Flask(__name__)
@holder.app.route('/wrapped/<value>')
def wrapped(value):
    return value
def register():
    @later.route('/late/<value>')
    def late(value):
        return value
later = Flask(__name__)
`,
    })
    assert.deepStrictEqual(routeNames(result), ['external', 'late', 'wrapped'])
    const externalOnly = collect({
      'external.py': 'from external_package import app\n@app.route("/demo")\ndef external(value):\n    return value\n',
    })
    assert.deepStrictEqual(routeNames(externalOnly), ['external'])
  })

  it('excludes module-qualified FastAPI instances', function () {
    const result = collect({
      'qualified.py': `
import fastapi as web
api = web.FastAPI()
@api.get('/api')
def api_route(value):
    return value
`,
    })
    assert.deepStrictEqual(routeNames(result), [])
  })

  it('does not discard routes when a receiver can change across control flow or deferred execution', function () {
    const result = collect({
      'dynamic.py': `
from flask import Flask
class Registry:
    pass
app = Registry()
def register():
    @app.route('/deferred/<value>')
    def deferred(value):
        return value
app = Flask(__name__)
other = Registry()
if flag:
    other = Flask(__name__)
@other.route('/conditional/<value>')
def conditional(value):
    return value
`,
    })
    assert.deepStrictEqual(routeNames(result), ['conditional', 'deferred'])
  })

  it('keeps Flask lifecycle assignments and excludes ordinary callbacks', function () {
    const result = collect({
      'hooks.py': `
from flask import Flask
app = Flask(__name__)
class Registry:
    pass
registry = Registry()
@app.before_request
def valid_hook():
    state.value = 1
@registry.before_request
def fake_hook():
    state.value = 2
`,
    })
    const assignments = result.flask.flaskLifespanGlobalAssignments
    assert.strictEqual(assignments.length, 1)
    assert.strictEqual(assignments[0].assignmentNode.right.value, 1)
  })

  it('reports only the real Flask HTTP route while retaining generic call-graph scanning', async function () {
    const report = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-flask-provenance-'))
    try {
      await execute(null, [
        fixtures,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerIds',
        'taint_flow_python_input',
        '--ruleConfigFile',
        path.join(__dirname, '../../resource/example-rule-config/rule_config_python.json'),
        '--uastSDKPath',
        sdkPath,
        '--report',
        report,
      ])
      const sarif = JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8'))
      const findings = sarif.runs.flatMap((run: any) => run.results || [])
      const httpFindings = findings.filter((finding: any) => finding.entrypoint?.attribute === 'HTTP')
      assert.deepStrictEqual(
        httpFindings.map((finding: any) => finding.entrypoint.functionName),
        ['real_route']
      )
      assert.ok(
        findings.some(
          (finding: any) =>
            finding.entrypoint?.attribute === 'fullCallGraphMade' &&
            finding.entrypoint?.functionName === 'local_callback'
        ),
        'generic call-graph analysis must remain unchanged'
      )
    } finally {
      fs.rmSync(report, { recursive: true, force: true })
    }
  })

  it('excludes the ordinary callback in framework-entrypoint-only analysis', async function () {
    const report = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-flask-inner-'))
    try {
      await execute(null, [
        fixtures,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerIds',
        'taint_flow_python_input_inner',
        '--ruleConfigFile',
        path.join(__dirname, '../../resource/example-rule-config/rule_config_python.json'),
        '--uastSDKPath',
        sdkPath,
        '--report',
        report,
      ])
      const sarif = JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8'))
      const findings = sarif.runs.flatMap((run: any) => run.results || [])
      assert.ok(findings.some((finding: any) => finding.entrypoint?.functionName === 'real_route'))
      assert.ok(findings.every((finding: any) => finding.entrypoint?.functionName !== 'local_callback'))
    } finally {
      fs.rmSync(report, { recursive: true, force: true })
    }
  })
})
