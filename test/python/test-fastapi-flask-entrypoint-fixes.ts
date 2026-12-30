/**
 * FastAPI 带类型注解/工厂函数实例与 Flask 模块限定类视图基类入口点采集回归测试
 *
 * 覆盖问题：
 * 1. `app: FastAPI = FastAPI()` / `router: APIRouter = APIRouter()` 在 UAST 中为 VariableDeclaration，原代码仅处理 AssignmentExpression 导致漏采
 * 2. 工厂函数 `def create_app(): app = FastAPI(); @app.get(...)` 与控制块内注册路由的收集
 * 3. `app: FastAPI = FastAPI(lifespan=lifespan)` 带类型注解实例的 lifespan 全局变量赋值提取
 * 4. `class AdminView(flask.views.MethodView)` / `flask_restx.Resource` 等 MemberAccess 形式基类的继承关系收集
 */
import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFileSync } from 'child_process'

const Parser = require('../../src/engine/parser/parser')
const {
  findFastApiEntryPointAndSource,
} = require('../../src/engine/analyzer/python/fastapi/entrypoint-collector/fastapi-entrypoint')
const {
  findFlaskEntryPointAndSource,
} = require('../../src/engine/analyzer/python/flask/entrypoint-collector/flask-default-entrypoint')

const REPO_ROOT = path.resolve(__dirname, '../..')

function parseInlinePython(tmpDir: string, relName: string, code: string): { filePath: string; ast: any } {
  const filePath = path.join(tmpDir, relName)
  fs.mkdirSync(path.dirname(filePath), { recursive: true })
  fs.writeFileSync(filePath, code, 'utf8')
  const ast = Parser.parseSingleFile(filePath, {
    language: 'python',
    uastSDKPath: path.join(REPO_ROOT, 'deps'),
  })
  return { filePath, ast }
}

describe('FastAPI typed/factory instances & Flask qualified class-view base regression', function () {
  this.timeout(60000)

  it('collects FastAPI routes on type-annotated app/router, factory functions, and typed lifespan', function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-fastapi-fix-'))
    try {
      const { filePath, ast } = parseInlinePython(
        tmpDir,
        'app.py',
        [
          'from fastapi import FastAPI, APIRouter',
          '',
          'db = None',
          '',
          'def lifespan(app):',
          '    global db',
          '    db = "conn"',
          '    yield',
          '',
          'app: FastAPI = FastAPI(lifespan=lifespan)',
          'router: APIRouter = APIRouter()',
          '',
          '@app.get("/a")',
          'def route_a(cmd: str):',
          '    return cmd',
          '',
          '@router.post("/b")',
          'def route_b(cmd: str):',
          '    return cmd',
          '',
          'def create_app():',
          '    inner_app: FastAPI = FastAPI()',
          '    @inner_app.delete("/c")',
          '    def route_c(cmd: str):',
          '        return cmd',
          '    return inner_app',
          '',
        ].join('\n')
      )

      const res = findFastApiEntryPointAndSource({ [filePath]: ast }, tmpDir)
      const fnNames = new Set(res.fastApiEntryPointArray.map((ep: any) => ep.functionName))
      assert.strictEqual(fnNames.has('route_a'), true, 'should collect route on typed app: FastAPI')
      assert.strictEqual(fnNames.has('route_b'), true, 'should collect route on typed router: APIRouter')
      assert.strictEqual(fnNames.has('route_c'), true, 'should collect route inside create_app factory')
      assert.strictEqual(res.lifespanGlobalAssignments.length >= 1, true, 'should collect lifespan global assignment on typed app')
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('ignores non-FastAPI annotated variables to avoid false positives', function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-fastapi-decoy-'))
    try {
      const { filePath, ast } = parseInlinePython(
        tmpDir,
        'decoy.py',
        [
          'from fastapi import FastAPI',
          'class CustomObj:',
          '    def get(self, p): return lambda f: f',
          'other: CustomObj = CustomObj()',
          '@other.get("/x")',
          'def not_a_route(cmd: str):',
          '    return cmd',
          '',
        ].join('\n')
      )

      const res = findFastApiEntryPointAndSource({ [filePath]: ast }, tmpDir)
      assert.strictEqual(res.fastApiEntryPointArray.length, 0, 'should not collect non-FastAPI annotated instance')
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('collects Flask class-based views inheriting qualified flask.views.MethodView and flask_restx.Resource', function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-flask-fix-'))
    try {
      const { filePath, ast } = parseInlinePython(
        tmpDir,
        'views.py',
        [
          'import flask.views',
          'import flask_restx',
          '',
          'class BaseApiView(flask.views.MethodView):',
          '    pass',
          '',
          'class UserView(BaseApiView):',
          '    def post(self, user_id):',
          '        return user_id',
          '',
          'class ItemResource(flask_restx.Resource):',
          '    def get(self, item_id):',
          '        return item_id',
          '',
        ].join('\n')
      )

      const res = findFlaskEntryPointAndSource({ [filePath]: ast }, tmpDir)
      const fnNames = new Set(res.flaskEntryPointArray.map((ep: any) => ep.functionName))
      assert.strictEqual(fnNames.has('post'), true, 'should collect transitive flask.views.MethodView.post')
      assert.strictEqual(fnNames.has('get'), true, 'should collect flask_restx.Resource.get')
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('end-to-end: detects command injection under taint-flow-python-inner without CallGraph fallback', function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-e2e-pyep-'))
    const srcDir = path.join(tmpDir, 'src')
    const outDir = path.join(tmpDir, 'out')
    fs.mkdirSync(srcDir, { recursive: true })
    fs.mkdirSync(outDir, { recursive: true })
    try {
      fs.writeFileSync(
        path.join(srcDir, 'app.py'),
        [
          'import os',
          'import flask',
          'import flask.views',
          'from fastapi import FastAPI',
          '',
          'app: FastAPI = FastAPI()',
          '',
          '@app.get("/exec")',
          'def exec_cmd(cmd: str):',
          '    os.system(cmd)',
          '',
          'class AdminView(flask.views.MethodView):',
          '    def post(self):',
          '        os.system(flask.request.args.get("cmd"))',
          '',
        ].join('\n'),
        'utf8'
      )

      execFileSync(
        process.execPath,
        [
          '-r',
          'tsx/cjs',
          path.join(REPO_ROOT, 'src/main.ts'),
          '--sourcePath',
          srcDir,
          '--language',
          'python',
          '--checkerPackIds',
          'taint-flow-python-inner',
          '--ruleConfigFile',
          path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_python.json'),
          '--report',
          outDir,
          '--uastSDKPath',
          path.join(REPO_ROOT, 'deps'),
        ],
        { cwd: REPO_ROOT, stdio: 'pipe', timeout: 45000 }
      )

      const sarif = JSON.parse(fs.readFileSync(path.join(outDir, 'report.sarif'), 'utf8'))
      const hitLines = new Set(
        (sarif.runs?.[0]?.results || []).map((r: any) => r.locations?.[0]?.physicalLocation?.region?.startLine)
      )
      assert.strictEqual(hitLines.has(10), true, 'should detect FastAPI typed app route at line 10 under inner pack')
      assert.strictEqual(hitLines.has(14), true, 'should detect Flask qualified MethodView at line 14 under inner pack')
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})
