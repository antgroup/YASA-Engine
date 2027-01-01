import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { parseSingleFile } = require('../../src/engine/parser/python/python-ast-builder') as {
  parseSingleFile: (code: string, options: { uastSDKPath: string }) => Record<string, unknown>
}
const { findAiohttpEntryPointAndSource } = require('../../src/engine/analyzer/python/aiohttp/entrypoint-collector/aiohttp-entrypoint') as {
  findAiohttpEntryPointAndSource: (
    files: Record<string, unknown>,
    dir: string
  ) => {
    aiohttpEntryPointArray: Array<{
      filePath?: string
      functionName?: string
      attribute?: string
      funcLocStart?: number
      funcLocEnd?: number
      funcReceiverType?: string
    }>
    aiohttpEntryPointSourceArray: Array<{
      introPoint?: number
      kind?: string
      path?: string
      scopeFunc?: string
      scopeFile?: string
      attribute?: string
      locStart?: number
      locEnd?: number
      locColumnStart?: number
      locColumnEnd?: number
    }>
  }
}
const { execute } = require('../../src/interface/starter') as {
  execute: (context: unknown, args: string[], printer: (...args: unknown[]) => void) => Promise<unknown>
}
const Config = require('../../src/config') as Record<string, unknown>

const REPO_ROOT = path.resolve(__dirname, '../..')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

type SarifResult = {
  entrypoint?: {
    filePath?: string
    functionName?: string
    attribute?: string
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number }
    }
  }>
}

function collectFromFiles(files: Record<string, string>) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-aiohttp-unit-'))
  try {
    const filenameAstObj: Record<string, unknown> = {}
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(dir, relPath)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content)
      filenameAstObj[fullPath] = parseSingleFile(content, { uastSDKPath: UAST4PY_PATH })
    }
    return findAiohttpEntryPointAndSource(filenameAstObj, dir)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

async function runEndToEndFiles(files: Record<string, string>): Promise<SarifResult[]> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-aiohttp-e2e-'))
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-aiohttp-report-'))
  const rulePath = path.join(dir, 'rule.json')
  const savedConfig = {
    ruleConfigFile: Config.ruleConfigFile,
    maindir: Config.maindir,
    maindirPrefix: Config.maindirPrefix,
    reportDir: Config.reportDir,
    language: Config.language,
    analyzer: Config.analyzer,
    checkerIds: Config.checkerIds,
    uastSDKPath: Config.uastSDKPath,
  }
  const outputChunks: string[] = []
  const origLog = console.log
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(dir, relPath)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content)
    }
    fs.writeFileSync(
      rulePath,
      JSON.stringify([
        {
          checkerIds: ['taint_flow_python_input'],
          sinks: {
            FuncCallTaintSink: [
              { fsig: 'os.system', args: [0] },
              { fsig: 'eval', args: [0] },
            ],
          },
        },
      ])
    )

    console.log = (...args: unknown[]) => {
      outputChunks.push(args.map((a) => String(a)).join(' '))
    }
    const execResult = await execute(
      null,
      [
        dir,
        '--ruleConfigFile',
        rulePath,
        '--report',
        reportDir,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerIds',
        'taint_flow_python_input',
        '--uastSDKPath',
        UAST4PY_PATH,
      ],
      (...args: unknown[]) => {
        outputChunks.push(args.map((a) => String(a)).join(' '))
      }
    )

    const combinedOutput = outputChunks.join('\n')
    const sarifPath = path.join(reportDir, 'report.sarif')
    if (!fs.existsSync(sarifPath)) {
      assert.ok(
        execResult && typeof execResult === 'object' && Object.keys(execResult as Record<string, unknown>).length === 0,
        `Missing report.sarif without a verified empty result from execute(). Output tail:\n${combinedOutput.slice(-600)}`
      )
      return []
    }
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
      runs?: Array<{ results?: SarifResult[] }>
    }
    return sarif.runs?.flatMap((run) => run.results ?? []) ?? []
  } finally {
    console.log = origLog
    Object.assign(Config, savedConfig)
    fs.rmSync(dir, { recursive: true, force: true })
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

async function runEndToEnd(code: string): Promise<SarifResult[]> {
  return runEndToEndFiles({ 'app.py': code })
}

describe('aiohttp entrypoint collector', () => {
  it('collects all RouteTableDef HTTP decorators and @routes.view', function () {
    this.timeout(30000)
    const { aiohttpEntryPointArray, aiohttpEntryPointSourceArray } = collectFromFiles({
      'app.py': [
        'from aiohttp import web',
        '',
        'routes = web.RouteTableDef()',
        '',
        "@routes.get('/g')",
        'async def h_get(request): return web.Response()',
        "@routes.post('/p')",
        'async def h_post(request): return web.Response()',
        "@routes.put('/u')",
        'async def h_put(request): return web.Response()',
        "@routes.delete('/d')",
        'async def h_del(request): return web.Response()',
        "@routes.patch('/pa')",
        'async def h_patch(request): return web.Response()',
        "@routes.head('/h')",
        'async def h_head(request): return web.Response()',
        "@routes.options('/o')",
        'async def h_opt(request): return web.Response()',
        "@routes.route('*', '/r')",
        'async def h_route(request): return web.Response()',
        "@routes.view('/v')",
        'class MyView(web.View):',
        '    async def get(self): return web.Response()',
        '    async def post(self): return web.Response()',
      ].join('\n'),
    })

    const names = aiohttpEntryPointArray.map((ep) => ep.functionName).sort()
    assert.deepStrictEqual(names, ['get', 'h_del', 'h_get', 'h_head', 'h_opt', 'h_patch', 'h_post', 'h_put', 'h_route', 'post'])
    assert.ok(aiohttpEntryPointArray.every((ep) => ep.attribute === 'HTTP'))
    assert.ok(aiohttpEntryPointArray.every((ep) => typeof ep.funcLocStart === 'number' && typeof ep.funcLocEnd === 'number'))

    const viewSources = aiohttpEntryPointSourceArray.filter((s) => s.path === 'self.request')
    assert.strictEqual(viewSources.length, 2)
    assert.ok(viewSources.every((s) => s.attribute === 'aiohttp_view_request'))
    const funcSources = aiohttpEntryPointSourceArray.filter((s) => s.path === 'request')
    assert.strictEqual(funcSources.length, 8)
  })

  it('supports import aiohttp, import aiohttp.web, alias, and from aiohttp.web import forms', function () {
    this.timeout(30000)
    const { aiohttpEntryPointArray } = collectFromFiles({
      'a.py': [
        'import aiohttp',
        'routes = aiohttp.web.RouteTableDef()',
        "@routes.get('/a')",
        'async def from_pkg(req): return req',
      ].join('\n'),
      'b.py': [
        'import aiohttp.web',
        'app = aiohttp.web.Application()',
        'async def from_dotted(req): return req',
        "app.router.add_get('/b', from_dotted)",
      ].join('\n'),
      'c.py': [
        'import aiohttp.web as w',
        'app = w.Application()',
        'async def from_alias(req): return req',
        "app.add_routes([w.post('/c', from_alias)])",
      ].join('\n'),
      'd.py': [
        'from aiohttp.web import Application, RouteTableDef, View, middleware, get',
        'r = RouteTableDef()',
        "@r.get('/d1')",
        'async def from_direct_rt(req): return req',
        'async def from_direct_get(req): return req',
        'app = Application()',
        "app.add_routes([get('/d2', from_direct_get)])",
        '@middleware',
        'async def from_direct_mw(req, handler): return await handler(req)',
        'class DirectView(View):',
        '    async def delete(self): return None',
      ].join('\n'),
    })

    const names = aiohttpEntryPointArray.map((ep) => ep.functionName).sort()
    assert.deepStrictEqual(names, [
      'delete',
      'from_alias',
      'from_direct_get',
      'from_direct_mw',
      'from_direct_rt',
      'from_dotted',
      'from_pkg',
    ])
  })

  it('collects imperative registrations including factory create_app(), add_route, add_view, and router.add_routes', function () {
    this.timeout(30000)
    const { aiohttpEntryPointArray } = collectFromFiles({
      'factory.py': [
        'from aiohttp import web',
        '',
        'async def list_items(request): return web.Response()',
        'async def create_item(request): return web.Response()',
        'async def update_item(request): return web.Response()',
        'async def any_method(request): return web.Response()',
        'async def via_routes(request): return web.Response()',
        '',
        'class PlainView:',
        '    async def get(self): return web.Response()',
        '    async def helper(self): return None',
        '',
        'def create_app():',
        '    app = web.Application()',
        "    app.router.add_get('/items', list_items)",
        "    app.router.add_post('/items', handler=create_item)",
        '    router = app.router',
        "    router.add_put('/items/{id}', update_item)",
        "    app.router.add_route('PATCH', '/items/{id}', any_method)",
        "    app.router.add_view('/plain', PlainView)",
        "    app.router.add_routes([web.options('/opt', via_routes)])",
        '    return app',
      ].join('\n'),
    })

    const names = aiohttpEntryPointArray.map((ep) => ep.functionName).sort()
    assert.deepStrictEqual(names, ['any_method', 'create_item', 'get', 'list_items', 'update_item', 'via_routes'])
  })

  it('does not bulk-register unrelated same-named methods when registering a handler or receiver method', function () {
    this.timeout(30000)
    const { aiohttpEntryPointArray, aiohttpEntryPointSourceArray } = collectFromFiles({
      'app.py': [
        'from aiohttp import web',
        '',
        'async def handle(request):',
        '    return web.Response()',
        '',
        'class InternalProcessor:',
        '    async def handle(self):',
        '        return None',
        '',
        'class Controller:',
        '    async def dispatch(self, request):',
        '        return web.Response()',
        '',
        'class Unrelated:',
        '    async def dispatch(self):',
        '        return None',
        '',
        'controller = Controller()',
        'app = web.Application()',
        "app.router.add_get('/', handle)",
        "app.router.add_get('/ctrl', controller.dispatch)",
        "app.router.add_get('/unknown', unknown_obj.handle)",
      ].join('\n'),
    })

    assert.strictEqual(aiohttpEntryPointArray.length, 2)
    const handleEp = aiohttpEntryPointArray.find((ep) => ep.functionName === 'handle')
    const dispatchEp = aiohttpEntryPointArray.find((ep) => ep.functionName === 'dispatch')
    assert.strictEqual(handleEp?.funcLocStart, 3)
    assert.strictEqual(dispatchEp?.funcLocStart, 11)
    assert.strictEqual(aiohttpEntryPointSourceArray.length, 2)
    assert.ok(aiohttpEntryPointSourceArray.every((s) => s.path === 'request'))
  })

  it('resolves cross-file imported handlers via from-import and module-qualified import', function () {
    this.timeout(30000)
    const { aiohttpEntryPointArray, aiohttpEntryPointSourceArray } = collectFromFiles({
      'handlers.py': [
        'async def handle_req(request):',
        '    return request',
      ].join('\n'),
      'other.py': [
        'async def mod_req(request):',
        '    return request',
      ].join('\n'),
      'app.py': [
        'from aiohttp import web',
        'from handlers import handle_req',
        'import other',
        'app = web.Application()',
        "app.router.add_get('/a', handle_req)",
        "app.router.add_get('/b', other.mod_req)",
      ].join('\n'),
    })

    const summary = aiohttpEntryPointArray.map((ep) => `${ep.filePath}:${ep.functionName}`).sort()
    assert.deepStrictEqual(summary, ['/handlers.py:handle_req', '/other.py:mod_req'])
    assert.strictEqual(aiohttpEntryPointSourceArray.length, 2)
    assert.ok(aiohttpEntryPointSourceArray.every((s) => s.path === 'request'))
  })

  it('supports non-standard receiver names on web.View methods', function () {
    this.timeout(30000)
    const { aiohttpEntryPointArray, aiohttpEntryPointSourceArray } = collectFromFiles({
      'view.py': [
        'from aiohttp import web',
        'class CustomReceiverView(web.View):',
        '    async def get(this):',
        '        return this.request.query',
      ].join('\n'),
    })

    assert.strictEqual(aiohttpEntryPointArray.length, 1)
    assert.strictEqual(aiohttpEntryPointSourceArray.length, 1)
    assert.strictEqual(aiohttpEntryPointSourceArray[0].path, 'this.request')
    assert.strictEqual(aiohttpEntryPointSourceArray[0].attribute, 'aiohttp_view_request')
  })

  it('collects direct and transitive cross-file web.View subclasses and handles cycles safely', function () {
    this.timeout(30000)
    const { aiohttpEntryPointArray, aiohttpEntryPointSourceArray } = collectFromFiles({
      'base.py': [
        'from aiohttp import web',
        'class BaseView(web.View):',
        '    pass',
      ].join('\n'),
      'views.py': [
        'from base import BaseView',
        'class ChildView(BaseView):',
        '    async def get(self):',
        '        return self.request.query',
        '    def not_http(self):',
        '        return None',
      ].join('\n'),
      'cycle.py': [
        'class A(B): pass',
        'class B(A):',
        '    async def get(self): pass',
      ].join('\n'),
    })

    assert.strictEqual(aiohttpEntryPointArray.length, 1)
    assert.strictEqual(aiohttpEntryPointArray[0].filePath, '/views.py')
    assert.strictEqual(aiohttpEntryPointArray[0].functionName, 'get')
    assert.strictEqual(aiohttpEntryPointArray[0].funcReceiverType, 'ChildView')
    assert.strictEqual(aiohttpEntryPointSourceArray.length, 1)
    assert.strictEqual(aiohttpEntryPointSourceArray[0].path, 'self.request')
    assert.strictEqual(aiohttpEntryPointSourceArray[0].attribute, 'aiohttp_view_request')
    assert.strictEqual(aiohttpEntryPointSourceArray[0].introPoint, 4)
  })

  it('marks only param index 0 (request) for @web.middleware, never handler', function () {
    this.timeout(30000)
    const { aiohttpEntryPointArray, aiohttpEntryPointSourceArray } = collectFromFiles({
      'mw.py': [
        'from aiohttp import web',
        '@web.middleware',
        'async def auth_middleware(request, handler):',
        '    return await handler(request)',
      ].join('\n'),
    })

    assert.strictEqual(aiohttpEntryPointArray.length, 1)
    assert.strictEqual(aiohttpEntryPointArray[0].functionName, 'auth_middleware')
    assert.strictEqual(aiohttpEntryPointArray[0].attribute, 'HTTP')
    assert.strictEqual(aiohttpEntryPointSourceArray.length, 1)
    assert.strictEqual(aiohttpEntryPointSourceArray[0].path, 'request')
    assert.ok(!aiohttpEntryPointSourceArray.some((s) => s.path === 'handler'))
  })

  it('ignores non-aiohttp files and unrelated local View classes', function () {
    this.timeout(30000)
    const { aiohttpEntryPointArray, aiohttpEntryPointSourceArray } = collectFromFiles({
      'real.py': [
        'from aiohttp import web',
        'class RealView(web.View):',
        '    async def get(self): return None',
      ].join('\n'),
      'fake.py': [
        'class View:',
        '    pass',
        'class FakeView(View):',
        '    async def get(self): return None',
        'routes = CustomRouter()',
        "@routes.get('/fake')",
        'async def fake_handler(request): return None',
        'app = CustomApp()',
        "app.router.add_get('/x', fake_handler)",
      ].join('\n'),
    })

    assert.strictEqual(aiohttpEntryPointArray.length, 1)
    assert.strictEqual(aiohttpEntryPointArray[0].filePath, '/real.py')
    assert.strictEqual(aiohttpEntryPointSourceArray.length, 1)
  })

  it('deduplicates handlers and views registered via multiple mechanisms', function () {
    this.timeout(30000)
    const { aiohttpEntryPointArray, aiohttpEntryPointSourceArray } = collectFromFiles({
      'dup.py': [
        'from aiohttp import web',
        'routes = web.RouteTableDef()',
        "@routes.get('/dup')",
        'async def handle(request): return web.Response()',
        "@routes.view('/v')",
        'class DupView(web.View):',
        '    async def get(self): return web.Response()',
        'app = web.Application()',
        "app.router.add_get('/dup2', handle)",
        "app.add_routes([web.get('/dup3', handle), web.view('/v2', DupView)])",
        "app.router.add_view('/v3', DupView)",
      ].join('\n'),
    })

    assert.strictEqual(aiohttpEntryPointArray.length, 2)
    assert.strictEqual(aiohttpEntryPointSourceArray.length, 2)
  })

  it('invalidates outer aiohttp bindings when shadowed by parameters or reassigned', function () {
    this.timeout(30000)
    const { aiohttpEntryPointArray, aiohttpEntryPointSourceArray } = collectFromFiles({
      'shadow.py': [
        'from aiohttp import web',
        '',
        'async def unrelated(request):',
        '    return request',
        '',
        'async def after_reassign(request):',
        '    return request',
        '',
        'app = web.Application()',
        'def configure(app):',
        "    app.router.add_get('/shadowed', unrelated)",
        '',
        'app = CustomApp()',
        "app.router.add_get('/reassigned', after_reassign)",
      ].join('\n'),
    })

    assert.strictEqual(aiohttpEntryPointArray.length, 0)
    assert.strictEqual(aiohttpEntryPointSourceArray.length, 0)
  })
})

describe('aiohttp end-to-end taint detection', () => {
  it('detects @routes.get request.query -> os.system', async function () {
    this.timeout(30000)
    const results = await runEndToEnd([
      'import os',
      'from aiohttp import web',
      'routes = web.RouteTableDef()',
      '',
      "@routes.get('/run')",
      'async def run_cmd(request):',
      "    cmd = request.query['cmd']",
      '    os.system(cmd)',
      "    return web.Response(text='ok')",
    ].join('\n'))

    assert.ok(results.length >= 1, 'Expected at least 1 finding for @routes.get query -> os.system')
    assert.ok(results.some((r) => r.entrypoint?.functionName === 'run_cmd' && r.entrypoint?.attribute === 'HTTP'))
  })

  it('detects app.router.add_post await request.json(), request.text(), and request.post()', async function () {
    this.timeout(30000)
    const results = await runEndToEnd([
      'import os',
      'from aiohttp import web',
      '',
      'async def handle_json(req):',
      '    data = await req.json()',
      "    eval(data['expr'])",
      "    return web.Response(text='ok')",
      '',
      'async def handle_text(req):',
      '    body = await req.text()',
      '    eval(body)',
      "    return web.Response(text='ok')",
      '',
      'async def handle_post(req):',
      '    form = await req.post()',
      "    os.system(form['cmd'])",
      "    return web.Response(text='ok')",
      '',
      'app = web.Application()',
      "app.router.add_post('/json', handle_json)",
      "app.router.add_post('/text', handle_text)",
      "app.router.add_post('/form', handle_post)",
    ].join('\n'))

    assert.ok(results.some((r) => r.entrypoint?.functionName === 'handle_json' && r.entrypoint?.attribute === 'HTTP'))
    assert.ok(results.some((r) => r.entrypoint?.functionName === 'handle_text' && r.entrypoint?.attribute === 'HTTP'))
    assert.ok(results.some((r) => r.entrypoint?.functionName === 'handle_post' && r.entrypoint?.attribute === 'HTTP'))
  })

  it('detects app.add_routes([web.get(...)]) request.match_info -> os.system', async function () {
    this.timeout(30000)
    const results = await runEndToEnd([
      'import os',
      'from aiohttp import web',
      '',
      'async def greet(req):',
      "    name = req.match_info['name']",
      '    os.system(name)',
      '    return web.Response(text=name)',
      '',
      'app = web.Application()',
      "app.add_routes([web.get('/{name}', greet)])",
    ].join('\n'))

    assert.ok(results.length >= 1)
    assert.ok(results.some((r) => r.entrypoint?.functionName === 'greet' && r.entrypoint?.attribute === 'HTTP'))
  })

  it('detects cross-file imported handler registered via app.router.add_get', async function () {
    this.timeout(30000)
    const results = await runEndToEndFiles({
      'handlers.py': [
        'import os',
        'async def remote_cmd(req):',
        "    os.system(req.query['cmd'])",
        "    return 'ok'",
      ].join('\n'),
      'app.py': [
        'from aiohttp import web',
        'from handlers import remote_cmd',
        'app = web.Application()',
        "app.router.add_get('/remote', remote_cmd)",
      ].join('\n'),
    })

    assert.ok(results.some((r) => r.entrypoint?.functionName === 'remote_cmd' && r.entrypoint?.attribute === 'HTTP'))
  })

  it('detects web.View self.request.query -> os.system without tainting self.safe_cmd or shadowed nested self', async function () {
    this.timeout(30000)
    const vulnResults = await runEndToEnd([
      'import os',
      'from aiohttp import web',
      '',
      'class ItemView(web.View):',
      '    async def get(self):',
      "        cmd = self.request.query['cmd']",
      '        os.system(cmd)',
      "        return web.Response(text='ok')",
    ].join('\n'))
    assert.ok(vulnResults.length >= 1)
    assert.ok(vulnResults.some((r) => r.entrypoint?.functionName === 'get' && r.entrypoint?.attribute === 'HTTP'))

    const safeAttrResults = await runEndToEnd([
      'import os',
      'from aiohttp import web',
      '',
      'class SafeView(web.View):',
      '    def __init__(self, request):',
      '        super().__init__(request)',
      "        self.safe_cmd = 'echo ok'",
      '    async def get(self):',
      '        os.system(self.safe_cmd)',
      "        return web.Response(text='ok')",
    ].join('\n'))
    assert.strictEqual(safeAttrResults.length, 0)

    const shadowedResults = await runEndToEnd([
      'import os',
      'from aiohttp import web',
      '',
      'class ShadowView(web.View):',
      '    async def post(self):',
      '        def inner(self):',
      "            os.system(self.request.query['cmd'])",
      '        inner(object())',
      "        return web.Response(text='ok')",
    ].join('\n'))
    assert.strictEqual(shadowedResults.length, 0)
  })

  it('detects @web.middleware request.headers -> os.system', async function () {
    this.timeout(30000)
    const results = await runEndToEnd([
      'import os',
      'from aiohttp import web',
      '',
      '@web.middleware',
      'async def mw(req, handler):',
      "    cmd = req.headers['X-Cmd']",
      '    os.system(cmd)',
      '    return await handler(req)',
    ].join('\n'))

    assert.ok(results.length >= 1)
    assert.ok(results.some((r) => r.entrypoint?.functionName === 'mw' && r.entrypoint?.attribute === 'HTTP'))
  })

  it('executes only the aiohttp top-level handle entrypoint, not a same-named class method', async function () {
    this.timeout(30000)
    const PythonDefaultTaintChecker = require('../../src/checker/taint/python/python-default-taint-checker') as {
      prototype: {
        prepareEntryPoints: (analyzer: unknown, dir: unknown, moduleManager: unknown, fileManager: unknown) => void
      }
    }
    const origPrepare = PythonDefaultTaintChecker.prototype.prepareEntryPoints
    const capturedHttpEntryPoints: Array<{
      functionName?: string
      attribute?: string
      startLine?: number
    }> = []
    PythonDefaultTaintChecker.prototype.prepareEntryPoints = function (
      this: { entryPoints?: Array<{ functionName?: string; attribute?: string; entryPointSymVal?: { ast?: { node?: { loc?: { start?: { line?: number } } } } } }> },
      analyzer: unknown,
      dir: unknown,
      moduleManager: unknown,
      fileManager: unknown
    ) {
      origPrepare.call(this, analyzer, dir, moduleManager, fileManager)
      for (const ep of this.entryPoints ?? []) {
        if (ep.attribute === 'HTTP') {
          capturedHttpEntryPoints.push({
            functionName: ep.functionName,
            attribute: ep.attribute,
            startLine: ep.entryPointSymVal?.ast?.node?.loc?.start?.line,
          })
        }
      }
    }
    let results: SarifResult[] = []
    try {
      results = await runEndToEnd([
        'import os',
        'from aiohttp import web',
        '',
        'async def handle(request):',
        "    os.system(request.query['cmd'])",
        "    return web.Response(text='ok')",
        '',
        'class Other:',
        '    async def handle(self, request):',
        "        os.system(request.query['cmd'])",
        "        return 'boom'",
        '',
        'app = web.Application()',
        "app.router.add_get('/', handle)",
      ].join('\n'))
    } finally {
      PythonDefaultTaintChecker.prototype.prepareEntryPoints = origPrepare
    }

    assert.deepStrictEqual(capturedHttpEntryPoints, [{ functionName: 'handle', attribute: 'HTTP', startLine: 4 }])
    const httpFindings = results.filter((r) => r.entrypoint?.attribute === 'HTTP')
    assert.ok(httpFindings.length >= 1, 'Expected real HTTP finding from top-level handle')
    assert.ok(
      httpFindings.every((r) => r.locations?.[0]?.physicalLocation?.region?.startLine === 5),
      `Expected HTTP findings only from top-level handle (line 5), got: ${JSON.stringify(httpFindings)}`
    )
    assert.ok(
      !httpFindings.some((r) => r.locations?.[0]?.physicalLocation?.region?.startLine === 10),
      `Unexpected HTTP finding from Other.handle (line 10): ${JSON.stringify(httpFindings)}`
    )
  })

  it('reports 0 findings for a safe constant handler', async function () {
    this.timeout(30000)
    const results = await runEndToEnd([
      'import os',
      'from aiohttp import web',
      'routes = web.RouteTableDef()',
      '',
      "@routes.get('/safe')",
      'async def safe_handler(request):',
      "    os.system('echo hello')",
      "    return web.Response(text='ok')",
    ].join('\n'))

    assert.strictEqual(results.length, 0)
  })
})
