import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
import { collectLitestarRoutes } from '../../src/engine/analyzer/python/litestar/entrypoint-collector/litestar-entrypoint'
const { parseSingleFile } = require('../../src/engine/parser/python/python-ast-builder')
const { execute } = require('../../src/interface/starter')
const root = path.join(__dirname, 'litestar-cases')
const sdk = process.env.UAST4PY_PATH || path.join(__dirname, '../../deps')

function collect(sources: Record<string, string>) {
  const files = Object.fromEntries(
    Object.entries(sources).map(([filename, code]) => [
      path.join(root, filename),
      parseSingleFile(code, { uastSDKPath: sdk }),
    ])
  )
  assert.ok(Object.values(files).every(Boolean))
  return collectLitestarRoutes(files, root)
}
function names(routes: ReturnType<typeof collect>) {
  return routes.map((r) => r.node.id.name).sort()
}

describe('Litestar registered route discovery', function () {
  this.timeout(120000)
  it('recognizes imported and aliased decorators, mounted routes only', function () {
    assert.deepStrictEqual(
      names(
        collect({
          'app.py': `
import litestar as ls
from litestar import get as query
@query('/q')
def real(q: str): pass
@ls.post('/p')
async def post(data: dict): pass
@ls.get('/unused')
def unused(q: str): pass
app = ls.Litestar([real, post])
`,
        })
      ),
      ['post', 'real']
    )
  })
  it('excludes unrelated decorators and shadowed names', function () {
    assert.deepStrictEqual(
      names(
        collect({
          'app.py': `
from litestar import Litestar, get
@get('/')
def yes(q: str): pass
from another import get
@get('/')
def no(q: str): pass
app = Litestar([yes, no])
`,
        })
      ),
      ['yes']
    )
  })
  it('resolves relative imports, nested routers and dynamic app.register', function () {
    assert.deepStrictEqual(
      names(
        collect({
          'pkg/app.py': `from litestar import Litestar
from .routes import api, extra
app = Litestar([api])
app.register(extra)
`,
          'pkg/routes.py': `from litestar import get, Router
@get('/')
def route(q: str): pass
@get('/extra')
def extra(q: str): pass
api = Router(path='/v1', route_handlers=[Router(path='/v2', route_handlers=[route])])
`,
        })
      ),
      ['extra', 'route']
    )
  })
  it('supports controllers and excludes dependency injection at all registration levels', function () {
    const routes = collect({
      'app.py': `
from litestar import Litestar, Router, Controller, get
from litestar.di import Provide
class C(Controller):
    dependencies = {'c': Provide(dep)}
    @get('/', dependencies={'d': Provide(dep)})
    def route(self, request, q: str, a: str, b: str, c: str, d: str, state): pass
router = Router(path='/a', route_handlers=[C], dependencies={'b': Provide(dep)})
app = Litestar([router], dependencies={'a': Provide(dep)})
`,
    })
    assert.deepStrictEqual(names(routes), ['route'])
    assert.deepStrictEqual(
      routes[0].parameters.map((i) => routes[0].node.parameters[i].id.name),
      ['q']
    )
    assert.deepStrictEqual(routes[0].requestNames, ['request'])
  })
  it('deduplicates repeated registrations and recognizes former Starlite name', function () {
    assert.deepStrictEqual(
      names(
        collect({
          'app.py': `
from starlite import Starlite, get
@get('/')
def route(q: str): pass
app = Starlite([route])
app.register(route)
`,
        })
      ),
      ['route']
    )
  })
  it('recognizes factories, inherited controllers and WebSocket listeners', function () {
    const routes = collect({
      'app.py': `
from litestar import Litestar, Controller, get, websocket_listener
class Base(Controller):
    @get('/')
    def inherited(self, q: str): pass
class Child(Base):
    @get('/child')
    def local(self, q: str): pass
@websocket_listener('/ws')
async def message(data: str): pass
def create_app():
    return Litestar([Child, message])
`,
    })
    assert.deepStrictEqual(names(routes), ['inherited', 'local', 'message'])
  })
  it('recognizes registered init plugins and on_app_init callbacks, not unregistered hooks', function () {
    const routes = collect({
      'app.py': `
from litestar import Litestar, get
from litestar.plugins import InitPlugin
@get('/one')
def one(q: str): pass
@get('/two')
def two(q: str): pass
@get('/unused')
def unused(q: str): pass
def configure(config):
    config.route_handlers.append(one)
    return config
def unused_hook(config):
    config.route_handlers.append(unused)
    return config
class Plugin(InitPlugin):
    def on_app_init(self, app_config):
        app_config.route_handlers.extend([two])
        return app_config
app = Litestar([], on_app_init=[configure], plugins=[Plugin()])
`,
    })
    assert.deepStrictEqual(names(routes), ['one', 'two'])
  })
  it('recognizes all common HTTP verbs, generic route and typed request inputs', function () {
    const routes = collect({
      'app.py': `
from litestar import Litestar, get, post, put, patch, delete, head, options, route
from litestar.params import FromPath, FromQuery, FromHeader, FromCookie
@get('/{item:str}')
def a(item: FromPath[str], search: FromQuery[str], h: FromHeader[str], c: FromCookie[str]): pass
@post('/')
def b(data: dict): pass
@put('/')
def c(data: dict): pass
@patch('/')
def d(data: dict): pass
@delete('/')
def e(q: str): pass
@head('/')
def f(q: str): pass
@options('/')
def g(q: str): pass
@route('/', http_method=['GET', 'POST'])
def h(q: str): pass
app = Litestar([a,b,c,d,e,f,g,h])
`,
    })
    assert.deepStrictEqual(names(routes), ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'])
    const first = routes.find((r) => r.node.id.name === 'a')!
    assert.deepStrictEqual(
      first.parameters.map((i) => first.node.parameters[i].id.name),
      ['item', 'search', 'h', 'c']
    )
  })
  it('detects actual taint flows without scanning unmounted routes or tainting injected dependencies', async function () {
    const report = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-litestar-'))
    try {
      await execute(null, [
        root,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerIds',
        'taint_flow_python_litestar_input',
        '--ruleConfigFile',
        path.join(__dirname, '../../resource/example-rule-config/rule_config_python_litestar.json'),
        '--uastSDKPath',
        sdk,
        '--report',
        report,
      ])
      const sarif = JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8'))
      const findings = sarif.runs.flatMap((r: any) => r.results || [])
      const lines = new Set(findings.map((f: any) => f.locations[0].physicalLocation.region.startLine))
      assert.strictEqual(findings.length, 15)
      assert.strictEqual(lines.size, 15)
      for (const line of [10, 11, 12, 13, 20, 21, 22, 31, 46, 48, 56, 58, 59, 60, 65])
        assert.ok(lines.has(line), 'missing source/sink on line ' + line)
      for (const line of [14, 15, 16, 26, 47, 50, 51, 52, 57, 61, 66])
        assert.ok(!lines.has(line), 'false positive on line ' + line)
    } finally {
      fs.rmSync(report, { recursive: true, force: true })
    }
  })
})
