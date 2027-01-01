import { strict as assert } from 'node:assert'
import { execFileSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { after, before, describe, it } from 'mocha'

const root = path.resolve(__dirname, '../..')
const parser = process.env.UAST4PY_PATH || path.join(root, 'deps/uast4py/uast4py')

const examples = {
  'app.py': `from starlette.applications import Starlette
from starlette.routing import Mount, Route
from starlette.endpoints import HTTPEndpoint

async def welcome(request): pass
def about(request): pass

class Health(HTTPEndpoint):
    async def get(self, request): pass

app = Starlette(routes=[
    Route('/home', welcome),
    Mount('/site', routes=[Route('/about', about)]),
    Route('/health', Health),
])
`,
  'aliases.py': `from starlette.routing import Route as Page
import starlette.routing as routing
from starlette.applications import Starlette as App

def home(request): pass
def status(request): pass
async def info(request): pass

pages = (Page('/', endpoint=home), Page('/home', home))
router = routing.Router(pages)
router.add_route('/status', endpoint=status)
app = App(routes=[routing.Mount('/pages', app=router)])
app.add_route('/info', route=info)
`,
  'classes.py': `from starlette.endpoints import HTTPEndpoint as View
from starlette.routing import Route, Router

class First(View):
    async def get(self, request): pass
    async def post(self, request): pass
    def helper(self): pass

class Second(View):
    async def get(self, request): pass
    async def post(self, request): pass

class Unused(View):
    async def get(self, request): pass

app = Router(routes=[
    Route('/one', First, methods=['HEAD']),
    Route('/two', Second, methods=['get', 'POST']),
])
`,
  'append.py': `import starlette.routing
from starlette.applications import Starlette
from starlette.routing import Route

def before(request): pass
def after(request): pass
def late(request): pass

pages = []
pages.append(starlette.routing.Route('/one', before))
app = Starlette(routes=pages)
app.router.routes.append(Route('/two', after))
pages.append(Route('/not-in-app', late))
`,
  'head.py': `from starlette import routing
from starlette.endpoints import HTTPEndpoint

class View(HTTPEndpoint):
    async def get(self, request): pass
    async def head(self, request): pass
    async def post(self, request): pass

app = routing.Router([routing.Route('/', View, methods=['GET'])])
`,
  'unrelated.py': `from starlette.routing import Mount, Route, Router, WebSocketRoute

def unused(request): pass
def unrelated(request): pass
async def ws(socket): pass

unused_routes = [Route('/unused', unused)]
def Route(path, handler): return Mount(path, routes=[])
app = Router([Route('/other', unrelated), WebSocketRoute('/ws', ws)])
`,
  'control.py': `from flask import Flask
app = Flask(__name__)

@app.route('/hello')
def hello(): pass
`,
}

const splitApp = {
  'siteapp/__init__.py': '',
  'siteapp/pages/__init__.py': `from .info import info as about
`,
  'siteapp/pages/info.py': `from starlette.endpoints import HTTPEndpoint as Page

def render_info():
    return 'About'

async def info(request):
    return render_info()

class Health(Page):
    async def get(self, request):
        return health_text()

    async def post(self, request):
        return never_used()

def health_text():
    return 'OK'

def never_used():
    return 'unused'
`,
  'siteapp/views.py': `def title():
    return 'Home'

def home(request):
    return title()
`,
  'siteapp/routes.py': `from starlette.routing import Route
from .views import home as start
from .pages import about
from siteapp.pages import info as endpoints

routes = [
    Route('/home', start),
    Route('/about', about),
    Route('/health', endpoints.Health, methods=['GET']),
]
`,
  'siteapp/main.py': `from starlette.applications import Starlette
from .routes import routes

app = Starlette(routes=routes)
`,
}

const imports = {
  'siteapp/__init__.py': '',
  'siteapp/pages/__init__.py': '',
  'siteapp/views.py': `def landing(request): pass
def section(request): pass
def detail(request): pass
def parent(request): pass
def unused(request): pass
`,
  'siteapp/pages/views.py': `def landing(request): pass
def parent(request): pass
`,
  'siteapp/first.py': `def cycle(request): pass
from .second import another
`,
  'siteapp/second.py': `def another(request): pass
from .first import cycle as handler
`,
  'siteapp/links.py': `from starlette.routing import Router, Route
import siteapp.views
import siteapp.views as pages
from . import views as direct
from .second import handler
from .views import unused

def local(request): pass
unused = local
router = Router([
    Route('/start', siteapp.views.landing),
    Route('/alias', pages.section),
    Route('/another', direct.detail),
    Route('/again', pages.landing),
    Route('/cycle', handler),
    Route('/local', unused),
])
`,
  'siteapp/pages/extra.py': `from starlette.routing import Route, Router
from ..views import parent
app = Router([Route('/parent', parent)])
`,
}

interface Entry {
  filePath: string
  functionName: string
  funcLocStart: number
  attribute: string
}

function project(files: Record<string, string>): string {
  assert.ok(fs.existsSync(parser), 'Set UAST4PY_PATH to the uast4py executable')
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-starlette-'))
  for (const [filename, source] of Object.entries(files)) {
    const target = path.join(dir, 'project', filename)
    fs.mkdirSync(path.dirname(target), { recursive: true })
    fs.writeFileSync(target, source)
  }
  return dir
}

function run(dir: string, pack: string, args: string[]) {
  const report = fs.mkdtempSync(path.join(dir, 'report-'))
  execFileSync(
    process.execPath,
    [
      '--require',
      require.resolve('tsx/cjs'),
      path.join(root, 'src/main.ts'),
      '--sourcePath',
      path.join(dir, 'project'),
      '--language',
      'python',
      '--checkerPackIds',
      pack,
      '--uastSDKPath',
      path.resolve(parser),
      '--report',
      report,
      ...args,
    ],
    { cwd: dir, timeout: 60000 }
  )
  const summary = JSON.parse(fs.readFileSync(path.join(report, 'scan_summary.json'), 'utf8'))
  assert.ok(summary.fileCount > 0, 'no Python modules were parsed')
  return { report, summary }
}

function dump(dir: string, mode: string, entrypoints: Partial<Entry>[] = []): Entry[] {
  const rules = path.join(dir, 'rules.json')
  fs.writeFileSync(rules, JSON.stringify([{ checkerIds: ['callchain_python'], sources: {}, sinks: {}, entrypoints }]))
  const { report } = run(dir, 'callchain-python', [
    '--ruleConfigFile',
    rules,
    '--dumpEntrypoint',
    '--entrypointMode',
    mode,
  ])
  return JSON.parse(fs.readFileSync(path.join(report, 'entrypoints.json'), 'utf8')).entryPoints
}

describe('Starlette HTTP entry points', function () {
  this.timeout(90000)
  let dir: string
  let entries: Entry[]

  before(() => {
    dir = project(examples)
    entries = dump(dir, 'BOTH')
  })

  after(() => {
    if (dir) fs.rmSync(dir, { recursive: true, force: true })
  })

  function handlers(filename: string): string[] {
    return entries
      .filter((e) => path.basename(e.filePath) === filename)
      .map((e) => `${e.functionName}:${e.funcLocStart}`)
      .sort()
  }

  it('finds function, mounted and class handlers at their definition lines', () => {
    assert.deepEqual(handlers('app.py'), ['about:6', 'get:9', 'welcome:5'])
    assert.ok(entries.filter((e) => path.basename(e.filePath) === 'app.py').every((e) => e.attribute === 'Starlette'))
  })

  it('resolves aliases and add_route without duplicating a shared handler', () => {
    assert.deepEqual(handlers('aliases.py'), ['home:5', 'info:7', 'status:6'])
  })

  it('respects HTTP methods without matching namesakes in other classes', () => {
    assert.deepEqual(handlers('classes.py'), ['get:10', 'get:5', 'post:11'])
  })

  it('copies the initial route list and follows app.router.routes.append', () => {
    assert.deepEqual(handlers('append.py'), ['after:6', 'before:5'])
  })

  it('includes an explicit HEAD handler when GET is enabled', () => {
    assert.deepEqual(handlers('head.py'), ['get:5', 'head:6'])
  })

  it('ignores unused routes, shadowed imports and WebSockets', () => {
    assert.deepEqual(handlers('unrelated.py'), [])
  })

  it('keeps Flask discovery intact', () => {
    assert.deepEqual(handlers('control.py'), ['hello:5'])
  })

  it('keeps the custom entry when both collectors select the same function', () => {
    const welcome = entries.find((entry) => entry.functionName === 'welcome')
    assert.ok(welcome)
    const custom = { filePath: welcome.filePath, functionName: 'welcome', attribute: 'custom' }
    const combined = dump(dir, 'BOTH', [custom])
    assert.deepEqual(
      combined.filter((e) => e.functionName === 'welcome').map((e) => e.attribute),
      ['custom']
    )
    assert.equal(combined.length, entries.length)
  })

  it('respects custom-only entry point selection', () => {
    const control = entries.find((entry) => entry.functionName === 'hello')
    assert.ok(control)
    const custom = { filePath: control.filePath, functionName: 'hello', attribute: 'custom' }
    const selected = dump(dir, 'ONLY_CUSTOM', [custom])
    assert.deepEqual(
      selected.map((e) => [e.functionName, e.attribute]),
      [['hello', 'custom']]
    )
  })
})

const locations = (entries: Entry[]) =>
  entries.map((e) => `${e.filePath.replace(/\\/g, '/').replace(/^\/+/, '')}:${e.functionName}:${e.funcLocStart}`).sort()

const splitLocations = ['siteapp/pages/info.py:get:10', 'siteapp/pages/info.py:info:6', 'siteapp/views.py:home:4']

describe('Starlette routes across Python modules', function () {
  this.timeout(90000)
  let dir: string

  before(() => {
    dir = project(splitApp)
  })

  after(() => {
    if (dir) fs.rmSync(dir, { recursive: true, force: true })
  })

  it('follows the imported route list, relative aliases and package re-exports', () => {
    assert.deepEqual(locations(dump(dir, 'SELF_COLLECT')), splitLocations)
  })

  it('uses the same definitions for the standalone checker', () => {
    const { report } = run(dir, 'callgraph-python-starlette', ['--dumpEntrypoint'])
    const { entryPoints } = JSON.parse(fs.readFileSync(path.join(report, 'entrypoints.json'), 'utf8'))
    assert.deepEqual(locations(entryPoints), splitLocations)
  })

  it('selects the same three entry points with both dump options off', () => {
    const { report, summary } = run(dir, 'callgraph-python-starlette', [])
    assert.equal(summary.entryPointCount, 3)
    assert.equal(fs.existsSync(path.join(report, 'entrypoints.json')), false)
    assert.equal(fs.existsSync(path.join(report, 'callgraph.json')), false)
  })

  it('executes the class handler in ordinary call graph analysis', () => {
    const { report, summary } = run(dir, 'callgraph-python-starlette', ['--dumpCG'])
    assert.equal(summary.entryPointCount, 3)
    assert.equal(fs.existsSync(path.join(report, 'entrypoints.json')), false)
    const graph = JSON.parse(fs.readFileSync(path.join(report, 'callgraph.json'), 'utf8'))
    const edges = Object.values(graph.edges) as { sourceNodeId: string; targetNodeId: string }[]
    const calls = edges.map((edge) => [
      graph.nodes[edge.sourceNodeId].funcDef?.name,
      graph.nodes[edge.targetNodeId].funcDef?.name,
    ])
    assert.ok(calls.some(([from, to]) => from === 'home' && to === 'title'))
    assert.ok(calls.some(([from, to]) => from === 'info' && to === 'render_info'))
    assert.ok(calls.some(([from, to]) => from === 'get' && to === 'health_text'))
    assert.ok(!calls.some(([, to]) => to === 'never_used'))
  })

  it('uses just the requested definition in custom-only mode', () => {
    const rule = {
      checkerIds: ['starlette-entrypoint-collect-checker'],
      entrypoints: [
        { filePath: '/siteapp/pages/info.py', functionName: 'get', funcLocStart: 10, attribute: 'custom' },
        { filePath: '/siteapp/pages/info.py', functionName: 'post', funcLocStart: 10 },
      ],
    }
    const rules = path.join(dir, 'custom.json')
    fs.writeFileSync(rules, JSON.stringify([rule]))
    const { report } = run(dir, 'callgraph-python-starlette', [
      '--ruleConfigFile',
      rules,
      '--entrypointMode',
      'ONLY_CUSTOM',
      '--dumpEntrypoint',
    ])
    const { entryPoints } = JSON.parse(fs.readFileSync(path.join(report, 'entrypoints.json'), 'utf8'))
    assert.deepEqual(locations(entryPoints), ['siteapp/pages/info.py:get:10'])
    assert.equal(entryPoints[0].attribute, 'custom')
  })

  it('distinguishes qualified, aliased, parent and cyclic imports from local rebinding', () => {
    const mixed = project(imports)
    try {
      assert.deepEqual(locations(dump(mixed, 'BOTH')), [
        'siteapp/first.py:cycle:1',
        'siteapp/links.py:local:8',
        'siteapp/views.py:detail:3',
        'siteapp/views.py:landing:1',
        'siteapp/views.py:parent:4',
        'siteapp/views.py:section:2',
      ])
    } finally {
      fs.rmSync(mixed, { recursive: true, force: true })
    }
  })

  it('ignores a local starlette package in a src layout', () => {
    const shadow = project({
      'src/starlette/__init__.py': '',
      'src/starlette/routing.py': `def Route(path, endpoint): return endpoint
def Router(routes): return routes
`,
      'src/main.py': `from starlette.routing import Route, Router
def unrelated(request): pass
app = Router([Route('/', unrelated)])
`,
    })
    try {
      const { report, summary } = run(shadow, 'callgraph-python-starlette', ['--dumpEntrypoint'])
      assert.ok(summary.fileCount >= 3)
      assert.deepEqual(JSON.parse(fs.readFileSync(path.join(report, 'entrypoints.json'), 'utf8')).entryPoints, [])
    } finally {
      fs.rmSync(shadow, { recursive: true, force: true })
    }
  })
})
