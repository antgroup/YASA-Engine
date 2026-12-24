import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'

const { execute } = require('../../src/interface/starter')
const Config = require('../../src/config')
const ROOT = path.resolve(__dirname, '../..')
const RULES = path.join(ROOT, 'resource/example-rule-config/rule_config_hono.json')
const PRELUDE = `import { Hono } from 'hono'
import * as child_process from 'child_process'
import * as fs from 'fs'
const app = new Hono()
`

interface SarifResult {
  entrypoint?: { attribute?: string }
  locations?: Array<{ physicalLocation?: { region?: { startLine?: number } } }>
}

describe('Hono framework taint analysis', function () {
  this.timeout(60000)
  let directory: string
  let snapshot: Record<string, unknown>

  beforeEach(function () {
    snapshot = { ...Config }
    Object.assign(Config, {
      dumpAST: false,
      dumpAllAST: false,
      dumpCG: false,
      dumpAllCG: false,
      single: false,
      ASTFileOutput: '',
      checkerIds: [],
      checkerPackIds: [],
      ruleConfigFile: '',
      reportDir: '',
      language: undefined,
      incremental: false,
    })
    directory = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-hono-'))
  })

  afterEach(function () {
    for (const key of Object.keys(Config)) {
      if (!(key in snapshot)) delete Config[key]
    }
    Object.assign(Config, snapshot)
    fs.rmSync(directory, { recursive: true, force: true })
  })

  async function scan(source: string, files: Record<string, string> = {}, rules = RULES): Promise<SarifResult[]> {
    const project = path.join(directory, 'source')
    const report = path.join(directory, 'report')
    fs.mkdirSync(project)
    fs.writeFileSync(path.join(project, 'app.ts'), source)
    for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(project, name), content)
    const args = [
      '--sourcePath',
      Object.keys(files).length ? project : path.join(project, 'app.ts'),
      '--language',
      'javascript',
      '--checkerPackIds',
      'taint-flow-hono',
      '--ruleConfigFile',
      rules,
      '--report',
      report,
      '--workerCount',
      '1',
    ]
    if (!Object.keys(files).length) args.push('--single')
    const begin = performance.now()
    await execute(null, args)
    assert.strictEqual(process.exitCode || 0, 0)
    const sarifPath = path.join(report, 'report.sarif')
    if (!fs.existsSync(sarifPath)) {
      const summary = JSON.parse(fs.readFileSync(path.join(report, 'scan_summary.json'), 'utf8'))
      assert.strictEqual(summary.findingCount, 0, 'Nonzero findings require a SARIF report')
      console.log(
        `HONO_METRIC ${JSON.stringify({ elapsedMs: performance.now() - begin, rssBytes: process.memoryUsage().rss, findings: 0 })}`
      )
      return []
    }
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
    assert.ok(Array.isArray(sarif.runs))
    const results: SarifResult[] = sarif.runs.flatMap((run: { results?: SarifResult[] }) => run.results || [])
    for (const result of results) {
      assert.strictEqual(result.entrypoint?.attribute, 'hono')
      assert.ok(result.locations?.[0]?.physicalLocation?.region?.startLine)
    }
    console.log(
      `HONO_METRIC ${JSON.stringify({ elapsedMs: performance.now() - begin, rssBytes: process.memoryUsage().rss, findings: results.length })}`
    )
    return results
  }

  it('detects query input passed to child_process.execSync', async function () {
    const results = await scan(
      PRELUDE + `app.get('/run', c => { const cmd = c.req.query('cmd'); child_process.execSync(cmd) })`
    )
    assert.strictEqual(results.length, 1)
  })

  it('propagates awaited JSON through destructuring into a file sink', async function () {
    const results = await scan(
      PRELUDE + `app.post('/file', async c => { const { file } = await c.req.json(); fs.readFileSync(file) })`
    )
    assert.strictEqual(results.length, 1)
  })

  it('detects unescaped HTML responses', async function () {
    const results = await scan(PRELUDE + `app.get('/:name', c => c.html('<h1>' + c.req.param('name') + '</h1>'))`)
    assert.strictEqual(results.length, 1)
  })

  for (const method of ['text', 'json']) {
    it(`keeps c.${method} responses safe from XSS findings`, async function () {
      assert.strictEqual((await scan(PRELUDE + `app.get('/:name', c => c.${method}(c.req.param('name')))`)).length, 0)
    })
  }

  it('detects user-controlled redirects', async function () {
    const results = await scan(PRELUDE + `app.get('/next', c => c.redirect(c.req.query('next')))`)
    assert.strictEqual(results.length, 1)
  })

  it('detects SSRF in a mounted sub-router', async function () {
    const results = await scan(
      PRELUDE + `const api = new Hono(); api.post('/fetch', c => fetch(c.req.query('url'))); app.route('/api', api)`
    )
    assert.strictEqual(results.length, 1)
  })

  it('collects referenced handlers and every middleware in a chain', async function () {
    const results = await scan(
      PRELUDE +
        `
      function authMw(c, next) { return next() }
      function runHandler(c) { child_process.execSync(c.req.query('cmd')) }
      app.get('/exec', authMw, runHandler)`
    )
    assert.strictEqual(results.length, 1)
  })

  it('rejects Map, axios and locally defined app lookalikes', async function () {
    const results = await scan(`
      import * as child_process from 'child_process'
      import axios from 'axios'
      const map = new Map(); map.get('k')
      class FakeApp { get(p, fn) {} }
      const fake = new FakeApp()
      fake.get('/run', c => child_process.execSync(c.req.query('cmd')))
      axios.get('/run', c => child_process.execSync(c.req.query('cmd')))`)
    assert.strictEqual(results.length, 0)
  })

  it('respects the numeric sanitizer without sanitizing the original input', async function () {
    const results = await scan(
      PRELUDE + `app.get('/id', c => { const id = c.req.query('id'); db.query(parseInt(id, 10)) })`
    )
    assert.strictEqual(results.length, 0)
  })

  it('keeps the original input tainted after numeric sanitization of a separate value', async function () {
    const results = await scan(
      PRELUDE + `app.get('/id', c => { const id = c.req.query('id'); db.query(parseInt(id, 10)); eval(id) })`
    )
    assert.strictEqual(results.length, 1)
  })

  it('tracks CommonJS constructor imports', async function () {
    const results = await scan(`const { Hono } = require('hono'); const cp = require('child_process');
      const app = new Hono(); app.get('/run', function(ctx) { cp.execSync(ctx.req.query('cmd')) })`)
    assert.strictEqual(results.length, 1)
  })

  it('tracks an aliased constructor and a renamed Context parameter', async function () {
    const results =
      await scan(`import { Hono as Router } from 'hono'; import { execSync as run } from 'node:child_process';
      const web = new Router(); web.get('/run', requestContext => run(requestContext.req.query('cmd')))`)
    assert.strictEqual(results.length, 1)
  })

  it('tracks createFactory().createApp()', async function () {
    const results = await scan(`import { createFactory } from 'hono/factory';
      const app = createFactory().createApp(); app.get('/run', c => eval(c.req.query('code')))`)
    assert.strictEqual(results.length, 1)
  })

  it('collects a factory handler group spread into a route', async function () {
    const results = await scan(`import { createFactory } from 'hono/factory';
      const factory = createFactory(); const app = factory.createApp();
      const handlers = factory.createHandlers((c, next) => next(), c => eval(c.req.query('code')));
      app.get('/run', ...handlers)`)
    assert.strictEqual(results.length, 1)
  })

  it('preserves receiver identity through an ordinary instance alias', async function () {
    const results = await scan(PRELUDE + `const alias = app; alias.get('/run', c => eval(c.req.query('code')))`)
    assert.strictEqual(results.length, 1)
  })

  it('does not treat arbitrary response objects as Context HTML sinks', async function () {
    const results = await scan(
      PRELUDE + `app.get('/run', c => { const text = c.req.query('text'); arbitrary.html(text) })`
    )
    assert.strictEqual(results.length, 0)
  })

  it('tracks chained registrations starting from new Hono()', async function () {
    const results = await scan(`import { Hono } from 'hono';
      const app = new Hono().get('/a', c => eval(c.req.query('a'))).post('/b', c => eval(c.req.query('b')))`)
    assert.strictEqual(results.length, 2)
  })

  it('resolves imported handler functions', async function () {
    const results = await scan(PRELUDE + `import { handler } from './handler'; app.get('/run', handler)`, {
      'handler.ts': `import { execSync } from 'child_process'; export function handler(c) { execSync(c.req.query('cmd')) }`,
    })
    assert.strictEqual(results.length, 1)
  })

  it('resolves JavaScript import specifiers to TypeScript handler sources', async function () {
    const results = await scan(PRELUDE + `import { handler } from './handler.js'; app.get('/run', handler)`, {
      'handler.ts': `export function handler(c) { eval(c.req.query('code')) }`,
    })
    assert.strictEqual(results.length, 1)
  })

  it('collects imported middleware wrapped by the Hono factory helper', async function () {
    const results = await scan(PRELUDE + `import { middleware } from './middleware.js'; app.use('*', middleware)`, {
      'middleware.ts': `import { createMiddleware } from 'hono/factory';
        export const middleware = createMiddleware((c, next) => { eval(c.req.query('code')); return next() })`,
    })
    assert.strictEqual(results.length, 1)
  })

  it('resolves middleware exports populated after a cyclic route registration', async function () {
    const results = await scan(
      PRELUDE +
        `
      import { createMiddleware } from 'hono/factory';
      import { api } from './api';
      export const middleware = createMiddleware(c => eval(c.req.query('code')));
      app.route('/api', api)`,
      {
        'api.ts': `import { Hono } from 'hono'; import { middleware } from './app';
        export const api = new Hono(); api.use('*', middleware); api.get('/', c => c.text('safe'))`,
      }
    )
    assert.strictEqual(results.length, 1)
  })

  it('collects routes on an imported sub-router', async function () {
    const results = await scan(PRELUDE + `import { api } from './api'; app.route('/api', api)`, {
      'api.ts': `import { Hono } from 'hono'; export const api = new Hono(); api.get('/fetch', c => fetch(c.req.query('url')))`,
    })
    assert.strictEqual(results.length, 1)
  })

  it('checks every required sink family', async function () {
    const sinks = [
      'child_process.exec(input)',
      'child_process.execSync(input)',
      'child_process.spawn(input)',
      'child_process.execFile(input)',
      'eval(input)',
      'Function(input)',
      'new Function(input)',
      'fs.readFileSync(input)',
      'fs.readFile(input)',
      'fs.promises.readFile(input)',
      'fs.unlinkSync(input)',
      'db.query(input)',
      'pool.query(input)',
      'sequelize.query(input)',
      'prisma.$queryRawUnsafe(input)',
      'fetch(input)',
      'axios.get(input)',
      'axios.post(input)',
      'http.get(input)',
    ]
    const imports = `import axios from 'axios'; import * as http from 'http';`
    const routes = sinks.map(
      (sink, index) => `app.get('/${index}', c => { const input = c.req.query('input'); ${sink} })`
    )
    assert.strictEqual((await scan(PRELUDE + imports + routes.join('\n'))).length, sinks.length)
  })

  it('registers every HTTP method, on() and use() middleware', async function () {
    const calls = ['get', 'post', 'put', 'delete', 'patch', 'all', 'head', 'options', 'use'].map(
      (method) => `app.${method}('/${method}', c => eval(c.req.query('code')))`
    )
    calls.push(`app.on(['GET', 'POST'], '/on', c => eval(c.req.query('code')))`)
    assert.strictEqual((await scan(PRELUDE + calls.join('\n'))).length, calls.length)
  })

  it('marks all documented request method and property sources', async function () {
    const expressions = [
      'query',
      'queries',
      'param',
      'header',
      'cookie',
      'json',
      'text',
      'parseBody',
      'formData',
      'arrayBuffer',
      'blob',
      'valid',
    ].map((method) => `await c.req.${method}('input')`)
    expressions.push('c.req.url', 'c.req.path', 'c.req.raw')
    const routes = expressions.map((expression, index) => `app.post('/${index}', async c => eval(${expression}))`)
    assert.strictEqual((await scan(PRELUDE + routes.join('\n'))).length, expressions.length)
  })

  it('supports the Hono block in the combined JavaScript rule configuration', async function () {
    const results = await scan(
      PRELUDE + `app.get('/run', c => eval(c.req.query('code')))`,
      {},
      path.join(ROOT, 'resource/example-rule-config/rule_config_js.json')
    )
    assert.strictEqual(results.length, 1)
  })
})
