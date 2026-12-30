import assert from 'assert'
import { describe, it } from 'mocha'
import {
  collectDjangoNinjaRoutes,
  collectDjangoNinjaProjectRoutes,
} from '../../src/engine/analyzer/python/django-ninja/entrypoint-collector/django-ninja-entrypoint'

type UastNode = Parameters<typeof collectDjangoNinjaRoutes>[0]
const id = (name: string) => ({ type: 'Identifier', name })
const lit = (value: string) => ({ type: 'Literal', value })
const imp = (imported: string, from?: string) => ({
  type: 'ImportExpression',
  imported: id(imported),
  from: from ? id(from) : undefined,
})
const variable = (name: string, init: UastNode) => ({ type: 'VariableDeclaration', id: id(name), init })
const member = (object: UastNode, key: string, computed = false) => ({
  type: 'MemberAccess',
  object,
  property: id(key),
  computed,
})
const call = (callee: UastNode) => ({ type: 'CallExpression', callee })
const assign = (name: string, right: UastNode) => ({
  type: 'AssignmentExpression',
  left: id(name),
  right,
  operator: '=',
})
const handler = (name: string, receiver: string, method: string, computed = false) => ({
  type: 'FunctionDefinition',
  id: id(name),
  parameters: ['request', 'item'].map((p) => ({ id: id(p) })),
  _meta: { decorators: [call(member(id(receiver), method, computed))] },
})
const api = [variable('NinjaAPI', imp('NinjaAPI', 'ninja')), variable('api', call(id('NinjaAPI')))]
const router = [variable('Router', imp('Router', 'ninja')), variable('router', call(id('Router')))]
const collect = (...body: UastNode[]) => collectDjangoNinjaRoutes({ type: 'Program', body })
const program = (...body: UastNode[]): UastNode => ({ type: 'Program', body })
const mount = (parent: string, child: UastNode, keyword = false): UastNode => ({
  type: 'CallExpression',
  callee: member(id(parent), 'add_router'),
  arguments: [lit('/example'), keyword ? variable('router', child) : child],
})

describe('Django Ninja metadata evaluation on labeled synthetic declarations', () => {
  it('reports precision and recall on a mixed set of positive and negative declarations', () => {
    const methods = ['get', 'post', 'put', 'patch', 'delete', 'api_operation']
    const project = {
      realApi: program(...api, ...methods.map((method) => handler(`api_${method}`, 'api', method))),
      realRouter: program(...router, ...methods.map((method) => handler(`router_${method}`, 'router', method))),
      unrelated: program(
        variable('API', imp('NinjaAPI', 'unrelated')),
        variable('api', call(id('API'))),
        ...methods.map((method) => handler(`unrelated_${method}`, 'api', method))
      ),
      unknownReceiver: program(...methods.map((method) => handler(`unknown_${method}`, 'unknown', method))),
    }
    // Independent fixture labels, not labels inferred from collector output.
    const expected = new Set([
      ...methods.map((method) => `realApi:api_${method}:${method}`),
      ...methods.map((method) => `realRouter:router_${method}:${method}`),
    ])
    const actual = collectDjangoNinjaProjectRoutes(project).map((r) => `${r.module}:${r.handler}:${r.method}`)
    const actualSet = new Set(actual)
    const tp = [...expected].filter((key) => actualSet.has(key)).length
    const fp = actual.length - tp
    const fn = expected.size - tp
    const precision = actual.length ? tp / (tp + fp) : 0
    const recall = tp / (tp + fn)
    const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0
    console.info('Synthetic metadata evaluation:', JSON.stringify({ tp, fp, fn, precision, recall, f1 }))
    assert.deepStrictEqual({ tp, fp, fn }, { tp: 12, fp: 0, fn: 0 })
  })

  it('preserves exact and deterministic metadata across independent synthetic modules', () => {
    const project = Object.fromEntries(
      Array.from({ length: 200 }, (_, i) => [
        `sample_${i}`,
        program(...api, handler('hello', 'api', 'get'), handler('ignored', 'unknown', 'get')),
      ])
    )
    const before = process.memoryUsage().heapUsed
    const started = process.hrtime.bigint()
    const first = collectDjangoNinjaProjectRoutes(project)
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6
    const heapDeltaBytes = process.memoryUsage().heapUsed - before
    console.info('Synthetic metadata timing:', JSON.stringify({ modules: 200, elapsedMs, heapDeltaBytes }))
    const second = collectDjangoNinjaProjectRoutes(project)
    assert.strictEqual(first.length, 200)
    assert.strictEqual(new Set(first.map((r) => r.module)).size, 200)
    assert.ok(first.every((r) => r.handler === 'hello' && r.method === 'get'))
    assert.deepStrictEqual(second, first)
  })
})

describe('Django Ninja route declaration metadata (synthetic UAST)', () => {
  it('does not guess the verbs of dynamic generic operation declarations', () => {
    const declaration = {
      ...handler('dynamicMethods', 'api', 'api_operation'),
      _meta: { decorators: [{ ...call(member(id('api'), 'api_operation')), arguments: [id('METHODS')] }] },
    }
    const [route] = collect(...api, declaration)
    assert.strictEqual(route.method, 'api_operation')
    assert.strictEqual(route.declaredHttpMethods, undefined)
  })

  it('marks only statically resolved Ninja Schema declarations and invalidates replaced names', () => {
    const annotated = (handlerName: string) => ({
      ...handler(handlerName, 'api', 'get'),
      parameters: [{ id: id('item'), varType: { type: 'ScopedType', id: id('Model') } }],
    })
    const routes = collect(
      ...api,
      variable('SchemaAlias', imp('Schema', 'ninja')),
      { type: 'ClassDefinition', id: id('Model'), supers: [id('SchemaAlias')] },
      annotated('known'),
      { type: 'ClassDefinition', id: id('Model'), supers: [id('OrdinaryBase')] },
      annotated('replaced')
    )
    assert.deepStrictEqual(
      routes.map((r) => r.signature[0].schemaDeclaration),
      [true, undefined]
    )
    assert.ok(routes.every((r) => r.signature[0].annotation === 'structured'))
  })

  it('distinguishes default expression forms and parameter kinds without copying their contents', () => {
    const declaration = {
      ...handler('example', 'api', 'get'),
      parameters: [
        { id: id('first'), _meta: { parameterKind: 'positional_only' } },
        { id: id('label'), init: lit('private_fixture_value'), _meta: { parameterKind: 'positional_or_keyword' } },
        { id: id('items'), _meta: { parameterKind: 'var_positional' } },
        { id: id('theme'), init: call(id('private_fixture_factory')), _meta: { parameterKind: 'keyword_only' } },
        { id: id('mode'), init: id('private_fixture_expression'), _meta: { parameterKind: 'keyword_only' } },
        { id: id('options'), _meta: { parameterKind: 'var_keyword' } },
      ],
    }
    const [route] = collect(...api, declaration)
    assert.deepStrictEqual(
      route.signature.map((p) => [p.name, p.kind, p.hasDefault, p.defaultForm]),
      [
        ['first', 'positional_only', false, undefined],
        ['label', 'positional_or_keyword', true, 'literal'],
        ['items', 'var_positional', false, undefined],
        ['theme', 'keyword_only', true, 'call'],
        ['mode', 'keyword_only', true, 'expression'],
        ['options', 'var_keyword', false, undefined],
      ]
    )
    assert.ok(!JSON.stringify(route).includes('private_fixture_'))
  })

  it('recognizes a directly imported API constructor', () => {
    assert.deepStrictEqual(collect(...api, handler('detail', 'api', 'get')), [
      {
        handler: 'detail',
        receiver: 'NinjaAPI',
        method: 'get',
        parameterNames: ['request', 'item'],
        isAsync: false,
        signature: ['request', 'item'].map((name) => ({
          name,
          kind: 'unknown',
          annotation: 'unannotated',
          hasDefault: false,
        })),
      },
    ])
  })
  it('recognizes a router constructor', () => {
    assert.strictEqual(collect(...router, handler('create', 'router', 'post'))[0].receiver, 'Router')
  })
  it('tracks an aliased constructor', () => {
    assert.strictEqual(
      collect(variable('API', imp('NinjaAPI', 'ninja')), variable('api', call(id('API'))), handler('x', 'api', 'get'))
        .length,
      1
    )
  })
  it('tracks a module alias', () => {
    assert.strictEqual(
      collect(
        variable('nj', imp('ninja')),
        variable('api', call(member(id('nj'), 'NinjaAPI'))),
        handler('x', 'api', 'get')
      ).length,
      1
    )
  })
  it('tracks an instance alias', () => {
    assert.strictEqual(collect(...api, assign('alias', id('api')), handler('x', 'alias', 'get')).length, 1)
  })
  it('recognizes supported method names', () => {
    const names = ['get', 'post', 'put', 'patch', 'delete', 'api_operation']
    assert.deepStrictEqual(
      collect(...api, ...names.map((method) => handler(method, 'api', method))).map((r) => r.method),
      names
    )
  })
  it('rejects a same-named constructor from an unrelated module', () => {
    assert.strictEqual(
      collect(
        variable('NinjaAPI', imp('NinjaAPI', 'example')),
        variable('api', call(id('NinjaAPI'))),
        handler('x', 'api', 'get')
      ).length,
      0
    )
  })
  it('does not classify another framework as Ninja', () => {
    assert.strictEqual(collect(variable('api', call(id('FastAPI'))), handler('x', 'api', 'get')).length, 0)
  })
  it('invalidates a reassigned receiver', () => {
    assert.strictEqual(collect(...api, assign('api', lit('ordinary value')), handler('x', 'api', 'get')).length, 0)
  })
  it('invalidates a shadowed constructor', () => {
    assert.strictEqual(
      collect(
        ...api.slice(0, 1),
        variable('NinjaAPI', lit('local value')),
        variable('api', call(id('NinjaAPI'))),
        handler('x', 'api', 'get')
      ).length,
      0
    )
  })
  it('rejects unrelated and computed members', () => {
    assert.strictEqual(collect(...api, handler('a', 'api', 'custom'), handler('b', 'api', 'get', true)).length, 0)
  })
  it('rejects direct HEAD and OPTIONS decorators (use api_operation instead)', () => {
    assert.strictEqual(collect(...api, handler('a', 'api', 'head'), handler('b', 'api', 'options')).length, 0)
  })
  it('does not classify local ninja module imports when informed of shadowing', () => {
    assert.deepStrictEqual(
      collectDjangoNinjaRoutes({ type: 'Program', body: [...api, handler('x', 'api', 'get')] }, true),
      []
    )
  })
  it('isolates module analysis state across runs', () => {
    assert.strictEqual(collect(...api, handler('x', 'api', 'get')).length, 1)
    assert.strictEqual(collect(handler('y', 'api', 'get')).length, 0)
  })
})

describe('Django Ninja static project registration metadata', () => {
  it('distinguishes attached and unmounted routers in different modules', () => {
    const routes = collectDjangoNinjaProjectRoutes({
      'sample.app': program(...api, variable('r', imp('router', '.views')), mount('api', id('r'))),
      'sample.views': program(
        ...router,
        handler('inside', 'router', 'get'),
        variable('unused', call(id('Router'))),
        handler('unused', 'unused', 'get')
      ),
    })
    assert.deepStrictEqual(routes.map((r) => [r.handler, r.registration]).sort(), [
      ['inside', 'router-attached'],
      ['unused', 'router-unattached'],
    ])
  })
  it('follows nested router registration and named arguments', () => {
    const routes = collectDjangoNinjaProjectRoutes({
      'sample.app': program(...api, variable('r', imp('router', '.views')), mount('api', id('r'), true)),
      'sample.views': program(...router, variable('child', imp('inner', '.children')), mount('router', id('child'))),
      'sample.children': program(
        variable('Router', imp('Router', 'ninja')),
        variable('inner', call(id('Router'))),
        handler('nested', 'inner', 'get')
      ),
    })
    assert.strictEqual(routes[0].registration, 'router-attached')
  })
  it('handles package-relative submodule imports', () => {
    const routes = collectDjangoNinjaProjectRoutes({
      'sample.__init__': program(),
      'sample.app': program(...api, variable('views', imp('views', '.')), mount('api', member(id('views'), 'router'))),
      'sample.views': program(...router, handler('inside', 'router', 'get')),
    })
    assert.strictEqual(routes[0].registration, 'router-attached')
  })
  it('does not mistake local ninja.py for the external framework', () => {
    assert.deepStrictEqual(
      collectDjangoNinjaProjectRoutes({ ninja: program(), 'sample.app': program(...api, handler('x', 'api', 'get')) }),
      []
    )
  })
  it('terminates repeated and cyclic router attachments', () => {
    const routes = collectDjangoNinjaProjectRoutes({
      app: program(
        ...api,
        ...router,
        variable('second', call(id('Router'))),
        handler('first', 'router', 'get'),
        handler('second_view', 'second', 'post'),
        mount('api', id('router')),
        mount('api', id('router')),
        mount('router', id('second')),
        mount('second', id('router'))
      ),
    })
    assert.strictEqual(routes.length, 2)
    assert.ok(routes.every((r) => r.registration === 'router-attached'))
  })
  it('does not propagate attachment from an unrelated object', () => {
    const routes = collectDjangoNinjaProjectRoutes({
      app: program(
        ...router,
        handler('x', 'router', 'get'),
        variable('other', lit('unrelated')),
        mount('other', id('router'))
      ),
    })
    assert.strictEqual(routes[0].registration, 'router-unattached')
  })
  it('reports API declarations without claiming runtime URLConf registration', () => {
    const routes = collectDjangoNinjaProjectRoutes({ app: program(...api, handler('x', 'api', 'get')) })
    assert.strictEqual(routes[0].registration, 'api-declared')
  })
  it('handles unresolved cyclic imports conservatively', () => {
    const routes = collectDjangoNinjaProjectRoutes({
      a: program(variable('r', imp('r', 'b'))),
      b: program(variable('r', imp('r', 'a'))),
    })
    assert.deepStrictEqual(routes, [])
  })
})
