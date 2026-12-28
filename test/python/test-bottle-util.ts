import * as assert from 'assert'
import { describe, it } from 'mocha'
import {
  findBottleRouteFunctions,
  getBottleImportInfo,
  getBottleRouteMethod,
  getBottleSourcePaths,
  isBottleRouteDecorator,
  resolveBottleCallbackImport,
} from '../../src/checker/taint/python/bottle-util'

function importFromBottle(names: string[]): any[] {
  return names.map((name) => ({
    type: 'VariableDeclaration',
    id: { type: 'Identifier', name },
    init: {
      type: 'ImportExpression',
      from: { type: 'Literal', value: 'bottle' },
      imported: { type: 'Identifier', name },
    },
  }))
}

function importFrom(module: string, importedName: string, localName = importedName): any {
  return {
    type: 'VariableDeclaration',
    id: { type: 'Identifier', name: localName },
    init: {
      type: 'ImportExpression',
      from: { type: 'Literal', value: module },
      imported: { type: 'Identifier', name: importedName },
    },
  }
}

function importModule(name: string, localName: string): any {
  return {
    type: 'VariableDeclaration',
    id: { type: 'Identifier', name: localName },
    init: {
      type: 'ImportExpression',
      from: null,
      imported: { type: 'Literal', value: name },
    },
  }
}

function decoratorCall(callee: any): any {
  return { type: 'CallExpression', callee, arguments: [{ type: 'Literal', value: '/' }] }
}

function identifier(name: string): any {
  return { type: 'Identifier', name }
}

function memberAccess(objectName: string, propertyName: string): any {
  return { type: 'MemberAccess', object: identifier(objectName), property: identifier(propertyName) }
}

function routeFunction(name: string, decorators: any[]): any {
  return {
    type: 'FunctionDefinition',
    id: identifier(name),
    loc: { start: { line: 10 }, end: { line: 12 } },
    _meta: { decorators },
    body: [],
  }
}

describe('Bottle framework AST helpers', () => {
  it('recognizes bare route decorators imported from bottle', () => {
    const fileAst = {
      type: 'CompileUnit',
      body: [
        ...importFromBottle(['route', 'get', 'request']),
        routeFunction('index', [decoratorCall(identifier('route'))]),
        routeFunction('detail', [decoratorCall(identifier('get'))]),
      ],
    }
    const routes = findBottleRouteFunctions(fileAst)
    assert.deepStrictEqual(
      routes.map((route) => route.name),
      ['index', 'detail']
    )
  })

  it('recognizes bottle module decorators and Bottle application decorators', () => {
    const directAst = {
      type: 'CompileUnit',
      body: [
        importModule('bottle', 'bottle'),
        routeFunction('direct', [decoratorCall(memberAccess('bottle', 'route'))]),
      ],
    }
    assert.deepStrictEqual(
      findBottleRouteFunctions(directAst).map((route) => route.name),
      ['direct']
    )

    const appAst = {
      type: 'CompileUnit',
      body: [
        ...importFromBottle(['Bottle']),
        {
          type: 'VariableDeclaration',
          id: identifier('app'),
          init: { type: 'CallExpression', callee: identifier('Bottle'), arguments: [] },
        },
        routeFunction('create', [decoratorCall(memberAccess('app', 'post'))]),
      ],
    }
    assert.deepStrictEqual(
      findBottleRouteFunctions(appAst).map((route) => route.name),
      ['create']
    )
  })

  it('rejects route decorators in files that do not import bottle', () => {
    const fileAst = {
      type: 'CompileUnit',
      body: [
        routeFunction('notBottle', [decoratorCall(identifier('route'))]),
        routeFunction('notBottleApp', [decoratorCall(memberAccess('app', 'get'))]),
      ],
    }
    const importInfo = getBottleImportInfo(fileAst)
    assert.strictEqual(importInfo.importsBottle, false)
    assert.deepStrictEqual(findBottleRouteFunctions(fileAst), [])
  })

  it('recognizes imperative callback registration', () => {
    const fileAst = {
      type: 'CompileUnit',
      body: [
        ...importFromBottle(['Bottle']),
        {
          type: 'VariableDeclaration',
          id: identifier('app'),
          init: { type: 'CallExpression', callee: identifier('Bottle'), arguments: [] },
        },
        {
          type: 'ExpressionStatement',
          expression: {
            type: 'CallExpression',
            callee: memberAccess('app', 'route'),
            arguments: [
              { type: 'Literal', value: '/hello' },
              {
                type: 'VariableDeclaration',
                id: identifier('callback'),
                init: identifier('hello'),
              },
            ],
          },
        },
        {
          type: 'ExpressionStatement',
          expression: {
            type: 'CallExpression',
            callee: {
              type: 'CallExpression',
              callee: memberAccess('app', 'get'),
              arguments: [{ type: 'Literal', value: '/bye' }],
            },
            arguments: [identifier('bye')],
          },
        },
      ],
    }
    assert.deepStrictEqual(
      findBottleRouteFunctions(fileAst)
        .map((route) => route.name)
        .sort(),
      ['bye', 'hello']
    )
  })

  it('recognizes bottle module callback registration', () => {
    const fileAst = {
      type: 'CompileUnit',
      body: [
        importModule('bottle', 'bottle'),
        {
          type: 'ExpressionStatement',
          expression: {
            type: 'CallExpression',
            callee: memberAccess('bottle', 'post'),
            arguments: [
              { type: 'Literal', value: '/submit' },
              {
                type: 'VariableDeclaration',
                id: identifier('callback'),
                init: identifier('submit_form'),
              },
            ],
          },
        },
      ],
    }
    assert.deepStrictEqual(
      findBottleRouteFunctions(fileAst).map((route) => route.name),
      ['submit_form']
    )
  })

  it('provides Bottle request source paths', () => {
    const paths = getBottleSourcePaths()
    for (const expected of ['request', 'bottle.request', 'request.query', 'request.forms', 'request.params']) {
      assert.ok(paths.includes(expected), `missing source path: ${expected}`)
    }
  })

  it('checks decorator recognition with explicit import metadata', () => {
    const importInfo = {
      importsBottle: true,
      routeBindings: new Set(['route']),
      bottleBindings: new Set(['bottle']),
      wildcardImport: false,
    }
    assert.strictEqual(isBottleRouteDecorator(decoratorCall(identifier('route')), importInfo, new Set(['app'])), true)
    assert.strictEqual(
      isBottleRouteDecorator(decoratorCall(memberAccess('bottle', 'get')), importInfo, new Set()),
      true
    )
    assert.strictEqual(
      isBottleRouteDecorator(decoratorCall(memberAccess('app', 'delete')), importInfo, new Set(['app'])),
      true
    )
    assert.strictEqual(
      isBottleRouteDecorator(decoratorCall(memberAccess('app', 'websocket')), importInfo, new Set(['app'])),
      false
    )
  })

  it('recognizes Bottle positional callback signatures for route and HTTP shortcuts', () => {
    const fileAst = {
      type: 'CompileUnit',
      body: [
        ...importFromBottle(['Bottle']),
        {
          type: 'VariableDeclaration',
          id: identifier('app'),
          init: { type: 'CallExpression', callee: identifier('Bottle'), arguments: [] },
        },
        {
          type: 'ExpressionStatement',
          expression: {
            type: 'CallExpression',
            callee: memberAccess('app', 'get'),
            arguments: [{ type: 'Literal', value: '/a' }, identifier('get_handler')],
          },
        },
        {
          type: 'ExpressionStatement',
          expression: {
            type: 'CallExpression',
            callee: memberAccess('app', 'route'),
            arguments: [
              { type: 'Literal', value: '/b' },
              { type: 'Literal', value: 'POST' },
              identifier('route_handler'),
            ],
          },
        },
        {
          type: 'ExpressionStatement',
          expression: {
            type: 'CallExpression',
            callee: memberAccess('app', 'post'),
            arguments: [
              { type: 'Literal', value: '/c' },
              { type: 'VariableDeclaration', id: identifier('callback'), init: identifier('kw_handler') },
              { type: 'VariableDeclaration', id: identifier('name'), init: { type: 'Literal', value: 'x' } },
            ],
          },
        },
      ],
    }
    assert.deepStrictEqual(
      findBottleRouteFunctions(fileAst)
        .map((route) => route.name)
        .sort(),
      ['get_handler', 'kw_handler', 'route_handler']
    )
  })

  it('recognizes aliased route imports and default_app applications', () => {
    const fileAst = {
      type: 'CompileUnit',
      body: [
        importFrom('bottle', 'route', 'route_alias'),
        importFrom('bottle', 'default_app', 'make_app'),
        {
          type: 'VariableDeclaration',
          id: identifier('api'),
          init: { type: 'CallExpression', callee: identifier('make_app'), arguments: [] },
        },
        {
          type: 'ExpressionStatement',
          expression: {
            type: 'CallExpression',
            callee: identifier('route_alias'),
            arguments: [{ type: 'Literal', value: '/x' }, { type: 'Literal', value: 'GET' }, identifier('bare_alias')],
          },
        },
        routeFunction('api_index', [decoratorCall(memberAccess('api', 'get'))]),
      ],
    }
    assert.deepStrictEqual(
      findBottleRouteFunctions(fileAst)
        .map((route) => route.name)
        .sort(),
      ['api_index', 'bare_alias']
    )
  })

  it('collects app bindings declared inside factory functions', () => {
    const fileAst = {
      type: 'CompileUnit',
      body: [
        ...importFromBottle(['Bottle']),
        {
          type: 'FunctionDefinition',
          id: identifier('create_app'),
          body: [
            {
              type: 'VariableDeclaration',
              id: identifier('custom_api'),
              init: { type: 'CallExpression', callee: identifier('Bottle'), arguments: [] },
            },
            routeFunction('health', [decoratorCall(memberAccess('custom_api', 'route'))]),
          ],
        },
      ],
    }
    assert.deepStrictEqual(
      findBottleRouteFunctions(fileAst).map((route) => route.name),
      ['health']
    )
  })

  it('resolves imported callback aliases, modules, and qualified callbacks', () => {
    const importInfo = getBottleImportInfo({
      type: 'CompileUnit',
      body: [...importFromBottle(['Bottle']), importModule('bottle', 'bottle')],
    })
    assert.strictEqual(getBottleRouteMethod(identifier('Bottle'), importInfo, new Set(['app'])), undefined)
    assert.strictEqual(getBottleRouteMethod(memberAccess('bottle', 'post'), importInfo, new Set()), 'post')

    const fileAst = {
      type: 'CompileUnit',
      body: [
        ...importFromBottle(['Bottle']),
        importFrom('.login', 'login', 'login_view'),
        importFrom('.', 'views'),
        importModule('pkg.views', 'v'),
        {
          type: 'ExpressionStatement',
          expression: {
            type: 'CallExpression',
            callee: memberAccess('app', 'route'),
            arguments: [
              { type: 'Literal', value: '/alias' },
              { type: 'VariableDeclaration', id: identifier('callback'), init: identifier('login_view') },
            ],
          },
        },
        {
          type: 'ExpressionStatement',
          expression: {
            type: 'CallExpression',
            callee: memberAccess('app', 'route'),
            arguments: [
              { type: 'Literal', value: '/module' },
              { type: 'VariableDeclaration', id: identifier('callback'), init: memberAccess('views', 'index') },
            ],
          },
        },
        {
          type: 'ExpressionStatement',
          expression: {
            type: 'CallExpression',
            callee: memberAccess('app', 'route'),
            arguments: [
              { type: 'Literal', value: '/pkg' },
              { type: 'VariableDeclaration', id: identifier('callback'), init: memberAccess('v', 'detail') },
            ],
          },
        },
      ],
    }
    const routes = findBottleRouteFunctions(fileAst)
    const alias = resolveBottleCallbackImport(fileAst, routes.find((r) => r.name === 'login_view')!, 'app.py')
    assert.deepStrictEqual(alias, { candidates: ['login.py', 'login/__init__.py'], functionName: 'login' })
    const moduleRoute = routes.find((r) => r.moduleName === 'views')!
    assert.deepStrictEqual(resolveBottleCallbackImport(fileAst, moduleRoute, 'app.py'), {
      candidates: ['views.py', 'views/__init__.py'],
      functionName: 'index',
    })
    const pkgRoute = routes.find((r) => r.name === 'detail')!
    assert.deepStrictEqual(resolveBottleCallbackImport(fileAst, pkgRoute, 'app.py'), {
      candidates: ['pkg/views.py', 'pkg/views/__init__.py'],
      functionName: 'detail',
    })
  })

  it('provides Bottle request source accessor paths', () => {
    const paths = getBottleSourcePaths()
    for (const expected of ['request.forms.get', 'request.headers.get', 'request.environ.get']) {
      assert.ok(paths.includes(expected), `missing source path: ${expected}`)
    }
  })
})
