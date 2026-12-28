import * as assert from 'assert'
import { describe, it } from 'mocha'
import {
  findBottleRouteFunctions,
  getBottleImportInfo,
  getBottleSourcePaths,
  isBottleRouteDecorator,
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
})
