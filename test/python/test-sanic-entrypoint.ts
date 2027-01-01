import { expect } from 'chai'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { findSanicEntryPointAndSource } = require('../../src/engine/analyzer/python/sanic/entrypoint-collector/sanic-entrypoint')

function makeImportFrom(localName: string, fromModule: string, importedName: string) {
  return {
    type: 'VariableDeclaration',
    id: { type: 'Identifier', name: localName },
    init: {
      type: 'ImportExpression',
      from: { type: 'Literal', value: fromModule },
      imported: { type: 'Identifier', name: importedName },
    },
  }
}

function makeAssignCall(varName: string, callee: any, args: any[] = []) {
  return {
    type: 'AssignmentExpression',
    operator: '=',
    left: { type: 'Identifier', name: varName },
    right: { type: 'CallExpression', callee, arguments: args },
  }
}

function makeMember(objName: string, propName: string) {
  return {
    type: 'MemberAccess',
    object: { type: 'Identifier', name: objName },
    property: { type: 'Identifier', name: propName },
  }
}

function makeFunc(name: string, paramNames: string[], line: number, decorators: any[] = []) {
  return {
    type: 'FunctionDefinition',
    id: { type: 'Identifier', name },
    parameters: paramNames.map((p) => ({
      type: 'VariableDeclaration',
      id: { type: 'Identifier', name: p },
    })),
    loc: { start: { line, column: 0 }, end: { line: line + 3, column: 0 } },
    _meta: decorators.length > 0 ? { decorators } : {},
  }
}

describe('sanic entrypoint collector', () => {
  const rootDir = '/proj'

  it('collects Sanic app and Blueprint route decorators (@app.get, @bp.post, @app.websocket)', () => {
    const filename = '/proj/app.py'
    const ast = {
      body: [
        makeImportFrom('Sanic', 'sanic', 'Sanic'),
        makeImportFrom('Blueprint', 'sanic', 'Blueprint'),
        makeAssignCall('app', { type: 'Identifier', name: 'Sanic' }, [{ type: 'Literal', value: 'demo' }]),
        makeAssignCall('bp', { type: 'Identifier', name: 'Blueprint' }, [{ type: 'Literal', value: 'users' }]),
        makeFunc('index', ['request'], 10, [
          {
            type: 'CallExpression',
            callee: makeMember('app', 'get'),
            arguments: [{ type: 'Literal', value: '/' }],
          },
        ]),
        makeFunc('create_user', ['request'], 20, [
          {
            type: 'CallExpression',
            callee: makeMember('bp', 'post'),
            arguments: [{ type: 'Literal', value: '/users' }],
          },
        ]),
        makeFunc('ws_feed', ['request', 'ws'], 30, [
          {
            type: 'CallExpression',
            callee: makeMember('app', 'websocket'),
            arguments: [{ type: 'Literal', value: '/feed' }],
          },
        ]),
      ],
    }

    const { sanicEntryPointArray, sanicEntryPointSourceArray } = findSanicEntryPointAndSource(
      { [filename]: ast },
      rootDir
    )

    expect(sanicEntryPointArray.map((e: any) => e.functionName)).to.deep.equal(['index', 'create_user', 'ws_feed'])
    expect(sanicEntryPointArray[0].attribute).to.equal('HTTP')
    expect(sanicEntryPointSourceArray.map((s: any) => `${s.scopeFunc}:${s.path}`)).to.deep.equal([
      'index:request',
      'create_user:request',
      'ws_feed:request',
      'ws_feed:ws',
    ])
  })

  it('collects request middleware (@app.on_request and @app.middleware("request")) while skipping response middleware', () => {
    const filename = '/proj/middleware.py'
    const ast = {
      body: [
        makeImportFrom('Sanic', 'sanic', 'Sanic'),
        makeAssignCall('app', { type: 'Identifier', name: 'Sanic' }, [{ type: 'Literal', value: 'demo' }]),
        makeFunc('auth_check', ['request'], 8, [makeMember('app', 'on_request')]),
        makeFunc('log_req', ['request'], 16, [
          {
            type: 'CallExpression',
            callee: makeMember('app', 'middleware'),
            arguments: [{ type: 'Literal', value: 'request' }],
          },
        ]),
        makeFunc('add_header', ['request', 'response'], 24, [
          {
            type: 'CallExpression',
            callee: makeMember('app', 'middleware'),
            arguments: [{ type: 'Literal', value: 'response' }],
          },
        ]),
      ],
    }

    const { sanicEntryPointArray } = findSanicEntryPointAndSource({ [filename]: ast }, rootDir)
    expect(sanicEntryPointArray.map((e: any) => e.functionName)).to.deep.equal(['auth_check', 'log_req'])
  })

  it('collects imperative app.add_route(handler, uri) and HTTPMethodView subclasses', () => {
    const filename = '/proj/views.py'
    const ast = {
      body: [
        makeImportFrom('Sanic', 'sanic', 'Sanic'),
        makeImportFrom('HTTPMethodView', 'sanic.views', 'HTTPMethodView'),
        makeAssignCall('app', { type: 'Identifier', name: 'Sanic' }, [{ type: 'Literal', value: 'demo' }]),
        makeFunc('run_task', ['request'], 10),
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'ItemView' },
          supers: [{ type: 'Identifier', name: 'HTTPMethodView' }],
          body: [
            makeFunc('get', ['self', 'request'], 20),
            makeFunc('delete', ['self', 'request', 'item_id'], 30),
            makeFunc('_internal', ['self'], 40),
          ],
        },
        {
          type: 'CallExpression',
          callee: makeMember('app', 'add_route'),
          arguments: [
            { type: 'Identifier', name: 'run_task' },
            { type: 'Literal', value: '/task' },
          ],
        },
        {
          type: 'CallExpression',
          callee: makeMember('app', 'add_route'),
          arguments: [
            {
              type: 'CallExpression',
              callee: makeMember('ItemView', 'as_view'),
              arguments: [],
            },
            { type: 'Literal', value: '/items' },
          ],
        },
      ],
    }

    const { sanicEntryPointArray, sanicEntryPointSourceArray } = findSanicEntryPointAndSource(
      { [filename]: ast },
      rootDir
    )

    expect(sanicEntryPointArray.map((e: any) => e.functionName)).to.deep.equal(['get', 'delete', 'run_task'])
    // `self` should be skipped for HTTPMethodView methods, keeping `request` and `item_id`
    expect(sanicEntryPointSourceArray.map((s: any) => `${s.scopeFunc}:${s.path}`)).to.deep.equal([
      'get:request',
      'delete:request',
      'delete:item_id',
      'run_task:request',
    ])
  })

  it('does not produce false positives when sanic is not imported', () => {
    const filename = '/proj/plain.py'
    const ast = {
      body: [
        makeAssignCall('app', { type: 'Identifier', name: 'Sanic' }),
        makeFunc('fake_route', ['request'], 10, [
          {
            type: 'CallExpression',
            callee: makeMember('app', 'get'),
            arguments: [{ type: 'Literal', value: '/fake' }],
          },
        ]),
      ],
    }

    const { sanicEntryPointArray, sanicEntryPointSourceArray } = findSanicEntryPointAndSource(
      { [filename]: ast },
      rootDir
    )

    expect(sanicEntryPointArray).to.have.lengthOf(0)
    expect(sanicEntryPointSourceArray).to.have.lengthOf(0)
  })
})
