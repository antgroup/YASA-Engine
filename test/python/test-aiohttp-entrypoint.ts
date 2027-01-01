import { expect } from 'chai'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { findAiohttpEntryPointAndSource } = require('../../src/engine/analyzer/python/aiohttp/entrypoint-collector/aiohttp-entrypoint')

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

describe('aiohttp entrypoint collector', () => {
  const rootDir = '/proj'

  it('collects RouteTableDef decorator routes (@routes.get / @routes.post) and parameter sources', () => {
    const filename = '/proj/app.py'
    const ast = {
      body: [
        makeImportFrom('web', 'aiohttp', 'web'),
        makeAssignCall('routes', makeMember('web', 'RouteTableDef')),
        makeFunc('get_user', ['request'], 10, [
          {
            type: 'CallExpression',
            callee: makeMember('routes', 'get'),
            arguments: [{ type: 'Literal', value: '/users/{id}' }],
          },
        ]),
        makeFunc('upload_file', ['request'], 20, [
          {
            type: 'CallExpression',
            callee: makeMember('routes', 'post'),
            arguments: [{ type: 'Literal', value: '/upload' }],
          },
        ]),
      ],
    }

    const { aiohttpEntryPointArray, aiohttpEntryPointSourceArray } = findAiohttpEntryPointAndSource(
      { [filename]: ast },
      rootDir
    )

    expect(aiohttpEntryPointArray).to.have.lengthOf(2)
    expect(aiohttpEntryPointArray.map((e: any) => e.functionName)).to.deep.equal(['get_user', 'upload_file'])
    expect(aiohttpEntryPointArray[0].attribute).to.equal('HTTP')
    expect(aiohttpEntryPointSourceArray.map((s: any) => `${s.scopeFunc}:${s.path}`)).to.deep.equal([
      'get_user:request',
      'upload_file:request',
    ])
  })

  it('collects app.add_routes([web.get(...), web.route(...)]) imperative handlers', () => {
    const filename = '/proj/routes.py'
    const ast = {
      body: [
        makeImportFrom('web', 'aiohttp', 'web'),
        makeAssignCall('app', makeMember('web', 'Application')),
        makeFunc('handle_cmd', ['request'], 12),
        makeFunc('handle_save', ['request'], 24),
        {
          type: 'CallExpression',
          callee: makeMember('app', 'add_routes'),
          arguments: [
            {
              type: 'ObjectExpression',
              properties: [
                {
                  value: {
                    type: 'CallExpression',
                    callee: makeMember('web', 'get'),
                    arguments: [
                      { type: 'Literal', value: '/cmd' },
                      { type: 'Identifier', name: 'handle_cmd' },
                    ],
                  },
                },
                {
                  value: {
                    type: 'CallExpression',
                    callee: makeMember('web', 'route'),
                    arguments: [
                      { type: 'Literal', value: 'POST' },
                      { type: 'Literal', value: '/save' },
                      { type: 'Identifier', name: 'handle_save' },
                    ],
                  },
                },
              ],
            },
          ],
        },
      ],
    }

    const { aiohttpEntryPointArray } = findAiohttpEntryPointAndSource({ [filename]: ast }, rootDir)
    expect(aiohttpEntryPointArray.map((e: any) => e.functionName)).to.deep.equal(['handle_cmd', 'handle_save'])
  })

  it('collects app.router.add_get / app.router.add_route handlers', () => {
    const filename = '/proj/router.py'
    const ast = {
      body: [
        makeImportFrom('Application', 'aiohttp.web', 'Application'),
        makeAssignCall('app', { type: 'Identifier', name: 'Application' }),
        makeFunc('ping', ['request'], 8),
        makeFunc('exec_job', ['request'], 16),
        {
          type: 'CallExpression',
          callee: {
            type: 'MemberAccess',
            object: makeMember('app', 'router'),
            property: { type: 'Identifier', name: 'add_get' },
          },
          arguments: [
            { type: 'Literal', value: '/ping' },
            { type: 'Identifier', name: 'ping' },
          ],
        },
        {
          type: 'CallExpression',
          callee: {
            type: 'MemberAccess',
            object: makeMember('app', 'router'),
            property: { type: 'Identifier', name: 'add_route' },
          },
          arguments: [
            { type: 'Literal', value: 'POST' },
            { type: 'Literal', value: '/exec' },
            { type: 'Identifier', name: 'exec_job' },
          ],
        },
      ],
    }

    const { aiohttpEntryPointArray } = findAiohttpEntryPointAndSource({ [filename]: ast }, rootDir)
    expect(aiohttpEntryPointArray.map((e: any) => e.functionName)).to.deep.equal(['ping', 'exec_job'])
  })

  it('collects aiohttp.web.View class-based view methods and marks self.request as source', () => {
    const filename = '/proj/views.py'
    const ast = {
      body: [
        makeImportFrom('aio_web', 'aiohttp', 'web'),
        {
          type: 'ClassDefinition',
          id: { type: 'Identifier', name: 'ReportView' },
          supers: [makeMember('aio_web', 'View')],
          body: [
            makeFunc('get', ['self'], 15),
            makeFunc('post', ['self'], 25),
            makeFunc('helper_method', ['self'], 35),
          ],
        },
      ],
    }

    const { aiohttpEntryPointArray, aiohttpEntryPointSourceArray } = findAiohttpEntryPointAndSource(
      { [filename]: ast },
      rootDir
    )

    expect(aiohttpEntryPointArray.map((e: any) => e.functionName)).to.deep.equal(['get', 'post'])
    expect(aiohttpEntryPointSourceArray.some((s: any) => s.scopeFunc === 'get' && s.path === 'self.request')).to.equal(
      true
    )
    expect(aiohttpEntryPointSourceArray.some((s: any) => s.scopeFunc === 'post' && s.path === 'self.request')).to.equal(
      true
    )
  })

  it('does not produce false positives when aiohttp is not imported', () => {
    const filename = '/proj/other.py'
    const ast = {
      body: [
        makeAssignCall('routes', makeMember('web', 'RouteTableDef')),
        makeFunc('fake_handler', ['request'], 10, [
          {
            type: 'CallExpression',
            callee: makeMember('routes', 'get'),
            arguments: [{ type: 'Literal', value: '/fake' }],
          },
        ]),
      ],
    }

    const { aiohttpEntryPointArray, aiohttpEntryPointSourceArray } = findAiohttpEntryPointAndSource(
      { [filename]: ast },
      rootDir
    )

    expect(aiohttpEntryPointArray).to.have.lengthOf(0)
    expect(aiohttpEntryPointSourceArray).to.have.lengthOf(0)
  })
})
