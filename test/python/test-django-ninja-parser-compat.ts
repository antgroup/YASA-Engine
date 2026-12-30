import assert from 'assert'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { describe, it } from 'mocha'
import { collectDjangoNinjaProjectRoutes } from '../../src/engine/analyzer/python/django-ninja/entrypoint-collector/django-ninja-entrypoint'
import {
  buildDjangoNinjaMetadataReport,
  writeDjangoNinjaMetadataReport,
} from '../../src/engine/analyzer/python/django-ninja/django-ninja-metadata-report'
import {
  validateDjangoNinjaMetadataDocument,
  validateDjangoNinjaMetadataReport,
} from '../../src/engine/analyzer/python/django-ninja/django-ninja-metadata-validation'

type Project = Parameters<typeof collectDjangoNinjaProjectRoutes>[0]

/** Read parser-generated UAST for the bundled benign fixture files. */
function loadFixtures(modules: string[]): Project {
  const root = process.env.DJANGO_NINJA_FIXTURE_UAST
  assert.ok(root, 'Set DJANGO_NINJA_FIXTURE_UAST to the generated fixture UAST directory')
  return Object.fromEntries(
    modules.map((module) => {
      const filename = path.join(root, ...module.split('.')) + '.json'
      return [module, JSON.parse(fs.readFileSync(filename, 'utf8'))]
    })
  )
}

describe('Django Ninja parser-generated UAST compatibility', () => {
  it('preserves explicitly declared standard verbs on a parsed generic operation', () => {
    const routes = collectDjangoNinjaProjectRoutes(loadFixtures(['operations']))
    assert.strictEqual(routes.length, 3)
    assert.ok(routes.every((route) => route.method === 'api_operation'))
    assert.deepStrictEqual(
      routes.map((route) => [route.handler, route.declaredHttpMethods]),
      [
        ['status', ['HEAD', 'OPTIONS']],
        ['keyword_operation', ['GET', 'POST']],
        ['dynamic_operation', undefined],
      ]
    )
    assert.ok(!JSON.stringify(routes).includes('/status'))
    assert.ok(!JSON.stringify(routes).includes('/greeting'))
  })
  it('preserves synchronous and asynchronous API declarations from the parser', () => {
    const routes = collectDjangoNinjaProjectRoutes(loadFixtures(['basic']))
    assert.deepStrictEqual(
      routes.map((r) => [r.handler, r.method, r.registration, r.parameterNames]),
      [
        ['hello', 'get', 'api-declared', ['request', 'name']],
        ['greeting', 'post', 'api-declared', ['request', 'language']],
      ]
    )
  })

  it('distinguishes a statically attached imported router from an unmounted router', () => {
    const routes = collectDjangoNinjaProjectRoutes(loadFixtures(['sample.__init__', 'sample.app', 'sample.views']))
    assert.deepStrictEqual(
      routes.map((r) => [r.module, r.handler, r.registration, r.parameterNames]),
      [
        ['sample.views', 'attached', 'router-attached', ['request', 'label']],
        ['sample.views', 'not_attached', 'router-unattached', ['request', 'number']],
      ]
    )
  })
  it('retains signature shape and async status without copying default values', () => {
    const routes = collectDjangoNinjaProjectRoutes(loadFixtures(['basic']))
    assert.strictEqual(routes[0].isAsync, false)
    assert.strictEqual(routes[1].isAsync, true)
    assert.deepStrictEqual(routes[0].signature, [
      { name: 'request', kind: 'positional_or_keyword', annotation: 'unannotated', hasDefault: false },
      {
        name: 'name',
        kind: 'positional_or_keyword',
        annotation: 'primitive',
        primitiveType: 'string',
        hasDefault: true,
        defaultForm: 'literal',
      },
    ])
    assert.ok(!JSON.stringify(routes).includes('reader'))
  })
  it('preserves structured annotations and keyword-only signature shape', () => {
    const [route] = collectDjangoNinjaProjectRoutes(loadFixtures(['typed']))
    assert.ok(route.isAsync)
    assert.strictEqual(route.signature.find((p) => p.name === 'greeting')?.schemaDeclaration, true)
    assert.ok(route.signature.filter((p) => p.name !== 'greeting').every((p) => p.schemaDeclaration === undefined))
    assert.deepStrictEqual(route.parameterNames, ['request', 'greeting', 'count', 'label', 'style'])
    assert.deepStrictEqual(
      route.signature.map((p) => [p.name, p.kind, p.annotation, p.hasDefault]),
      [
        ['request', 'positional_or_keyword', 'unannotated', false],
        ['greeting', 'positional_or_keyword', 'structured', false],
        ['count', 'keyword_only', 'primitive', true],
        ['label', 'keyword_only', 'primitive', true],
        ['style', 'keyword_only', 'primitive', true],
      ]
    )
    assert.deepStrictEqual(
      route.signature.map((p) => p.defaultForm),
      [undefined, undefined, 'literal', 'call', 'expression']
    )
    assert.ok(!JSON.stringify(route).includes('fixture_'))
    assert.ok(!JSON.stringify(route).includes('default_label'))
    assert.ok(!JSON.stringify(route).includes('DEFAULT_STYLE'))
  })

  it('omits unrelated decorators in the parser-generated plain Python fixture', () => {
    assert.deepStrictEqual(collectDjangoNinjaProjectRoutes(loadFixtures(['plain'])), [])
  })
})

describe('Django Ninja diagnostic report adapter', () => {
  it('validates generic method lists and rejects inconsistent contract fields', () => {
    const project = loadFixtures(['operations'])
    const report = buildDjangoNinjaMetadataReport(
      { '/project/operations.py': { astNode: project.operations } },
      '/project'
    )
    assert.deepStrictEqual(validateDjangoNinjaMetadataDocument(JSON.parse(JSON.stringify(report))), {
      valid: true,
      issues: [],
    })
    const declaration = report.declarations[0]
    for (const methods of [[], ['GET', 'GET'], ['UNKNOWN'], [null]]) {
      const invalid = { ...report, declarations: [{ ...declaration, declaredHttpMethods: methods }] }
      assert.strictEqual(validateDjangoNinjaMetadataDocument(invalid).valid, false)
    }
    assert.strictEqual(
      validateDjangoNinjaMetadataDocument({ ...report, declarations: [{ ...declaration, method: 'get' }] }).valid,
      false
    )
  })

  const ast = () => loadFixtures(['basic']).basic
  it('validates deserialized documents and rejects invalid shapes without throwing', () => {
    const report = buildDjangoNinjaMetadataReport({ '/project/basic.py': { astNode: ast() } }, '/project')
    assert.deepStrictEqual(validateDjangoNinjaMetadataDocument(JSON.parse(JSON.stringify(report))), {
      valid: true,
      issues: [],
    })
    for (const invalid of [null, [], {}, { ...report, schemaVersion: 2 }, { ...report, declarations: [null] }]) {
      assert.deepStrictEqual(validateDjangoNinjaMetadataDocument(invalid), {
        valid: false,
        issues: [{ code: 'invalid-report-shape' }],
      })
    }
  })
  it('validates a source-parsed report without rejecting legacy version-1 defaults', () => {
    const report = buildDjangoNinjaMetadataReport({ '/project/basic.py': { astNode: ast() } }, '/project')
    assert.deepStrictEqual(validateDjangoNinjaMetadataReport(report), [])
    delete report.declarations[0].signature[1].defaultForm
    assert.deepStrictEqual(validateDjangoNinjaMetadataReport(report), [])
  })

  it('reports inconsistent metadata with indices instead of copying parameter content', () => {
    const report = buildDjangoNinjaMetadataReport({ '/project/basic.py': { astNode: ast() } }, '/project')
    report.declarations[0].registration = 'router-attached'
    report.declarations[0].parameterNames = []
    report.declarations[0].signature[0].defaultForm = 'literal'
    assert.deepStrictEqual(validateDjangoNinjaMetadataReport(report), [
      { declarationIndex: 0, code: 'receiver-registration-mismatch' },
      { declarationIndex: 0, code: 'signature-name-mismatch' },
      { declarationIndex: 0, parameterIndex: 0, code: 'default-form-mismatch' },
    ])
  })
  it('converts parsed file manager entries to project-relative module names', () => {
    const project = loadFixtures(['sample.__init__', 'sample.app', 'sample.views'])
    const files = Object.fromEntries(
      Object.entries(project).map(([module, astNode]) => [`/project/${module.replace(/\./g, '/')}.py`, { astNode }])
    )
    const report = buildDjangoNinjaMetadataReport(files, '/project')
    assert.strictEqual(report.schemaVersion, 1)
    assert.deepStrictEqual(
      report.declarations.map((r) => [r.module, r.registration]),
      [
        ['sample.views', 'router-attached'],
        ['sample.views', 'router-unattached'],
      ]
    )
    assert.ok(!JSON.stringify(report).includes('/project'))
  })
  it('handles Windows paths without leaking the root or drive', () => {
    const report = buildDjangoNinjaMetadataReport({ 'C:\\Example\\basic.py': { astNode: ast() } }, 'c:\\example')
    assert.strictEqual(report.declarations.length, 2)
    assert.ok(report.declarations.every((r) => r.module === 'basic'))
    assert.ok(!JSON.stringify(report).includes('Example'))
  })
  it('handles a single-file analysis root', () => {
    const report = buildDjangoNinjaMetadataReport({ '/project/basic.py': { astNode: ast() } }, '/project/basic.py')
    assert.strictEqual(report.declarations.length, 2)
  })
  it('ignores files outside the root and sibling directories with the same prefix', () => {
    const report = buildDjangoNinjaMetadataReport(
      {
        '/project-other/basic.py': { astNode: ast() },
        '/project/../elsewhere/basic.py': { astNode: ast() },
        '/project/other.txt': { astNode: ast() },
      },
      '/project'
    )
    assert.deepStrictEqual(report.declarations, [])
  })
  it('omits ambiguous module identities rather than guessing', () => {
    const report = buildDjangoNinjaMetadataReport(
      { '/project/basic.py': { astNode: ast() }, '/project/basic/__init__.py': { astNode: ast() } },
      '/project'
    )
    assert.deepStrictEqual(report.declarations, [])
  })
  it('returns an empty report for missing parsed files or root', () => {
    assert.deepStrictEqual(buildDjangoNinjaMetadataReport(null, '/project').declarations, [])
    assert.deepStrictEqual(
      buildDjangoNinjaMetadataReport({ '/project/basic.py': { astNode: ast() } }, '').declarations,
      []
    )
  })
  it('writes a valid sidecar and replaces old contents with an empty result on a later run', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-ninja-metadata-'))
    const filename = path.join(dir, 'django-ninja-metadata.json')
    const original = path.join(dir, 'entrypoints.json')
    try {
      fs.writeFileSync(original, '{"entryPoints":[]}', 'utf8')
      writeDjangoNinjaMetadataReport({ '/project/basic.py': { astNode: ast() } }, '/project', dir)
      assert.strictEqual(JSON.parse(fs.readFileSync(filename, 'utf8')).declarations.length, 2)
      assert.strictEqual(fs.readFileSync(original, 'utf8'), '{"entryPoints":[]}')
      writeDjangoNinjaMetadataReport(null, '/project', dir)
      assert.deepStrictEqual(JSON.parse(fs.readFileSync(filename, 'utf8')).declarations, [])
    } finally {
      if (fs.existsSync(filename)) fs.unlinkSync(filename)
      if (fs.existsSync(original)) fs.unlinkSync(original)
      fs.rmdirSync(dir)
    }
  })
})
