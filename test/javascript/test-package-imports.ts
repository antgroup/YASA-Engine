import * as assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import PackageImports from '../../src/engine/analyzer/javascript/common/package-imports'

describe('JavaScript package imports', () => {
  let root: string
  let modules: Record<string, unknown>
  let resolver: PackageImports

  function write(name: string, content = 'export const value = 1') {
    const file = path.join(root, name)
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.writeFileSync(file, content)
    if (!name.endsWith('.json')) modules[file] = { type: 'CompileUnit' }
    return file
  }

  function manifest(imports: unknown, directory = '.') {
    return write(path.join(directory, 'package.json'), JSON.stringify({ imports }))
  }

  function lookup(name: string, filename = 'main.js', mode = 'import') {
    const literal = { type: 'Literal', value: name, loc: { sourcefile: path.join(root, filename) } }
    return resolver.resolveLiteral(mode === 'import' ? { from: literal } : literal)
  }

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-imports-'))
    modules = Object.create(null)
    write('main.js')
    resolver = new PackageImports(root, modules)
  })

  afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

  it('prefers exact mappings and reuses the scanned AST', () => {
    const exact = write('local.js')
    write('src/theme.js')
    manifest({ '#*': './src/*.js', '#theme': './local.js' })
    assert.equal(lookup('#theme')?.file, exact)
    assert.equal(lookup('#theme')?.ast, modules[exact])
  })

  it('picks the longest prefix and then suffix, replacing every star literally', () => {
    const target = write('text/sub/$&/sub/$&.ts')
    manifest({ '#*': './all/*.ts', '#lib/*': './misc/*.ts', '#lib/*.js': './text/*/*.ts' })
    assert.equal(lookup('#lib/sub/$&.js')?.file, target)
  })

  it('keeps a null exclusion more specific than an active pattern', () => {
    write('a.js')
    manifest({ '#*': './a.js', '#hidden/*': null, '#skip': null })
    assert.equal(lookup('#hidden/page'), undefined)
    assert.equal(lookup('#skip'), undefined)
    assert.ok(lookup('#visible'))
  })

  it('honours condition order, nested conditions and the calling syntax', () => {
    const esm = write('lib.mjs')
    const cjs = write('lib.cjs')
    manifest({
      '#lib': { browser: './other.js', node: { import: './lib.mjs', require: './lib.cjs' }, default: null },
      '#first': { default: './lib.cjs', import: './lib.mjs' },
      '#blocked': { node: null, default: './lib.cjs' },
      '#fallback': { node: { development: './dev.js' }, default: './lib.mjs' },
    })
    assert.equal(lookup('#lib')?.file, esm)
    assert.equal(lookup('#lib', 'main.js', 'require')?.file, cjs)
    assert.equal(lookup('#first')?.file, cjs)
    assert.equal(lookup('#blocked'), undefined)
    assert.equal(lookup('#fallback')?.file, esm)
  })

  it('starts in the importer directory and respects package boundaries', () => {
    const outer = write('root.js')
    const inner = write('child/local.js')
    manifest({ '#lib': './root.js' })
    manifest({ '#lib': './local.js' }, 'child')
    write('child/src/main.js')
    write('empty/main.js')
    write('empty/package.json', '{}')
    write('invalid/main.js')
    write('invalid/package.json', '{')
    assert.equal(lookup('#lib')?.file, outer)
    assert.equal(lookup('#lib', 'child/src/main.js')?.file, inner)
    assert.equal(lookup('#lib', 'empty/main.js'), undefined)
    assert.equal(lookup('#lib', 'invalid/main.js'), undefined)
  })

  it('does not use a package above the scan root', () => {
    const entry = write('child/main.js')
    write('outer.js')
    manifest({ '#lib': './outer.js' })
    resolver = new PackageImports(path.dirname(entry), modules)
    assert.equal(lookup('#lib', 'child/main.js'), undefined)
    assert.equal(lookup('#lib'), undefined)
  })

  it('isolates the manifest cache between scans', () => {
    const first = write('a.js')
    const next = write('b.js')
    manifest({ '#lib': './a.js' })
    assert.equal(lookup('#lib')?.file, first)
    manifest({ '#lib': './b.js' })
    resolver = new PackageImports(root, modules)
    assert.equal(lookup('#lib')?.file, next)
  })

  it('does not probe extensions, dependencies or files outside the parsed set', () => {
    delete modules[write('skip.js')]
    write('lib.js')
    write('node_modules/pkg/index.js')
    manifest({
      '#missing': './lib',
      '#unscanned': './skip.js',
      '#external': 'pkg',
      '#builtin': 'node:fs',
      '#dependency': './node_modules/pkg/index.js',
      '#array': ['./lib.js'],
      '#redirect': '#unscanned',
      '#invalid': './dir/../lib.js',
      '#encoded': './%6cib.js',
      '#escape': '../lib.js',
    })
    for (const name of [
      'missing',
      'unscanned',
      'external',
      'builtin',
      'dependency',
      'array',
      'redirect',
      'invalid',
      'encoded',
      'escape',
    ]) {
      assert.equal(lookup('#' + name), undefined, name)
    }
  })

  it('leaves nonliteral, malformed and non-hash imports alone', () => {
    write('lib.js')
    manifest({ '#*': './lib.js' })
    for (const name of ['#', '#/file', '#lib/..', '#a//b', '#lib/./a', '#a\\b', 'lib', './lib.js', 'node:path']) {
      assert.equal(lookup(name), undefined, name)
    }
    const sourcefile = path.join(root, 'main.js')
    assert.equal(resolver.resolveLiteral({ type: 'Identifier', value: '#lib', sourcefile }), undefined)
    assert.equal(resolver.resolveLiteral({ type: 'Literal', value: '#lib' }), undefined)
    assert.equal(resolver.resolveLiteral({ type: 'Literal', value: 12, sourcefile }), undefined)
  })

  it('does not follow linked package manifests or linked target directories', function () {
    if (process.platform === 'win32') this.skip()
    const dir = path.dirname(write('real/lib.js'))
    fs.symlinkSync(dir, path.join(root, 'linked'))
    modules[path.join(root, 'linked/lib.js')] = {}
    const file = manifest({ '#linked': './linked/lib.js', '#ok': './real/lib.js' })
    assert.equal(lookup('#linked'), undefined)
    fs.renameSync(file, file + '.copy')
    fs.symlinkSync(file + '.copy', file)
    resolver = new PackageImports(root, modules)
    assert.equal(lookup('#ok'), undefined)
  })

  it('preserves the original fallback for a missing alias and an ordinary bare package', () => {
    const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
    manifest({ '#present': './lib.js' })
    write('lib.js')
    const analyzer = {
      packageImports: resolver,
      loadPredefinedModule: (_scope: unknown, name: string) => name,
    }
    for (const name of ['#missing', 'external-package']) {
      const from = { type: 'Literal', value: name, sourcefile: path.join(root, 'main.js') }
      assert.equal(JsAnalyzer.prototype.processImportDirect.call(analyzer, {}, { from }, {}), name)
    }
  })

  it('restores both caller closures after processing a nested module or propagating an error', () => {
    const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
    manifest({ '#local': './lib.js' })
    write('lib.js')
    const original = { entry_fclos: {}, thisFClos: {} }
    const argument = { type: 'Literal', value: '#local', sourcefile: path.join(root, 'main.js') }
    const result = {}
    for (const fail of [false, true]) {
      const analyzer = {
        ...original,
        packageImports: resolver,
        processModule() {
          this.entry_fclos = {}
          this.thisFClos = {}
          if (fail) throw new Error('module error')
          return result
        },
      }
      const invoke = () => JsAnalyzer.prototype.processImportDirect.call(analyzer, {}, argument, {})
      if (fail) assert.throws(invoke, /module error/)
      else assert.equal(invoke(), result)
      assert.equal(analyzer.entry_fclos, original.entry_fclos)
      assert.equal(analyzer.thisFClos, original.thisFClos)
    }
  })

  it('connects ESM, require, nested packages and cyclic aliases to their scanned definitions in the CLI graph', function () {
    this.timeout(60000)
    manifest({
      '#hello': { node: { import: './src/greet.mjs', require: './src/formal.cjs' } },
      '#lib/*': './src/*.mjs',
      '#loop': './src/loop.cjs',
      '#cycle': './src/cycle.cjs',
    })
    write(
      'main.mjs',
      "import { greet } from '#hello'\nimport { word } from '#lib/word'\nexport const run = () => greet(word())\nrun()"
    )
    write(
      'index.cjs',
      "const { formal } = require('#hello')\nconst { loop } = require('#loop')\nfunction welcome() { return formal() + loop() }\nwelcome()"
    )
    write('src/greet.mjs', "export const greet = name => 'hello ' + name")
    write('src/word.mjs', "export function word() { return 'reader' }")
    write('src/formal.cjs', "exports.formal = function formal() { return 'Good day' }")
    write(
      'src/loop.cjs',
      "exports.text = function text(){return 'ok'}; const cycle=require('#cycle'); exports.loop = function loop(){return cycle.show()}"
    )
    write('src/cycle.cjs', "const outer=require('#loop'); exports.show = function show(){return outer.text()}")
    manifest({ '#hello': './other.cjs' }, 'nested')
    write('nested/other.cjs', "exports.other = function other() { return 'bonjour' }")
    write('nested/entry.cjs', "const { other } = require('#hello'); function nested() {return other()} nested()")
    const report = path.join(root, 'report')
    execFileSync(
      process.execPath,
      [
        '-r',
        require.resolve('tsx/cjs'),
        path.resolve(__dirname, '../../src/main.ts'),
        '--sourcePath',
        root,
        '--language',
        'javascript',
        '--analyzer',
        'JavaScriptAnalyzer',
        '--dumpAllCG',
        '--report',
        report,
      ],
      { cwd: path.resolve(__dirname, '../..'), timeout: 50000, stdio: 'pipe' }
    )
    const graph = JSON.parse(fs.readFileSync(path.join(report, 'callgraph.json'), 'utf8'))
    const destinations = Object.values(graph.edges).map((edge: any) => {
      const target = graph.nodes[edge.targetNodeId].funcDef
      if (!target?.loc?.sourcefile) return undefined
      return [
        path.relative(root, edge.callSite.loc.sourcefile),
        target.name,
        path.relative(root, target.loc.sourcefile),
      ].join(' → ')
    })
    const pairs = [
      ['index.cjs', 'formal', 'src/formal.cjs'],
      ['index.cjs', 'loop', 'src/loop.cjs'],
      ['src/loop.cjs', 'show', 'src/cycle.cjs'],
      ['src/cycle.cjs', 'text', 'src/loop.cjs'],
      ['main.mjs', 'greet', 'src/greet.mjs'],
      ['main.mjs', 'word', 'src/word.mjs'],
      ['nested/entry.cjs', 'other', 'nested/other.cjs'],
    ]
    for (const [caller, name, file] of pairs) {
      const expected = [path.normalize(caller), name, path.normalize(file)].join(' → ')
      assert.ok(destinations.includes(expected), 'Missing call: ' + expected)
    }
  })
})
