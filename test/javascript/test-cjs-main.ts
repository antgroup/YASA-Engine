import { strict as assert } from 'assert'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const { processRequire } = require('../../src/engine/analyzer/javascript/common/builtins/require')

describe('CommonJS directory entry', () => {
  let temp: string
  let root: string
  let analyzer: any
  const modules = new Map<string, { file: string }>()

  function put(file: string, content = '') {
    const full = path.resolve(root, file)
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, content)
    modules.set(full, { file })
  }

  function resolve(request = './pkg', esm = false) {
    const arg = { type: 'Literal', value: request, sourcefile: path.join(root, 'app.js') }
    const result = esm
      ? analyzer.processImportDirect({}, { type: 'ImportExpression', from: arg }, {})
      : processRequire.call(analyzer, null, [arg], {}, { type: 'CallExpression', arguments: [arg] }, {})
    return result.file
  }

  beforeEach(() => {
    temp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-cjs-'))
    root = path.join(temp, 'app')
    analyzer = Object.create(JsAnalyzer.prototype)
    analyzer.options = { maindir: root }
    // Observe the selected path at the module cache, before parsing.
    analyzer.topScope = { context: { modules: { members: modules } } }
    put('pkg/index.js')
    put('pkg/start.js')
    put('pkg/package.json', '{"main":"./start.js"}')
  })

  afterEach(() => {
    modules.clear()
    fs.rmSync(temp, { recursive: true, force: true })
  })

  it('prefers main over index only for require', () => {
    assert.equal(resolve(), 'pkg/start.js', 'main entry')
    assert.equal(resolve('./pkg', true), 'pkg/index.js')
    assert.equal(resolve('./pkg/start.js'), 'pkg/start.js')
    put('pkg.js')
    assert.equal(resolve(), 'pkg.js')
    assert.equal(resolve('./pkg/'), 'pkg/start.js')

    put('../app-other/index.js')
    put('pkg/link.js')
    fs.symlinkSync(path.join(temp, 'app-other'), path.join(root, 'pkg/link'), 'junction')
    analyzer.loadPredefinedModule = () => ({})
    assert.equal(resolve('./pkg/link'), 'pkg/link.js', 'local sibling before linked directory')
    assert.equal(resolve('./pkg/link/'), undefined)
  })

  it('resolves extensionless and directory entries without recursive manifests', () => {
    put('pkg/package.json', '{"main":"start"}')
    assert.equal(resolve(), 'pkg/start.js', 'extensionless entry')
    put('pkg/lib/index.js')
    put('pkg/lib/package.json', '{"main":"../start.js"}')
    put('pkg/package.json', '{"main":"lib"}')
    assert.equal(resolve(), 'pkg/lib/index.js')
  })

  it('falls back for absent, malformed, missing and self-referencing entries', () => {
    fs.unlinkSync(path.join(root, 'pkg/package.json'))
    assert.equal(resolve(), 'pkg/index.js')
    for (const manifest of ['{', '{}', '{"main":42}', '{"main":"missing"}', '{"main":"."}']) {
      put('pkg/package.json', manifest)
      assert.equal(resolve(), 'pkg/index.js')
    }
  })

  it('keeps manifest targets inside the scan root', () => {
    put('../app-other/out.js')
    fs.symlinkSync(path.join(temp, 'app-other'), path.join(root, 'pkg/link'), 'junction')
    for (const main of ['../../app-other/out.js', 'link/out.js', path.join(root, 'pkg/start.js')]) {
      put('pkg/package.json', JSON.stringify({ main }))
      assert.equal(resolve(), 'pkg/index.js')
    }
  })
})
