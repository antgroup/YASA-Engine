import * as assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'

const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const Parser = require('../../src/engine/parser/parser')
const SourceLine = require('../../src/engine/analyzer/common/source-line')
const { getGlobalASTManager, setGlobalASTManager } = require('../../src/util/global-registry')

describe('JavaScript relative JSON imports', () => {
  let root: string
  let restore: () => void

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-json-import-'))
    const analyzer = SourceLine.getGlobalAnalyzer()
    const manager = getGlobalASTManager()
    restore = () => {
      SourceLine.setGlobalAnalyzer(analyzer)
      setGlobalASTManager(manager)
    }
    setGlobalASTManager(null)
  })

  afterEach(() => {
    restore()
    fs.rmSync(root, { recursive: true, force: true })
  })

  function load(name: string, code: string) {
    const filename = path.join(root, name)
    fs.writeFileSync(filename, code)
    // Capture the actual UAST at the module interpretation boundary.
    const analyzer = {
      options: { language: 'javascript' },
      sourceCodeCache: new Map<string, string[]>(),
      topScope: { context: { modules: { members: new Map() } } },
      beginPrimaryCallSummarySession() {},
      finishPrimaryCallSummarySession() {},
      processModule: (ast: unknown) => ast,
    }
    SourceLine.setGlobalAnalyzer(analyzer)
    const node = { type: 'Literal', value: './' + name, loc: { sourcefile: path.join(root, 'main.js') } }
    const ast = JsAnalyzer.prototype.processImportDirect.call(analyzer, {}, node, {})
    assert.equal(analyzer.sourceCodeCache.get(filename)?.join('\n'), code)
    return { ast, filename }
  }

  it('exports the JSON object directly under one assignment', () => {
    const { ast } = load('settings.json', '{\n  "answer": 42\n}')
    const expression = ast.body[0].expression
    assert.equal(expression.left.object.name, 'module')
    assert.equal(expression.left.property.name, 'exports')
    assert.equal(expression.right.type, 'ObjectExpression')
    assert.equal(expression.right.properties[0].value.value, 42)
  })

  it('matches standalone parser locations and hashes for the same JSON file', () => {
    const { ast, filename } = load('flag.json', 'false')
    const direct = Parser.parseSingleFile(filename, { language: 'javascript' })
    assert.deepEqual(ast.loc, direct.loc)
    assert.equal(ast._meta.nodehash, direct._meta.nodehash)
    assert.equal(ast.body[0].expression.right.value, false)
  })

  it('leaves JavaScript module assignments intact', () => {
    const { ast } = load('settings.js', 'module.exports = 42')
    assert.equal(ast.body[0].expression.right.value, 42)
  })
})
