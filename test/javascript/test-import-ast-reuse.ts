import { strict as assert } from 'node:assert'
import { describe, it, afterEach } from 'mocha'
import * as path from 'node:path'

const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const Parser = require('../../src/engine/parser/parser')
const originalProject = Parser.parseProject
const originalSingle = Parser.parseSingleFile
const dependency = path.resolve(__dirname, 'test-variable-arrow-function-name.ts')
const imported = { type: 'CompileUnit', uri: dependency }
const main = { type: 'CompileUnit', uri: __filename }

function fixture() {
  const analyzer = Object.create(JsAnalyzer.prototype)
  const parsed: string[] = []
  const seen: unknown[] = []
  Object.assign(analyzer, {
    topScope: { context: { modules: { members: new Map() } } },
    options: { language: 'javascript' },
    sourceCodeCache: new Map(),
    performanceTracker: { start() {}, end() {} },
    beginPrimaryCallSummarySession() {},
    finishPrimaryCallSummarySession() {},
    processModule(ast: unknown, file: string) {
      if (file === __filename) return load(dependency)
      seen.push(ast)
      return { ast }
    },
  })
  function load(file: string) {
    const value = './' + path.relative(__dirname, file).split(path.sep).join('/')
    return analyzer.processImportDirect({}, { value, sourcefile: __filename }, {})
  }
  Parser.parseProject = async () => ({ [__filename]: main, [dependency]: imported })
  Parser.parseSingleFile = (file: string) => {
    parsed.push(file)
    return { type: 'CompileUnit', uri: file }
  }
  return { analyzer, load, parsed, seen }
}

describe('JavaScript project ASTs for relative imports', () => {
  afterEach(() => {
    Parser.parseProject = originalProject
    Parser.parseSingleFile = originalSingle
  })
  it('passes the exact project AST to an early import and releases it at the end of the scan', async () => {
    const { analyzer, seen, parsed, load } = fixture()
    await analyzer.scanModules(__dirname)
    assert.equal(seen[0], imported)
    assert.deepEqual(parsed, [])
    load(dependency)
    assert.deepEqual(parsed, [dependency])
  })
  it('parses imports not covered by the project parser', async () => {
    const { analyzer, parsed } = fixture()
    Parser.parseProject = async () => ({ [__filename]: main })
    await analyzer.scanModules(__dirname)
    assert.deepEqual(parsed, [dependency])
  })
  it('retains JSON wrapping even when a project entry is present', async () => {
    const { analyzer, load } = fixture()
    const file = path.resolve(__dirname, '../../package.json')
    Parser.parseProject = async () => ({ [__filename]: main, [file]: imported })
    let source = ''
    Parser.parseSingleFile = (name: string) => {
      source = analyzer.sourceCodeCache.get(name).join('\n')
      return imported
    }
    analyzer.processModule = (ast: unknown) => (ast === main ? load(file) : {})
    await analyzer.scanModules(__dirname)
    assert.match(source, /^module\.exports = /)
    assert.match(analyzer.sourceCodeCache.get(file)[0], /^\{/)
  })
  it('releases the batch after an interrupted scan', async () => {
    const { analyzer, load, parsed } = fixture()
    const process = analyzer.processModule
    analyzer.processModule = () => {
      throw new Error('stop')
    }
    await assert.rejects(analyzer.scanModules(__dirname), /stop/)
    analyzer.processModule = process
    load(dependency)
    assert.deepEqual(parsed, [dependency])
  })
})
