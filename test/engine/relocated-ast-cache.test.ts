import * as assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const Parser = require('../../src/engine/parser/parser')
const { processParsedAst } = require('../../src/engine/parser/parser-core')
const SourceLine = require('../../src/engine/analyzer/common/source-line')
const ASTManager = require('../../src/engine/analyzer/common/ast-manager')
const { getGlobalASTManager, setGlobalASTManager } = require('../../src/util/global-registry')

describe('AST cache source relocation', () => {
  let temp: string
  let restore: () => void

  beforeEach(() => {
    temp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-ast-relocation-'))
    const { maindir, maindirPrefix, intermediateDir, incremental } = Config
    const analyzer = SourceLine.getGlobalAnalyzer()
    const manager = getGlobalASTManager()
    restore = () => {
      Object.assign(Config, { maindir, maindirPrefix, intermediateDir, incremental })
      SourceLine.setGlobalAnalyzer(analyzer)
      setGlobalASTManager(manager)
    }
    Config.maindirPrefix = temp
    Config.intermediateDir = path.join(temp, 'cache')
    SourceLine.setGlobalAnalyzer({ sourceCodeCache: new Map() })
  })

  afterEach(() => {
    restore()
    fs.rmSync(temp, { recursive: true, force: true })
  })

  for (const [language, filename, code] of [
    ['javascript', 'index.js', 'const answer = 42'],
    ['java', 'Demo.java', 'class Demo {}'],
  ]) {
    it('matches a fresh ' + language + ' parse after moving the source tree', async () => {
      async function parse(dir: string, incremental: boolean) {
        const root = path.join(temp, dir)
        const file = path.join(root, filename)
        fs.mkdirSync(root, { recursive: true })
        fs.writeFileSync(file, code)
        Config.maindir = root
        Config.incremental = incremental
        setGlobalASTManager(new ASTManager())
        const result = await Parser.parseProject(root, { language })
        return result[file]
      }

      const old = await parse('old', true)
      const cached = await parse('new', true)
      const manager = getGlobalASTManager()
      const fresh = await parse('new', false)
      assert.notEqual(old._meta.nodehash, fresh._meta.nodehash)
      assert.equal(cached._meta.nodehash, fresh._meta.nodehash)
      assert.equal(cached.body[0]._meta.nodehash, fresh.body[0]._meta.nodehash)
      assert.equal(cached.body[0].parent, cached)
      assert.equal(manager.get(fresh.body[0]._meta.nodehash), cached.body[0])
      assert.equal(manager.has(old._meta.nodehash), false)
    })
  }

  it('registers existing hashes for the same source path', () => {
    const sourcefile = path.join(temp, 'index.js')
    const manager = new ASTManager()
    setGlobalASTManager(manager)
    const ast = { type: 'CompileUnit', loc: { sourcefile }, _meta: { nodehash: 'existing' }, body: [] }
    processParsedAst(ast, '', { sourcefile }, { unit: 'file' }, true)
    assert.equal(ast._meta.nodehash, 'existing')
    assert.equal(manager.get('existing'), ast)
  })
})
