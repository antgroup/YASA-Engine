import * as assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const Parser = require('../../src/engine/parser/parser')
const SourceLine = require('../../src/engine/analyzer/common/source-line')
const { getGlobalASTManager, setGlobalASTManager } = require('../../src/util/global-registry')

type CacheEntry = { path: string; jsonFile: string; crc: string }

describe('Incremental parser cache recovery', () => {
  let root: string
  let cacheDir: string
  let indexFile: string
  let restore: () => void

  function readIndex(): CacheEntry[] {
    return JSON.parse(fs.readFileSync(indexFile, 'utf8'))
  }

  function entry(name: string): CacheEntry {
    const record = readIndex().find(item => item.path === name)
    assert.ok(record)
    return record
  }

  function parse() {
    return Parser.parseProject(root, { language: 'javascript' })
  }

  beforeEach(async () => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-cache-recovery-'))
    cacheDir = path.join(root, 'cache')
    indexFile = path.join(cacheDir, 'ast-cache-list.json')
    const { maindir, intermediateDir, incremental } = Config
    const analyzer = SourceLine.getGlobalAnalyzer()
    const manager = getGlobalASTManager()
    restore = () => {
      Object.assign(Config, { maindir, intermediateDir, incremental })
      SourceLine.setGlobalAnalyzer(analyzer)
      setGlobalASTManager(manager)
    }
    Object.assign(Config, { maindir: root, intermediateDir: cacheDir, incremental: true })
    SourceLine.setGlobalAnalyzer({ sourceCodeCache: new Map() })
    setGlobalASTManager(null)
    fs.writeFileSync(path.join(root, 'main.js'), 'const count = 3')
    fs.writeFileSync(path.join(root, 'other.js'), 'const label = "demo"')
    await parse()
  })

  afterEach(() => {
    restore()
    fs.rmSync(root, { recursive: true, force: true })
  })

  it('rebuilds a non-string file reference without aborting the project', async () => {
    const bad = { ...entry('main.js'), jsonFile: 42 }
    fs.writeFileSync(indexFile, JSON.stringify([bad, entry('other.js')]))
    const result = await parse()
    assert.equal(result[path.join(root, 'main.js')].type, 'CompileUnit')
    assert.equal(typeof entry('main.js').jsonFile, 'string')
  })

  it('keeps valid cache entries when another index item is null', async () => {
    const valid = entry('other.js')
    const otherPath = path.join(cacheDir, valid.jsonFile)
    const other = JSON.parse(fs.readFileSync(otherPath, 'utf8'))
    other.cacheMarker = 'reused'
    fs.writeFileSync(otherPath, JSON.stringify(other))
    fs.writeFileSync(indexFile, JSON.stringify([null, valid]))
    const result = await parse()
    assert.equal(result[path.join(root, 'other.js')].cacheMarker, 'reused')
    assert.equal(result[path.join(root, 'main.js')].type, 'CompileUnit')
  })

  for (const content of ['{}', '{"type":"CompileUnit","body":{}}', '{']) {
    it('reparses and repairs invalid AST content ' + content, async () => {
      const filename = path.join(cacheDir, entry('main.js').jsonFile)
      fs.writeFileSync(filename, content)
      const result = await parse()
      const ast = result[path.join(root, 'main.js')]
      assert.equal(ast.type, 'CompileUnit')
      assert.ok(Array.isArray(ast.body))
      assert.equal(ast.body[0].parent, ast)
      const saved = JSON.parse(fs.readFileSync(filename, 'utf8'))
      assert.equal(saved.body[0].id.name, 'count')
    })
  }
})
