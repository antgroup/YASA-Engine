import { strict as assert } from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'

const config = require('../../src/config')
const parser = require('../../src/engine/parser/parser')
const sourceLine = require('../../src/engine/analyzer/common/source-line')
const { getGlobalASTManager, setGlobalASTManager } = require('../../src/util/global-registry')

describe('Project parser result order', function () {
  this.timeout(30000)
  let root: string
  let restore: () => void

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-parser-order-'))
    const { maindir, intermediateDir, incremental, workerCount } = config
    const analyzer = sourceLine.getGlobalAnalyzer()
    const manager = getGlobalASTManager()
    restore = () => {
      Object.assign(config, { maindir, intermediateDir, incremental, workerCount })
      sourceLine.setGlobalAnalyzer(analyzer)
      setGlobalASTManager(manager)
    }
    Object.assign(config, { maindir: root, intermediateDir: path.join(root, 'cache'), incremental: true, workerCount: 2 })
    sourceLine.setGlobalAnalyzer({ sourceCodeCache: new Map() })
    setGlobalASTManager(null)
  })

  afterEach(() => {
    restore()
    fs.rmSync(root, { recursive: true, force: true })
  })

  function write(name: string, identifier: string) {
    fs.writeFileSync(path.join(root, name), `const ${identifier} = 1`)
  }

  function parse() {
    return parser.parseProject(root, { language: 'javascript' })
  }

  it('keeps interleaved hits and misses in discovery order across cache updates', async () => {
    for (let i = 0; i < 7; i++) write(`file${i}.js`, `value${i}`)
    const initial = await parse()
    const files = Object.keys(initial)
    assert.equal(files.length, 7)
    const expected = files.map((file, i) => {
      if (i % 2 === 0) return initial[file].body[0].id.name
      write(path.basename(file), `changed${i}`)
      return `changed${i}`
    })

    for (const result of [await parse(), await parse()]) {
      assert.deepEqual(Object.keys(result), files)
      files.forEach((file, i) => {
        const declaration = result[file].body[0]
        assert.equal(declaration.id.name, expected[i])
        assert.equal(declaration.loc.sourcefile, file)
        assert.equal(declaration.parent, result[file])
      })
    }
    const index = JSON.parse(fs.readFileSync(path.join(config.intermediateDir, 'ast-cache-list.json'), 'utf8'))
    const cachedFiles = index.map((entry: { path: string }) => entry.path)
    assert.deepEqual(cachedFiles.sort(), files.map((file) => path.basename(file)).sort())
  })

  it('keeps a failed worker result in its own slot', async () => {
    config.incremental = false
    for (let i = 0; i < 12; i++) write(`unit${i}.js`, `item${i}`)
    fs.writeFileSync(path.join(root, 'unit5.js'), 'const = ;')
    const result = await parse()
    assert.equal(Object.keys(result).length, 12)
    for (let i = 0; i < 12; i++) {
      const ast = result[path.join(root, `unit${i}.js`)]
      if (i === 5) assert.equal(ast, null)
      else assert.equal(ast.body[0].id.name, `item${i}`)
    }
  })
})
