import assert from 'assert'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { queryDataflowDb } from '../src/engine/analyzer/common/dataflow-db-query'
import type { EntryPoint } from '../src/engine/analyzer/common/entrypoint/entrypoint'
import { applyIncrementalEntrypointAllowlist, completeIncrementalRun } from '../src/incremental/incremental-manager'

const writer = require('../src/engine/analyzer/common/dataflow-edge-stats') as {
  enableDataflowDb(): void
  initSqlite(dir: string, root: string): void
  closeSqlite(): void
  recordEntrypoint(ep: EntryPoint): void
}
const { runWithEntryPointContext } = require('../src/engine/analyzer/common/entrypoint/current-entrypoint') as {
  runWithEntryPointContext(ep: EntryPoint, callback: () => void): void
}

function record(ep: EntryPoint): void {
  runWithEntryPointContext(ep, () => writer.recordEntrypoint(ep))
}

describe('entrypoint ranges in the dataflow database', () => {
  const handler: EntryPoint = {
    filePath: 'api.py', functionName: 'handler', type: 'function', attribute: 'HTTP',
    funcLocStart: 20, funcLocEnd: 30,
  }
  const symbol = { ast: { node: { loc: { start: { line: 3 }, end: { line: 9 } } } } }
  let root: string
  let base: string

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'entrypoint-range-'))
    base = path.join(root, 'base')
    fs.mkdirSync(base)
    writer.enableDataflowDb()
    writer.initSqlite(base, root)
  })

  afterEach(() => {
    writer.closeSqlite()
    fs.rmSync(root, { recursive: true, force: true })
  })

  it('selects the changed entrypoint by its configured range even when the symbol has no AST', () => {
    const cacheDir = path.join(root, 'cache')
    const diffFile = path.join(root, 'change.diff')
    const entries = [handler, { ...handler, filePath: 'other.py' }]
    applyIncrementalEntrypointAllowlist(entries, { cacheDir, mode: 'baseline' }, root, base)
    entries.forEach(record)
    writer.closeSqlite()
    completeIncrementalRun({ cacheDir, mode: 'baseline' }, root, base)

    fs.writeFileSync(diffFile, '--- a/api.py\n+++ b/api.py\n@@ -25 +25 @@\n-old\n+new\n')
    const selected = applyIncrementalEntrypointAllowlist(entries, { cacheDir, diffFile }, root, path.join(root, 'head'))
    assert.deepStrictEqual(selected, [handler])
  })

  it('prefers an explicit function range over a different symbol definition', () => {
    record({ ...handler, entryPointSymVal: symbol })
    assert.deepStrictEqual(queryDataflowDb('SELECT start_line, end_line FROM entrypoints').rows, [
      { start_line: 20, end_line: 30 },
    ])
  })

  it('uses the AST independently for missing endpoints', () => {
    record({ ...handler, funcLocStart: 5, funcLocEnd: undefined, entryPointSymVal: symbol })
    record({ ...handler, functionName: 'other', funcLocStart: undefined, funcLocEnd: 8, entryPointSymVal: symbol })
    assert.deepStrictEqual(queryDataflowDb('SELECT start_line, end_line FROM entrypoints ORDER BY id').rows, [
      { start_line: 5, end_line: 9 },
      { start_line: 3, end_line: 8 },
    ])
  })

  it('keeps the AST and zero defaults for entries without an explicit range', () => {
    record({ filePath: 'api.py', functionName: 'auto', entryPointSymVal: symbol })
    record({ filePath: 'api.py', functionName: 'unknown' })
    assert.deepStrictEqual(queryDataflowDb('SELECT start_line, end_line FROM entrypoints ORDER BY id').rows, [
      { start_line: 3, end_line: 9 },
      { start_line: 0, end_line: 0 },
    ])
  })

  for (const selector of [{ funcLocStart: 20 }, { funcLocEnd: 22 }, { funcLoc: { start: 20 } }]) {
    it('keeps both endpoints of the Java interface declaration for ' + JSON.stringify(selector), async function () {
      this.timeout(30000)
      const JavaAnalyzer = require('../src/engine/analyzer/java/common/java-analyzer')
      const JavaChecker = require('../src/checker/taint/java/java-taint-abstract-checker')
      const EntryPointClass = require('../src/engine/analyzer/common/entrypoint/entrypoint')
      const Constant = require('../src/util/constant')
      const { Scoped } = require('../src/engine/analyzer/common').valueUtil.ValueUtil
      const dir = path.join(root, 'demo')
      fs.mkdirSync(dir)
      fs.writeFileSync(
        path.join(dir, 'Service.java'),
        'package demo;\npublic interface Service {\n' + '\n'.repeat(17) + '  String greet(\n    String name\n  );\n}\n'
      )
      fs.writeFileSync(
        path.join(dir, 'Shop.java'),
        'package demo;\npublic class Shop implements Service {\n  public String greet(String name) {\n    return name;\n  }\n}\n'
      )
      const Config = require('../src/config')
      const previousPrefix = Config.maindirPrefix
      const analyzer = new JavaAnalyzer({
        language: 'java',
        sourcePath: root,
        checkerIds: ['callgraph'],
        checkerPackIds: [],
        printers: [],
      })
      try {
        Config.maindirPrefix = root
        await analyzer.preProcess(root)
      } finally {
        Config.maindirPrefix = previousPrefix
      }
      const service = analyzer.symbolTable.get(analyzer.classMap.get('demo.Service'))
      const checker = Object.create(JavaChecker.prototype)
      checker.entryPoints = []
      checker.checkerRuleConfigContent = {}
      const config = {
        filePath: '/demo/Service.java',
        packageName: 'demo.Service',
        functionName: 'greet',
        attribute: 'HTTP',
        ...selector,
      }
      checker.resolveAndPushEntryPoint(
        service.members.get('greet'),
        config,
        'greet',
        analyzer,
        Scoped,
        EntryPointClass,
        Constant
      )
      assert.strictEqual(checker.entryPoints.length, 1)
      const ep: EntryPoint = checker.entryPoints[0]
      assert.strictEqual(ep.entryPointSymVal?.ast?.node?.loc.start.line, 3)
      const entries = [ep, handler]
      const cacheDir = path.join(root, 'cache')
      const diffFile = path.join(root, 'change.diff')
      applyIncrementalEntrypointAllowlist(entries, { cacheDir, mode: 'baseline' }, root, base)
      entries.forEach(record)
      assert.deepStrictEqual(
        queryDataflowDb("SELECT start_line, end_line FROM entrypoints WHERE func_name = 'greet'").rows,
        [{ start_line: 20, end_line: 22 }]
      )
      writer.closeSqlite()
      completeIncrementalRun({ cacheDir, mode: 'baseline' }, root, base)
      fs.writeFileSync(
        diffFile,
        '--- a/demo/Service.java\n+++ b/demo/Service.java\n@@ -21 +21 @@\n-    String name\n+    String user\n'
      )
      const selected = applyIncrementalEntrypointAllowlist(
        entries,
        { cacheDir, diffFile },
        root,
        path.join(root, 'head')
      )
      assert.deepStrictEqual(selected, [ep])
    })
  }
})
