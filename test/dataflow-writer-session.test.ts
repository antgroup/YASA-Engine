import assert from 'assert'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { queryDataflowDb } from '../src/engine/analyzer/common/dataflow-db-query'

const writer = require('../src/engine/analyzer/common/dataflow-edge-stats') as {
  enableDataflowDb(): void
  initSqlite(dir: string, root?: string): void
  closeSqlite(): void
  ensureNode(value: object): number | null
  recordEdge(from: object, to: object, kind: string): void
}

describe('consecutive dataflow databases', () => {
  let root: string

  function open(name: string, projectRoot?: string): void {
    const dir = path.join(root, name)
    fs.mkdirSync(dir)
    writer.enableDataflowDb()
    writer.initSqlite(dir, projectRoot)
  }

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'dataflow-sessions-'))
    open('first', root)
  })

  afterEach(() => {
    writer.closeSqlite()
    fs.rmSync(root, { recursive: true, force: true })
  })

  it('materializes shared objects in both databases while deduplicating within each one', () => {
    const shared = { qid: 'shared' }
    writer.ensureNode(shared)
    writer.closeSqlite()
    open('second', root)
    const target = { qid: 'target' }
    writer.recordEdge(shared, target, 'assign')
    writer.recordEdge(shared, target, 'assign')
    const result = queryDataflowDb(
      'SELECT a.qid AS src, b.qid AS dst FROM edges e JOIN nodes a ON a.id = e.from_node_id JOIN nodes b ON b.id = e.to_node_id'
    )
    assert.deepStrictEqual(result.rows, [{ src: 'shared', dst: 'target' }])
  })

  it('starts a fresh commit sequence without losing metadata for the last closed database', () => {
    writer.closeSqlite()
    const previous = queryDataflowDb('SELECT 1').metadata
    assert.ok(previous.committedAt)
    open('second')
    const current = queryDataflowDb("SELECT value FROM dataflow_metadata WHERE key = 'commit_seq'")
    assert.strictEqual(current.metadata.commitSeq, 0)
    assert.strictEqual(current.metadata.committedAt, '')
    assert.deepStrictEqual(current.rows, [{ value: '0' }])
    writer.closeSqlite()
    assert.strictEqual(queryDataflowDb('SELECT 1').metadata.commitSeq, 1)
  })

  it('does not inherit a project root when the next database has none', () => {
    writer.closeSqlite()
    open('second')
    const sourcefile = path.join(root, 'src', 'a.ts')
    writer.ensureNode({ qid: 'value', loc: { sourcefile, start: { line: 1 } } })
    assert.deepStrictEqual(queryDataflowDb('SELECT file FROM nodes').rows, [{ file: sourcefile }])
  })
})
