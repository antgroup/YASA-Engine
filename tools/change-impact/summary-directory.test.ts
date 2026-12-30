import assert from 'assert'
import fs from 'fs'
import os from 'os'
import path from 'path'
import Database from 'better-sqlite3'
import { describe, it } from 'mocha'
import { ChangeImpactLookup } from './impact-lookup'

function lookup(seed: string, candidates: string[]) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'impact-summary-'))
  const file = path.join(dir, 'legacy.db')
  try {
    const db = new Database(file)
    try {
      db.exec(`
        CREATE TABLE entrypoints (id INTEGER PRIMARY KEY, ep_id TEXT, file TEXT, func_name TEXT,
          start_line INTEGER, end_line INTEGER, ep_type TEXT, framework TEXT, attribute TEXT);
        CREATE TABLE nodes (id INTEGER PRIMARY KEY, file TEXT, line INTEGER, qid TEXT);
        CREATE TABLE edges (ep_id INTEGER, from_node_id INTEGER, to_node_id INTEGER);
        CREATE TABLE builtin_sources (ep_id TEXT, file TEXT, line INTEGER);
        CREATE TABLE callgraph (ep_id INTEGER, call_site_file TEXT, call_site_line INTEGER,
          callee_qid TEXT, caller_func TEXT, callee_fsig TEXT);
      `)
      const add = db.prepare("INSERT INTO entrypoints VALUES (?, ?, ?, 'handler', 1, 10, 'route', 'go', '')")
      for (const [i, name] of [seed, ...candidates].entries()) add.run(i + 1, 'ep' + i, name)
    } finally {
      db.close()
    }
    const reader = new ChangeImpactLookup(file)
    try {
      return reader.lookup([{ file: seed, startLine: 2, endLine: 2 }])
    } finally {
      reader.dispose()
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

describe('Go downstream fallback with summary-only callgraph columns', () => {
  it('does not treat sibling packages with a short common prefix as one directory', () => {
    const result = lookup('src/api/a.go', ['src/worker/b.go'])
    assert.deepStrictEqual(result.entrypoints.map((ep) => ep.ep_id), ['ep0'])
    assert.strictEqual(result.stats.candidate_counts.downstream_ep_file, 0)
  })

  it('keeps the sole same-directory entrypoint even with other packages present', () => {
    const result = lookup('/src/api/a.go', ['src/api/b.go', 'src/web/c.go', 'src/api/test/d.go'])
    assert.deepStrictEqual(result.entrypoints.map((ep) => ep.ep_id), ['ep0', 'ep1'])
    assert.deepStrictEqual(result.entrypoints[1].reached_via, ['downstream_ep_file: ep0 -> src/api/b.go'])
    assert.strictEqual(result.stats.candidate_counts.downstream_ep_file, 1)
  })

  it('compares literal paths across database separator styles', () => {
    const result = lookup('src/my_api/a.go', ['src\\my_api\\b.go', 'src/myXapi/c.go'])
    assert.deepStrictEqual(result.entrypoints.map((ep) => ep.ep_id), ['ep0', 'ep1'])
  })

  it('handles root files and excludes nested directories', () => {
    const result = lookup('a.go', ['b.go', 'lib/c.go'])
    assert.deepStrictEqual(result.entrypoints.map((ep) => ep.ep_id), ['ep0', 'ep1'])
  })

  it('keeps the fallback disabled when the same directory has two candidates', () => {
    const result = lookup('pkg/a.go', ['pkg/b.go', 'pkg/c.go'])
    assert.strictEqual(result.stats.candidate_counts.downstream_ep_file, 0)
  })
})
