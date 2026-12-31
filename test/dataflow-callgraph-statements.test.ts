import { strict as assert } from 'node:assert'
import { execFileSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import Database from 'better-sqlite3'
import { it } from 'mocha'

// The writer keeps commit metadata after close. Keep both sessions in one
// child process so the test leaves other database suites a fresh writer.
if (require.main === module) {
  const writer = require('../src/engine/analyzer/common/dataflow-edge-stats')
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'callgraph-statements-'))
  try {
    for (const start of [10, 20]) {
      const dir = path.join(root, String(start))
      fs.mkdirSync(dir)
      writer.enableDataflowDb()
      writer.initSqlite(dir, root)
      try {
        for (const line of [start, start + 1]) {
          const loc = { sourcefile: path.join(root, 'order.js'), start: { line, column: 2 } }
          const callee = { type: 'Identifier', name: 'total', loc }
          const call = { type: 'CallExpression', callee, arguments: [], loc }
          const id = writer.recordCallgraphEntry(call, { qid: 'total' }, {})
          assert.equal(typeof id, 'number')
          assert.ok(writer.getCallgraphCallNodeId(id) != null)
          const result = { loc, qid: 'result' + line, vtype: 'primitive' }
          if (line === start) writer.updateCallgraphReturnNode(call, result)
          else writer.updateCallgraphReturnNodeById(id, result, 'total')
        }
      } finally {
        writer.closeSqlite()
      }

      const db = new Database(path.join(dir, 'dataflow.db'), { readonly: true })
      try {
        const rows = db.prepare(`
          SELECT c.call_site_line AS line, n.qid
          FROM callgraph c LEFT JOIN nodes n ON n.id = c.return_node_id
          ORDER BY c.call_site_line
        `).all()
        assert.deepEqual(rows, [start, start + 1].map(line => ({ line, qid: 'result' + line })))
      } finally {
        db.close()
      }
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
} else {
  it('binds each call and return to the active dataflow database', function () {
    this.timeout(10000)
    execFileSync(process.execPath, ['-r', 'tsx/cjs', __filename])
  })
}
