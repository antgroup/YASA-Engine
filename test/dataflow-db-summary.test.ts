import * as assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'

// Keep the CLI's shared config, database handle and diagnostics log out of the Mocha process.
async function scanProjects() {
  const { execute } = require('../src/interface/starter')
  const stats = require('../src/engine/analyzer/common/dataflow-edge-stats')
  const scan = async (report: string, args: string[], source = 'project') => {
    process.exitCode = 0
    await execute(null, [source, '--language', 'php', '--checkerIds', 'callgraph', '--report', report, ...args])
    return process.exitCode
  }
  fs.mkdirSync('project')
  fs.writeFileSync('project/a.php', '<?php function stamp(){echo 1;} function hello(){stamp();stamp();} hello();hello();')
  fs.mkdirSync('zero')
  fs.writeFileSync('zero/a.php', '<?php')
  fs.mkdirSync('empty')

  const enabled = ['--dataflowDb']
  assert.equal(await scan('default', enabled), 0)
  assert.equal(await scan('disabled', []), 0)
  assert.equal(await scan('full', ['--dataflowDbMode', 'full']), 0)
  assert.equal(await scan('zero-report', ['--dataflowDbMode', 'incremental-facts'], 'zero'), 0)

  const record = stats.recordSourceFiles
  try {
    stats.recordSourceFiles = () => { throw new Error('source write failed') }
    assert.equal(await scan('failed', enabled), 0)
  } finally {
    stats.recordSourceFiles = record
  }
  const close = stats.closeSqlite
  try {
    stats.closeSqlite = () => {
      close()
      throw new Error('close failed')
    }
    assert.equal(await scan('close-error', enabled), 13)
  } finally {
    stats.closeSqlite = close
  }
  assert.equal(await scan('empty-report', enabled, 'empty'), 11)
  assert.equal(await scan('next', enabled), 0)
  assert.equal(await scan('recovered', enabled), 0)

  fs.mkdirSync('blocked/dataflow.db', { recursive: true })
  await assert.rejects(scan('blocked', enabled), { code: /^SQLITE_CANTOPEN/ })
  assert.equal(await scan('fresh', enabled), 0)
}

if (require.main === module) {
  scanProjects().catch(error => {
    console.error(error)
    process.exitCode = 1
  })
} else {
  describe('dataflow database in scan_summary.json', () => {
    let cwd: string
    before(function () {
      this.timeout(60000)
      cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-db-summary-'))
      execFileSync(process.execPath, ['-r', require.resolve('tsx/cjs'), __filename], { cwd, timeout: 50000 })
    })

    after(() => {
      if (cwd) fs.rmSync(cwd, { recursive: true, force: true })
    })

    function summary(dir: string) {
      return JSON.parse(fs.readFileSync(path.join(cwd, dir, 'scan_summary.json'), 'utf8'))
    }

    function checkDatabase(dir: string, dbMode: string) {
      const { createSqliteDatabase } = require('../src/util/better-sqlite3-loader')
      const db = createSqliteDatabase(path.join(cwd, dir, 'dataflow.db'), { readonly: true, fileMustExist: true })
      try {
        const nodes = db.prepare('SELECT COUNT(*) FROM nodes').pluck().get()
        const edges = db.prepare('SELECT COUNT(*) FROM edges').pluck().get()
        assert.ok(nodes > 0 && edges > 0)
        assert.deepEqual(summary(dir).dataflowDb, { dbMode, nodes, edges })
      } finally {
        db.close()
      }
    }

    it('reports the default mode and persisted graph size', () => {
      checkDatabase('default', 'incremental-facts')
    })

    it('uses the selected mode after a disabled scan', () => {
      assert.ok(!('dataflowDb' in summary('disabled')))
      checkDatabase('full', 'full')
    })

    it('distinguishes an empty graph from unavailable statistics', () => {
      assert.deepEqual(summary('zero-report').dataflowDb, { dbMode: 'incremental-facts', nodes: 0, edges: 0 })
    })

    it('reports a fresh database after an earlier open failed', () => {
      checkDatabase('fresh', 'incremental-facts')
    })

    it('omits statistics on write failure or when no database was built for this report', () => {
      assert.ok(!('dataflowDb' in summary('failed')))
      assert.ok(!('dataflowDb' in summary('close-error')))
      assert.ok(!('dataflowDb' in summary('empty-report')))
      // An aborted scan can leave its database open for the next call to execute.
      if (fs.existsSync(path.join(cwd, 'next', 'dataflow.db'))) {
        checkDatabase('next', 'incremental-facts')
      } else {
        assert.ok(!('dataflowDb' in summary('next')))
      }
      checkDatabase('recovered', 'incremental-facts')
    })
  })
}
