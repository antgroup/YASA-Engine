import assert from 'assert'
import { execFileSync } from 'child_process'
import fs from 'fs'
import os from 'os'
import path from 'path'
import Database from 'better-sqlite3'
import { collectProjectSourceFiles } from '../src/dataflow/source-files'

// closeSqlite retains the last database path and commit sequence in the stats module.
if (require.main === module) {
  const [root, report] = process.argv.slice(2)
  assert.ok(root && report)
  const files = new Map<string, string>(JSON.parse(fs.readFileSync(0, 'utf8')))
  const stats = require('../src/engine/analyzer/common/dataflow-edge-stats')
  stats.enableDataflowDb({ mode: 'full' })
  try {
    stats.initSqlite(report, root)
    stats.recordSourceFiles(files)
  } finally {
    stats.closeSqlite()
  }
} else {
  describe('dataflow source files', () => {
    let root: string

    beforeEach(() => {
      root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-source-'))
    })

    afterEach(() => {
      fs.rmSync(root, { recursive: true, force: true })
    })

    function write(name: string, content: string): string {
      const file = path.join(root, name)
      fs.mkdirSync(path.dirname(file), { recursive: true })
      fs.writeFileSync(file, content)
      return file
    }

    it('skips ignored directories by exact name at any depth', () => {
      write('build/index.ts', 'generated')
      for (const dir of ['.git', 'node_modules', 'deps', 'dist', 'build', '.venv', 'venv', '__pycache__']) {
        write(`app/${dir}/nested/index.ts`, 'ignored')
      }
      const expected = new Map<string, string>()
      for (const dir of ['prebuild', 'distinct', 'redistribute']) {
        expected.set(write(`app/${dir}/index.ts`, dir), dir)
      }
      assert.deepStrictEqual(collectProjectSourceFiles(root), expected)
    })

    it('stores the collected paths and original contents in source_files', () => {
      const expected = new Map<string, string>()
      for (const ext of ['js', 'jsx', 'ts', 'tsx', 'go', 'py', 'java', 'php', 'vue']) {
        const content = `// 示例 ${ext}\r\n`
        expected.set(write(`示例 项目/main.${ext}`, content), content)
      }
      expected.set(write('empty.ts', ''), '')
      write('main.ts.map', '{}')
      write('notes.txt', 'notes')
      write('README', 'notes')

      const files = collectProjectSourceFiles(root)
      assert.deepStrictEqual(files, expected)
      write('empty.ts', 'changed after collection')

      const report = path.join(root, 'report')
      fs.mkdirSync(report)
      const args = ['--require', require.resolve('tsx/cjs'), __filename, root, report]
      execFileSync(process.execPath, args, { input: JSON.stringify([...files]) })

      const db = new Database(path.join(report, 'dataflow.db'), { readonly: true, fileMustExist: true })
      try {
        const rows = db
          .prepare<[], { file_path: string; content: string }>('SELECT file_path, content FROM source_files')
          .all()
        assert.strictEqual(rows.length, expected.size)
        assert.deepStrictEqual(new Map(rows.map(row => [row.file_path, row.content])), expected)
      } finally {
        db.close()
      }
    })

    it('applies the extension filter to a single file', () => {
      const file = write('src/main.js', 'run()\n')
      const other = write('src/notes.txt', 'notes')
      assert.deepStrictEqual(collectProjectSourceFiles(file), new Map([[file, 'run()\n']]))
      assert.deepStrictEqual(collectProjectSourceFiles(other), new Map())
    })

    it('returns an empty map for a missing root', () => {
      assert.deepStrictEqual(collectProjectSourceFiles(path.join(root, 'missing.ts')), new Map())
    })
  })
}
