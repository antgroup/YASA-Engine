import assert from 'assert'
import { spawnSync } from 'child_process'
import fs from 'fs'
import os from 'os'
import path from 'path'

// Keep process.pkg, process.execPath and the native module cache local to each child.
function checkLoader(mode: string): void {
  assert.ok(['node', 'pkg', 'missing', 'broken'].includes(mode))
  const executable = path.resolve('install dir', 'yasa')
  const sidecar = path.join(`${executable}.native`, 'better-sqlite3.node')
  if (mode !== 'node') {
    Object.defineProperty(process, 'pkg', { value: {} })
    process.execPath = executable
    const addon = require.resolve('better-sqlite3/build/Release/better_sqlite3.node')
    fs.mkdirSync(path.dirname(sidecar), { recursive: true })
    // A working copy in the current directory must not mask a missing or broken sidecar.
    fs.copyFileSync(addon, 'better-sqlite3.node', fs.constants.COPYFILE_EXCL)
    if (mode === 'pkg') fs.copyFileSync(addon, sidecar, fs.constants.COPYFILE_EXCL)
    if (mode === 'broken') fs.writeFileSync(sidecar, 'not a native addon', { flag: 'wx' })
  }

  const { createSqliteDatabase } = require('../src/util/better-sqlite3-loader') as typeof import(
    '../src/util/better-sqlite3-loader'
  )
  const file = 'sample.db'
  if (mode === 'missing' || mode === 'broken') {
    const expected = mode === 'missing'
      ? { message: `缺少 SQLite native addon: ${sidecar}` }
      : { code: 'ERR_DLOPEN_FAILED' }
    assert.throws(() => createSqliteDatabase(file).close(), expected)
    return
  }

  assert.throws(() => createSqliteDatabase(file, { fileMustExist: true }).close(), { code: 'SQLITE_CANTOPEN' })
  assert.ok(!fs.existsSync(file))

  const writer = createSqliteDatabase(file)
  try {
    if (mode === 'pkg') {
      assert.ok(require.cache[require.resolve(sidecar)], 'expected the packaged SQLite addon to be loaded')
    }
    writer.exec('CREATE TABLE sample (value INTEGER); INSERT INTO sample VALUES (42)')
  } finally {
    writer.close()
  }

  const reader = createSqliteDatabase(file, { readonly: true, fileMustExist: true })
  try {
    assert.ok(reader.readonly)
    assert.throws(() => reader.exec('INSERT INTO sample VALUES (43)'), { code: 'SQLITE_READONLY' })
    assert.deepStrictEqual(reader.prepare('SELECT value FROM sample').all(), [{ value: 42 }])
  } finally {
    reader.close()
  }
}

if (require.main === module) {
  checkLoader(process.argv[2])
  process.stdout.write('checked')
} else {
  describe('better-sqlite3 loader', () => {
    function run(mode: string): void {
      const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-sqlite-'))
      try {
        const args = ['--require', require.resolve('tsx/cjs'), __filename, mode]
        const result = spawnSync(process.execPath, args, { cwd, encoding: 'utf8' })
        if (result.error) throw result.error
        assert.strictEqual(result.status, 0, result.stderr)
        assert.strictEqual(result.stdout, 'checked')
      } finally {
        fs.rmSync(cwd, { recursive: true, force: true })
      }
    }

    it('honors fileMustExist and readonly in Node', () => run('node'))
    it('honors fileMustExist and readonly with the packaged addon', () => run('pkg'))
    it('reports the missing addon next to the executable', () => run('missing'))
    it('rejects a broken packaged addon instead of falling back', () => run('broken'))
  })
}
