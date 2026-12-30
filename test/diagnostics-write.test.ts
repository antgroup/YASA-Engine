import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'mocha'

// The logger caches its descriptor. Keep both that state and the injected I/O failures in a child.
if (require.main === module) {
  const [, , dir, scenario] = process.argv
  const config = require('../src/config')
  config.reportDir = dir
  const { logDiagnostics } = require('../src/util/diagnostics-log-util')
  const { writeSync, fsyncSync } = fs
  const open = fs.openSync
  let opens = 0
  if (scenario === 'open') {
    fs.openSync = (name, flags, mode) => {
      if (flags === 'a' && ++opens === 1) throw new Error('open interrupted')
      return open(name, flags, mode)
    }
  }
  const logPath = path.join(dir, 'yasa-diagnostics-log.txt')
  const rotate = () => {
    fs.renameSync(logPath, logPath + '.old')
    fs.closeSync(open(logPath, 'a'))
  }
  let writes = 0
  let flushes = 0
  fs.writeSync = ((fd: number, data: Buffer | string, offset: number = 0, length?: number) => {
    if (fd <= 2) return writeSync(fd, String(data))
    writes++
    const bytes = Buffer.from(data)
    if (['short', 'combined', 'rotate-write'].includes(scenario) && writes === 1) return writeSync(fd, bytes, offset, bytes.indexOf('测') + 1)
    if (scenario === 'rotate-write' && writes === 2) rotate()
    if (['short', 'combined', 'rotate-write'].includes(scenario) && writes === 2) throw new Error('interrupted')
    if (scenario === 'stalled' && writes <= 2) return 0
    if (scenario === 'retry' && writes === 1) throw new Error('interrupted')
    return writeSync(fd, bytes, offset, length ?? bytes.length - offset)
  }) as typeof fs.writeSync
  let firstFlushCloseCount: number | undefined
  fs.fsyncSync = (fd) => {
    if (scenario === 'rotate-flush' && ++flushes === 1) {
      rotate()
      throw new Error('rotation during flush')
    }
    if (scenario === 'rotate-flush') {
      assert.equal(fs.fstatSync(fd, { bigint: true }).ino, fs.statSync(logPath + '.old', { bigint: true }).ino)
    }
    if (firstFlushCloseCount === undefined) firstFlushCloseCount = closed
    assert.equal(closed, firstFlushCloseCount)
    if (scenario === 'permanent') {
      flushes++
      throw new Error('permanent flush failure')
    }
    if (['flush', 'combined'].includes(scenario) && ++flushes === 1) throw new Error('flush interrupted')
    fsyncSync(fd)
  }
  const priorClose = fs.closeSync
  let closed = 0
  fs.closeSync = (fd) => {
    if (fd > 2) closed++
    priorClose(fd)
  }
  const append = () => logDiagnostics('sample', { string1: '测试\nrow' })
  if (scenario === 'stalled') assert.throws(append, /write/i)
  if (scenario === 'permanent') {
    assert.throws(append, /permanent flush failure/)
    assert.equal(flushes, 2)
    assert.equal(writes, 1)
    assert.equal(closed, 1)
  } else append()
  if (['flush', 'combined', 'rotate-flush'].includes(scenario)) assert.equal(flushes, 2)
  if (scenario === 'open') assert.equal(opens, 2)
  if (scenario.startsWith('rotate-')) {
    fs.fsyncSync = fsyncSync
    logDiagnostics('sample', { string1: 'second' })
  }
} else {
  function checkRecord(scenario: string) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-diagnostics-'))
    try {
      execFileSync(process.execPath, ['--require', require.resolve('tsx/cjs'), __filename, dir, scenario], {
        stdio: 'pipe',
        timeout: 8000,
      })
      const current = path.join(dir, 'yasa-diagnostics-log.txt')
      const rotated = scenario.startsWith('rotate-')
      if (rotated) assert.equal(JSON.parse(fs.readFileSync(current, 'utf8')).string1, 'second')
      const file = fs.readFileSync(rotated ? current + '.old' : current, 'utf8')
      const [line, ...remaining] = file.split('\n')
      assert.deepEqual(remaining, [''])
      assert.equal(JSON.parse(line).string1, '测试\nrow')
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  }

  describe('diagnostics append retries', function () {
    this.timeout(10000)
    it('keeps the UTF-8 suffix with its prefix across rotation', () => checkRecord('rotate-write'))
    it('flushes the original inode then reopens the rotated path', () => checkRecord('rotate-flush'))
    it('retries the first open failure', () => checkRecord('open'))
    it('surfaces a persistent flush failure without rewriting', () => checkRecord('permanent'))
    it('recovers from a partial write followed by a transient flush error', () => checkRecord('combined'))
    it('retries a failed flush without appending a second record', () => checkRecord('flush'))
    it('resumes at the exact byte after a partial UTF-8 write and an interruption', () => checkRecord('short'))
    it('fails on repeated zero-byte writes and allows a later record', () => checkRecord('stalled'))
    it('still retries an error before the first byte is written', () => checkRecord('retry'))
  })
}
