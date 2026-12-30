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
  let writes = 0
  let flushes = 0
  fs.writeSync = ((fd: number, data: Buffer | string, offset: number = 0, length?: number) => {
    if (fd <= 2) return writeSync(fd, String(data))
    writes++
    const bytes = Buffer.from(data)
    if (scenario === 'short' && writes === 1) return writeSync(fd, bytes, offset, bytes.indexOf('测') + 1)
    if (scenario === 'short' && writes === 2) throw new Error('interrupted')
    if (scenario === 'stalled' && writes <= 2) return 0
    if (scenario === 'retry' && writes === 1) throw new Error('interrupted')
    return writeSync(fd, bytes, offset, length ?? bytes.length - offset)
  }) as typeof fs.writeSync
  fs.fsyncSync = (fd) => {
    if (scenario === 'flush' && ++flushes === 1) throw new Error('flush interrupted')
    fsyncSync(fd)
  }
  const append = () => logDiagnostics('sample', { string1: '测试\nrow' })
  if (scenario === 'stalled') assert.throws(append, /write/i)
  append()
  if (scenario === 'flush') assert.equal(flushes, 2)
} else {
  function checkRecord(scenario: string) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-diagnostics-'))
    try {
      execFileSync(process.execPath, ['--require', require.resolve('tsx/cjs'), __filename, dir, scenario], {
        stdio: 'pipe',
        timeout: 8000,
      })
      const file = fs.readFileSync(path.join(dir, 'yasa-diagnostics-log.txt'), 'utf8')
      const [line, ...remaining] = file.split('\n')
      assert.deepEqual(remaining, [''])
      assert.equal(JSON.parse(line).string1, '测试\nrow')
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  }

  describe('diagnostics append retries', function () {
    this.timeout(10000)
    it('retries a failed flush without appending a second record', () => checkRecord('flush'))
    it('resumes at the exact byte after a partial UTF-8 write and an interruption', () => checkRecord('short'))
    it('fails on repeated zero-byte writes and allows a later record', () => checkRecord('stalled'))
    it('still retries an error before the first byte is written', () => checkRecord('retry'))
  })
}
