import * as assert from 'assert'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'

const config = require('../src/config')
const moduleId = require.resolve('../src/util/diagnostics-log-util')

describe('diagnostics JSON lines', () => {
  const originalWrite = fs.writeSync
  const originalSync = fs.fsyncSync
  const originalOpen = fs.openSync
  let previousDir: string
  let previousModule: NodeModule | undefined
  let logDiagnostics: (key: string, fields?: { string1: string }) => void
  let file: string
  let fd: number | undefined

  beforeEach(() => {
    previousDir = config.reportDir
    config.reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-log-'))
    file = path.join(config.reportDir, 'yasa-diagnostics-log.txt')
    previousModule = require.cache[moduleId]
    delete require.cache[moduleId]
    logDiagnostics = require(moduleId).logDiagnostics
    fs.openSync = (name, flags, mode) => {
      const opened = originalOpen(name, flags, mode)
      if (name === file && flags === 'a') fd = opened
      return opened
    }
  })

  afterEach(() => {
    fs.writeSync = originalWrite
    fs.fsyncSync = originalSync
    fs.openSync = originalOpen
    if (previousModule) require.cache[moduleId] = previousModule
    else delete require.cache[moduleId]
    const dir = config.reportDir
    config.reportDir = previousDir
    if (fd !== undefined) {
      try {
        fs.closeSync(fd)
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EBADF') throw error
      }
      fd = undefined
    }
    fs.rmSync(dir, { recursive: true, force: true })
  })

  function readEntries() {
    const text = fs.readFileSync(file, 'utf8')
    assert.ok(text.endsWith('\n'))
    return text.trimEnd().split('\n').map((line) => JSON.parse(line))
  }

  it('completes short writes even when they split a UTF-8 character', () => {
    fs.writeSync = ((target: number, data: string | Buffer, ...args: any[]) => {
      if (target !== fd) return (originalWrite as any)(target, data, ...args)
      const bytes = Buffer.from(data)
      const offset = args[0] ?? 0
      return originalWrite(target, bytes, offset, Math.min(2, bytes.length - offset))
    }) as typeof fs.writeSync
    logDiagnostics('scan_init', { string1: '示例工程' })
    assert.deepStrictEqual(readEntries().map((row) => row.string1), ['示例工程'])
  })

  it('retries only the unwritten suffix after a transient append error', () => {
    let attempts = 0
    fs.writeSync = ((target: number, data: string | Buffer, ...args: any[]) => {
      if (target === fd) {
        attempts++
        if (attempts === 1) return originalWrite(target, Buffer.from(data), 0, 6)
        if (attempts === 2) throw new Error('interrupted append')
      }
      return (originalWrite as any)(target, data, ...args)
    }) as typeof fs.writeSync
    logDiagnostics('scan_summary')
    assert.deepStrictEqual(readEntries().map((row) => row.log_key), ['scan_summary'])
  })

  it('retries a transient flush on the same descriptor without reopening or repeating the append', () => {
    const flushes: number[] = []
    const opened: number[] = []
    const open = fs.openSync
    fs.openSync = (name, flags, mode) => {
      const result = open(name, flags, mode)
      if (name === file) opened.push(result)
      return result
    }
    fs.fsyncSync = (target) => {
      if (target === fd) {
        flushes.push(target)
        if (flushes.length === 1) throw new Error('interrupted flush')
      }
      originalSync(target)
    }
    logDiagnostics('scan_init')
    logDiagnostics('scan_summary')
    assert.strictEqual(opened.length, 1)
    assert.deepStrictEqual(flushes, [fd, fd, fd])
    assert.deepStrictEqual(readEntries().map((row) => row.log_key), ['scan_init', 'scan_summary'])
  })

  it('gives the flush its own retry after an interrupted append', () => {
    let writes = 0
    let flushes = 0
    fs.writeSync = ((target: number, ...args: any[]) => {
      if (target === fd && ++writes === 1) throw new Error('interrupted append')
      return (originalWrite as any)(target, ...args)
    }) as typeof fs.writeSync
    fs.fsyncSync = (target) => {
      if (target === fd && ++flushes === 1) throw new Error('interrupted flush')
      originalSync(target)
    }
    logDiagnostics('scan_init')
    assert.strictEqual(writes, 2)
    assert.strictEqual(flushes, 2)
    assert.deepStrictEqual(readEntries().map((row) => row.log_key), ['scan_init'])
  })

  it('surfaces a persistent flush error without appending the same record twice', () => {
    let flushes = 0
    fs.fsyncSync = (target) => {
      if (target === fd) {
        flushes++
        throw new Error('flush failed')
      }
      originalSync(target)
    }
    assert.throws(() => logDiagnostics('first'), /flush failed/)
    assert.strictEqual(flushes, 2)
    fs.fsyncSync = originalSync
    logDiagnostics('second')
    assert.deepStrictEqual(readEntries().map((row) => row.log_key), ['first', 'second'])
  })

  it('does not spin or claim success when every write returns zero', () => {
    let attempts = 0
    fs.writeSync = ((target: number, ...args: any[]) => {
      if (target !== fd) return (originalWrite as any)(target, ...args)
      if (++attempts > 2) throw new Error('unexpected extra attempt')
      return 0
    }) as typeof fs.writeSync
    assert.throws(() => logDiagnostics('scan_init'), /no progress/)
    assert.strictEqual(attempts, 2)
  })

  it('appends separate records on the normal path', () => {
    logDiagnostics('scan_init')
    logDiagnostics('scan_summary')
    assert.deepStrictEqual(readEntries().map((row) => row.log_key), ['scan_init', 'scan_summary'])
  })
})
