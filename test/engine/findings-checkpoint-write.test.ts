import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { FindingsCheckpointWriter } from '../../src/engine/analyzer/common/findings-checkpoint'
import type { IResultManager } from '../../src/engine/analyzer/common/result-manager'

const ResultManager = require('../../src/engine/analyzer/common/result-manager')

describe('checkpoint writes', () => {
  let directory: string
  let filePath: string
  let manager: IResultManager
  let writer: FindingsCheckpointWriter

  beforeEach(() => {
    directory = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-checkpoint-write-'))
    filePath = path.join(directory, 'findings.json')
    manager = new ResultManager()
    manager.findings = { example: [{ message: '测试 ✓' }] }
    writer = new FindingsCheckpointWriter({ filePath, reason: 'timeout' })
  })

  afterEach(() => {
    fs.rmSync(directory, { recursive: true, force: true })
  })

  it('finishes a short write that splits a UTF-8 character', () => {
    const result = writer.writeOnce(manager, {
      ...fs,
      writeSync(fd, data) {
        const bytes = Buffer.from(data)
        const index = bytes.indexOf('测')
        return fs.writeSync(fd, bytes.subarray(0, index < 0 ? 5 : index + 1))
      },
    })
    assert.equal(result.status, 'written')
    const expected = { version: 1, status: 'partial', reason: 'timeout', findings: manager.findings }
    assert.equal(fs.readFileSync(filePath, 'utf8'), JSON.stringify(expected) + '\n')
  })

  it('preserves the last checkpoint and allows a retry if a write stalls', () => {
    fs.writeFileSync(filePath, 'previous')
    const result = writer.writeOnce(manager, { ...fs, writeSync: () => 0 })
    assert.equal(result.error?.code, 'write_failed')
    assert.equal(result.error?.retriable, true)
    assert.equal(fs.readFileSync(filePath, 'utf8'), 'previous')
    assert.deepEqual(fs.readdirSync(directory), ['findings.json'])
    assert.equal(writer.writeOnce(manager).status, 'written')
    assert.deepEqual(JSON.parse(fs.readFileSync(filePath, 'utf8')).findings, manager.findings)
    assert.equal(writer.writeOnce(manager).status, 'skipped')
  })
})
