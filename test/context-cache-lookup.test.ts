import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { findCacheFolder, generateCacheId } from '../src/engine/analyzer/common/analyzer-cache'

const Config = require('../src/config')

describe('findCacheFolder', () => {
  let root: string
  let previousDir: string | undefined

  beforeEach(() => {
    previousDir = Config.contextEnvironmentDir
    // Keep the relative and absolute paths on the same drive on Windows.
    root = fs.mkdtempSync(path.join(process.cwd(), 'context-lookup-'))
    Config.contextEnvironmentDir = path.relative(process.cwd(), root)
  })

  afterEach(() => {
    Config.contextEnvironmentDir = previousDir
    fs.rmSync(root, { recursive: true, force: true })
  })

  it('keeps same-named projects separate when switching cache roots', () => {
    const first = path.join(root, 'one', 'Demo app')
    const second = path.join(root, 'two', 'Demo app')
    const a = path.join(root, generateCacheId(first))
    const b = path.join(root, generateCacheId(second))

    fs.mkdirSync(a)
    fs.writeFileSync(path.join(a, 'metadata.json'), '{}')
    assert.equal(findCacheFolder(first), a)
    assert.equal(findCacheFolder(second), null, 'matched a different project')

    fs.mkdirSync(b)
    fs.writeFileSync(path.join(b, 'metadata.json'), '{}')
    assert.equal(findCacheFolder(second), b)
    assert.equal(findCacheFolder(first), a)

    Config.contextEnvironmentDir = path.join(root, 'other')
    assert.equal(findCacheFolder(first), null, 'reused the previous cache root')
    const alternate = path.join(root, 'other', path.basename(a))
    fs.mkdirSync(alternate, { recursive: true })
    fs.writeFileSync(path.join(alternate, 'metadata.json'), '{}')
    assert.equal(findCacheFolder(first), alternate)
    assert.equal(findCacheFolder(second), null)

    Config.contextEnvironmentDir = root
    assert.equal(findCacheFolder(first), a)
    assert.equal(findCacheFolder(second), b)
  })

  it('requires a directory with metadata and notices its removal', () => {
    const project = path.join(root, 'demo')
    const folder = path.join(root, generateCacheId(project))
    const metadata = path.join(folder, 'metadata.json')

    fs.writeFileSync(folder, 'not a directory')
    assert.equal(findCacheFolder(project), null, 'accepted a regular file')
    fs.unlinkSync(folder)
    fs.mkdirSync(folder)
    assert.equal(findCacheFolder(project), null, 'accepted an empty directory')

    fs.writeFileSync(path.join(folder, 'metadata.json.bak'), '{}')
    assert.equal(findCacheFolder(project), null, 'accepted backup metadata')
    fs.writeFileSync(metadata, '{}')
    assert.equal(findCacheFolder(project), folder)
    fs.unlinkSync(metadata)
    assert.equal(findCacheFolder(project), null, 'reused a folder after metadata removal')

    // Only the project prefix matters when looking up an older cache.
    const older = folder.replace(/\d{8}$/, '20000101')
    fs.mkdirSync(older)
    fs.writeFileSync(path.join(older, 'metadata.json'), '{}')
    assert.equal(findCacheFolder(project), older, 'ignored an older cache')
  })
})
