import * as assert from 'assert'
import * as fs from 'fs'
import { afterEach, beforeEach, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'
import { collectProjectSourceFiles } from '../src/dataflow/source-files'

describe('Dataflow source file collection', () => {
  let root: string
  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-source-files-'))
    fs.writeFileSync(path.join(root, 'index.ts'), 'export const size = 2')
  })

  afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

  function link(target: string, name: string): void {
    fs.symlinkSync(target, name, process.platform === 'win32' ? 'junction' : 'dir')
  }

  it('visits a directory only once along a self-referencing path', () => {
    link(root, path.join(root, 'self'))
    const files = collectProjectSourceFiles(root)
    assert.strictEqual(files.size, 1)
    assert.strictEqual(files.get(path.join(root, 'index.ts')), 'export const size = 2')
  })

  it('stops back-links to a parent without skipping other files', () => {
    const child = path.join(root, 'child')
    fs.mkdirSync(child)
    link(root, path.join(child, 'back'))
    fs.writeFileSync(path.join(child, 'next.js'), 'const next = 1')
    const files = collectProjectSourceFiles(root)
    assert.strictEqual(files.size, 2)
    assert.ok(files.has(path.join(child, 'next.js')))
    assert.ok(files.has(path.join(root, 'index.ts')))
  })

  it('keeps non-cyclic aliases while respecting ignored folders and file types', () => {
    const shared = path.join(root, 'shared')
    fs.mkdirSync(shared)
    fs.writeFileSync(path.join(shared, 'item.py'), 'count = 1')
    fs.writeFileSync(path.join(shared, 'notes.txt'), 'ignored')
    link(shared, path.join(root, 'alias'))
    link(shared, path.join(root, 'node_modules'))
    const files = collectProjectSourceFiles(root)
    assert.strictEqual(files.size, 3)
    assert.strictEqual(files.get(path.join(shared, 'item.py')), 'count = 1')
    assert.strictEqual(files.get(path.join(root, 'alias', 'item.py')), 'count = 1')
  })
})
