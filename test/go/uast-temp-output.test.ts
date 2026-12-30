import * as assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { mock } from 'node:test'
import { afterEach, beforeEach, describe, it } from 'mocha'

const GoParser = require('../../src/engine/parser/golang/go-ast-builder')
const os = require('node:os')
const childProcess = require('node:child_process')

describe('Go parser temporary output', () => {
  let root: string
  const options = { language: 'golang', uastSDKPath: process.execPath }
  const result = JSON.stringify([{ files: {}, subs: {} }, 'demo'])

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-go-output-test-'))
    mock.method(os, 'tmpdir', () => root)
  })

  afterEach(() => {
    mock.restoreAll()
    fs.rmSync(root, { recursive: true, force: true })
  })

  // Only replace the external generator. Use real file reads and parser cleanup.
  function generate(...responses: string[]) {
    return mock.method(childProcess, 'execSync', () => {
      const dirs = fs.readdirSync(root)
      assert.equal(dirs.length, 1)
      fs.writeFileSync(path.join(root, dirs[0], 'uast.json'), responses.shift()!)
      return Buffer.alloc(0)
    })
  }

  it('cleans the single-file directory before returning', () => {
    generate(result)
    assert.equal(GoParser.parseSingleFile('main.go', options).moduleName, 'demo')
    assert.deepEqual(fs.readdirSync(root), [])
  })

  it('cleans partial single-file output after a JSON error', () => {
    generate('{')
    assert.throws(() => GoParser.parseSingleFile('main.go', options), SyntaxError)
    assert.deepEqual(fs.readdirSync(root), [])
  })

  it('also releases the directory if generation never starts', () => {
    const uastSDKPath = path.join(root, 'missing-sdk')
    assert.throws(() => GoParser.parseSingleFile('main.go', { uastSDKPath }), /binary not found/)
    assert.deepEqual(fs.readdirSync(root), [])
  })

  it('keeps the project directory through the streaming retry and then releases it', async () => {
    const generator = generate('{', result)
    const project = await GoParser.parseProject('demo', options)
    assert.equal(generator.mock.callCount(), 2)
    assert.equal(project.moduleName, 'demo')
    assert.deepEqual(fs.readdirSync(root), [])
  })

  it('releases intermediate files when dumpAllAST has no explicit output path', async () => {
    generate(result)
    const project = await GoParser.parseProject('demo', { ...options, dumpAllAST: true })
    assert.deepEqual(project, JSON.parse(result))
    assert.deepEqual(fs.readdirSync(root), [])
  })

  it('cleans partial output if both attempts fail during a dump', async () => {
    const generator = mock.method(childProcess, 'execSync', () => {
      const [dir] = fs.readdirSync(root)
      fs.writeFileSync(path.join(root, dir, 'uast.json'), '{')
      throw new Error('incomplete generation')
    })
    const project = await GoParser.parseProject('demo', { ...options, dumpAllAST: true })
    assert.equal(generator.mock.callCount(), 2)
    assert.equal(project, null)
    assert.deepEqual(fs.readdirSync(root), [])
  })

  it('preserves an explicit dump and its parent directory', () => {
    const dir = path.join(root, 'saved')
    fs.mkdirSync(dir)
    const ASTFileOutput = path.join(dir, 'uast.json')
    generate(result)
    GoParser.parseSingleFile('main.go', { ...options, ASTFileOutput, dumpAST: true })
    assert.equal(fs.readFileSync(ASTFileOutput, 'utf8'), result)
  })
})
