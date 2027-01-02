import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { detectAnalyzer, eggSanityCheck } from '../src/util/framework-util'

describe('Egg project layout markers', () => {
  let root: string

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-egg-layout-'))
    fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ devDependencies: { 'egg-bin': '1.0.0' } }))
  })

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true })
  })

  function checkLayout(directories: string[], files: string[], expected: boolean) {
    for (const name of directories) fs.mkdirSync(path.join(root, name))
    for (const name of files) fs.writeFileSync(path.join(root, name), '')
    assert.equal(eggSanityCheck(root), expected)
    assert.equal(detectAnalyzer('javascript', root), expected ? 'EggAnalyzer' : 'JavaScriptAnalyzer')
  }

  it('requires app to be a directory', () => checkLayout(['config'], ['app'], false))
  it('requires config to be a directory', () => checkLayout(['app'], ['config'], false))
  it('requires src to be a directory for tegg', () => checkLayout([], ['src', 'module.yml'], false))
  it('requires module.yml to be a file for tegg', () => checkLayout(['src', 'module.yml'], [], false))
  it('accepts a traditional Egg layout', () => checkLayout(['app', 'config'], [], true))
  it('accepts a tegg layout even with an unrelated app file', () =>
    checkLayout(['src', 'config'], ['app', 'module.yml'], true))
})
