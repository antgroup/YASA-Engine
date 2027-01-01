import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'

import { loadAllFileText, readLinesSync } from '../src/util/file-util'
import Statistics from '../src/util/statistics'

describe('source file reading', () => {
  let root: string
  let parsingTime: number

  beforeEach(() => {
    parsingTime = Statistics.parsingTime
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-file-read-'))
  })

  afterEach(() => {
    Statistics.parsingTime = parsingTime
    fs.rmSync(root, { recursive: true, force: true })
  })

  function write(name: string, content: string) {
    const file = path.join(root, name)
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.writeFileSync(file, content)
    return file
  }

  function readTree(excludedDirs: string[], excludedSuffixes: string[]) {
    return loadAllFileText(root, ['.ts'], excludedDirs, excludedSuffixes)
      .map(({ file, content }) => [path.relative(root, file).split(path.sep).join('/'), content])
      .sort()
  }

  it('excludes exact directory names at every depth only when requested', () => {
    write('generated/a.ts', 'root')
    write('src/generated/a.ts', 'nested')
    write('src/generated_local/a.ts', 'local')

    assert.deepStrictEqual(readTree(['generated'], []), [['src/generated_local/a.ts', 'local']])
    assert.deepStrictEqual(readTree([], []), [
      ['generated/a.ts', 'root'],
      ['src/generated/a.ts', 'nested'],
      ['src/generated_local/a.ts', 'local'],
    ])
  })

  it('gives excluded suffixes precedence without matching inside a filename', () => {
    write('a.ts', 'source')
    write('types/b.d.ts', 'declaration')
    write('types/c.d.ts.ts', 'implementation')
    write('d.js', 'javascript')

    assert.deepStrictEqual(readTree([], []), [
      ['a.ts', 'source'],
      ['types/b.d.ts', 'declaration'],
      ['types/c.d.ts.ts', 'implementation'],
    ])
    assert.deepStrictEqual(readTree([], ['.d.ts']), [
      ['a.ts', 'source'],
      ['types/c.d.ts.ts', 'implementation'],
    ])
  })

  it('distinguishes a missing source file from an empty one at the same path', () => {
    const file = path.join(root, 'gone.ts')
    assert.deepStrictEqual(loadAllFileText(file, ['.ts'], [], []), [])
    assert.deepStrictEqual(readLinesSync(file, [1]), [])

    fs.writeFileSync(file, '')
    assert.deepStrictEqual(loadAllFileText(file, ['.ts'], [], []), [{ file, content: '' }])
  })

  it('reads one-based lines in request order with blank lines and repeated selections', () => {
    const file = write('lines.ts', '甲\n\n丙')
    assert.deepStrictEqual(readLinesSync(file, [3, 1, 2, 3]), [
      { line: 3, code: '丙' },
      { line: 1, code: '甲' },
      { line: 2, code: '' },
      { line: 3, code: '丙' },
    ])
  })
})
