import { strict as assert } from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const { parseSingleFile } = require('../../src/engine/parser/parser')
const SourceLine = require('../../src/engine/analyzer/common/source-line')

describe('parseSingleFile source attribution', () => {
  let previousAnalyzer: ReturnType<typeof SourceLine.getGlobalAnalyzer>
  let cache: Map<string, string[]>

  beforeEach(() => {
    previousAnalyzer = SourceLine.getGlobalAnalyzer()
    cache = new Map([
      ['first.js', ['const first = 1']],
      ['second.js', ['const second = 2']],
    ])
    SourceLine.setGlobalAnalyzer({ sourceCodeCache: cache })
  })

  afterEach(() => {
    SourceLine.setGlobalAnalyzer(previousAnalyzer)
  })

  it('keeps locations and cached source separate when callers reuse options', () => {
    const options = { language: 'javascript' }
    const first = parseSingleFile('first.js', options, cache)
    const second = parseSingleFile('second.js', options, cache)

    assert.equal(first.loc.sourcefile, 'first.js')
    assert.equal(second.loc.sourcefile, 'second.js')
    assert.equal(second.body[0].id.loc.sourcefile, 'second.js')
    assert.equal(SourceLine.getCodeByLocation(first.body[0].loc), 'const first = 1')
    assert.equal(SourceLine.getCodeByLocation(second.body[0].loc), 'const second = 2')
    assert.deepEqual(options, { language: 'javascript' })
  })

  it('accepts immutable options without a sourcefile', () => {
    const ast = parseSingleFile('first.js', Object.freeze({ language: 'js' }), cache)
    assert.equal(ast.loc.sourcefile, 'first.js')
  })

  it('honors an explicit sourcefile even when it differs from the cache key', () => {
    const ast = parseSingleFile('first.js', { language: 'js', sourcefile: 'virtual.js' }, cache)
    assert.equal(ast.body[0].loc.sourcefile, 'virtual.js')
    assert.deepEqual(cache.get('virtual.js'), ['const first = 1'])
  })
})
