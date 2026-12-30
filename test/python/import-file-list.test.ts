import * as assert from 'node:assert/strict'
import * as path from 'node:path'
import { describe, it } from 'mocha'
import resolver = require('../../src/engine/analyzer/python/common/python-import-resolver')

describe('Python import file list cache', () => {
  const root = path.resolve('sample-python-project')
  const main = path.join(root, 'main.py')
  const utils = path.join(root, 'utils.py')
  const other = path.join(root, 'other.py')
  const last = path.join(root, 'z.py')

  it('resolves a leading from-dot import without an earlier absolute lookup', () => {
    assert.equal(resolver.resolveRelativeImport('.', main, [main, utils], 'utils'), utils)
  })

  it('drops hits and misses when a new scan replaces a middle file', () => {
    const before = [main, utils, last]
    const after = [main, other, last]
    assert.equal(resolver.resolveImportPath('utils', main, before, root), utils)
    assert.equal(resolver.resolveImportPath('other', main, before, root), null)
    assert.equal(resolver.resolveImportPath('utils', main, after, root), null)
    assert.equal(resolver.resolveImportPath('other', main, after, root), other)
  })

  it('indexes the supplied list for direct candidate lookups', () => {
    resolver.buildSearchPaths(main, [main], root)
    assert.deepEqual(resolver.getAllAbsoluteImportCandidates('utils', [root], [main, utils]), [utils])
    assert.deepEqual(resolver.getAllRelativeImportCandidates('.other', main, [main, other]), [other])
    assert.equal(resolver.resolveRelativeImport('.other', main, [main]), null)
  })

  it('keeps the configured search root when resolving relative imports within a scan', () => {
    const files = [main, utils, last]
    const paths = resolver.buildSearchPaths(main, files, root)
    assert.equal(resolver.resolveRelativeImport('.utils', main, files), utils)
    assert.equal(resolver.buildSearchPaths(main, files, root), paths)
  })
})
