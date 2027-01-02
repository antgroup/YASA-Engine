import * as assert from 'node:assert/strict'
import * as path from 'node:path'
import { describe, it } from 'mocha'
import resolver = require('../../src/engine/analyzer/python/common/python-import-resolver')

describe('Python absolute import search roots', () => {
  const root = path.resolve('sample-workspace')
  const file = (name: string) => path.join(root, name)
  const main = file('app/main.py')
  const files = [
    main,
    file('app/rates.py'),
    file('other/logging.py'),
    file('shared/rates/__init__.py'),
    file('shared/rates/tax.py'),
    file('vendor/rates/rates.py'),
    file('libs/billing/prices.py'),
    file('rates.py'),
  ]
  const roots = () => resolver.buildSearchPaths(main, files, root)

  it('keeps the current directory, project root and all matching subdirectories in search order', () => {
    assert.equal(resolver.resolveImportPath('rates', main, files, root), file('app/rates.py'))
    assert.deepEqual(resolver.getAllAbsoluteImportCandidates('rates', roots(), files, 'tax'), [
      file('app/rates.py'),
      file('rates.py'),
      file('shared/rates'),
      file('shared/rates/tax.py'),
      file('vendor/rates/rates.py'),
    ])
  })

  it('finds a nested module even when the top directory has no package initializer', () => {
    assert.deepEqual(resolver.getAllAbsoluteImportCandidates('billing.prices', roots(), files), [
      file('libs/billing/prices.py'),
    ])
    assert.deepEqual(resolver.getAllAbsoluteImportCandidates('billing.missing', roots(), files), [])
  })

  it('honors a caller-provided search order and roots below the first directory level', () => {
    roots()
    const paths = [file('shared/rates'), file('libs/billing'), file('vendor'), file('app')]
    assert.deepEqual(resolver.getAllAbsoluteImportCandidates('tax', paths, files), [file('shared/rates/tax.py')])
    assert.deepEqual(resolver.getAllAbsoluteImportCandidates('rates', paths, files), [
      file('vendor/rates/rates.py'),
      file('app/rates.py'),
    ])
  })
})
