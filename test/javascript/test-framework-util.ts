import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
import { detectAnalyzer } from '../../src/util/framework-util'

function detectInProject(entries: string[], dependency: string | null = 'egg-bin'): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-framework-'))
  try {
    if (dependency !== null) {
      const manifest = { dependencies: { [dependency]: '1.0.0' } }
      fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify(manifest))
    }
    for (const entry of entries) {
      const target = path.join(root, entry)
      if (entry === 'module.yml') fs.writeFileSync(target, 'name: example\n')
      else fs.mkdirSync(target)
    }
    return detectAnalyzer('javascript', root)
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
}

describe('JavaScript analyzer detection', () => {
  it('detects an Egg project with app and config', () => {
    assert.strictEqual(detectInProject(['app', 'config']), 'EggAnalyzer')
  })

  it('detects a tegg project with src and module.yml', () => {
    assert.strictEqual(detectInProject(['src', 'module.yml']), 'EggAnalyzer')
  })

  for (const entry of ['app', 'config', 'src', 'module.yml']) {
    it(`falls back to JavaScript when egg-bin is present with only ${entry}`, () => {
      assert.strictEqual(detectInProject([entry]), 'JavaScriptAnalyzer')
    })
  }

  it('falls back to JavaScript for a tegg layout without an Egg dependency', () => {
    assert.strictEqual(detectInProject(['src', 'module.yml'], 'lodash'), 'JavaScriptAnalyzer')
  })

  it('falls back to JavaScript for an Egg layout without package.json', () => {
    assert.strictEqual(detectInProject(['app', 'config'], null), 'JavaScriptAnalyzer')
  })
})
