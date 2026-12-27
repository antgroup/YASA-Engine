import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const loader = require.resolve('../../src/engine/analyzer/common/output-strategy-auto-register')
const OutputStrategyAutoRegister = require(loader)
const base = require.resolve('../../src/engine/analyzer/common/output-strategy')

function strategy(id: string, output: string) {
  return `module.exports = class extends Base {
    static outputStrategyId = '${id}'
    outputFilePath = '${output}'
  }`
}

describe('OutputStrategyAutoRegister', () => {
  let directory: string
  let registry: InstanceType<typeof OutputStrategyAutoRegister>

  beforeEach(() => {
    directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-strategies-')))
    registry = new OutputStrategyAutoRegister()
  })

  afterEach(() => {
    const prefix = directory + path.sep
    for (const file of Object.keys(require.cache)) {
      if (file.startsWith(prefix)) delete require.cache[file]
    }
    // Reloading leaves earlier versions in the loader's children even after cache eviction.
    const children = require.cache[loader]!.children
    for (let i = children.length - 1; i >= 0; i--) {
      if (children[i].filename.startsWith(prefix)) children.splice(i, 1)
    }
    fs.rmSync(directory, { recursive: true, force: true })
  })

  function write(name: string, source: string) {
    const file = path.join(directory, name)
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.writeFileSync(file, `const Base = require(${JSON.stringify(base)})\n${source}`)
    return file
  }

  it('reloads the same path without changing previous registry snapshots', () => {
    const file = write('strategy.js', strategy('demo', '1.json'))
    assert.equal(registry.registerStrategyFromFile(file), 'demo')
    const first = registry.getStrategy('demo')
    const snapshot = registry.getStrategyRegistry()
    assert.equal(first.getOutputFilePath(), '1.json')

    write('strategy.js', strategy('demo', '2.json'))
    assert.equal(registry.registerStrategyFromFile(file), 'demo')
    const second = registry.getStrategy('demo')
    assert.equal(second.getOutputFilePath(), '2.json')
    assert.notEqual(second, first)
    assert.equal(snapshot.demo, first)

    write('strategy.js', "throw new Error('broken replacement')")
    assert.equal(registry.registerStrategyFromFile(file), null)
    assert.equal(registry.getStrategy('demo'), second)
    write('strategy.js', strategy('demo', '3.json'))
    assert.equal(registry.registerStrategyFromFile(file), 'demo')
    assert.equal(registry.getStrategy('demo').getOutputFilePath(), '3.json')
    assert.equal(snapshot.demo, first)
    assert.equal(snapshot.demo.getOutputFilePath(), '1.json')
  })

  it('keeps the current instance when a replacement is invalid', () => {
    const file = write('original.js', strategy('demo', 'original.json'))
    assert.equal(registry.registerStrategyFromFile(file), 'demo')
    const original = registry.getStrategy('demo')
    const invalid = {
      empty: 'module.exports = null',
      unrelated: "module.exports = class Other { static outputStrategyId = 'demo' }",
      missing: 'module.exports = class extends Base {}',
      inherited: `class Parent extends Base { static outputStrategyId = 'demo' }
                  module.exports = class extends Parent {}`,
      blank: "module.exports = class extends Base { static outputStrategyId = '' }",
      numeric: 'module.exports = class extends Base { static outputStrategyId = 23 }',
      throwing: `module.exports = class extends Base {
        static outputStrategyId = 'demo'
        constructor() { super(); throw new Error('fixture') }
      }`,
    }
    for (const [name, source] of Object.entries(invalid)) {
      assert.equal(registry.registerStrategyFromFile(write(name + '.js', source)), null, name)
      assert.equal(registry.getStrategy('demo'), original, name)
      assert.deepEqual(Object.keys(registry.getStrategyRegistry()), ['demo'], name)
    }

    const replacement = write('replacement.js', strategy('demo', 'new.json'))
    assert.equal(registry.registerStrategyFromFile(replacement), 'demo')
    assert.equal(registry.getStrategy('demo').getOutputFilePath(), 'new.json')
  })

  it('discovers nested strategies despite a broken module', () => {
    const file = write('existing.js', strategy('demo', 'existing.json'))
    assert.equal(registry.registerStrategyFromFile(file), 'demo')
    const original = registry.getStrategy('demo')
    registry.strategiesDirectory = path.join(directory, 'plugins')
    write('plugins/first.js', strategy('beta', 'b.json'))
    write('plugins/nested/second.ts', strategy('alpha', 'a.json'))
    write('plugins/node_modules/ignored.js', strategy('ignored', 'ignored.json'))
    const broken = write('plugins/broken.js', `
      require('node:fs').writeFileSync(__filename + '.loaded', '')
      throw new Error('fixture')
    `)

    const loaded = registry.autoRegisterAllStrategies()
    assert.ok(fs.existsSync(broken + '.loaded'))
    assert.deepEqual(Object.keys(loaded).sort(), ['alpha', 'beta', 'demo'])
    assert.equal(loaded.demo, original)
    assert.equal(registry.getStrategy('demo'), original)
    assert.equal(loaded.alpha.getOutputFilePath(), 'a.json')
    assert.equal(loaded.beta.getOutputFilePath(), 'b.json')
    assert.equal(registry.getStrategy('alpha'), loaded.alpha)
    assert.equal(registry.getStrategy('beta'), loaded.beta)
  })
})
