import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'mocha'
import { isProjectContext } from '../src/engine/analyzer/common/analyzer-cache'
import { TaintRecord } from '../src/engine/analyzer/common/value/taint-record'

describe('context snapshot restore', () => {
  it('rebuilds tag collections with the restored owner', () => {
    const owner = {}
    const record = TaintRecord.fromSnapshot(owner, {
      hasTag: true, tagTraces: { input: [] }, sanitizerTags: ['checked'],
    })
    assert.equal(record._owner, owner)
    assert.equal(record.isTainted, true)
    assert.deepEqual(record.getTrace('input'), [])
    assert.ok(record.hasSanitizerTag('checked'))
    assert.deepEqual(record._clone({}).getTags(), ['input'])
  })

  it('keeps the shared default context and explicit dependency contexts', () => {
    const config = require('../src/config')
    const original = config.contextEnvironmentDir
    const cache = fs.mkdtempSync(path.join(os.tmpdir(), 'shared-context-'))
    try {
      config.contextEnvironmentDir = cache
      for (const id of ['default', 'shop_dependency']) {
        fs.mkdirSync(path.join(cache, id))
        fs.writeFileSync(path.join(cache, id, 'metadata.json'), '{}')
      }
      assert.equal(isProjectContext('shop'), false)
      assert.equal(isProjectContext('shop', 'shop_dependency'), false)
    } finally {
      config.contextEnvironmentDir = original
      fs.rmSync(cache, { recursive: true, force: true })
    }
  })

  for (const language of ['javascript', 'java']) {
    it(`preserves ${language} entry points across a save and reload`, function () {
      this.timeout(90000)
      const root = fs.mkdtempSync(path.join(os.tmpdir(), 'context-roundtrip-'))
      const source = path.join(root, 'shop')
      const cache = path.join(root, 'cache')
      const checker = language === 'java' ? ['callchain_java', '--analyzer', 'SpringAnalyzer'] : ['callchain_js']
      function run(label: string, ...args: string[]) {
        const report = path.join(root, label)
        const output = execFileSync(process.execPath, [
          '-r', 'tsx/cjs', 'src/main.ts', source, '--language', language, '--checkerIds', ...checker,
          '--workerCount', '1', '--dumpEntrypoint', '--report', report, '--contextEnvironmentDir', cache, ...args,
        ], { cwd: path.resolve(__dirname, '..'), encoding: 'utf8', stdio: 'pipe' })
        if (args.includes('full')) {
          assert.doesNotMatch(output, /Analyzer cache loaded successfully/)
        } else if (args.includes('--loadContextEnvironment')) {
          assert.match(output, /Analyzer cache loaded successfully/)
        }
        if (args.includes('--saveContextEnvironment')) return
        return JSON.parse(fs.readFileSync(path.join(report, 'entrypoints.json'), 'utf8')).entryPoints
      }

      try {
        fs.mkdirSync(source)
        fs.mkdirSync(cache)
        if (language === 'java') {
          const pkg = path.join(source, 'src/main/java/shop')
          fs.mkdirSync(pkg, { recursive: true })
          fs.writeFileSync(path.join(pkg, 'Orders.java'), `
package shop;
import org.springframework.web.bind.annotation.*;
@RestController
public class Orders {
    @GetMapping("/invoice")
    public int invoice(int id) { return id; }
}
`)
        } else {
          fs.writeFileSync(path.join(source, 'rates.js'), 'export function set(cents) { return Math.ceil(cents / 100) }\n')
          fs.writeFileSync(path.join(source, 'cart.js'), `import { set } from './rates'
export function total(cents) { return set(cents) }
export function display(cents) { return String(total(cents)) }
`)
        }

        const expected = run('fresh')
        const functions = expected.map((ep: { functionName: string }) => ep.functionName).filter(Boolean)
        assert.deepEqual(functions, [language === 'java' ? 'invoice' : 'display'])
        run('save', '--saveContextEnvironment')
        const [id] = fs.readdirSync(cache)
        assert.ok(id?.startsWith('shop_'))
        assert.deepEqual(run('by-id', '--loadContextEnvironment', '--loadContextEnvironmentId', id), expected)
        assert.deepEqual(run('by-path', '--loadContextEnvironment'), expected)
        if (language === 'javascript') {
          const full = run('full', '--loadContextEnvironment', '--loadContextEnvironmentId', id, '--dataflowDbMode', 'full')
          assert.deepEqual(full, expected)
        }
      } finally {
        fs.rmSync(root, { recursive: true, force: true })
      }
    })
  }
})
