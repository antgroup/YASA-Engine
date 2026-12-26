import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

// Keep the logger and the exception handler's accumulated errors local to each write.
if (require.main === module) {
  const config = require('../src/config')
  config.logDir = path.resolve('trace')
  config.reportDir = '.'
  const scenario = process.argv[2]
  const shared = { functionName: 'main' }
  if (scenario === 'callchain') {
    const Output = require('../src/checker/common/output/callchain-output-strategy')
    const callchain = [{ entrypoint: shared }, { entrypoint: shared }]
    new Output().outputFindings({ getFindings: () => ({ callchain }) }, 'report.json', config, () => {})
  } else {
    const loop: any = { qid: 'actual' }
    loop.back = loop
    const tree = { leaf: shared }
    const array: any[] = []
    array.push({ parent: array })
    const inputs: Record<string, unknown> = {
      siblings: { a: shared, b: shared },
      repeated: [tree, tree, shared],
      mixed: { a: shared, b: shared, loop },
      multiple: { loop, again: loop, array },
      array,
    }
    require('../src/util/file-util').writeJSONfile('report.json', inputs[scenario], true)
  }
  require('log4js').shutdown((error: Error | undefined) => {
    if (error) throw error
  })
} else {
  describe('JSON circular reference diagnostics', function () {
    this.timeout(30000)

    it('writes two callchain findings sharing an entrypoint', () => {
      const result = run('callchain')
      const report = JSON.parse(result.json!)
      assert.strictEqual(report.totalFindings, 2)
      assert.deepStrictEqual(report.findings.map((f: any) => f.entrypoint.functionName), ['main', 'main'])
      assertNoCycle(result.log)
    })

    it('accepts sibling references', () => {
      const result = run('siblings')
      assert.strictEqual(result.json, '{"a":{"functionName":"main"},"b":{"functionName":"main"}}\n')
      assertNoCycle(result.log)
    })

    it('accepts repeated subtrees in an array', () => {
      const result = run('repeated')
      const leaf = { functionName: 'main' }
      assert.deepStrictEqual(JSON.parse(result.json!), [{ leaf }, { leaf }, leaf])
      assertNoCycle(result.log)
    })

    it('identifies the first real cycle after shared siblings', () => {
      const { log, json } = run('mixed')
      assert.strictEqual(json, undefined)
      assert.ok(log.includes('1. Circular reference: root.loop.back -> root.loop'), 'wrong first circular path')
      const [detail, retry] = log.split('Attempting to locate circular reference...')
      for (const section of [detail, retry]) {
        assert.ok(section.includes('Current path: root.loop.back'))
        assert.ok(section.includes('Previous path: root.loop'))
        assert.ok(section.includes('qid: actual'))
      }
      assert.ok(retry.includes('Found 1 circular reference(s)'))
    })

    it('reports each cycle once when a cyclic subtree is shared', () => {
      const { log, json } = run('multiple')
      assert.strictEqual(json, undefined)
      assert.ok(log.includes('Found 2 circular reference(s)'), 'wrong cycle count on retry')
      assert.ok(log.includes('2. Circular reference: root.array.[0].parent -> root.array'))
      assert.ok(!log.includes('root.again'))
    })

    it('still reports an edge back to the root array', () => {
      const { log, json } = run('array')
      assert.strictEqual(json, undefined)
      assert.ok(log.includes('1. Circular reference: root.[0].parent -> root'))
      assert.ok(log.includes('Error occurred in file-util.writeJSONfile'))
    })
  })
}

function assertNoCycle(log: string) {
  assert.ok(log.includes('circularRefs=0 '), 'expected zero circular references')
  assert.ok(!log.includes('Circular References Detected'))
}

function run(scenario: string) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-json-'))
  try {
    execFileSync(process.execPath, ['-r', require.resolve('tsx/cjs'), __filename, scenario], { cwd, timeout: 25000 })
    const log = fs.readdirSync(cwd).filter(file => file.endsWith('.log'))
      .map(file => fs.readFileSync(path.join(cwd, file), 'utf8')).join('\n')
    const file = path.join(cwd, 'report.json')
    return { log, json: fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : undefined }
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true })
  }
}
