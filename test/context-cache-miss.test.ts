import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'mocha'

const { ErrorCode } = require('../src/util/error-code')

describe('context cache misses', () => {
  it('preprocesses on a miss and stops if restoring the cache fails', function () {
    this.timeout(60000)
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'context-cache-'))
    const source = path.join(root, 'orders')
    const cache = path.join(root, 'cache')
    function scan(label: string, ...options: string[]) {
      const report = path.join(root, label)
      execFileSync(process.execPath, [
        '-r', 'tsx/cjs', 'src/main.ts', source, '--language', 'javascript', '--checkerIds', 'callchain_js',
        '--workerCount', '1', '--dumpEntrypoint', '--report', report, ...options,
      ], { cwd: path.resolve(__dirname, '..'), stdio: 'pipe' })
      return JSON.parse(fs.readFileSync(path.join(report, 'entrypoints.json'), 'utf8')).entryPoints
    }

    try {
      fs.mkdirSync(source)
      fs.mkdirSync(cache)
      fs.writeFileSync(path.join(source, 'orders.js'), 'export function invoice(total) { return Math.floor(total) }\n')
      const expected = scan('fresh')
      assert.ok(expected.some((ep: { functionName: string }) => ep.functionName === 'invoice'))

      const load = ['--loadContextEnvironment', '--contextEnvironmentDir', cache]
      assert.deepEqual(scan('empty', ...load), expected)
      const partial = path.join(cache, 'orders_partial')
      fs.mkdirSync(partial)
      assert.deepEqual(scan('partial', ...load, '--loadContextEnvironmentId', 'orders_partial'), expected)

      fs.writeFileSync(path.join(partial, 'metadata.json'), '{}')
      fs.writeFileSync(path.join(partial, 'fileManager.json'), '{')
      assert.throws(
        () => scan('broken', ...load, '--loadContextEnvironmentId', 'orders_partial'),
        { status: ErrorCode.engine_failure }
      )
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })
})
