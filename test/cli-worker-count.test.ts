import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { describe, it } from 'mocha'
import { tmpdir } from 'os'
import { join } from 'path'

describe('CLI --workerCount', function () {
  this.timeout(15000)

  const accepted = ['0', ' 002 ']
  const rejected = ['2.5', '2x', '1e2', '2.0', '0x10', '-1']
  for (const value of [...accepted, ...rejected]) {
    const valid = accepted.includes(value)
    it(`${valid ? 'accepts' : 'rejects'} ${JSON.stringify(value)}`, () => {
      const dir = fs.mkdtempSync(join(tmpdir(), 'yasa-worker-count-'))
      try {
        const input = join(dir, 'sample.js')
        const output = join(dir, 'sample.json')
        fs.writeFileSync(input, 'const value = 1\n')
        const result = spawnSync(process.execPath, [
          '--require', 'tsx/cjs', join(__dirname, '../src/main.ts'),
          '--sourcePath', input, '--single', '--dumpAST', '--report', output, '--workerCount', value,
        ], { cwd: join(__dirname, '..'), encoding: 'utf8', timeout: 10000 })

        assert.ifError(result.error)
        assert.strictEqual(result.status, valid ? 0 : 10)
        assert.strictEqual(fs.existsSync(output), valid)
        if (!valid) assert.match(result.stdout + result.stderr, /--workerCount must be a non-negative integer/)
      } finally {
        fs.rmSync(dir, { recursive: true, force: true })
      }
    })
  }
})
