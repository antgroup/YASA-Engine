import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { describe, it } from 'mocha'
import { tmpdir } from 'os'
import { join } from 'path'

describe('CLI context environment warning', function () {
  this.timeout(30000)

  for (const mode of ['--saveContextEnvironment', '--miniSaveContextEnvironment', '--loadContextEnvironment']) {
    it(`suggests a usable directory option for ${mode}`, () => {
      const dir = fs.mkdtempSync(join(tmpdir(), 'yasa-context-'))
      try {
        const input = join(dir, 'main.ts')
        fs.writeFileSync(input, 'const item = 1\n')
        function dump(name: string, ...args: string[]) {
          const output = join(dir, name)
          const result = spawnSync(process.execPath, [
            '--require', 'tsx/cjs', join(__dirname, '../src/main.ts'),
            '--sourcePath', input, '--single', '--dumpAST', '--report', output, mode, ...args,
          ], { cwd: join(__dirname, '..'), encoding: 'utf8', timeout: 12000 })
          assert.ifError(result.error)
          assert.strictEqual(result.status, 0, result.stderr)
          assert.strictEqual(JSON.parse(fs.readFileSync(output, 'utf8')).type, 'CompileUnit')
          return result.stderr
        }

        const warning = /(--context[\w-]+) must be specified.*/
        const match = dump('first.json').match(warning)
        assert.ok(match)
        const retry = dump('retry.json', match[1], dir)
        assert.doesNotMatch(retry, warning)
        assert.ok(match[0].includes(mode))
      } finally {
        fs.rmSync(dir, { recursive: true, force: true })
      }
    })
  }
})
