import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('Interactive client input', function () {
  this.timeout(30000)
  const client = path.resolve(__dirname, '../src/client.ts')

  function pipe(args: string[], input: string): string {
    const result = spawnSync(process.execPath, ['-r', require.resolve('tsx/cjs'), ...args], {
      encoding: 'utf8',
      input,
      timeout: 20000,
    })
    if (result.error) throw result.error
    assert.strictEqual(result.status, 0, result.stderr + result.stdout)
    return result.stdout
  }

  it('keeps findings separate when a pipe sends several requests at once', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-client-'))
    try {
      const project = path.join(tmp, 'project')
      fs.mkdirSync(project)
      const file = path.join(project, 'input.js')
      fs.writeFileSync(file, 'const message = "hello"\n')
      const lines = [file, path.join(project, 'missing.js'), file].map((name) =>
        JSON.stringify({ command: 'getfileast', arguments: [name] })
      )
      const stdout = pipe(
        [
          client,
          '--language',
          'javascript',
          '--sourcePath',
          project,
          '--checkerIds',
          'get_file_ast',
          '--workerCount',
          '1',
          '--report',
          path.join(tmp, 'report'),
        ],
        lines.join('\n') + '\n'
      )
      const bodies = stdout
        .split(/\r?\n/)
        .filter((line) => line.startsWith('{"body":'))
        .map((line) => JSON.parse(line).body)
      assert.strictEqual(bodies.length, 3)
      assert.strictEqual(JSON.parse(bodies[0]).type, 'CompileUnit')
      assert.strictEqual(bodies[1], '')
      assert.strictEqual(bodies[2], bodies[0])
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('finishes pending work in order even when stdin closes without a final newline', () => {
    const script = `
      const { IoSession } = require(process.argv[1])
      const session = new IoSession({})
      session.onMessage = async message => {
        console.log('begin-' + message)
        await new Promise(resolve => setTimeout(resolve, 20))
        console.log('done-' + message)
      }
      session.listen()
    `
    const output = pipe(['-e', script, client], 'first\nlast')
    assert.deepStrictEqual(output.match(/(?:begin|done)-\w+/g), [
      'begin-first',
      'done-first',
      'begin-last',
      'done-last',
    ])
  })
})
