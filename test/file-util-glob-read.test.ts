import * as assert from 'assert'
import { execFileSync } from 'child_process'
import fs from 'fs'
import { describe, it } from 'mocha'
import { tmpdir } from 'os'
import { dirname, join } from 'path'

function checkFiles(root: string, scenario: string) {
  const { loadAllFileTextGlobby } = require('../src/util/file-util')
  function write(name: string, text: string) {
    const file = join(root, name)
    fs.mkdirSync(dirname(file), { recursive: true })
    fs.writeFileSync(file, text)
    return [file, text]
  }
  function collect(patterns: string[]) {
    const rows: { file: string; content: string }[] = loadAllFileTextGlobby(patterns, root)
    return rows.map(({ file, content }) => [file, content]).sort()
  }

  if (scenario === 'go') {
    const expected = [write('main.go', 'package main'), write('子目录/main.go', '// 中文\n'), write('.build/empty.go', '')]
    write('other.js', 'ignored')
    assert.deepStrictEqual(collect(['**/*.(go)']), expected.sort(), 'Go file paths and contents')
    return
  }

  const expected = [
    write('a.ts', 'one'),
    write('b.js', 'two'),
    write('lib/c.ts', 'three'),
    write('lib/d.js', 'four'),
  ].sort()
  write('vendor/ignored.ts', 'excluded')
  write('lib/other.tsx', 'unmatched')
  const read = () => collect(['**/*.ts', '**/*.js', '!vendor/**'])
  assert.deepStrictEqual(read(), expected, 'matching files')

  const original = fs.readFileSync
  let attempts = 0
  let failed: string | undefined
  try {
    // Fail in the middle regardless of the order returned by fast-glob.
    fs.readFileSync = new Proxy(original, {
      apply(target, receiver, args) {
        if (expected.some(([file]) => file === args[0]) && ++attempts === 2) {
          failed = args[0]
          throw new Error('simulated read failure')
        }
        return Reflect.apply(target, receiver, args)
      },
    })
    const partial = read()
    assert.ok(failed, 'expected a read failure')
    assert.deepStrictEqual(partial, expected.filter(([file]) => file !== failed), 'remaining files')
  } finally {
    fs.readFileSync = original
  }
  assert.deepStrictEqual(read(), expected, 'files after recovery')
}

function run(scenario: string) {
  const cwd = fs.mkdtempSync(join(tmpdir(), 'yasa-glob-'))
  try {
    execFileSync(process.execPath, ['-r', require.resolve('tsx/cjs'), __filename, scenario], {
      cwd,
      timeout: 20000,
      stdio: 'pipe',
    })
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true })
  }
}

if (require.main === module) {
  const root = fs.mkdtempSync(join(process.cwd(), 'sample-'))
  try {
    checkFiles(root, process.argv[2])
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
} else {
  describe('loadAllFileTextGlobby', function () {
    this.timeout(25000)

    it('reads hidden and empty Go files and preserves paths and UTF-8 text', () => {
      run('go')
    })

    it('keeps other matches after a read failure and reads the failed file on the next call', () => {
      run('partial')
    })
  })
}
