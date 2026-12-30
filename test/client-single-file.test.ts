import * as assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { mock } from 'node:test'
import { describe, it } from 'mocha'

describe('interactive getfileast', function () {
  this.timeout(30000)
  for (const [kind, language, filename] of [
    ['file', 'javascript', 'input.js'],
    ['file', 'typescript', 'input.ts'],
    ['file', 'java', 'Input.java'],
    ['directory', 'javascript', 'input.js'],
  ]) {
    it('returns the AST for a ' + language + ' ' + kind, () => {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-client-'))
      try {
        const dir = path.join(root, 'project')
        fs.mkdirSync(dir)
        const file = path.join(dir, filename)
        const source = language === 'java' ? 'class Input { String message = "hello"; }\n' : 'const message = "hello"\n'
        fs.writeFileSync(file, source)
        const result = spawnSync(
          process.execPath,
          [
            '-r',
            'tsx/cjs',
            path.resolve(__dirname, '../src/client.ts'),
            '--sourcePath',
            kind === 'directory' ? dir : file,
            '--language',
            language,
            '--workerCount',
            '1',
            '--checkerIds',
            'get_file_ast',
            '--report',
            path.join(root, 'report'),
          ],
          {
            encoding: 'utf8',
            timeout: 25000,
            input: JSON.stringify({ command: 'getfileast', arguments: [file] }) + '\n',
          }
        )
        assert.ifError(result.error)
        assert.equal(result.status, 0, result.stderr || result.stdout)
        const responses = result.stdout.split(/\r?\n/).filter((line) => line.startsWith('{"body":'))
        assert.equal(responses.length, 1, result.stdout)
        const ast = JSON.parse(JSON.parse(responses[0]).body)
        assert.equal(ast.type, 'CompileUnit')
        const declaration = language === 'java' ? ast.body[0].body[0] : ast.body[0]
        assert.equal(declaration.id.name, 'message')
        assert.equal(declaration.init.value, 'hello')
        assert.equal(path.normalize(ast.body[0].loc.sourcefile), file)
      } finally {
        fs.rmSync(root, { recursive: true, force: true })
      }
    })
  }

  it('registers a Go single-file compile unit under its original path', () => {
    const GoAnalyzer = require('../src/engine/analyzer/golang/common/go-analyzer')
    const parser = require('../src/engine/parser/parser')
    const file = path.resolve('input.go')
    const node = { type: 'CompileUnit', body: [], loc: { sourcefile: file } }
    // Match uast4go's nested single-file result without requiring the external SDK.
    const parse = mock.method(parser, 'parseSingleFile', () => ({
      moduleName: '__single_module__',
      packageInfo: {
        files: {},
        subs: { '/': { files: { [file]: { node, packageName: '__single__' } }, subs: {} } },
      },
    }))
    try {
      const analyzer = new GoAnalyzer({
        language: 'golang',
        sourcePath: file,
        single: true,
        checkerIds: ['get_file_ast'],
        checkerPackIds: [],
        printers: [],
      })
      analyzer.preProcess4SingleFile('package main\n', file)
      assert.equal(analyzer.fileManager[file]?.astNode, node)
    } finally {
      parse.mock.restore()
    }
  })
})
