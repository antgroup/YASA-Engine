import * as assert from 'assert'
import { describe, it } from 'mocha'

const Config = require('../../src/config')
const { processParsedAst } = require('../../src/engine/parser/parser-core')
const { parseSingleFile } = require('../../src/engine/parser/javascript/js-ast-builder')
const SourceLine = require('../../src/engine/analyzer/common/source-line')
const { getGlobalASTManager, setGlobalASTManager } = require('../../src/util/global-registry')

function parseHashes(root: string, file: string, code = 'run();') {
  const previousRoot = Config.maindirPrefix
  const previousManager = getGlobalASTManager()
  const previousAnalyzer = SourceLine.getGlobalAnalyzer()
  try {
    Config.maindirPrefix = root
    setGlobalASTManager(null)
    SourceLine.setGlobalAnalyzer({ sourceCodeCache: new Map() })
    // Keep Babel's config lookup local even when testing a synthetic UNC path.
    const raw = parseSingleFile(code, { sourcefile: 'main.js' })
    const ast = processParsedAst(raw, code, { sourcefile: file }, { unit: 'file' })
    const call = ast.body[0].expression
    assert.strictEqual(call.loc.sourcefile, file)
    assert.strictEqual(SourceLine.getCodeBySourceFile(file), code)
    assert.ok(ast._meta.nodehash)
    assert.ok(call._meta.nodehash)
    return [ast._meta.nodehash, call._meta.nodehash]
  } finally {
    Config.maindirPrefix = previousRoot
    setGlobalASTManager(previousManager)
    SourceLine.setGlobalAnalyzer(previousAnalyzer)
  }
}

describe('project-relative AST node identifiers', () => {
  it('matches POSIX identifiers for Windows paths without rewriting source locations', () => {
    const expected = parseHashes('/repo', '/repo/src/main.js')
    assert.deepStrictEqual(parseHashes('C:\\work\\repo', 'C:\\work\\repo\\src\\main.js'), expected)
  })

  it('handles mixed separators, trailing separators and UNC roots', () => {
    const expected = parseHashes('/repo', '/repo/src/main.js')
    assert.deepStrictEqual(parseHashes('D:\\repo\\', 'D:/repo/src\\main.js'), expected)
    assert.deepStrictEqual(parseHashes('\\\\host\\share\\repo', '\\\\host\\share\\repo\\src\\main.js'), expected)
  })

  it('compares Windows roots case-insensitively while retaining the project-relative spelling', () => {
    const expected = parseHashes('/repo', '/repo/Src/main.js')
    assert.deepStrictEqual(parseHashes('C:\\work\\repo', 'c:\\Work\\Repo\\Src\\main.js'), expected)
    assert.notDeepStrictEqual(parseHashes('/repo', '/Repo/Src/main.js'), expected)
  })

  it('keeps other directories distinct, including siblings sharing the root prefix', () => {
    assert.notDeepStrictEqual(parseHashes('/repo', '/repo/src/main.js'), parseHashes('/repo', '/repo/lib/main.js'))
    assert.deepStrictEqual(parseHashes('/app', '/apple/file.js'), parseHashes('/other', '/apple/file.js'))
  })

  it('preserves literal backslashes in POSIX file names', () => {
    assert.notDeepStrictEqual(parseHashes('/repo', '/repo/src\\main.js'), parseHashes('/repo', '/repo/src/main.js'))
  })

  it('matches LF and CRLF checkouts without changing cached source or ignoring code changes', () => {
    const lf = 'run();\nfinish();\n'
    const expected = parseHashes('/repo', '/repo/main.js', lf)
    assert.deepStrictEqual(parseHashes('C:\\repo', 'C:\\repo\\main.js', 'run();\r\nfinish();\r\n'), expected)
    assert.notDeepStrictEqual(parseHashes('/repo', '/repo/main.js', 'log();\nfinish();\n'), expected)
  })

  it('normalizes line endings before shortening large source ranges', () => {
    const lines = 'run();\n'.repeat(30)
    const expected = parseHashes('/repo', '/repo/main.js', lines)
    assert.deepStrictEqual(parseHashes('/repo', '/repo/main.js', lines.replace(/\n/g, '\r\n')), expected)
  })
})
