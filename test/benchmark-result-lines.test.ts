import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { describe, it } from 'mocha'

const { resolveFindingResult: parseJava, resolveTestFindingResult: parsePython } = require('./test-utils')

function fixture(relativePath: string): string {
  return fs.readFileSync(path.join(__dirname, relativePath), 'utf8').replace(/\r\n/g, '\n')
}

const header = '----- 1: example-----\n'
const footer = '=======\n  #Total-findings:1\n======='

describe('benchmark result text', () => {
  it('matches the same Java entrypoints, traces and count after CRLF checkout', () => {
    const text = fixture('java/expect/sast-java-expect.result')
    const lf = parseJava(text)
    const crlf = parseJava(text.replace(/\n/g, '\r\n'))
    assert.ok(Number(lf.get('#Total-findings')) > 0)
    assert.equal(crlf.get('#Total-findings'), lf.get('#Total-findings'))
    assert.deepEqual(crlf, lf)
  })

  it('retains all Python traces grouped under the same filenames after CRLF checkout', () => {
    const text = fixture('python/expect/pythonbenchmark-expect.result')
    const lf = parsePython(text)
    const crlf = parsePython(text.replace(/\n/g, '\r\n'))
    assert.ok(Number(lf.get('#Total-findings')) > 0)
    assert.deepEqual(crlf, lf)
  })

  it('preserves a Java record when output ends before the statistics footer', () => {
    const record = 'entrypoint:\n{"filePath":"Example.java","functionName":"main","attribute":"demo"}\nlast line'
    const result = parseJava(header + record)
    assert.deepEqual([...result], [['Example.java-main-demo-0', record]])
  })

  it('keeps the last Python record without inventing a count for an incomplete run', () => {
    const record = 'File:demo.py\nlast line'
    const result = parsePython(header + record)
    assert.deepEqual([...result], [['demo.py', [record]]])
  })

  it('normalizes mixed line endings without changing text inside a trace', () => {
    const result = parsePython(header + 'File:demo.py\r\n  value = 1\n' + footer.replace(/\n/g, '\r\n'))
    assert.deepEqual(result.get('demo.py'), ['File:demo.py\n  value = 1\n'])
    assert.equal(result.get('#Total-findings'), '1')
  })
})
