import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const sourceLine = require('../src/engine/analyzer/common/source-line')
const { PerformanceTracker } = require('../src/util/performance-tracker')

describe('source line counts in the analysis overview', () => {
  let previous: unknown
  let analyzer: { sourceCodeCache: Map<string, string[]> }

  beforeEach(() => {
    previous = sourceLine.getGlobalAnalyzer()
    analyzer = { sourceCodeCache: new Map() }
    sourceLine.setGlobalAnalyzer(analyzer)
  })

  afterEach(() => {
    sourceLine.setGlobalAnalyzer(previous)
  })

  function counts(...files: string[]) {
    files.forEach((content, index) => sourceLine.storeCode(`file${index}.js`, content))
    const { fileCount, lineCount } = new PerformanceTracker().collectAnalysisOverview(analyzer, {})
    return { fileCount, lineCount }
  }

  it('counts both LF and CRLF terminated files without a phantom final line', () => {
    assert.deepStrictEqual(counts('one\n', 'two\r\nthree\r\n'), { fileCount: 2, lineCount: 3 })
    assert.deepStrictEqual(analyzer.sourceCodeCache.get('file0.js'), ['one', ''])
  })

  it('keeps real blank lines, including consecutive final line breaks', () => {
    assert.deepStrictEqual(counts('\n', 'one\n\n', '\n\ntwo'), { fileCount: 3, lineCount: 6 })
  })

  it('keeps the last unterminated line and whitespace-only lines', () => {
    assert.deepStrictEqual(counts('one', 'two\n   '), { fileCount: 2, lineCount: 3 })
  })

  it('counts empty files but does not attribute lines to them', () => {
    assert.deepStrictEqual(counts('', ''), { fileCount: 2, lineCount: 0 })
  })

  function displayedLines(input: object): string | undefined {
    const tracker = new PerformanceTracker()
    tracker.collectAnalysisData(input)
    const output: string[] = []
    const log = console.log
    try {
      console.log = (text) => output.push(String(text))
      tracker.outputPerformanceReport()
    } finally {
      console.log = log
    }
    return output.find((line) => line.startsWith('Lines of code'))?.split(':')[1].trim()
  }

  it('prints a known zero separately from an unavailable count', () => {
    sourceLine.storeCode('empty.js', '')
    assert.strictEqual(displayedLines(analyzer), '0')
    assert.strictEqual(displayedLines({}), 'N/A')
  })

  it('preserves the AST estimate when the source cache is absent', () => {
    const fileManager = { 'other.js': { astNode: { loc: { end: { line: 4 } } } } }
    assert.strictEqual(displayedLines({ fileManager }), '4')
  })
})
