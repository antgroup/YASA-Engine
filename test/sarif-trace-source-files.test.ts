import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const sourceLine = require('../src/engine/analyzer/common/source-line')
const TaintOutputStrategy = require('../src/checker/common/output/taint-output-strategy')
const config = require('../src/config')

function step(sourcefile?: string) {
  return {
    line: 1,
    tag: 'CALL: ',
    node: {
      type: 'Identifier',
      name: 'item',
      loc: { sourcefile, start: { line: 1, column: 1 }, end: { line: 1, column: 5 } },
    },
  }
}

function physicalLocations(trace: object[]) {
  const finding = {
    sourcefile: '/project/end.js',
    node: step('/project/end.js').node,
    trace,
    matchedSanitizerTags: [],
  }
  const sarif = new TaintOutputStrategy().getTaintFlowAsSarif([finding], [])
  const flow = sarif.runs[0].results[0].codeFlows[0].threadFlows[0]
  return flow.locations.map((entry: any) => entry.location.physicalLocation)
}

describe('SARIF trace source files', () => {
  let previousAnalyzer: unknown
  let previousPrefix: string | undefined

  beforeEach(() => {
    previousAnalyzer = sourceLine.getGlobalAnalyzer()
    previousPrefix = config.maindirPrefix
    config.maindirPrefix = '/project'
    sourceLine.setGlobalAnalyzer({ sourceCodeCache: new Map() })
    sourceLine.storeCode('/project/a.js', 'fromA()')
    sourceLine.storeCode('/project/b.js', 'fromB()')
  })

  afterEach(() => {
    sourceLine.setGlobalAnalyzer(previousAnalyzer)
    config.maindirPrefix = previousPrefix
  })

  it('uses the trace node file for both the URI and the snippet', () => {
    const [location] = physicalLocations([step('/project/a.js')])
    assert.match(location.region.snippet.text, /fromA\(\)/)
    assert.strictEqual(location.artifactLocation.uri, 'file:///a.js')
  })

  it('keeps hashless steps at identical coordinates in different files distinct', () => {
    const locations = physicalLocations([step('/project/a.js'), step('/project/b.js')])
    assert.deepStrictEqual(locations.map((loc: any) => loc.artifactLocation.uri), ['file:///a.js', 'file:///b.js'])
  })

  it('walks past a parent without location data to resolve the file', () => {
    const item = step()
    const node = { ...item.node, parent: { parent: { loc: { sourcefile: '/project/b.js' } } } }
    const [location] = physicalLocations([{ ...item, node }])
    assert.strictEqual(location.artifactLocation.uri, 'file:///b.js')
    assert.match(location.region.snippet.text, /fromB\(\)/)
  })

  it('preserves an explicit trace file even when the node names a different file', () => {
    const [location] = physicalLocations([{ ...step('/project/a.js'), file: '/project/b.js' }])
    assert.strictEqual(location.artifactLocation.uri, 'file:///b.js')
    assert.match(location.region.snippet.text, /fromB\(\)/)
  })

  it('uses the finding file only if the trace has no source file', () => {
    const [location] = physicalLocations([step()])
    assert.strictEqual(location.artifactLocation.uri, 'file:///end.js')
    assert.match(location.region.snippet.text, /item/)
  })

  it('still folds adjacent duplicate positions within a single file', () => {
    assert.strictEqual(physicalLocations([step('/project/a.js'), step('/project/a.js')]).length, 1)
  })
})
