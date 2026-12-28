import assert from 'node:assert/strict'
import { describe, it } from 'mocha'

import { buildEntryPointMetricDiagnostics } from '../src/util/entrypoint-metrics'

function diagnostics(ast: object, qid = 'handler') {
  const entryPoint = { type: 'funcall', entryPointSymVal: { ast, qid } }
  const result = buildEntryPointMetricDiagnostics(entryPoint, 'funcall', 'fileBegin')
  assert.ok(result)
  return result
}

describe('buildEntryPointMetricDiagnostics', () => {
  const fdef = {
    loc: { sourcefile: 'def.ts', start: { line: 2, column: 0 }, end: { line: 6, column: 9 } },
  }

  it('prefers a complete node and preserves zero coordinates in both formats', () => {
    const node = { loc: { sourcefile: 'call.ts', start: { row: 0, col: 3 }, end: { row: 8, col: 0 } } }
    const result = diagnostics({ node, fdef })
    assert.equal(result.runtimeLocKey, 'call.ts#0:3-8:0', 'lost row/col location')
    assert.ok(result.epId?.includes('|runtimeLocKey=call.ts#0:3-8:0|'))

    const start = { line: 0, column: 0, row: 7, col: 4 }
    const end = { line: 5, column: 1 }
    const loc = { sourcefile: 'main.ts', start, end }
    assert.equal(diagnostics({ node: { loc }, fdef }).runtimeLocKey, 'main.ts#0:0-5:1')
  })

  it('falls back to the whole definition location when the node is missing or incomplete', () => {
    const start = { line: 8, column: 3 }
    const end = { line: 9, column: 4 }
    const incomplete = { sourcefile: 'call.ts', start, end: { line: 9 } }
    const expected = 'def.ts#2:0-6:9'
    assert.equal(diagnostics({ fdef }).runtimeLocKey, expected, 'missing definition fallback')
    for (const loc of [incomplete, { start, end }, { sourcefile: 'call.ts', start: { column: 3 }, end }]) {
      const result = diagnostics({ node: { loc }, fdef })
      assert.equal(result.runtimeLocKey, expected, 'partial node displaced definition')
      assert.ok(result.epId?.includes('|runtimeLocKey=def.ts#2:0-6:9|'))
    }

    const node = { loc: incomplete }
    assert.equal(diagnostics({ node, fdef: { loc: { start, end } } }).runtimeLocKey, '')
    assert.equal(diagnostics({}).runtimeLocKey, '')
  })

  it('keeps repeated clone tags in source order and counts only complete tags', () => {
    const node = { loc: { sourcefile: 'task.ts', start: { line: 1, column: 2 }, end: { line: 4, column: 5 } } }
    const z = '<cloned_z_endtag>'
    const a = '<cloned_a_endtag>'
    const m = '<cloned_m_endtag>'
    const qid = `handler${z}.child${a}<cloned_partial>${m}${a}`
    const result = diagnostics({ node }, qid)
    const chain = z + a + m + a
    assert.equal(result.runtimeLocKey, 'task.ts#1:2-4:5', 'lost node location without definition')
    assert.equal(result.qidCloneChain, chain, 'changed clone sequence')
    assert.equal(result.details?.qidCloneDepth, 4, 'wrong clone depth')
    assert.equal(result.details?.rawQid, qid)
    assert.ok(result.epId?.includes('|runtimeLocKey=task.ts#1:2-4:5|'))
    assert.ok(result.epId?.includes(`|qidCloneChain=${chain}|`))
    assert.equal(diagnostics({}, qid).qidCloneChain, chain)

    const plain = diagnostics({})
    assert.equal(plain.qidCloneChain, '')
    assert.equal(plain.details?.qidCloneDepth, 0)
  })
})
