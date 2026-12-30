import assert from 'assert'
import { describe, it } from 'mocha'
import { hasIncompatibleSecurityGateMode, shouldFailOnFindings } from '../src/interface/security-gate'

describe('Security gate decision', () => {
  const findings = () => ({ current: { taintflow: [{}] } })

  it('does not inspect findings unless enabled', () => {
    assert.strictEqual(shouldFailOnFindings(false, 0, () => assert.fail('unexpected lookup')), false)
  })

  it('preserves all existing nonzero error codes', () => {
    for (const code of [1, 10, 11, 12, 13, 20, 21, 30]) {
      assert.strictEqual(shouldFailOnFindings(true, code, () => assert.fail('unexpected lookup')), false)
    }
  })

  it('gates only nonempty taint-flow findings', () => {
    assert.strictEqual(shouldFailOnFindings(true, 0, findings), true)
    assert.strictEqual(shouldFailOnFindings(true, undefined, findings), true)
    assert.strictEqual(shouldFailOnFindings(true, null, findings), true)
    assert.strictEqual(shouldFailOnFindings(true, 0, () => ({ current: { taintflow: [] } })), false)
    assert.strictEqual(shouldFailOnFindings(true, 0, () => ({ current: { callgraph: [{}] } })), false)
    assert.strictEqual(shouldFailOnFindings(true, 0, () => ({})), false)
  })

  it('detects findings retained after the memory guard flushes the current batch', () => {
    assert.strictEqual(
      shouldFailOnFindings(true, 0, () => ({ current: {}, flushed: { taintflow: [{}] } })),
      true
    )
    assert.strictEqual(shouldFailOnFindings(true, 0, () => ({ flushed: { callgraph: [{}] } })), false)
  })

  it('rejects non-full scan modes only if the gate is enabled', () => {
    for (const mode of [{ dumpAST: true }, { dumpAllAST: true }, { incrementalCache: 'cache' }, { incrementalRuntime: { cacheDir: 'cache' } }]) {
      assert.strictEqual(hasIncompatibleSecurityGateMode({ failOnFindings: false, ...mode }), false)
      assert.strictEqual(hasIncompatibleSecurityGateMode({ failOnFindings: true, ...mode }), true)
    }
    assert.strictEqual(hasIncompatibleSecurityGateMode({ failOnFindings: true }), false)
  })
})
