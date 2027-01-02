import * as assert from 'assert'
import { describe, it } from 'mocha'

async function classify(count: number, shared = false) {
  const SpringAnalyzer = require('../src/engine/analyzer/java/spring/spring-analyzer')
  const Config = require('../src/config')
  const { ENGIN_START_FUNCALL } = require('../src/util/constant')
  const names: string[] = []
  let visits = 0
  let pruned = 0
  const symbols = Array.from({ length: count }, () => ({ qid: 'same', ast: { node: {} }, overloaded: [] }))
  if (shared) symbols[1] = symbols[0]
  const entries = symbols.map((entryPointSymVal, i) => ({
    entryPointSymVal,
    type: shared && i === 0 ? 'unsupported' : ENGIN_START_FUNCALL,
    filePath: 'A.java',
    get functionName() {
      names.push('f' + i)
      return 'f' + i
    },
  }))
  const entryPoints = new Proxy(entries, {
    get(target, key, receiver) {
      if (typeof key === 'string' && /^\d+$/.test(key)) visits++
      return Reflect.get(target, key, receiver)
    },
  })
  const context = {
    entryPoints,
    scanStartTimestamp: Date.now(),
    initState: () => ({}),
    configureJavaCandidatePromoter() {},
    clearFanoutContinuationState() {},
    pruneInfoMap: { funcCallSourceSinkSanitizerArray: [] },
    entryPointSymValArray: [],
    timeoutEntryPoints: [],
    loadAllSource: () => [[], []],
    loadAllSanitizer: () => [[], []],
    loadAllSink: () => [{}],
    checkPruneSupported: () => true,
    markEntryPointForAnalysis: () => ({ skipped: false }),
    checkFclosCanPrune() {
      pruned++
      return true
    },
  }
  const timeout = Config.scanTimeoutMs
  try {
    Config.scanTimeoutMs = 100000
    await SpringAnalyzer.prototype.symbolInterpret.call(context)
  } finally {
    Config.scanTimeoutMs = timeout
  }
  return { visits, pruned, names }
}

describe('Spring entrypoint pruning', () => {
  it('bounds entry visits without skipping symbols', async () => {
    const count = 16
    const { visits, pruned } = await classify(count)
    assert.strictEqual(pruned, count)
    assert.ok(visits <= 3 * count, 'repeated entrypoint scans')
  })

  it('uses the first matching symbol even when its entry is unsupported', async () => {
    const { names, pruned } = await classify(3, true)
    assert.strictEqual(pruned, 2)
    assert.deepStrictEqual(names, ['f0', 'f2'])
  })
})
