import * as assert from 'assert'
import { describe, it } from 'mocha'

const CheckerManager = require('../src/engine/analyzer/common/checker-manager')

function capture(checkerIds: string[], checkerPackIds: string[], Manager = CheckerManager) {
  const chunks: string[] = []
  const write = process.stdout.write
  process.stdout.write = ((chunk: string | Uint8Array) => {
    chunks.push(String(chunk))
    return true
  }) as typeof process.stdout.write
  try {
    const manager = new Manager({}, checkerIds, checkerPackIds)
    return { output: chunks.join(''), manager }
  } finally {
    process.stdout.write = write
  }
}

describe('Checker selection diagnostics', () => {
  it('explains how to select checkers', () => {
    const { output } = capture([], [])
    assert.match(output, /No checkers selected.*--checkerIds.*--checkerPackIds/)
  })

  it('distinguishes unknown IDs from an empty selection', () => {
    const { output } = capture(['missing'], [])
    assert.match(output, /No checkers matched.*--checkerIds/)
  })

  it('reports an unmatched pack once', () => {
    const { output } = capture([], ['missing'])
    assert.strictEqual(output.match(/No checkers matched.*--checkerPackIds/g)?.length, 1)
  })

  it('keeps a matched checker when other IDs are unknown', () => {
    const { output, manager } = capture(['missing', 'callgraph'], ['missing'])
    assert.ok(manager.registered_checkers.callgraph)
    assert.doesNotMatch(output, /No checkers|Failed to load a selected checker/)
  })

  it('reports a matched checker that did not register', () => {
    class EmptyManager extends CheckerManager {
      registerAllCheckers() {
        return []
      }
    }
    const { output } = capture(['callgraph'], [], EmptyManager)
    assert.match(output, /Failed to load a selected checker.*error log/)
  })

  it('distinguishes a loading error from a missing selection', () => {
    class BrokenManager extends CheckerManager {
      registerAllCheckers() {
        throw new Error('test load failure')
      }
    }
    const { output } = capture(['callgraph'], [], BrokenManager)
    assert.match(output, /Failed to load a selected checker.*error log/)
    assert.doesNotMatch(output, /No checkers/)
  })
})
