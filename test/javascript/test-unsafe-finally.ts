import * as assert from 'assert'
import { describe, it } from 'mocha'
import type { CompileUnit } from '../../src/types/uast'

const { parseSingleFile } = require('../../src/engine/parser/javascript/js-ast-builder')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const Checker = require('../../src/checker/quality/js-unsafe-finally-checker')

type Position = { line: number; column: number }
type Site = { kind: string; start: Position; label?: string }
type Finding = Site & {
  checkerId: string
  sourcefile: string
  tryStart: Position
  finallyStart: Position
  pendingExits: Site[]
}

function check(source: string, sourcefile = 'job.js'): Finding[] {
  const manager = new ResultManager()
  const astNode: CompileUnit = parseSingleFile(source, { sourcefile })
  assert.ok(astNode, 'fixture must parse')
  new Checker(manager).triggerAtStartOfAnalyze({ fileManager: { [sourcefile]: { astNode } } })
  return manager.getFindings().quality
}

describe('js_unsafe_finally', () => {
  it('reports an exported TypeScript function once and links the original exits from try and catch', () => {
    const findings = check(
      `export function status(ok: boolean) {
  try {
    if (ok) return 1
    throw new Error()
  } catch {
    return 2
  } finally {
    return 3
  }
}`,
      'status.ts'
    )
    assert.strictEqual(findings.length, 1)
    const [finding] = findings
    assert.strictEqual(finding.checkerId, 'js_unsafe_finally')
    assert.strictEqual(finding.sourcefile, 'status.ts')
    assert.strictEqual(finding.kind, 'return')
    assert.deepStrictEqual(finding.start, { line: 8, column: 5 })
    assert.deepStrictEqual(finding.tryStart, { line: 2, column: 3 })
    assert.deepStrictEqual(finding.finallyStart, { line: 7, column: 13 })
    assert.deepStrictEqual(finding.pendingExits, [
      { kind: 'return', start: { line: 3, column: 13 } },
      { kind: 'return', start: { line: 6, column: 5 } },
    ])
  })

  it('distinguishes a throw caught inside finally from a rethrow that escapes it', () => {
    const findings = check(`try { throw original } finally {
  try { throw local } catch (err) { throw err }
}`)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].kind, 'throw')
    assert.deepStrictEqual(findings[0].start, { line: 2, column: 37 })
    assert.deepStrictEqual(findings[0].pendingExits, [{ kind: 'throw', start: { line: 1, column: 7 } }])
  })

  it('reports the inner finally even if its exception is caught before leaving the outer one', () => {
    const findings = check(`try { run() } finally {
  try {
    try { throw original } finally { throw replacement }
  } catch {}
}`)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].finallyStart.line, 3)
    assert.strictEqual(findings[0].pendingExits[0].kind, 'throw')
  })

  it('resolves break and continue against different targets in a switch inside a loop', () => {
    const findings = check(`while (ready) {
  try { run() } finally {
    switch (mode) {
      case 1: break
      case 2: continue
    }
    break
  }
}`)
    assert.deepStrictEqual(
      findings.map((f) => [f.kind, f.start.line]),
      [
        ['continue', 5],
        ['break', 7],
      ]
    )
    assert.deepStrictEqual(findings[0].pendingExits, [])
  })

  it('matches nested labels and keeps the label of an interrupted jump', () => {
    const findings = check(`outer: for (;;) {
  try { break outer } finally {
    local: { break local }
    first: second: for (const x of items) {
      if (x) break first
      if (skip) continue second
      continue outer
    }
  }
}`)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].label, 'outer')
    assert.strictEqual(findings[0].start.line, 7)
    assert.deepStrictEqual(findings[0].pendingExits, [{ kind: 'break', start: { line: 2, column: 9 }, label: 'outer' }])
  })

  it('ignores jumps that stay inside finally and generator suspension', () => {
    assert.deepStrictEqual(
      check(`function* items() {
      try { yield 0 } finally {
        for (let i = 0; i < 2; i++) { if (i) continue; break }
        for (const x of xs) { if (x) break; continue }
        do { continue } while (false)
        yield 1
        yield* xs
      }
    }`),
      []
    )
  })

  it('isolates nested functions while checking their own finally blocks and class static blocks', () => {
    const findings = check(`function job() {
  try { run() } finally {
    const cb = () => { try { work() } finally { return 1 } }
    function deferred() { throw later }
    class Worker {
      close() { return 2 }
      static { throw now }
    }
  }
}`)
    assert.deepStrictEqual(
      findings.map((f) => [f.kind, f.start.line, f.tryStart.line]),
      [
        ['return', 3, 3],
        ['throw', 7, 2],
      ]
    )
  })

  it('stops propagation when a nested finally replaces every pending path', () => {
    for (const cleanup of ['return 2', 'if (ok) return 2; else throw error']) {
      const findings = check(`function f(ok) {
        try {
          try { return 1 }
          finally { ${cleanup} }
        } finally { return 3 }
      }`)
      const outer = findings.find((f) => f.start.line === 5)!
      assert.deepStrictEqual(
        outer.pendingExits.map((e) => e.start.line),
        cleanup === 'return 2' ? [4] : [4, 4]
      )
    }
  })

  it('keeps an earlier return when the inner finally can fall through', () => {
    const findings = check(`function f(ok) {
      try {
        try { return 1 }
        finally { if (ok) return 2 }
      } finally { throw error }
    }`)
    assert.deepStrictEqual(
      findings[1].pendingExits.map((e) => e.start.line),
      [3, 4]
    )
  })

  it('reports a transfer crossing two finally blocks once at the nearest boundary', () => {
    const findings = check(`function f() {
      try { run() } finally {
        try { cleanup() } finally { return 0 }
      }
    }`)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].finallyStart.line, 3)
  })
})
