import * as assert from 'assert'
import * as path from 'path'
import { before, describe, it } from 'mocha'

const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const { makeFullCallGraph } = require('../../src/checker/common/full-callgraph-file-entrypoint')
const config = require('../../src/config')

function collectTargets(source: string) {
  const targets = new Map<number, Array<number | undefined>>()
  const analyzer = new JsAnalyzer({ language: 'javascript', checkerIds: ['callgraph'], printers: [] })
  analyzer.preProcess4SingleFile(source, path.join(__dirname, 'entry.ts'))
  const { dumpAllCG, loadDefaultRule, loadExternalRule, makeAllCG } = config
  try {
    config.dumpAllCG = true
    makeFullCallGraph(analyzer)
  } finally {
    Object.assign(config, { dumpAllCG, loadDefaultRule, loadExternalRule, makeAllCG })
  }
  const { nodes, edges } = analyzer.ainfo.callgraph.dumpGraph(analyzer.astManager, analyzer.symbolTable)
  type Edge = { callSite: { loc: { start: { line: number } } }; targetNodeId: string }
  for (const edge of Object.values(edges) as Edge[]) {
    const line = edge.callSite.loc.start.line
    const target = nodes[edge.targetNodeId].funcDef?.loc.start.line
    targets.set(line, [...(targets.get(line) || []), target])
  }
  return targets
}

describe('JavaScript full call graph with class instance arguments', function () {
  this.timeout(15000)

  const source = `class FileWriter { write() { return 1 } }
class BufferWriter { write() { return 2 } }
class Unused { write() { return 3 } }
function send(n: number, writer: FileWriter | BufferWriter) {
  writer.write()
  if (n > 0) send(n - 1, writer)
}
function forward(w: FileWriter) {
  send(1, w)
}
function run() {
  forward(new FileWriter())
  send(1, new BufferWriter())
  send(1, new BufferWriter())
}
function unknown(writer: any) {
  writer.write()
}
function callerFirst() {
  consume(new FileWriter())
}
function consume(writer: FileWriter) {
  writer.write()
}`

  let targets: ReturnType<typeof collectTargets>
  before(() => {
    targets = collectTargets(source)
  })

  it('finds direct and forwarded instances without matching unrelated methods by name', () => {
    assert.deepStrictEqual(targets.get(5)?.sort(), [1, 2])
  })

  it('preserves the recursive edge and repeated call sites', () => {
    for (const line of [6, 9, 13, 14]) assert.deepStrictEqual(targets.get(line), [4])
  })

  it('keeps the unresolved call when no instance reaches the parameter', () => {
    assert.deepStrictEqual(targets.get(17), [undefined])
  })

  it('keeps just the resolved method when the caller is visited first', () => {
    assert.deepStrictEqual(targets.get(23), [1])
  })
})

describe('JavaScript full call graph with callback arguments', function () {
  this.timeout(15000)

  const source = `function inc(x: number) { return x + 1 }
const dec = (x: number) => x - 1
function invokeAt(x: number, fn: (v: number) => number) {
  return fn(x)
}
function relay(fn: (v: number) => number) {
  return invokeAt(3, fn)
}
function start() {
  relay(inc)
  const alias = dec
  invokeAt(2, alias)
  invokeAt(4, alias)
}
function unknown(cb: () => void) {
  cb()
}
function keep(fn: () => number) {
  return fn
}
function passOnly() {
  function inc() { return 42 }
  return keep(inc)
}
function callerFirst() {
  repeat(1, inc)
}
function repeat(n: number, cb: (x: number) => number) {
  if (n > 0) repeat(n - 1, cb)
  return cb(n)
}
function passToUnknown(sink: (fn: typeof inc) => void) {
  sink(inc)
}`

  let targets: ReturnType<typeof collectTargets>
  before(() => {
    targets = collectTargets(source)
  })

  it('resolves forwarded functions and aliased arrows at the callback invocation', () => {
    assert.deepStrictEqual(targets.get(4)?.sort(), [1, 2])
    assert.deepStrictEqual(targets.get(7), [3])
    assert.deepStrictEqual(targets.get(10), [6])
    for (const line of [12, 13]) assert.deepStrictEqual(targets.get(line), [3])
  })

  it('keeps a symbolic target when no callback is supplied', () => {
    assert.deepStrictEqual(targets.get(16), [undefined])
  })

  it('does not call a function merely passed through or returned', () => {
    assert.strictEqual(targets.has(19), false)
    assert.deepStrictEqual(targets.get(23), [18])
  })

  it('preserves the recursive call and resolves the callback with the caller first', () => {
    assert.deepStrictEqual(targets.get(29), [28])
    assert.deepStrictEqual(targets.get(30), [1])
  })

  it('keeps the unknown outer call when a synthetic callback shares its site', () => {
    assert.deepStrictEqual(targets.get(33)?.sort(), [1, undefined])
  })
})
