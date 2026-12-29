import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
import { buildFunctionFlows } from '../../src/engine/analyzer/javascript/flow/function-flow'

const { parseSingleFile } = require('../../src/engine/parser/javascript/js-ast-builder')
type Flow = ReturnType<typeof buildFunctionFlows>[number]

function analyze(code: string) {
  return buildFunctionFlows(parseSingleFile(code, { sourcefile: 'demo.ts' }), code)
}

// Compare source locations so changes to node or block numbering do not affect the tests.
function definitions(flow: Flow, variable: string, useLine: number) {
  const lines = new Map(flow.nodes.map((node) => [node.id, node.loc.start.line]))
  return flow.dataEdges
    .filter((edge) => edge.variable === variable && lines.get(edge.to) === useLine)
    .map((edge) => lines.get(edge.from)!)
    .sort((a, b) => a - b)
}

function blockAt(flow: Flow, line: number) {
  const node = flow.nodes.find((node) => node.loc.start.line === line)
  assert.ok(node, `missing node on line ${line}`)
  const block = flow.blocks.find((block) => block.nodes.includes(node.id))
  assert.ok(block, `missing block for line ${line}`)
  return block.id
}

describe('JS/TS function flow', () => {
  it('merges both branches at a use and kills the overwritten definition', () => {
    const [flow] = analyze(`function choose(flag: boolean) {
  let value = 0
  if (flag) {
    value = 1
  } else {
    value = 2
  }
  return value
}`)
    const condition = blockAt(flow, 3)
    const branches = flow.controlEdges.filter((edge) => edge.from === condition)
    assert.strictEqual(branches.find((edge) => edge.kind === 'true')?.to, blockAt(flow, 4))
    assert.strictEqual(branches.find((edge) => edge.kind === 'false')?.to, blockAt(flow, 6))
    assert.deepStrictEqual(definitions(flow, 'flag', 3), [1])
    assert.deepStrictEqual(definitions(flow, 'value', 8), [4, 6])
  })

  it('routes continue through the for update and carries definitions across iterations', () => {
    const [flow] = analyze(`function sum(limit) {
  let total = 0
  for (let i = 0;
       i < limit;
       i++) {
    if (i === 1) continue
    total += i
  }
  return total
}`)
    const jump = flow.controlEdges.find((edge) => edge.kind === 'continue')
    assert.strictEqual(jump?.to, blockAt(flow, 5))
    assert.deepStrictEqual(definitions(flow, 'i', 4), [3, 5])
    assert.deepStrictEqual(definitions(flow, 'total', 7), [2, 7])
    assert.deepStrictEqual(definitions(flow, 'total', 9), [2, 7])
  })

  it('ends a returning branch without visiting dead statements or leaking definitions', () => {
    const [flow] = analyze(`function early(value, done) {
  if (done) {
    value = 1
    return value
    value = 2
  }
  return value
}`)
    assert.ok(!flow.nodes.some((node) => node.loc.start.line === 5))
    const returned = blockAt(flow, 4)
    const outgoing = flow.controlEdges.filter((edge) => edge.from === returned)
    assert.deepStrictEqual(
      outgoing.map((edge) => edge.to),
      [flow.exit]
    )
    assert.deepStrictEqual(definitions(flow, 'value', 4), [3])
    assert.deepStrictEqual(definitions(flow, 'value', 7), [1])
  })

  it('keeps nested functions and shadowed block bindings separate', () => {
    const flows = analyze(`export function outer(value) {
  function inner(value) {
    return value
  }
  {
    let value = 1
    inner(value)
  }
  return value
}`)
    assert.deepStrictEqual(flows.map((flow) => flow.name).sort(), ['inner', 'outer'])
    const outer = flows.find((flow) => flow.name === 'outer')!
    const inner = flows.find((flow) => flow.name === 'inner')!
    assert.deepStrictEqual(definitions(inner, 'value', 3), [2])
    assert.ok(!outer.nodes.some((node) => node.loc.start.line === 3))
    assert.deepStrictEqual(definitions(outer, 'value', 7), [6])
    assert.deepStrictEqual(definitions(outer, 'value', 9), [1])
  })

  it('reads a computed key but does not treat a static property name as a local', () => {
    const [flow] = analyze(`function prices(item, price) {
  const fixed = item.price
  return fixed + item[price]
}`)
    assert.deepStrictEqual(definitions(flow, 'price', 2), [])
    assert.deepStrictEqual(definitions(flow, 'price', 3), [1])
    assert.deepStrictEqual(definitions(flow, 'fixed', 3), [2])
  })

  it('uses the new field value until its owner is replaced', () => {
    const [flow] = analyze(`function reprice(item, price) {
  item.price = price
  item.price += 1
  const saved = item.price
  item = { price: 0 }
  return saved + item.price
}`)
    assert.deepStrictEqual(definitions(flow, 'price', 2), [1])
    assert.deepStrictEqual(definitions(flow, 'item.price', 3), [2])
    assert.deepStrictEqual(definitions(flow, 'item.price', 4), [3])
    assert.deepStrictEqual(definitions(flow, 'item.price', 6), [])
    assert.deepStrictEqual(definitions(flow, 'item', 6), [5])
  })

  it('follows switch fallthrough in one lexical scope and honors break', () => {
    const [flow] = analyze(`function select(mode, value) {
  var value
  switch (mode) {
    case 1: let delta = value
    case 2: value = mode === 1 ? delta : value; break
    default: value = 0
  }
  return value
}`)
    assert.deepStrictEqual(definitions(flow, 'value', 4), [1])
    assert.deepStrictEqual(definitions(flow, 'delta', 5), [4])
    assert.deepStrictEqual(definitions(flow, 'value', 8), [5, 6])
    assert.strictEqual(flow.controlEdges.find((edge) => edge.kind === 'break')?.to, blockAt(flow, 8))
  })

  it('keeps the zero-iteration path in a for-of loop but not in a do-while', () => {
    const [flow] = analyze(`function count(values) {
  let total = 0
  for (const value of values) {
    total += value
  }
  do {
    total++
  } while (total < 5)
  return total
}`)
    assert.deepStrictEqual(definitions(flow, 'value', 4), [3])
    assert.deepStrictEqual(definitions(flow, 'total', 7), [2, 4, 7])
    assert.deepStrictEqual(definitions(flow, 'total', 9), [7])
  })

  it('omits unreachable loop exits and identifies unsupported constructs', () => {
    const [stop, guarded] = analyze(`function stop() {
  for (;;) { throw new Error() }
  return 1
}
function guarded() { try { return 1 } finally { done() } }`)
    assert.deepStrictEqual(
      stop.controlEdges.filter((edge) => edge.to === stop.exit).map((edge) => edge.kind),
      ['throw']
    )
    assert.ok(!stop.nodes.some((node) => node.type === 'ReturnStatement'))
    assert.deepStrictEqual(
      guarded.unsupported.map((item) => item.type),
      ['TryStatement']
    )
  })
})

describe('function flow CLI', function () {
  this.timeout(30000)
  function run(input: string, report: string) {
    return spawnSync(
      process.execPath,
      ['--require', 'tsx/cjs', 'src/main.ts', '--sourcePath', input, '--dumpFunctionFlow', '--report', report],
      { cwd: path.resolve(__dirname, '../..'), encoding: 'utf8', timeout: 20000 }
    )
  }

  it('maps distinct same-line instructions to their UAST columns without loading a checker', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-flow-'))
    const input = path.join(dir, 'double.ts')
    const report = path.join(dir, 'result', 'graph.json')
    const code = 'const double = (n: number) => { let y = n; y += n; return y }'
    fs.writeFileSync(input, code)
    const result = run(input, report)
    assert.strictEqual(result.status, 0, result.stderr + result.stdout)
    const dump = JSON.parse(fs.readFileSync(report, 'utf8'))
    assert.strictEqual(dump.file, input)
    const [flow]: Flow[] = dump.functions
    assert.strictEqual(flow.name, 'double')
    const read = flow.nodes.find((node) => node.type === 'ReturnStatement')!
    const edge = flow.dataEdges.find((item) => item.to === read.id && item.variable === 'y')!
    const write = flow.nodes.find((node) => node.id === edge.from)!
    assert.strictEqual(write.loc.start.column, code.indexOf('y +=') + 1)
    assert.strictEqual(read.loc.start.column, code.indexOf('return') + 1)
  })

  it('rejects a report path equal to the input without changing it', () => {
    const input = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-flow-')), 'input.js')
    const code = 'function answer() { return 42 }'
    fs.writeFileSync(input, code)
    assert.strictEqual(run(input, input).status, 10)
    assert.strictEqual(fs.readFileSync(input, 'utf8'), code)
  })
})
