import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

function loc(line: number, column = 0, sourcefile = 'demo.php') {
  return { sourcefile, start: { line, column } }
}

function node(name: string, line: number, file?: string) {
  return { funcDef: { name, loc: loc(line, 0, file) } }
}

const nodes = { demo: node('demo', 4), one: node('one', 2), two: node('two', 3) }

function call(targetNodeId: string, column = 29) {
  return { sourceNodeId: 'demo', targetNodeId, callSite: { loc: loc(4, column) } }
}

function run(before: unknown, after: unknown) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'graph diff-'))
  try {
    const files = [before, after].map((graph, index) => {
      const file = path.join(dir, index + '.json')
      fs.writeFileSync(file, JSON.stringify(graph))
      return file
    })
    const args = ['-r', 'tsx/cjs', path.join(__dirname, 'diff.ts'), ...files]
    const result = spawnSync(process.execPath, args, { encoding: 'utf8' })
    assert.strictEqual(fs.readFileSync(files[0], 'utf8'), JSON.stringify(before))
    assert.strictEqual(fs.readFileSync(files[1], 'utf8'), JSON.stringify(after))
    return result
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

function compare(before: unknown, after: unknown) {
  const result = run(before, after)
  assert.strictEqual(result.status, 0, result.stderr)
  return JSON.parse(result.stdout)
}

describe('call graph diff', function () {
  this.timeout(10000)

  it('finds a retargeted call among unchanged calls to both functions', () => {
    const shared = { a: call('one', 17), b: call('two', 23) }
    const before = { nodes, edges: { ...shared, c: call('one') } }
    const after = { nodes, edges: { ...shared, c: call('two') } }
    const diff = compare(before, after)
    const change = { caller: nodes.demo.funcDef, site: loc(4, 29), count: 1, warnings: [] }
    assert.deepStrictEqual(diff.removed, [{ ...change, target: nodes.one.funcDef }])
    assert.deepStrictEqual(diff.added, [{ ...change, target: nodes.two.funcDef }])
  })

  it('ignores graph IDs and order but counts duplicate occurrences', () => {
    const before = { nodes, edges: { a: call('one'), b: call('one'), c: call('one') } }
    const after = { nodes: { demo: nodes.demo, x: nodes.one }, edges: { z: call('x') } }
    const diff = compare(before, after)
    assert.deepStrictEqual(diff.added, [])
    assert.strictEqual(diff.removed.length, 1)
    assert.strictEqual(diff.removed[0].count, 2)
    assert.deepStrictEqual(diff.removed[0].warnings, ['duplicate'])
    const reordered = { nodes: after.nodes, edges: { z: call('x'), y: call('x'), x: call('x') } }
    const empty = { added: [], removed: [], unmatched: { before: [], after: [] } }
    assert.deepStrictEqual(compare(before, reordered), empty)
    assert.deepStrictEqual(compare(before, before), empty)
  })

  it('includes the caller definition and the call column in the identity', () => {
    const before = { nodes, edges: { a: call('one', 0), b: call('two') } }
    const after = {
      nodes: { ...nodes, other: node('demo', 8) },
      edges: { a: call('one', 1), b: { ...call('two'), sourceNodeId: 'other' } },
    }
    const diff = compare(before, after)
    assert.strictEqual(diff.removed.length, 2)
    assert.strictEqual(diff.added.length, 2)
    assert.ok(diff.added.some((edge: { site: ReturnType<typeof loc> }) => edge.site.start.column === 1))
    assert.ok(diff.added.some((edge: { caller: typeof nodes.demo.funcDef }) => edge.caller.loc.start.line === 8))
  })

  it('distinguishes same-named definitions in sibling directories', () => {
    const defs = { demo: nodes.demo, a: node('run', 2, 'a/mod.ts'), b: node('run', 2, 'b/mod.ts') }
    const diff = compare({ nodes: defs, edges: { e: call('a', 0) } }, { nodes: defs, edges: { e: call('b', 0) } })
    assert.deepStrictEqual(diff.removed[0].target, defs.a.funcDef)
    assert.deepStrictEqual(diff.added[0].target, defs.b.funcDef)
    assert.deepStrictEqual(diff.added[0].warnings, ['same-name'])
  })

  it('separates missing definitions, dangling references and incomplete sites', () => {
    const graph = {
      nodes: { ...nodes, external: { funcDef: '' } },
      edges: {
        a: call('external'),
        b: call('missing'),
        c: { ...call('one'), callSite: { loc: '' } },
        d: { ...call('two'), callSite: { loc: { sourcefile: 'demo.php', start: { line: 4 } } } },
      },
    }
    const diff = compare(graph, { nodes: {}, edges: {} })
    assert.deepStrictEqual(diff.removed, [])
    assert.deepStrictEqual(diff.added, [])
    assert.deepStrictEqual(diff.unmatched.before, ['a', 'b', 'c', 'd'])
    assert.deepStrictEqual(diff.unmatched.after, [])
  })

  it('rejects invalid graph containers without printing a partial diff', () => {
    const result = run({ nodes, edges: {} }, { nodes, edges: [] })
    assert.strictEqual(result.status, 1)
    assert.strictEqual(result.stdout, '')
    assert.match(result.stderr, /Expected nodes and edges/)
  })
})
