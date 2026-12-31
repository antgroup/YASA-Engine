import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
import { Graph } from '../../src/util/graph'

const { prettyPrint, getFclosEntryPointsUsingCallGraphByTargetNode, getAllEntryPointsUsingCallGraph } = require('../../src/checker/common/full-callgraph-file-entrypoint')

describe('call graph definition paths', () => {
  it('keeps calls to matching definitions in sibling modules separate', function () {
    this.timeout(30000)
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-cg-'))
    try {
      const app = path.join(root, 'app')
      const report = path.join(root, 'report')
      for (const region of ['east', 'west']) {
        fs.mkdirSync(path.join(app, region), { recursive: true })
        fs.writeFileSync(
          path.join(app, region, 'index.js'),
          `function ${region}Rate(n) { return n + 1; }\nexport function convert(n) { return ${region}Rate(n); }\n`
        )
      }
      fs.writeFileSync(
        path.join(app, 'main.js'),
        `import { convert as east } from './east/index.js'
import { convert as west } from './west/index.js'
function total(n) { return east(n) + west(n) }
total(1)
`
      )
      const cli = path.resolve(__dirname, '../../src/main.ts')
      execFileSync(process.execPath, [
        '--require', 'tsx/cjs', cli, app, '--language', 'javascript', '--dumpAllCG', '--report', report,
      ])
      const { nodes, edges } = JSON.parse(fs.readFileSync(path.join(report, 'callgraph.json'), 'utf8'))
      const calls = Object.values(edges) as { sourceNodeId: string; targetNodeId: string }[]
      const targets = (id: string) => calls.filter(e => e.sourceNodeId === id).map(e => e.targetNodeId)
      const total = Object.keys(nodes).find(id => nodes[id].funcDef?.name === 'total')
      assert.ok(total)
      const conversions = new Set(targets(total))
      assert.strictEqual(conversions.size, 2)
      for (const id of conversions) {
        const file = path.relative(app, nodes[id].funcDef.loc.sourcefile)
        assert.ok(id.includes(file.split(path.sep).join('/')))
        assert.ok(!id.includes(root))
        assert.deepStrictEqual(targets(id).map(key => nodes[key].funcDef.name), [`${path.dirname(file)}Rate`])
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })

  it('keeps double-dot prefixes in project directory names', () => {
    const config = require('../../src/config')
    const previous = config.maindir
    try {
      const root = path.resolve('project')
      config.maindir = root
      const id = (folder: string) => Graph.formatDefinitionLocation({
        sourcefile: path.join(root, folder, 'index.js'), start: { line: 2 }, end: { line: 4 },
      })
      assert.strictEqual(id('..north'), ' \\n[..north/index.js : 2_4]')
      assert.strictEqual(id('..south'), ' \\n[..south/index.js : 2_4]')
      assert.strictEqual(id('..'), ' \\n[index.js : 2_4]')
    } finally {
      config.maindir = previous
    }
  })

  it('finds the real root in an entry_point directory', function () {
    this.timeout(30000)
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-cg-roots-'))
    try {
      const app = path.join(root, 'app')
      const report = path.join(root, 'report')
      fs.mkdirSync(path.join(app, 'entry_point'), { recursive: true })
      fs.writeFileSync(path.join(app, 'entry_point/main.js'), `function convert(n) { return n * 2 }
export function total(n) { return convert(n) }
total(4)
`)
      execFileSync(process.execPath, [
        '--require', 'tsx/cjs', path.resolve(__dirname, '../../src/main.ts'), app,
        '--language', 'javascript', '--checkerIds', 'callchain_js', '--dumpEntrypoint', '--report', report,
      ])
      const { entryPoints } = JSON.parse(fs.readFileSync(path.join(report, 'entrypoints.json'), 'utf8'))
      const names = entryPoints.map((entry: { functionName: string }) => entry.functionName).filter(Boolean)
      assert.deepStrictEqual(names, ['total'])
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })

  it('follows callers in an entry_point directory during reverse lookup', () => {
    const graph = new Graph()
    const definition = (line: number) => ({
      funcSymbol: { ast: { fdef: { id: { name: line === 2 ? 'total' : 'convert' } } } },
      funcDef: { loc: { sourcefile: 'entry_point/main.js', start: { line }, end: { line } } },
    })
    const caller = graph.addNode('total \\n[entry_point/main.js : 2_2]', definition(2))
    const leaf = graph.addNode('convert \\n[entry_point/main.js : 1_1]', definition(1))
    graph.addEdge(graph.addNode('<__entry_point__>', {}), caller, {})
    graph.addEdge(caller, leaf, {})
    assert.deepStrictEqual(getAllEntryPointsUsingCallGraph(graph).map((entry: any) => entry.functionName), ['total'])
    assert.deepStrictEqual(getFclosEntryPointsUsingCallGraphByTargetNode(leaf.id, graph, []), [caller])
  })

  it('preserves relative paths in type-resolved calls', () => {
    const loc = { sourcefile: 'east/index.js', start: { line: 2 }, end: { line: 3 } }
    const id = prettyPrint(null, { name: 'convert', loc }, null, '', '', '')
    assert.strictEqual(id, 'convert \\n[east/index.js : 2_3]')
  })

  it('keeps real paths containing entry_point while dropping synthetic edges', () => {
    const graph = new Graph()
    const root = graph.addNode('<__entry_point__>', {})
    const caller = graph.addNode('total \\n[entry_point/main.js : 1_3]', {})
    const target = graph.addNode('convert', {})
    graph.addEdge(root, caller, {})
    graph.addEdge(caller, target, {})
    const { nodes, edges } = graph.dumpGraph()
    assert.deepStrictEqual(Object.keys(nodes), [caller.id, target.id])
    assert.deepStrictEqual(Object.values(edges).map(edge => edge.sourceNodeId), [caller.id])
  })
})
