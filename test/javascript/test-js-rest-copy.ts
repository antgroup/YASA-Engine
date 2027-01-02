import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('JavaScript object rest', function () {
  const targets = new Map<string, string[]>()

  before(function () {
    this.timeout(60000)
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'js-rest-'))
    try {
      const input = path.join(dir, 'input')
      const report = path.join(dir, 'report')
      fs.mkdirSync(input)
      fs.writeFileSync(path.join(input, 'demo.js'), `
        function left() {}
        function right() {}
        function third() {}
        function sourceKey() { const src = {x:left}; const {x,...rest} = src; rest.x = third; src.x() }
        function retained() { const src = {x:left,y:right}; const {x,...rest} = src; src.x() }
        function excluded() { const src = {x:left,y:right}; const {x,...rest} = src; rest.x?.() }
        function quoted() { const src = {'x':left}; const {'x':out,...rest} = src; rest.x?.() }
        function numeric() { const src = {1:left}; const {1:out,...rest} = src; rest[1]?.() }
        function dotted() { const src = {'a.b':left,a:{b:right}}; const {'a.b':out,...rest} = src; rest['a.b']?.(); rest.a.b() }
        function sourceWrite() { const src = {x:left,y:right}; const {x,...rest} = src; rest.y = third; src.y() }
        function copyWrite() { const src = {x:left,y:right}; const {x,...rest} = src; src.y = third; rest.y() }
        function nested() { const src = {n:{f:left}}; const {...rest} = src; rest.n.f = right; src.n.f() }
        function alias() { const src = {y:right}; const rest = src; rest.y = third; src.y() }
        sourceKey()
        retained()
        excluded()
        quoted()
        numeric()
        dotted()
        sourceWrite()
        copyWrite()
        nested()
        alias()
      `)
      execFileSync(process.execPath, [
        '-r', 'tsx/cjs', 'src/main.ts', input, '--language', 'javascript', '--dumpAllCG', '--report', report,
      ], { cwd: path.resolve(__dirname, '../..') })
      const graph = JSON.parse(fs.readFileSync(path.join(report, 'callgraph.json'), 'utf8'))
      const name = (id: string) => graph.nodes[id].funcDef?.name
      for (const edge of Object.values(graph.edges) as { sourceNodeId: string; targetNodeId: string }[]) {
        const caller = name(edge.sourceNodeId)
        const callee = name(edge.targetNodeId)
        if (['left', 'right', 'third'].includes(callee)) targets.set(caller, [...(targets.get(caller) || []), callee])
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('keeps excluded keys on the source only', () => {
    assert.deepStrictEqual(targets.get('sourceKey'), ['left'], 'empty rest changed the source')
    assert.deepStrictEqual(targets.get('retained'), ['left'])
    assert.deepStrictEqual(targets.get('excluded') || [], [])
  })

  it('excludes literal keys without splitting dotted names', () => {
    assert.deepStrictEqual(targets.get('quoted') || [], [], 'quoted key was not excluded')
    assert.deepStrictEqual(targets.get('numeric') || [], [])
    assert.deepStrictEqual(targets.get('dotted'), ['right'])
  })

  it('isolates top-level writes in both directions', () => {
    assert.deepStrictEqual(targets.get('sourceWrite'), ['right'], 'rest write changed the source')
    assert.deepStrictEqual(targets.get('copyWrite'), ['right'])
  })

  it('shares nested values and ordinary aliases', () => {
    assert.deepStrictEqual(targets.get('nested'), ['right'])
    assert.deepStrictEqual(targets.get('alias'), ['third'])
  })
})
