import * as assert from 'assert'
import { describe, it } from 'mocha'
import { Graph } from '../../src/util/graph'

function loc(file: string, start: number, end: number) {
  return { sourcefile: file, start: { line: start }, end: { line: end } }
}

describe('call graph definition index', () => {
  const a = loc('a.js', 2, 5)
  const b = loc('b.js', 2, 5)

  it('indexes existing definitions and nodes added during a build', () => {
    const graph = new Graph()
    graph.addNode('previous', { funcDef: { loc: a } })
    graph.withDefinitionIndex(undefined, () => {
      assert.ok(graph.hasDefinition(a))
      assert.ok(!graph.hasDefinition(b))
      assert.ok(!graph.hasDefinition(loc('a.js', 2, 6)))
      assert.ok(!graph.hasDefinition(loc('a.js', 3, 5)))
      graph.addNode('current', { funcDef: { loc: b } })
      assert.ok(graph.hasDefinition(b))
    })
  })

  it('keeps a definition until its last alias is replaced', () => {
    const graph = new Graph()
    graph.withDefinitionIndex(undefined, () => {
      graph.addNode('first', { funcDef: { loc: a } })
      graph.addNode('first', { funcDef: { loc: a } })
      graph.addNode('alias', { funcDef: { loc: a } })
      graph.addNode('first', { funcDef: { loc: b } })
      assert.ok(graph.hasDefinition(a))
      assert.ok(graph.hasDefinition(b))
      graph.addNode('alias', {})
      assert.ok(!graph.hasDefinition(a))
      assert.ok(graph.hasDefinition(b))
    })
  })

  it('resolves AST references once per insertion, including misses', () => {
    const graph = new Graph()
    let reads = 0
    const manager = {
      get(hash: string) {
        reads++
        return hash === 'known' ? { loc: a } : null
      },
    }
    graph.addNode('previous', { funcDefNodehash: 'known', funcDef: { loc: b } })
    graph.withDefinitionIndex(manager, () => {
      graph.addNode('external', { funcDefNodehash: 'unknown' })
      graph.addNode('partial', { funcDef: { loc: { sourcefile: 'a.js' } } })
      for (let i = 0; i < 100; i++) {
        assert.ok(graph.hasDefinition(a))
        assert.ok(!graph.hasDefinition(b))
        assert.ok(!graph.hasDefinition(undefined))
      }
      assert.strictEqual(reads, 2)
    })
  })

  it('drops the index after a failed build and reads the next AST manager', () => {
    const graph = new Graph()
    graph.addNode('price', { funcDefNodehash: 'hash' })
    assert.throws(() => graph.withDefinitionIndex(new Map([['hash', { loc: a }]]), () => {
      assert.ok(graph.hasDefinition(a))
      throw new Error('interrupted')
    }), /interrupted/)
    assert.ok(!graph.hasDefinition(a))
    graph.withDefinitionIndex(new Map([['hash', { loc: b }]]), () => {
      assert.ok(!graph.hasDefinition(a))
      assert.ok(graph.hasDefinition(b))
    })
    assert.ok(!graph.hasDefinition(b))
  })

  it('keeps a definition visible when nested analysis adds and replaces aliases', () => {
    const graph = new Graph()
    graph.withDefinitionIndex(undefined, () => {
      graph.addNode('outer', { funcDef: { loc: a } })
      graph.withDefinitionIndex(undefined, () => {
        graph.addNode('alias', { funcDef: { loc: a } })
        graph.addNode('outer', { funcDef: { loc: b } })
        assert.ok(graph.hasDefinition(a))
      })
      assert.ok(graph.hasDefinition(b))
      graph.addNode('alias', {})
      assert.ok(!graph.hasDefinition(a))
    })
    assert.ok(!graph.hasDefinition(b))
  })
})
