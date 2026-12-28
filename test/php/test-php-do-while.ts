import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

const PhpAnalyzer = require('../../src/engine/analyzer/php/common/php-analyzer')

describe('PHP do-while', function () {
  this.timeout(30000)

  // The call graph deduplicates edges. Observe the order and number of visits separately.
  function visits(post: boolean, tests: unknown[], signal?: string) {
    const analyzer = Object.create(PhpAnalyzer.prototype)
    const loop = { isPostTest: post, body: {}, test: {} }
    const stack = [{}]
    const events: string[] = []
    analyzer.processInstruction = (_scope: unknown, node: unknown) => {
      assert.equal(stack[1], loop)
      if (node === loop.body) {
        events.push('body')
        if (signal) analyzer[signal] = true
      } else {
        assert.equal(node, loop.test)
        assert.ok(!analyzer._continueSignal)
        events.push('test')
        const value = tests.shift()
        return value === undefined ? {} : { type: 'Literal', value }
      }
    }
    analyzer.processWhileStatement({}, loop, { einfo: { loop_stack: stack } })
    assert.equal(stack.length, 1)
    assert.ok(!analyzer._breakSignal && !analyzer._continueSignal)
    return events
  }

  it('checks once after a normal or continued first iteration', () => {
    for (const signal of [undefined, '_continueSignal']) {
      assert.deepEqual(visits(true, [false], signal), ['body', 'test'], 'first check')
    }
  })

  it('checks after each body within the two-iteration limit', () => {
    for (const value of [true, undefined]) {
      assert.deepEqual(visits(true, [value, value]), ['body', 'test', 'body', 'test'], 'bounded order')
    }
  })

  it('treats the PHP string zero as false', () => {
    assert.deepEqual(visits(true, ['0']), ['body', 'test'], 'string zero')
  })

  it('keeps the pre-test order for while', () => {
    assert.deepEqual(visits(false, [true, false]), ['test', 'body', 'test'])
  })

  const cases: [string, string, string[]][] = [
    ['once', 'do { hit(); } while (false); done1();', ['done1', 'hit']],
    ['while', 'while (false) { hit(); } done1();', ['done1']],
    ['break', 'do { hit(); break; } while (check1()); done1();', ['done1', 'hit']],
    ['continue', 'do { hit(); continue; miss(); } while (check1());', ['check1', 'hit']],
    ['return', 'do { hit(); return; } while (check1());', ['hit']],
    ['bare', 'do return hit(); while (check1());', ['hit']],
    ['both', 'do { if (getenv("FLAG")) return; else return hit(); } while (check1());', ['hit']],
    ['partial', 'do { if (getenv("FLAG")) return; hit(); } while (check1());', ['check1', 'hit']],
    ['conditionalBreak', 'do { if (getenv("FLAG")) break; hit(); } while (check1());', ['check1', 'hit']],
    ['conditionalThrow', 'do { if (getenv("FLAG")) throw new Exception(); hit(); } while (check1());', ['check1', 'hit']],
    ['throw', 'try { do { hit(); throw new Exception(); } while (check1()); } catch (Exception $e) { done1(); }', ['done1', 'hit']],
    ['nested', 'do { do { hit(); break; } while (miss()); } while (check1());', ['check1', 'hit']],
    ['nestedBreak', 'do { do { break; } while (miss()); return hit(); } while (check1());', ['hit']],
    ['nestedContinue', 'do { do { continue; } while (check1()); return hit(); } while (miss());', ['check1', 'hit']],
    ['unreachable', 'do { return hit(); continue; } while (check1());', ['hit']],
    ['bypass', 'do { continue; return; } while (check1()); done1();', ['check1', 'done1']],
    ['dynamicBool', '$key = "1"; $$key = false; do { if (${true}) return; hit(); } while (check1());', ['check1', 'hit']],
    ['dynamicNumber', '$key = "1"; $$key = false; do { if (${1}) return; hit(); } while (check1());', ['check1', 'hit']],
    ['outside', 'do { return hit(); } while (check1()); /* goto */', ['hit']],
    ['literal', 'do { if (true) return hit(); } while (check1());', ['hit']],
    ['yield', 'do { yield hit(); } while (check1());', ['check1', 'hit']],
    ['jump', 'do { goto end; return; end: hit(); } while (check1());', ['check1', 'hit']],
  ]
  const calls = new Map<string, Set<string>>()
  before(() => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-do-'))
    try {
      const input = path.join(root, 'input')
      const report = path.join(root, 'report')
      fs.mkdirSync(input)
      const source = [
        '<?php',
        'function hit() {} function miss() {} function done1() {} function check1() { return false; }',
        ...cases.map(([id, body]) => `function run_${id}() { ${body} }`),
        ...cases.map(([id]) => id === 'yield' ? 'foreach (run_yield() as $item) {}' : `run_${id}();`),
      ]
      fs.writeFileSync(path.join(input, 'loops.php'), source.join('\n'))
      execFileSync(process.execPath, [
        '--require', 'tsx/cjs', path.resolve(__dirname, '../../src/main.ts'),
        input, '--language', 'php', '--dumpCG', '--report', report,
        '--ruleConfigFile', path.resolve(__dirname, '../../resource/example-rule-config/rule_config_php.json'),
        '--checkerPackIds', 'callchain-php',
      ])
      const graph = JSON.parse(fs.readFileSync(path.join(report, 'callgraph.json'), 'utf8'))
      for (const edge of Object.values(graph.edges) as { sourceNodeId: string; targetNodeId: string }[]) {
        const from = graph.nodes[edge.sourceNodeId].funcDef?.name
        const to = graph.nodes[edge.targetNodeId].funcDef?.name
        if (!['hit', 'miss', 'done1', 'check1'].includes(to)) continue
        if (!calls.has(from)) calls.set(from, new Set())
        calls.get(from)!.add(to)
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })

  for (const [id, body, expected] of cases) {
    it(body, () => assert.deepEqual(Array.from(calls.get(`run_${id}`) || []).sort(), expected, 'loop calls'))
  }
})
