import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { after, before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

const cases: [string, string, string[], string?][] = [
  ['single', '!true', ['no']],
  ['double', '!!true', ['yes']],
  ['zeroString', '!"0"', ['yes']],
  ['nonempty', '!"false"', ['no']],
  ['twoZeros', '!"00"', ['no']],
  ['empty', '!""', ['yes']],
  ['zero', '!0', ['yes']],
  ['nullValue', '!null', ['yes']],
  ['call', '!giveFalse()', ['yes']],
  ['assigned', '$flag', ['yes'], '$flag = !second(true, false);'],
  ['unknown', '!getenv("FLAG")', ['no', 'yes']],
  ['nestedUnknown', '!!getenv("FLAG")', ['no', 'yes']],
  ['serverField', '!$_SERVER["HTTPS"]', ['no', 'yes']],
  ['plain', 'false', ['no']],
]

describe('PHP negated if conditions', function () {
  this.timeout(30000)
  let root: string
  const targets = new Map<string, Set<string>>()

  after(() => {
    if (root) fs.rmSync(root, { recursive: true, force: true })
  })

  before(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-negation-'))
    const input = path.join(root, 'input')
    const report = path.join(root, 'report')
    fs.mkdirSync(input)
    const source = [
      '<?php',
      'function yes() {}',
      'function no() {}',
      'function giveFalse() { return false; }',
      'function second($a, $b) { return $b; }',
      'function asInt(): int { return "00"; }',
      'function intArg(int $v) { return $v; }',
      'function rest(...$args) { return $args; }',
      'function afterUpdate() { $i = 0; $i++; if (!$i) yes(); else no(); }',
      'function castResult() { if (!asInt()) yes(); else no(); }',
      'function castArg() { if (!intArg("00")) yes(); else no(); }',
      'function separator() { if (!1_000) yes(); else no(); }',
      'function variadic() { if (!rest(false)) yes(); else no(); }',
      'afterUpdate(); castResult(); castArg(); separator(); variadic();',
      ...cases.map(([id, condition, , setup = '']) =>
        `function check_${id}() { ${setup} if (${condition}) yes(); else no(); }`
      ),
      ...cases.map(([id]) => `check_${id}();`),
    ]
    fs.writeFileSync(path.join(input, 'conditions.php'), source.join('\n'))

    // Run once in a separate process so the graph is flushed and CLI options stay local.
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
      if (to !== 'yes' && to !== 'no') continue
      if (!targets.has(from)) targets.set(from, new Set())
      targets.get(from)!.add(to)
    }
  })

  for (const [id, condition, expected, setup] of cases) {
    it(`${setup ? setup + ' ' : ''}if (${condition})`, () => {
      assert.deepEqual(Array.from(targets.get(`check_${id}`) || []).sort(), expected)
    })
  }

  // Allow more precise evaluation in the future, but never drop the branch PHP takes.
  const reachable = [
    ['afterUpdate', 'no'],
    ['castResult', 'yes'],
    ['castArg', 'yes'],
    ['separator', 'no'],
    ['variadic', 'no'],
  ]
  for (const [caller, target] of reachable) {
    it(`keeps ${caller} -> ${target} reachable`, () => {
      assert.ok(targets.get(caller)?.has(target))
    })
  }
})
