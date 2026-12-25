import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

const cases: [string, string, string[], string?][] = [
  ['zeroString', '"0"', ['no']],
  ['local', '$flag', ['no'], '$flag = "0";'],
  ['assignment', '$v = "0"', ['no']],
  ['empty', '""', ['no']],
  ['number', '0', ['no']],
  ['boolean', 'false', ['no']],
  ['nullValue', 'null', ['no']],
  ['twoZeros', '"00"', ['yes']],
  ['decimal', '"0.0"', ['yes']],
  ['nonempty', '"false"', ['yes']],
  ['unknown', 'getenv("FLAG")', ['no', 'yes']],
]

describe('PHP if conditions with string zero', function () {
  this.timeout(30000)
  const calls = new Map<string, Set<string>>()

  before(() => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-if-string-zero-'))
    try {
      const input = path.join(root, 'input')
      const report = path.join(root, 'report')
      fs.mkdirSync(input)
      const source = [
        '<?php',
        'const ENABLED = true;',
        'function yes() {} function no() {}',
        'function collect(...$args) { return $args; }',
        'function updated() { $i = "0"; $i++; if ($i) yes(); else no(); }',
        'function variadic() { if (collect("0")) yes(); else no(); }',
        'function constantName() { $ENABLED = "0"; if (ENABLED) yes(); else no(); }',
        'function indirect() { $x = "target"; $$x = "0"; if ($x) yes(); else no(); }',
        'updated(); variadic(); constantName(); indirect();',
        ...cases.map(([id, condition, , setup = '']) =>
          `function check_${id}() { ${setup} if (${condition}) { yes(); } else { no(); } }`
        ),
        ...cases.map(([id]) => `check_${id}();`),
      ]
      fs.writeFileSync(path.join(input, 'condition.php'), source.join('\n'))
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
        if (!['yes', 'no'].includes(to)) continue
        if (!calls.has(from)) calls.set(from, new Set())
        calls.get(from)!.add(to)
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })

  for (const [id, condition, expected] of cases) {
    it(`if (${condition})`, () => assert.deepEqual(Array.from(calls.get(`check_${id}`) || []).sort(), expected))
  }

  // These expressions can look like a literal "0" even though PHP takes the true branch.
  for (const id of ['updated', 'variadic', 'constantName', 'indirect']) {
    it(`keeps the true branch reachable in ${id}`, () => assert.ok(calls.get(id)?.has('yes')))
  }
})
