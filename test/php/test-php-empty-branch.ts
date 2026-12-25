import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

const cases: [string, string, string[]][] = [
  ['emptyThen', 'if (false); else fallback();', ['fallback', 'nextStep']],
  ['taken', 'if (true); else fallback();', ['nextStep']],
  ['call', 'if (disabled()); else fallback();', ['disabled', 'fallback', 'nextStep']],
  ['nested', 'if (false); else if (true) fallback();', ['fallback', 'nextStep']],
  ['emptyBlock', 'if (false) {} else fallback();', ['fallback', 'nextStep']],
  ['emptyElse', 'if (true) fallback(); else;', ['fallback', 'nextStep']],
  ['bothEmpty', 'if (disabled()); else;', ['disabled', 'nextStep']],
  ['noElse', 'if (disabled());', ['disabled', 'nextStep']],
  // The break must not hide keepGoing() on the path where the empty branch runs.
  [
    'unknown',
    'while (true) { if (getenv("FLAG")); else { fallback(); break; } keepGoing(); break; }',
    ['fallback', 'keepGoing', 'nextStep'],
  ],
]

describe('PHP empty if branches', function () {
  this.timeout(30000)
  const calls = new Map<string, Set<string>>()

  before(() => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-empty-if-'))
    try {
      const input = path.join(root, 'input')
      const report = path.join(root, 'report')
      fs.mkdirSync(input)
      const source = [
        '<?php',
        'function disabled() { return false; }',
        'function fallback() {} function keepGoing() {} function nextStep() {}',
        ...cases.map(([id, body]) => `function check_${id}() { ${body} nextStep(); }`),
        ...cases.map(([id]) => `check_${id}();`),
      ]
      fs.writeFileSync(path.join(input, 'empty.php'), source.join('\n'))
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
        if (!['disabled', 'fallback', 'keepGoing', 'nextStep'].includes(to)) continue
        if (!calls.has(from)) calls.set(from, new Set())
        calls.get(from)!.add(to)
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })

  for (const [id, body, expected] of cases) {
    it(body, () => assert.deepEqual(Array.from(calls.get(`check_${id}`) || []).sort(), expected))
  }
})
