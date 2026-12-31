import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('PHP nullsafe calls', function () {
  this.timeout(30000)

  const cases: [string, string, string[]][] = [
    ['nullcall', '$q = null; $q?->take(arg()); done1();', ['done1']],
    ['state', '$a = false; $q = null; $q?->take($a = true); if ($a) yes(); else no();', ['no']],
    ['nonnull', '$a = false; $q = new Demo(); $q?->take($a = true, arg()); if ($a) yes(); else no();', ['arg', 'take', 'yes']],
    ['plain', '$q = new Demo(); $q->take(arg()); done1();', ['arg', 'done1', 'take']],
    ['factory', 'getNull()?->take(arg()); done1();', ['done1', 'getNull']],
    ['result', '$q = null; if ($q?->take(arg())) yes(); else no();', ['no']],
    ['chain', '$q = null; $q?->take(arg())?->take(yes()); done1();', ['done1']],
    ['assign', '$q = new Demo(); ($q = null)?->take(arg()); if ($q) yes(); else no();', ['no']],
    ['union', '$q = getenv("FLAG") ? new Demo() : null; $q?->take(arg()); done1();', ['arg', 'done1', 'take']],
    ['unknown', '$q = unresolved(); $q?->take(arg()); done1();', ['arg', 'done1']],
    ['dynamic', '$q = null; $q?->{methodName()}(arg()); done1();', ['done1']],
    // Analyzer controls: only a nullsafe call on a known null should skip its arguments.
    ['plainNull', '$q = null; $q->take(arg()); done1();', ['arg', 'done1']],
    ['falseVal', '$q = false; $q?->take(arg()); done1();', ['arg', 'done1']],
    ['stringVal', '$q = "null"; $q?->take(arg()); done1();', ['arg', 'done1']],
    ['popNull', '$qs = [false, null]; array_pop($qs)?->take(arg()); if ($qs[0]) yes(); else no();', ['no']],
    ['popObj', '$qs = [false, new Demo()]; array_pop($qs)?->take(arg()); if ($qs[0]) yes(); else no();', ['arg', 'no', 'take']],
    ['nullable', '$q = null; $q?->take(arg()); $q = new Demo(); $q?->take(yes()); done1();', ['done1', 'take', 'yes']],
  ]

  const calls = new Map<string, Set<string>>()
  before(() => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-nullsafe-'))
    try {
      const input = path.join(root, 'input')
      const report = path.join(root, 'report')
      fs.mkdirSync(input)
      const source = [
        '<?php',
        'class Demo { function take($v, ...$more) { return true; } }',
        'function yes() {} function no() {} function arg() {} function done1() {}',
        'function getNull() { return null; } function methodName() { return "take"; }',
        ...cases.map(([id, body]) => `function run_${id}() { ${body} } run_${id}();`),
      ]
      fs.writeFileSync(path.join(input, 'nullsafe.php'), source.join('\n'))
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
        if (!['yes', 'no', 'arg', 'done1', 'take', 'getNull', 'methodName'].includes(to)) continue
        if (!calls.has(from)) calls.set(from, new Set())
        calls.get(from)!.add(to)
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })

  for (const [id, , expected] of cases) {
    it(id, () => assert.deepEqual(Array.from(calls.get(`run_${id}`) || []).sort(), expected, 'nullsafe targets'))
  }
})
