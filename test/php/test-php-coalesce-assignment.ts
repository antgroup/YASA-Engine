import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('PHP coalescing assignment', function () {
  this.timeout(30000)

  const cases: [string, string, string[]][] = [
    ['held', '$x = false; $x ??= supply(); if ($x) picked(); else other();', ['other']],
    ['zero', '$x = 0; $x ??= supply(); if ($x) picked(); else other();', ['other']],
    ['blank', '$x = ""; $x ??= supply(); if ($x) picked(); else other();', ['other']],
    ['expression', '$x = false; if ($x ??= supply()) picked(); else other();', ['other']],
    ['sideEffect', '$x = false; $flag = false; $x ??= ($flag = true); if ($flag) picked(); else other();', ['other']],
    ['emptyval', '$x = null; $x ??= supply(); if ($x) picked(); else other();', ['picked', 'supply']],
    ['fresh', '$x ??= supply(); if ($x) picked(); else other();', ['picked', 'supply']],
    ['alias', '$x = false; $y = &$x; $y ??= supply(); if ($x) picked(); else other();', ['other']],
    ['writeBack', '$x = null; $y = &$x; $y ??= supply(); if ($x) picked(); else other();', ['picked', 'supply']],
    ['unknown', '$x = getenv("FLAG") ? false : null; $x ??= supply();', ['supply']],
    ['unset', '$x = false; unset($x); $x ??= supply();', ['supply']],
    ['dynamic', '$x = "name"; $$x ??= supply();', ['supply']],
    ['dynamicWrite', '$x = false; $name = "x"; $$name = null; $x ??= supply();', ['supply']],
    ['earlierArgument', '$x = true; consume(extract(["x" => null]), $x ??= supply());', ['supply']],
    ['chain', '$x = false; $y = &$x; $z = &$y; $z = null; $x ??= supply();', ['supply']],
    ['reverse', '$x = false; $y = &$x; $z = &$y; $x = null; $z ??= supply();', ['supply']],
    ['rebind', '$x = false; $z = null; $y = &$x; $y = &$z; $x = true; $y ??= supply();', ['supply']],
    ['detached', '$x = null; $y = &$x; unset($y); $y = true; $x ??= supply();', ['supply']],
    ['ordinary', '$x = false; $x = supply(); if ($x) picked(); else other();', ['picked', 'supply']],
  ]

  const calls = new Map<string, Set<string>>()
  before(() => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-coalesce-'))
    try {
      const input = path.join(root, 'input')
      const report = path.join(root, 'report')
      fs.mkdirSync(input)
      const source = [
        '<?php',
        'function supply() { return true; }',
        'function consume($a, $b) {}',
        'function picked() {} function other() {}',
        ...cases.map(([id, body]) => `function run_${id}() { ${body} } run_${id}();`),
      ]
      fs.writeFileSync(path.join(input, 'coalesce.php'), source.join('\n'))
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
        if (!['supply', 'picked', 'other'].includes(to)) continue
        if (!calls.has(from)) calls.set(from, new Set())
        calls.get(from)!.add(to)
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })

  for (const [id, , expected] of cases) {
    it(id, () => assert.deepEqual(Array.from(calls.get(`run_${id}`) || []).sort(), expected, 'coalesce targets'))
  }
})
