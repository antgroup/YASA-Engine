import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('PHP integer updates', function () {
  this.timeout(30000)

  // Observe the variable and the expression result independently, including extra edges.
  const cases: [string, string, string[]][] = [
    ['post', '$i=0; $j=$i++;', ['jno', 'yes']],
    ['pre', '$i=0; $j=++$i;', ['jyes', 'yes']],
    ['postdec', '$i=1; $j=$i--;', ['jyes', 'no']],
    ['predec', '$i=1; $j=--$i;', ['jno', 'no']],
    ['signed', '$i=-1; $j=$i++;', ['jyes', 'no']],
    ['negative', '$i=0; --$i; $j=$i++;', ['jyes', 'no']],
    ['twice', '$i=2; $i--; $j=$i--;', ['jyes', 'no']],
    ['copy', '$i=0; $j=$i; $i++;', ['jno', 'yes']],
    ['reuse', '$i=0; $j=++$i; $i--;', ['jyes', 'no']],
    ['condition', '$i=0; $j=0; if ($i++) $j=1;', ['jno', 'yes']],
    // Keep the update symbolic when the value or execution path is uncertain.
    ['unknown', '$i=getenv("YASA_UNKNOWN"); $j=$i++;', ['jno', 'jyes', 'no', 'yes']],
    ['joined', '$i=0; if (getenv("FLAG")) $i=1; $j=$i++;', ['jno', 'jyes', 'no', 'yes']],
    ['string', '$i="1"; $j=$i--;', ['jno', 'jyes', 'yes']],
    ['float', '$i=1.0; $j=$i--;', ['jno', 'jyes', 'yes']],
    ['overflow', '$i=9007199254740991; $j=$i++;', ['jno', 'jyes', 'yes']],
    ['dynamic', '$i=0; $j=++$$i;', ['jno', 'jyes', 'no']],
    ['alias', '$i=0; $k=&$i; $j=$i++;', ['jno', 'jyes', 'no']],
    ['array', '$a=[0]; $j=$a[0]++; $i=$a[0];', ['jno', 'jyes', 'no']],
    ['not', '$i=0; $j=!$i;', ['jno', 'jyes', 'no']],
    ['lazy', '$i=0; $j=getenv("FLAG") && $i++;', ['jno', 'jyes', 'no', 'yes']],
    ['loop', '$i=0; $j=0; while (getenv("FLAG")) { $j=$i++; }', ['jno', 'jyes', 'no', 'yes']],
    ['stale', '$i=0; if (getenv("FLAG")) { $i++; } $j=$i++;', ['jno', 'jyes', 'no', 'yes']],
    ['postcopy', '$i=0; $j=$i++; $j++;', ['jyes', 'yes']],
    ['deccopy', '$i=1; $j=$i--; $j--;', ['jno', 'no']],
    ['indirect', '$s="i"; $i=0; $$s=1; $j=$i++;', ['jno', 'jyes', 'no', 'yes']],
    ['nested', '$i=0; $j=++$i; if (true) $j--;', ['jno', 'jyes', 'yes']],
    ['intervening', '$i=0; $j=++$i; strlen("abc"); $j--;', ['jno', 'jyes', 'yes']],
    ['latealias', '$i=0; $j=++$i; $k=&$j; $k--;', ['jno', 'jyes', 'no', 'yes']],
    ['unsetvar', '$i=0; $j=++$i; unset($j);', ['jno', 'jyes', 'no', 'yes']],
    ['latevar', '$i=0; $j=++$i; $s="j"; $$s=0;', ['jno', 'jyes', 'no', 'yes']],
  ]

  const calls = new Map<string, Set<string>>()
  before(() => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-update-'))
    try {
      const input = path.join(root, 'input')
      const report = path.join(root, 'report')
      fs.mkdirSync(input)
      const source = [
        '<?php',
        'function yes() {} function no() {} function jyes() {} function jno() {}',
        ...cases.map(([id, body]) =>
          `function run_${id}() { ${body} if ($i) yes(); else no(); if ($j) jyes(); else jno(); }`),
        ...cases.map(([id]) => `run_${id}();`),
      ]
      fs.writeFileSync(path.join(input, 'updates.php'), source.join('\n'))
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
        if (!['yes', 'no', 'jyes', 'jno'].includes(to)) continue
        if (!calls.has(from)) calls.set(from, new Set())
        calls.get(from)!.add(to)
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })

  for (const [id, body, expected] of cases) {
    it(body, () => assert.deepEqual(Array.from(calls.get(`run_${id}`) || []).sort(), expected, 'update targets'))
  }
})
