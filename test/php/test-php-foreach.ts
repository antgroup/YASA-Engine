import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

const cases: [string, string, string[]][] = [
  ['first', 'foreach ([[false, true]] as [$a, $b]) { if ($a) yes(); else no(); }', ['no']],
  ['second', 'foreach ([[false, true]] as [$a, $b]) { if ($b) yes(); else no(); }', ['yes']],
  ['swapped', 'foreach ([[true, false]] as [$a, $b]) { if ($b) yes(); else no(); }', ['no']],
  ['longForm', 'foreach ([[false, true]] as list($a, $b)) { if ($b) yes(); else no(); }', ['yes']],
  ['keyed', 'foreach ([[false, true]] as $k => [$a, $b]) { if ($a) yes(); else no(); }', ['no']],
  ['nested', 'foreach ([[1, [true, false]]] as [$i, [$a, $b]]) { if ($b) yes(); else no(); }', ['no']],
  ['multiple', 'foreach ([[1, false], [2, true]] as [$a, $b]) { if ($b) yes(); else no(); }', ['no', 'yes']],
  ['unknown', 'foreach ([[1, getenv("FLAG")]] as [$a, $b]) { if ($b) yes(); else no(); }', ['no', 'yes']],
  ['iterable', 'foreach (json_decode(getenv("ROWS")) as [$a, $b]) { if ($b) yes(); else no(); }', ['no', 'yes']],
  ['simple', 'foreach ([false] as $v) { if ($v) yes(); else no(); }', ['no']],
]

// With incomplete position or value information, the other branch may also be reachable.
const conservative: [string, string, string][] = [
  ['skipped', 'foreach ([[false, true]] as [,$b]) { if ($b) yes(); else no(); }', 'yes'],
  ['compressed', 'foreach ([[false, true]] as [,$a,$b]) { if ($a) yes(); else no(); }', 'yes'],
  ['comment', 'foreach ([[1, true, false]] as [$a, /* note */ $b]) { if ($b) yes(); else no(); }', 'yes'],
  ['spread', 'foreach ([[...[false, true], false]] as [$a, $b]) { if ($b) yes(); else no(); }', 'yes'],
  ['zeroString', 'foreach ([[1, "0"]] as [$a, $b]) { if ($b) yes(); else no(); }', 'no'],
]

describe('PHP foreach destructuring', function () {
  this.timeout(30000)
  const calls = new Map<string, Set<string>>()

  before(() => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-foreach-'))
    try {
      const input = path.join(root, 'input')
      const report = path.join(root, 'report')
      fs.mkdirSync(input)
      const inputs = [...cases, ...conservative]
      const source = [
        '<?php',
        'function yes() {} function no() {}',
        ...inputs.map(([id, body]) => `function check_${id}() { ${body} }`),
        ...inputs.map(([id]) => `check_${id}();`),
      ]
      fs.writeFileSync(path.join(input, 'foreach.php'), source.join('\n'))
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

  for (const [id, body, expected] of cases) {
    it(body, () => assert.deepEqual(Array.from(calls.get(`check_${id}`) || []).sort(), expected))
  }

  for (const [id, body, expected] of conservative) {
    it(body, () => assert.ok(calls.get(`check_${id}`)?.has(expected)))
  }
})
