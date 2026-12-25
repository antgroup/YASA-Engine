import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

const cases: [string, string, string[]][] = [
  ['direct', 'yes(); return; no();', ['yes']],
  ['value', 'yes(); return 7; no();', ['yes']],
  ['expression', 'return yes(); no();', ['yes']],
  ['block', 'if (true) { yes(); return; } no();', ['yes']],
  ['alternative', 'if (false) {} else { yes(); return; } no();', ['yes']],
  ['bare', 'if (true) return yes(); no();', ['yes']],
  ['nested', 'if (1) { if (getenv("FLAG")) return; else return yes(); } no();', ['yes']],
  ['both', 'if (getenv("FLAG")) { yes(); return; } else { other(); return 1; } no();', ['other', 'yes']],
  ['one', 'if (getenv("FLAG")) { return; } yes();', ['yes']],
  ['fallthrough', 'if (getenv("FLAG")) return; else other(); yes();', ['other', 'yes']],
  ['caller', 'helper(); yes();', ['helper', 'yes']],
  ['loop', 'while (getenv("FLAG")) { return; no(); } yes();', ['yes']],
  ['finally', 'try { return yes(); no(); } finally { other(); } no();', ['other', 'yes']],
  ['catch', 'try { throw new Exception(); } catch (Exception $e) { yes(); } other();', ['other', 'yes']],
  ['label', 'goto end; return; end: yes();', ['yes']],
  ['nestedLabel', 'goto end; if (true) { return; end: yes(); } other();', ['other', 'yes']],
  ['hiddenLabel', 'goto end; if (true) return; elseif (false) {} else { end: } yes();', ['yes']],
  ['comment', 'GOTO end; if (true) { return; } else /*x*/ { end: } yes();', ['yes']],
  ['jumpIntoBlock', 'goto end; { return; if (false) {} elseif (false) {} else { end: } yes(); }', ['yes']],
  ['dynamic', '$key = "1"; $$key = false; if (${true}) return; yes();', ['yes']],
  ['zero', 'if ("0") return; yes();', ['yes']],
  ['generator', 'yield 1; yes();', ['yes']],
]

describe('PHP return statements', function () {
  this.timeout(30000)
  const calls = new Map<string, Set<string>>()

  before(() => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-return-'))
    try {
      const input = path.join(root, 'input')
      const report = path.join(root, 'report')
      fs.mkdirSync(input)
      const source = [
        '<?php',
        'function yes() {} function no() {} function other() {} function helper() { return; }',
        ...cases.map(([id, body]) => `function check_${id}() { ${body} }`),
        ...cases.map(([id]) => id === 'generator' ? 'foreach (check_generator() as $item) {}' : `check_${id}();`),
      ]
      fs.writeFileSync(path.join(input, 'return.php'), source.join('\n'))
      fs.writeFileSync(path.join(input, 'alias.php'), [
        '<?php use const PHP_INT_MAX as false;',
        'function aliasHit() {}',
        'function check_alias() { if (false) {} else return; aliasHit(); }',
        'check_alias();',
      ].join('\n'))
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
        if (!['yes', 'no', 'other', 'helper', 'aliasHit'].includes(to)) continue
        if (!calls.has(from)) calls.set(from, new Set())
        calls.get(from)!.add(to)
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })

  it('keeps the path after a condition with a constant alias', () => {
    assert.ok(calls.get('check_alias')?.has('aliasHit'))
  })

  for (const [id, body, expected] of cases) {
    it(body, () => assert.deepEqual(Array.from(calls.get(`check_${id}`) || []).sort(), expected))
  }
})
