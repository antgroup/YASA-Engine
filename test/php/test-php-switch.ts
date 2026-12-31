import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('PHP switch', function () {
  this.timeout(30000)

  const cases: [string, string, string[]][] = [
    ['fall', 'switch (1) { case 1: yes(); case 2: no(); }', ['no', 'yes']],
    ['stop', 'switch (1) { case 1: yes(); break; case 2: no(); } done1();', ['done1', 'yes']],
    ['empty', 'switch (1) { case 1: case 2: yes(); break; default: no(); }', ['yes']],
    ['late', 'switch (2) { default: no(); break; case 2: yes(); }', ['yes']],
    ['miss', 'switch (9) { case 1: other(); break; default: no(); case 2: yes(); }', ['no', 'yes']],
    ['through', 'switch (1) { case 1: yes(); default: no(); break; case 2: other(); }', ['no', 'yes']],
    ['none', 'switch (0) { case 1: yes(); } done1();', ['done1']],
    ['first', 'switch (1) { case 1: yes(); break; case 1: no(); }', ['yes']],
    ['var', '$n = 2; switch ($n) { case 1: other(); case 2: yes(); case 3: no(); }', ['no', 'yes']],
    ['ret', 'switch (1) { case 1: return yes(); case 2: no(); }', ['yes']],
    ['retbare', 'switch (1) { case 1: yes(); return; no(); case 2: other(); }', ['yes']],
    ['retIf', 'switch (1) { case 1: if(true) return yes(); case 2: no(); }', ['yes']],
    ['retNested', 'switch (1) { case 1: { return yes(); } case 2: no(); }', ['yes']],
    ['tryRet', 'switch (1) {case 1: try {return yes();} finally {done1();} case 2: no();}', ['done1', 'yes']],
    ['retMaybe', 'switch (1) { case 1: if(getenv("NO_FLAG")) return yes(); case 2: no(); }', ['no', 'yes']],
    ['throwing', 'try { switch (1) { case 1: yes(); case 2: throw new Exception(); case 3: no(); } other(); } catch (Exception $e) { done1(); }', ['done1', 'yes']],
    ['nested', 'switch (1) { case 1: switch (2) { case 2: yes(); break; } case 2: no(); }', ['no', 'yes']],
    ['once', '$a = [false, 1]; switch (array_pop($a)) { case 1: yes(); case labelValue(): no(); } if ($a[0]) other(); else done1();', ['done1', 'no', 'yes']],
    ['side', 'switch (selector()) { case 1: yes(); case labelValue(): no(); }', ['no', 'selector', 'yes']],
    ['write', '$a = false; switch (1) { case 1: $a = true; case 2: if ($a) yes(); else no(); }', ['yes']],
    ['expr', 'switch (1) { case 1: $a = true; case 2: if ($a) yes(); else no(); }', ['yes']],
    ['cont', 'switch (1) { case 1: yes(); continue; case 2: no(); } done1();', ['done1', 'yes']],
    ['str', 'switch ("b") { default: no(); break; case "b": yes(); case "c": other(); }', ['other', 'yes']],
    ['bool', 'switch (false) { default: no(); break; case false: yes(); }', ['yes']],
    ['nullVal', 'switch (null) { default: no(); break; case null: yes(); }', ['yes']],
    ['numeric', 'switch ("01") { case "1": yes(); break; default: no(); }', ['yes']],
    ['odd', 'switch ("2"){case "1": no();break;case "2": yes();break;default:other();}', ['yes']],
    // Keep possible paths when PHP coercion or a dynamic expression prevents a definite choice.
    ['mixed', 'switch (1) { case "1": yes(); break; default: no(); }', ['no', 'yes']],
    ['dyn', 'switch (1) { case labelValue(): yes(); break; default: no(); }', ['labelValue', 'no', 'yes']],
    ['dynVar', '$v = 1; switch (1) { case $v: yes(); break; default: no(); }', ['no', 'yes']],
    ['unresolved', 'switch (getenv("FLAG")) { case "1": yes(); break; default: no(); }', ['no', 'yes']],
    ['unresolvedThrow', 'try { switch (getenv("FLAG")) { case "0": throw new Exception(); default: no(); } done1(); } catch(Exception $e) { other(); }', ['done1', 'no', 'other']],
    ['conditionalBreak', 'switch (1) { case 1: if (getenv("NO_FLAG")) break; case 2: yes(); } done1();', ['done1', 'yes']],
    ['conditionalThrow', 'try { switch (1) { case 1: if (getenv("NO_FLAG")) throw new Exception(); case 2: yes(); } done1(); } catch(Exception $e) { no(); }', ['done1', 'no', 'yes']],
    ['dynName', '$key="1"; $$key=2; switch (${1}) { case 1: no(); break; case 2: yes(); }', ['no', 'yes']],
    ['octal', 'switch (010) { case 8: yes(); break; default: no(); }', ['no', 'yes']],
    ['jump', 'switch (1) { case 1: goto end; return; case 2: end: yes(); }', ['yes']],
    ['cont2', 'foreach ([1] as $i) {switch(1){case 1: yes();continue 2;case 2:other();} no();} done1();', ['done1', 'yes']],
    ['contNested', 'foreach ([1] as $i) {switch(1){case 1: if(true) continue 2;case 2:other();} no();} done1();', ['done1']],
    ['breakState', '$a=false; switch(1){case 1: if(getenv("FLAG")) break; case 2: $a=true;} if($a) yes();else no();', ['no', 'yes']],
    ['opposite', '$a=false; switch(1){case 1: if(getenv("FLAG")) {$a=true; break;} case 2: $a=false;} if($a) yes();else no();', ['no', 'yes']],
    ['retBreak', 'switch(1){case 1: if(getenv("FLAG")) return yes(); else break; case 2: no();}', ['yes']],
    ['retTwo', 'switch(1){case 1: if(2) return yes(); case 2: no();}', ['yes']],
    ['retVar', 'switch(1){case 1: $a=true; if($a) return yes(); case 2: no();}', ['yes']],
    ['retInner', 'switch(1){case 1: switch(1){case 1:return yes();} case 2:no();}', ['yes']],
    ['mixExit', 'switch(1){case 1: if(getenv("FLAG")) break; else continue; case 2:no();} done1();', ['done1']],
    ['noOp', 'switch(1){case 1: if(getenv("NO_FLAG")) break; else ; case 2:yes();} done1();', ['done1', 'yes']],
    ['callRet', 'switch(1){case 1: selector(); switch(2){case 2: yes(); break;} case 2:no();}', ['no', 'selector', 'yes']],
    ['finalOuter', 'switch(1){case 1: try {switch(2){case 2:return yes();}}finally {done1();} case 2:no();}', ['done1', 'yes']],
    ['finalInner', 'switch(1){case 1: try {return yes();}finally{switch(2){case 2:other();break;}done1();} case 2:no();}', ['done1', 'other', 'yes']],
    ['nestedIf', 'switch(1){case 1: if(true) {if(true) return yes();} case 2:no();}', ['yes']],
    ['allContinue', 'foreach ([1] as $i) { switch (getenv("FLAG")) {case 1: continue 2;default: continue 2;} other();} done1();', ['done1']],
  ]

  const calls = new Map<string, Set<string>>()
  before(() => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-switch-'))
    try {
      const input = path.join(root, 'input')
      const report = path.join(root, 'report')
      fs.mkdirSync(input)
      const source = [
        '<?php',
        'function yes() {} function no() {} function other() {} function done1() {}',
        'function selector() { return 1; } function labelValue() { return 1; }',
        ...cases.map(([id, body]) => `function run_${id}() { ${body} } run_${id}();`),
      ]
      fs.writeFileSync(path.join(input, 'switch.php'), source.join('\n'))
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
        if (!['yes', 'no', 'other', 'done1', 'selector', 'labelValue'].includes(to)) continue
        if (!calls.has(from)) calls.set(from, new Set())
        calls.get(from)!.add(to)
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })

  for (const [id, , expected] of cases) {
    it(id, () => assert.deepEqual(Array.from(calls.get(`run_${id}`) || []).sort(), expected, 'switch targets'))
  }
})
