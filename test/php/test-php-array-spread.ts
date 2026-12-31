import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('PHP array spread', function () {
  this.timeout(30000)

  const cases: [string, string, string[]][] = [
    ['keepSecond', '$b=[true,false];$a=[...$b,true]; if ($a[1]) yes(); else no();', ['no']],
    ['appendThird', '$b=[true,false];$a=[...$b,true]; if ($a[2]) yes(); else no();', ['yes']],
    ['literalSpread', '$a=[...[true,false],true]; if ($a[1]) yes(); else no();', ['no']],
    ['flat', '$a=[true,false,true]; if ($a[1]) yes(); else no();', ['no']],
    ['oneItem', '$a=[...[false],true]; if ($a[1]) yes(); else no();', ['yes']],
    ['spreadOnly', '$a=[...[true,false]]; if ($a[1]) yes(); else no();', ['no']],
    ['emptySpread', '$a=[...[],false]; if ($a[0]) yes(); else no();', ['no']],
    ['appendFalse', '$a=[...[false,true],false]; if ($a[2]) yes(); else no();', ['no']],
    ['consecutiveAppends', '$a=[...[true,false],true,false]; if ($a[2]) yes(); else no();', ['yes']],
    ['explicitOne', '$b=[true,false];$a=[...$b,1=>true]; if ($a[1]) yes(); else no();', ['yes']],
    ['overwriteWithFalse', '$a=[...[false,true],1=>false]; if ($a[1]) yes(); else no();', ['no']],
    ['numericString', '$a=[...[true,false],"1"=>true]; if ($a[1]) yes(); else no();', ['yes']],
    ['groupedKey', '$a=[...[true,false],(1)=>(true)]; if ($a[1]) yes(); else no();', ['yes']],
    ['variableKey', '$i=1;$a=[...[true,false],$i=>true,false]; if ($a[1]) yes(); else no();', ['yes']],
    ['multipleSpreads', '$a=[true,...[false,true],false,...[true],false]; if ($a[5]) yes(); else no();', ['no']],
    ['sparsePrefix', '$a=[5=>true,...[false,true],false]; if ($a[8]) yes(); else no();', ['no']],
    ['explicitHigh', '$a=[...[false,true],6=>true,false]; if ($a[7]) yes(); else no();', ['no']],
    ['lowerKey', '$a=[...[true,false,true],0=>false,false]; if ($a[2]) yes(); else no();', ['yes']],
    ['leadingZero', '$a=[...["01"=>true,2=>false],true]; if ($a[0]) yes(); else no();', ['no']],
    ['overwriteString', '$a=["a"=>false,...["a"=>true,false],false]; if ($a["a"]) yes(); else no();', ['yes']],
    ['keepString', '$a=[...["z"=>false],true]; if ($a["z"]) yes(); else no();', ['no']],
    ['stringPrefix', '$a=["10x"=>true,...[false,true],false]; if ($a[2]) yes(); else no();', ['no']],
    ['insertionOrder', '$a=[...[5=>false,1=>true],false]; if ($a[0]) yes(); else no();', ['no']],
    ['comment', '$a=[...[true,false],/* ok */ true]; if ($a[1]) yes(); else no();', ['no']],
    ['parentheses', '$a=[...[true,false],(true)]; if ($a[2]) yes(); else no();', ['yes']],
    ['reference', '$x=true;$a=[...[true,false],&$x]; if ($a[1]) yes(); else no();', ['no']],
    ['nested', '$a=[...[...[true,false],true],false]; if ($a[1]) yes(); else no();', ['no']],
    ['nullSlot', '$a=[...[true,null],true]; if ($a[1]) yes(); else no();', ['no']],
    ['unknownLength', '$b=getenv("YASA_SPREAD_FLAG")?[true,false]:[];$a=[...$b,true]; if ($a[1]) yes(); else no();', ['no', 'yes']],
    ['unknownCall', '$b=explode(",","a,b");$a=[...$b,false]; if ($a[1]) yes(); else no();', ['no', 'yes']],
    ['knownPrefix', '$a=[false,...explode(",","a,b"),true]; if ($a[0]) yes(); else no();', ['no']],
    ['overrideUnknown', '$a=[...explode(",","a,b"),1=>false,true]; if ($a[1]) yes(); else no();', ['no']],
    ['nestedUnknown', '$b=[...explode(",","a,b"),false];$a=[...$b,false]; if ($a[0]) yes(); else no();', ['no', 'yes']],
    ['possibleOverwrite', '$b=getenv("YASA_SPREAD_FLAG")?["z"=>true]:[];$a=["z"=>false,...$b,true]; if ($a["z"]) yes(); else no();', ['no', 'yes']],
    ['unresolvedSource', '$n=1;$b=[$n=>false];$a=[...$b,true]; if ($a[0]) yes(); else no();', ['no', 'yes']],
    ['negativeSource', '$a=[...[-1=>false],true]; if ($a[0]) yes(); else no();', ['no', 'yes']],
    ['collisionFirst', '$a=[...[2=>true,true,false],true]; if ($a[0]) yes(); else no();', ['no', 'yes']],
    ['collisionLast', '$a=[...[2=>true,true,false],true]; if ($a[2]) yes(); else no();', ['no', 'yes']],
    ['overflowFirst', '$a=[...["99999999999999999999"=>true,false],true]; if ($a[0]) yes(); else no();', ['no']],
    ['overflowTail', '$a=[...["99999999999999999999"=>true,false],true]; if ($a[1]) yes(); else no();', ['yes']],
    ['overflowKey', '$a=[...["9223372036854775808"=>false],true]; if ($a["9223372036854775808"]) yes(); else no();', ['no']],
    ['maxKey', '$a=[...["9223372036854775807"=>false],true]; if ($a[0]) yes(); else no();', ['no']],
    ['innerString', '$c=getenv("YASA_SPREAD_FLAG")?["k"=>true]:[];$b=[...$c,false];$a=["k"=>false,...$b,true]; if ($a["k"]) yes(); else no();', ['no', 'yes']],
    ['unsetSlot', '$b=[true,false];unset($b[1]);$a=[...$b,true]; if ($a[1]) yes(); else no();', ['no', 'yes']],
    ['shiftSlot', '$b=[true,false];array_shift($b);$a=[...$b,true]; if ($a[1]) yes(); else no();', ['no', 'yes']],
    ['unrelatedUnset', '$b=[true,false];$c=[false];unset($c[0]);$a=[...$b,true]; if ($a[1]) yes(); else no();', ['no']],
    ['floatKey', '$a=[...[true],1.9=>true,false]; if ($a[1]) yes(); else no();', ['yes']],
    ['floatTail', '$a=[...[true],1.9=>true,false]; if ($a[2]) yes(); else no();', ['no']],
    ['unshiftSlot', '$b=[true,false];array_unshift($b,false);$a=[...$b,true]; if ($a[1]) yes(); else no();', ['no', 'yes']],
    ['unsortedKeys', '$a=[...[3=>false,1=>true,2=>true],true]; if ($a[0]) yes(); else no();', ['no']],
    ['unknownThenSpread', '$a=[...explode(",","x,y"),...[false],true]; if ($a[0]) yes(); else no();', ['no', 'yes']],
    ['unsafeTail', '$a=[...[...[],"9007199254740991"=>true,false],true]; if ($a[1]) yes(); else no();', ['no', 'yes']],
    ['unsafeSpread', '$a=[...[...[],"9007199254740991"=>false,...[false,false,true]],true]; if ($a[2]) yes(); else no();', ['no', 'yes']],
    ['safeLimit', '$a=[...[...[],"9007199254740989"=>true,false],true]; if ($a[1]) yes(); else no();', ['no']],
    ['safeCross', '$a=[...[...[],"9007199254740990"=>false,...[false,false,true]],true]; if ($a[2]) yes(); else no();', ['no', 'yes']],
  ]

  const calls = new Map<string, Set<string>>()
  before(() => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-spread-'))
    try {
      const input = path.join(root, 'input')
      const report = path.join(root, 'report')
      fs.mkdirSync(input)
      const source = [
        '<?php',
        'function yes() {} function no() {}',
        ...cases.map(([id, body]) => `function run_${id}() { ${body} } run_${id}();`),
      ]
      fs.writeFileSync(path.join(input, 'spread.php'), source.join('\n'))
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

  for (const [id, , expected] of cases) {
    it(id, () => assert.deepEqual(Array.from(calls.get(`run_${id}`) || []).sort(), expected, 'spread targets'))
  }
})
