import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

describe('PHP match', function () {
  this.timeout(90000)

  const cases: [string, string, string[]][] = [
    ['match1', 'match(1){1,2=>yes(),default=>no()};', ['yes']],
    ['matchD', 'match("1"){1,2=>yes(),default=>no()};', ['no']],
    ['matchV', '$a=match(1){1=>false,default=>true};if($a)yes();else no();', ['no']],
    ['state', '$a=false;match(1){1=>0,default=>($a=true)};if($a)yes();else no();', ['no']],
    ['write', '$a=false;match(2){1=>0,default=>($a=true)};if($a)yes();else no();', ['yes']],
    ['literal', 'match("default"){default=>no(),"default"=>yes()};', ['yes']],
    ['unknown', 'match(getenv("FLAG")){"1"=>yes(),default=>no()};', ['no', 'yes']],
    ['var', '$a=1;match($a){1=>yes(),default=>no()};', ['yes']],
    ['oneFloat', 'match(1.0){1=>no(),default=>yes()};', ['yes']],
    ['floatCase', 'match(1){1.0=>no(),default=>yes()};', ['yes']],
    ['once', 'match(selector()){1=>yes(),labelValue()=>no()};', ['labelValue', 'no', 'selector', 'yes']],
    ['nullVal', 'match(null){false=>no(),null=>yes()};', ['yes']],
    ['bool', 'match(false){0=>no(),false=>yes()};', ['yes']],
    ['unknownState', '$a=false;match(getenv("FLAG")){"1"=>0,default=>($a=true)};if($a)yes();else no();', ['no', 'yes']],
    ['unknownLabel', 'match(1){labelValue()=>yes(),default=>no()};', ['labelValue', 'no', 'yes']],
    ['noDefault', 'try{match(5){1=>no()};other();}catch(UnhandledMatchError $e){yes();}', ['yes']],
    ['second', 'match(2){1,2=>yes(),default=>no()};', ['yes']],
    ['first', 'match(1){1=>yes(),1=>no(),default=>other()};', ['yes']],
    ['late', 'match(2){default=>no(),2=>yes()};', ['yes']],
    ['string', 'match("01"){"1"=>no(),default=>yes()};', ['yes']],
    ['nested', 'match(match(0){0=>2,default=>1}){2=>yes(),default=>no()};', ['no', 'yes']],
    ['assigned', '$x=false;match(1){1=>($x=true),default=>($x=false)};if($x)yes();else no();', ['yes']],
    ['lazy', 'match(1){1,labelValue()=>yes(),default=>no()};', ['yes']],
    ['unknownCase', 'match(1){getenv("FLAG")=>yes(),default=>no()};', ['no', 'yes']],
    ['unknownResult', '$a=match(getenv("FLAG")){"1"=>false,default=>true};if($a)yes();else no();', ['no', 'yes']],
    ['method', '$o=new MatchHelper();$o->match(yes(),no());', ['no', 'yes']],
    ['strictZero', 'match(0){"0"=>no(),false=>other(),0=>yes()};', ['yes']],
    ['knownAfter', 'match(1){getenv("FLAG")=>other(),1=>yes(),default=>no()};', ['other', 'yes']],
    ['sideLabel', '$a=false;match(1){1=>0,($a=true)=>1};if($a)yes();else no();', ['no']],
    ['onceOnly', 'match(1){1=>yes(),labelValue()=>no()};', ['yes']],
    ['empty', 'try{match(1){};no();}catch(UnhandledMatchError $e){yes();}', ['yes']],
    ['cast', 'match((string)1){1=>no(),"1"=>yes(),default=>other()};', ['no', 'other', 'yes']],
    ['returnType', 'match(textValue()){1=>no(),"1"=>yes(),default=>other()};', ['no', 'other', 'yes']],
    ['paramType', 'match(textParam(1)){1=>no(),"1"=>yes(),default=>other()};', ['no', 'other', 'yes']],
    ['floatType', 'match(floatValue()){1=>no(),1.0=>yes(),default=>other()};', ['no', 'other', 'yes']],
    ['update', '$v=1;$v++;match($v){2=>yes(),default=>no()};', ['no', 'yes']],
    ['zeroResult', 'if(match(1){1=>"0",default=>true})no();else yes();', ['no', 'yes']],
    ['labelWrite', '$v=1;match($v){($v=2)=>no(),1=>yes(),default=>other()};', ['no', 'other', 'yes']],
    ['post', '$a=1;match($a++){1=>yes(),2=>no()};match($a){1=>other(),2=>done1()};', ['done1', 'no', 'other', 'yes']],
    ['typedCase', 'match(1){(string)1=>no(),1=>yes()};', ['no', 'yes']],
    ['stringZero', '$r=match(1){1=>"0",default=>true};if($r)no();else yes();', ['no', 'yes']],
    ['castBool', 'if(match(1){1=>(bool)"0",default=>1})no();else yes();', ['no', 'yes']],
    ['castInt', 'if(match(1){1=>(int)"abc",default=>true})no();else yes();', ['no', 'yes']],
    ['callResult', 'if(match(1){1=>intValue(),default=>true})no();else yes();', ['no', 'yes']],
    ['updatedResult', '$a=0;$a++;if(match(1){1=>$a,default=>false})yes();else no();', ['no', 'yes']],
  ]

  const calls = new Map<string, Set<string>>()
  before(() => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-match-'))
    try {
      const input = path.join(root, 'input')
      const report = path.join(root, 'report')
      fs.mkdirSync(input)
      const source = [
        '<?php',
        'function yes() {} function no() {} function other() {} function done1() {}',
        'function intValue(): int {return 0.1;} function textValue(): string {return 1;} function textParam(string $a) {return $a;} function floatValue(): float {return 1;}',
        'class MatchHelper { function match($a, $b) {} }',
        'function selector() { return 1; } function labelValue() { return 1; }',
        ...cases.map(([id, body]) => `function run_${id}() { ${body} } run_${id}();`),
      ]
      fs.writeFileSync(path.join(input, 'match.php'), source.join('\n'))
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
    it(id, () => assert.deepEqual(Array.from(calls.get(`run_${id}`) || []).sort(), expected, 'match targets'))
  }
})
