import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import { before, describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

const PhpAnalyzer = require('../../src/engine/analyzer/php/common/php-analyzer')

describe('PHP property defaults', function () {
  this.timeout(30000)

  // The same branch can be taken by different values. Check the instance slots too.
  it('keeps scalar values distinct and local to each instance', () => {
    const analyzer = Object.create(PhpAnalyzer.prototype)
    const values = { a: 0, b: false, c: null, d: '', e: '0', f: 42, g: 1.5, h: true, i: 'text' }
    const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
    const cls = new ObjectValue({ sid: 'C', qid: 'C' })
    cls.vtype = 'class'
    const nodes = new Map()
    cls.getASTManager = () => nodes
    for (const [key, value] of Object.entries(values)) {
      const init = { type: 'Literal', value, literalType: value === null ? 'null' : typeof value }
      const parent = { type: 'VariableDeclaration', init, _meta: { visibility: 'public', isStatic: false } }
      const id = { type: 'Identifier', name: key, parent, _meta: { nodehash: key } }
      nodes.set(key, id)
      cls.ast.setDecl(key, id)
      cls.value[key] = analyzer.processLiteral(cls, init, {})
    }
    const create = () => analyzer.buildNewObject(undefined, cls, {}, {}, {}, {})
    const first = create()
    const second = create()
    for (const [key, expected] of Object.entries(values)) {
      const field = first.value[key]
      assert.equal(field?.value, expected, 'property value')
      assert.equal(second.value[key]?.value, expected, 'property value')
      assert.notEqual(field, cls.value[key])
      assert.notEqual(field, second.value[key])
    }
  })

  const cases: [string, string, string, string[]][] = [
    ['zero', 'public $x=0;', '', ['no']],
    ['boolean', 'public $x=false;', '', ['no']],
    ['nil', 'public $x=null;', '', ['no']],
    ['typed', 'public int $x=0;', '', ['no']],
    ['empty', 'public $x="";', '', ['no']],
    ['positive', 'public $x=1;', '', ['yes']],
    ['multiple', 'public $y=1, $x=0;', '', ['no']],
    ['missing', 'public $x;', '', ['no', 'yes']],
    ['unknown', 'public $x=PHP_INT_MAX;', '', ['no', 'yes']],
    ['override', 'public $x=0;', '$q->x=1;', ['yes']],
    ['reset', 'public $x=1;', '$q->x=0;', ['no']],
    ['independent', 'public $x=0;', '$r=new Cindependent(); $r->x=1;', ['no']],
    ['constructor', 'public $x=0; function __construct(){ $this->x=1; }', '', ['yes']],
    ['ctorReset', 'public $x=1; function __construct(){ $this->x=0; }', '', ['no']],
    ['ctorRead', 'public $x=0; function __construct(){ if ($this->x) $this->x=1; else $this->x=0; }', '', ['no']],
    ['inherited', '', '', ['no']],
    ['redeclared', 'public $x=1;', '', ['yes']],
    ['childZero', 'public $x=0;', '', ['no']],
    ['setter', 'public $x=0; function __set($key,$value){}', '$q->x=1;', ['yes']],
    ['ctorSetter', 'public $x=0; function __set($k,$v){} function __construct(){ $this->x=1; }', '', ['yes']],
    ['delegated', 'function __construct(){ parent::__construct(); }', '', ['no', 'yes']],
    ['inheritedCtor', '', '', ['yes']],
    ['increment', 'public $x=0;', '$q->x++;', ['no', 'yes']],
    ['reference', 'public $x=0;', '$v=&$q->x; $v=1;', ['no', 'yes']],
    ['dynamic', 'public $x=0;', '$p="x"; $q->$p=1;', ['no', 'yes']],
    ['removed', 'public $x=1;', 'unset($q->x);', ['no', 'yes']],
    ['overwritten', 'public $x=0;', '$q->x=1; $p="y"; $q->$p=0;', ['yes']],
    ['getAfterInc', 'public $x=0; function __get($k){ return 0; }', '$q->x++;', ['no', 'yes']],
    ['getAfterWrite', 'public $x=0; function __get($k){ return 0; }', '$p="x"; $q->$p=1;', ['no', 'yes']],
    ['byRef', 'public $x=0; function change(&$v){ $v=1; }', '$q->change($q->x);', ['no', 'yes']],
    ['byValue', 'public $x=0; function copy($v){ $v=1; }', '$q->copy($q->x);', ['no']],
    ['getAfterParent', 'function __construct(){ parent::__construct(); } function __get($k){ return 0; }', '', ['no', 'yes']],
    ['getAfterUnset', 'public $x=1; function __get($k){ return 0; }', 'unset($q->x);', ['no']],
    ['literalSetter', 'public $x=0; function __set($k,$v){}', '$q->{"x"}=1;', ['yes']],
  ]

  const calls = new Map<string, Set<string>>()
  before(() => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-defaults-'))
    try {
      const input = path.join(root, 'input')
      const report = path.join(root, 'report')
      fs.mkdirSync(input)
      const source = [
        '<?php',
        'function yes() {} function no() {}',
        'class BaseDefaults { public $x=0; } class Enabled { public $x=1; }',
        'class ParentCtor { public $x=0; function __construct(){ $this->x=1; } }',
        ...cases.map(([id, fields, setup]) => {
          let base = ''
          if (id === 'childZero') base = 'extends Enabled'
          if (['inherited', 'redeclared'].includes(id)) base = 'extends BaseDefaults'
          if (['delegated', 'inheritedCtor', 'getAfterParent'].includes(id)) base = 'extends ParentCtor'
          return `class C${id} ${base} { ${fields} }
            function run_${id}() { $q=new C${id}(); ${setup} if ($q->x) yes(); else no(); }
            run_${id}();`
        }),
      ]
      fs.writeFileSync(path.join(input, 'defaults.php'), source.join('\n'))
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

  for (const [id, , , expected] of cases) {
    it(id, () => assert.deepEqual(Array.from(calls.get(`run_${id}`) || []).sort(), expected, 'property targets'))
  }
})
