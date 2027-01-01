import { strict as assert } from 'node:assert'
import { describe, it } from 'mocha'
import { RubyFlow } from '../../src/engine/analyzer/ruby/ruby-flow'
import { parseSingleFile } from '../../src/engine/parser/ruby/ruby-ast-builder'
const { duplicates } = require('../../src/checker/quality/ruby-duplicate-hash-key-checker')

function analyze(...files: string[]) {
  const flow = new RubyFlow()
  files.forEach((code, i) => {
    const sourcefile = i + '.rb'
    flow.addModule(sourcefile, parseSingleFile(code, { sourcefile }))
  })
  flow.solve()
  return [...flow.calls].flatMap(({ caller, targets }) =>
    [...targets].map((target) => caller.name + ' -> ' + target.name)
  )
}

describe('Ruby parser and checker', () => {
  it('counts UTF-16 columns after UTF-8 characters', () => {
    const unit = parseSingleFile('title="🍊中"; puts title\r\nrun')
    assert.equal(unit.body[1].loc.start.column, 'title="🍊中"; '.length + 1)
    assert.equal(unit.body[2].loc.start.line, 2)
  })
  it('rejects incomplete input and can parse the next file', () => {
    assert.throws(() => parseSingleFile('def broken('), SyntaxError)
    assert.equal(parseSingleFile('def ok = 1').body[0].type, 'FunctionDefinition')
  })
  it('serializes large integers without rounding', () => {
    assert.match(JSON.stringify(parseSingleFile('9007199254740993')), /9007199254740993/)
  })
  it('keeps class, method, conditional, and call nodes', () => {
    const json = JSON.stringify(parseSingleFile('class A; def go(a); if a; f(a); else; nil; end; end; end'))
    for (const type of ['ClassDefinition', 'FunctionDefinition', 'ConditionalExpression', 'CallExpression'])
      assert.ok(json.includes(type))
  })
  for (const [source, count] of [
    ['{a: 1, :a => 2, "a" => 3}', 1],
    ['{1 => 1, 1.0 => 2, "1"=> 3}', 0],
    ['{0x10 => 1, 16 => 0}', 1],
    ['{a: 1, b: {a: 2}}', 0],
    ['{key => 1, key => 2, **args}', 0],
    ['{nil => 1,nil => 2,false => 1,false => 2}', 2],
    ['{"a"=>1,"\\x61"=>2}', 1],
    ['{a: 1, a: 2, a: 3}', 2],
  ] as const)
    it('static keys: ' + source, () => assert.equal(duplicates(parseSingleFile(source).body[0]).length, count))
})

describe('Ruby project calls', () => {
  it('links files independently of discovery order', () => {
    assert.deepEqual(analyze("require_relative '1'; A.new.run", 'class A; def run; end; end'), [
      '0.rb -> 1.rb',
      '0.rb -> A#run',
    ])
  })
  it('disambiguates singleton, instance and unrelated methods', () => {
    assert.deepEqual(
      analyze('class A; def self.go; end; def go; end; end; class B; def go; end; end; A.go; A.new.go'),
      ['0.rb -> A.go', '0.rb -> A#go']
    )
  })
  it('propagates fields from initialize', () => {
    const edges = analyze(
      'class A; def go;end;end;class B; def initialize(x);@x=x;end;def run;@x.go;end;end; B.new(A.new).run'
    )
    assert.ok(edges.includes('B#run -> A#go'))
  })
  it('resolves an inherited method and its super call', () => {
    const edges = analyze('class A; def go;end;end; class B < A; def go; super; end; end; class C < B;end; C.new.go')
    assert.deepEqual(edges, ['0.rb -> B#go', 'B#go -> A#go'])
  })
  it('propagates implicit returns and argument values', () => {
    assert.ok(analyze('class A;def go;end;end; def identity(a);a;end;identity(A.new).go').includes('0.rb -> A#go'))
  })
  it('tracks a block through yield', () => {
    const edges = analyze('class A;def go;end;end;def each;yield A.new;end;each {|a| a.go}')
    assert.ok(edges.some((e) => e.startsWith('Object#each -> block@')))
    assert.ok(edges.some((e) => e.endsWith(' -> A#go')))
  })
  it('captures local variables in lambdas', () => {
    assert.ok(
      analyze('class A;def go;end;end; a=A.new; work=-> { a.go }; work.call').some((e) => e.endsWith(' -> A#go'))
    )
  })
  it('resolves nested constants and separate namespaces', () => {
    assert.deepEqual(analyze('module N;class A;def run;end;end;end; N::A.new.run'), ['0.rb -> N::A#run'])
  })
  it('converges on recursion and does not guess external methods', () => {
    assert.deepEqual(analyze('def run;run;end; external.run'), ['Object#run -> Object#run'])
  })
})
describe('Ruby method lookup', () => {
  it('uses nested mixins and preserves prepend priority', () => {
    const edges = analyze('module N; module M;def go;end;end;class A; prepend M; def go;end;end;end;N::A.new.go')
    assert.ok(edges.includes('0.rb -> N::M#go'))
    assert.ok(!edges.includes('0.rb -> N::A#go'))
  })
  it('distinguishes include and extend', () => {
    const edges = analyze(
      'module M;def go;end;end;class A;include M;end;class B;extend M;end;A.new.go;B.go;A.go;B.new.go'
    )
    assert.equal(edges.filter((e) => e.endsWith(' -> M#go')).length, 2)
  })
  it('resolves keyword arguments by name in a singleton class', () => {
    const edges = analyze('class A;def go;end;class << self;def run(x:,y:);x.go;end;end;end;A.run(y: nil,x: A.new)')
    assert.ok(edges.includes('A.run -> A#go'))
  })
  it('walks lexical namespaces for a superclass', () => {
    assert.deepEqual(analyze('module N;class Parent;def go;end;end;class Child < Parent;end;end; N::Child.new.go'), [
      '0.rb -> N::Parent#go',
    ])
  })
})

describe('Ruby accessor and forwarding semantics', () => {
  it('propagates values through generated readers and writers', () => {
    const edges = analyze('class A;def go;end;end;class B;attr_accessor :item;end;b=B.new;b.item=A.new;b.item.go')
    assert.ok(edges.includes('0.rb -> A#go'))
  })
  it('forwards the block and argument with bare super', () => {
    const edges = analyze(
      'class A;def run(x);yield x;end;end;class B < A;def run(x);super;end;def go;end;end;B.new.run(B.new){|b| b.go}'
    )
    assert.ok(edges.some((e) => e.endsWith(' -> B#go')))
  })
  it('unions receiver classes on a conditional', () => {
    const edges = analyze('class A;def go;end;end;class B;def go;end;end; x = flag ? A.new : B.new; x.go')
    assert.deepEqual(edges.sort(), ['0.rb -> A#go', '0.rb -> B#go'])
  })
})
describe('Ruby lexical local variables', () => {
  it('updates a captured outer variable through a nested block', () => {
    const edges = analyze('class A;def go;end;end; a=nil; 2.times { 2.times { a=A.new } };a.go')
    assert.ok(edges.includes('0.rb -> A#go'))
  })
  it('keeps shadowing block parameters separate from the enclosing local', () => {
    const edges = analyze('class A;def go;end;end; a=A.new; unknown.each { |a| a.go }')
    assert.ok(!edges.some((e) => e.endsWith(' -> A#go')))
  })
  it('propagates a fallback receiver through a loop with reassignment', () => {
    const edges = analyze('class Scope;def path;end;end;def run(a=nil);a ||= Scope.new; loop { a.path; a=a.tail };end')
    assert.ok(edges.some((e) => e.endsWith(' -> Scope#path')))
  })
})

describe('Ruby static method aliases', () => {
  it('resolves bare identifiers, symbols and chained literal alias_method calls', () => {
    const source =
      'class List; def include(x);end; alias :add :include; alias append add; alias_method "push", :append;end'
    const edges = analyze('l=List.new;l.add(1);l.append(2);l.push(3)', source)
    assert.deepEqual(edges, Array(3).fill('0.rb -> List#include'))
  })
  it('keeps the method body visible when the alias was declared', () => {
    const flow = new RubyFlow()
    flow.addModule(
      'list.rb',
      parseSingleFile('class List\n def run;end\n alias old run\n def run;end\nend\nList.new.old')
    )
    flow.solve()
    const lines = [...flow.calls].flatMap((c) => [...c.targets].map((t) => t.node.loc.start.line))
    assert.deepEqual(lines, [2])
  })
  it('does not dispatch aliases across owners or guess dynamic names', () => {
    const edges = analyze(
      'class A;def run;end;alias go run;end;class B;def run;end;alias_method :go, name;end;B.new.go;A.go'
    )
    assert.deepEqual(edges, [])
  })
  it('preserves the original storage for a reader and writer alias', () => {
    const edges = analyze(
      'class Job;def run;end;end;class Box;attr_accessor :item;alias job item;alias job= item=;end;b=Box.new;b.job=Job.new;b.job.run'
    )
    assert.ok(edges.includes('0.rb -> Job#run'))
  })
  it('keeps alias lookup on the original module when included in another class', () => {
    const edges = analyze('module M;def has_key?(x);end;alias key? has_key?;end;class A;include M;end;A.new.key?(:x)')
    assert.deepEqual(edges, ['0.rb -> M#has_key?'])
  })
})

describe('Inherited Ruby class method receivers', () => {
  it('keeps implicit new bound to the subclass across a helper call', () => {
    const edges = analyze(
      'class List;def self.cons; new;end;def self.wrap;cons;end;end;class Scope < List;def path;end;end;Scope.wrap.path'
    )
    assert.ok(edges.includes('0.rb -> Scope#path'))
  })
  it('does not propagate one subclass result into its sibling or parent', () => {
    const edges = analyze(
      'class A;def self.build;self.new;end;end;class B < A;def only_b;end;end;class C < A;end; B.build.only_b; C.build.only_b; A.build.only_b'
    )
    assert.equal(edges.filter((edge) => edge.endsWith(' -> B#only_b')).length, 1)
  })
  it('keeps the lookup origin of super distinct from the runtime self', () => {
    const edges = analyze(
      'class A;def self.build;new;end;end;class B < A;def self.build;super;end;end;class C < B;def run;end;end;C.build.run'
    )
    assert.ok(edges.includes('0.rb -> C#run'))
    assert.ok(edges.includes('B.build -> A.build'))
  })
  it('does not reinterpret an explicitly named base class as self', () => {
    const edges = analyze('class A;def self.make;A.new;end;end;class B < A;def run;end;end;B.make.run')
    assert.ok(!edges.includes('0.rb -> B#run'))
  })
  it('retains self in an inherited factory block', () => {
    const edges = analyze('class A;def self.build; f=-> {new}; f.call;end;end;class B < A;def run;end;end;B.build.run')
    assert.ok(edges.includes('0.rb -> B#run'))
  })
})
