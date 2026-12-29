const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const assert = require('node:assert/strict')
const { spawnSync } = require('node:child_process')
const root = path.resolve(__dirname, '../..')
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-kotlin-'))
const read = (file) => JSON.parse(fs.readFileSync(file, 'utf8'))
function run(name, source, flags = [], expected = '', checkers = 'kotlin_reachability') {
  const out = path.join(work, name)
  const args = [
    ...(process.env.KOTLIN_TEST_DIST === '1' ? ['dist/main.js'] : ['-r', 'tsx/cjs', 'src/main.ts']),
    '--sourcePath',
    path.join(__dirname, source),
    '--report',
    out,
    ...(flags.includes('--analyzer') ? [] : ['--language', 'kotlin']),
    '--checkerIds',
    checkers,
    ...flags,
  ]
  const r = spawnSync(process.execPath, args, { cwd: root, encoding: 'utf8', timeout: 90000 })
  const log = r.stdout + r.stderr
  assert.ifError(r.error)
  const report = path.join(out, 'kotlin-reachability.json')
  if (expected) {
    assert.notEqual(r.status, 0)
    assert.ok(log.includes(expected), log)
    assert.ok(!fs.existsSync(report))
    return
  }
  assert.equal(r.status, 0, log)
  if (flags.includes('--dumpAST')) return read(out)
  if (flags.includes('--dumpAllAST')) return read(path.join(out, 'astList.json')).map((f) => read(path.join(out, f)))
  if (flags.includes('--dumpEntrypoint')) return read(path.join(out, 'entrypoints.json'))
  if (checkers === 'kotlin_unreachable_call') return read(path.join(out, 'report.sarif'))
  return read(report)
}
try {
  const p = run('project', 'positive')
  assert.equal(p.units, 3)
  assert.equal(p.symbols.length, 6)
  assert.equal(p.edges.length, 4)
  assert.deepEqual(p.unreached, ['other.format(kotlin.String)'])
  assert.deepEqual(
    p.edges.filter((e) => e.target.startsWith('util.')).map((e) => [e.caller, e.target, e.line]),
    [
      ['app.greet(kotlin.String)', 'util.format(kotlin.String)', 3],
      ['app.count()', 'util.format(kotlin.Int)', 4],
    ]
  )
  console.log('PASS project, imports, overloads and same-name exclusion')
  const one = run('one', 'standalone/One.kt', ['--analyzer', 'KotlinAnalyzer'])
  assert.deepEqual(one.unreached, ['single.isolated()'])
  assert.deepEqual(one.reachable, ['single.main()', 'single.welcome()'])
  console.log('PASS single file with explicit analyzer')
  const nullable = run('nullable', 'nullable')
  assert.deepEqual(
    nullable.edges.filter((e) => e.conditions.length).map((e) => [e.target, e.conditions[0]]),
    [
      ['kotlin.String:demo.mark()', 'receiver-non-null'],
      ['demo.fallback()', 'left-is-null'],
    ]
  )
  console.log('PASS extension receiver, safe call and Elvis edge guards')
  const ast = run('dump', 'positive', ['--dumpAllAST'])
  assert.equal(ast.length, 3)
  assert.ok(ast.every((u) => u.type === 'CompileUnit' && u.language === 'kotlin' && u.body[0]._meta.nodehash))
  const single = run('one.json', 'standalone/One.kt', ['--dumpAST'])
  assert.equal(single.language, 'kotlin')
  assert.equal(single.body.length, 3)
  console.log('PASS project and single UAST exports')
  const o = run('oop', 'oop')
  const targets = (report, caller) => report.edges.filter((e) => e.caller === caller).map((e) => e.target)
  assert.deepEqual(o.roots, ['sample.main()'])
  assert.equal(o.classes.length, 5)
  assert.equal(o.classes.find((c) => c.name === 'sample.Label').isInterface, true)
  assert.deepEqual(o.classes.find((c) => c.name === 'sample.First').supers, ['sample.Base'])
  assert.deepEqual(o.abstractSymbols, ['sample.Label.text()'])
  assert.deepEqual(targets(o, 'sample.render(sample.Label)'), ['sample.Base.text()', 'sample.First.text()'])
  assert.deepEqual(targets(o, 'sample.prefix(sample.Label)'), ['sample.Label.prefix()'])
  assert.deepEqual(targets(o, 'sample.First.text()'), ['sample.Base.text()'])
  assert.equal(o.edges.find((e) => e.caller === 'sample.First.text()').dispatch, 'super')
  assert.deepEqual(targets(o, 'sample.First.<init>()'), ['sample.First.<init>(kotlin.String)', 'sample.ready()'])
  assert.deepEqual(targets(o, 'sample.First.<init>(kotlin.String)'), ['sample.Base.<init>(kotlin.String)'])
  assert.deepEqual(targets(o, 'sample.Base.<init>(kotlin.String)'), ['sample.record(kotlin.String)'])
  assert.deepEqual(o.unreached, ['sample.Unrelated.<init>()', 'sample.Unrelated.main()', 'sample.Unrelated.text()'])
  assert.ok(o.reachable.includes('sample.Base.text(kotlin.Int)'))
  console.log('PASS interface dispatch, inherited defaults, super, overloads, constructor delegation and roots')
  const units = run('classes', 'oop', ['--dumpAllAST'])
  const declarations = units.flatMap((unit) => unit.body)
  const cls = declarations.find((d) => d._meta.kotlinClass === 'sample.First')
  assert.equal(cls.type, 'ClassDefinition')
  assert.equal(cls.body.filter((f) => f._meta.kotlinConstructor).length, 2)
  assert.equal(
    declarations.find((d) => d._meta.kotlinSymbol === 'sample.main()').body.body[0].init.type,
    'NewExpression'
  )
  console.log('PASS class and allocation UAST export')
  const d = run('dispatch', 'dispatch')
  assert.deepEqual(targets(d, 'graph.narrow(graph.B)'), ['graph.B.label()', 'graph.C.label()'])
  assert.deepEqual(targets(d, 'graph.wide(graph.A)'), [
    'graph.A.label()',
    'graph.B.label()',
    'graph.C.label()',
    'graph.D.label()',
  ])
  const miss = d.edges.find((e) => e.caller === 'graph.unknown(graph.Missing)')
  assert.equal(miss.dispatch, 'unresolved')
  assert.equal(miss.internal, false)
  assert.deepEqual(targets(d, 'graph.Box.<init>()'), ['graph.Box.<init>(kotlin.String)'])
  assert.deepEqual(targets(d, 'graph.Box.<init>(kotlin.String)'), [
    'graph.prepare()',
    'graph.finish()',
    'graph.save(kotlin.String)',
  ])
  console.log('PASS narrowed receiver, missing implementation, and ordered initialization')
  const diamond = run('diamond', 'diamond')
  assert.deepEqual(targets(diamond, 'diamond.render(diamond.Root)'), ['diamond.Left.label()', 'diamond.Parent.label()'])
  for (const caller of ['diamond.fromLeaf(diamond.Leaf)', 'diamond.fromMirror(diamond.Mirror)']) {
    assert.deepEqual(targets(diamond, caller), ['diamond.Left.label()'])
  }
  assert.ok(!diamond.edges.some((e) => e.target === 'diamond.Root.label()'))
  console.log('PASS default implementation independent of parent order and inherited class implementation')
  const flow = run('flow', 'flow')
  assert.deepEqual(flow.flow.notices, [])
  const onePath = flow.flow.paths[0]
  assert.ok(flow.controlFlow['flow.Shelf.<init>(flow.Box)'].some((i) => i.op === 'WriteValue'))
  assert.equal(onePath.status, 'returned')
  const returns = (path, target) => path.calls.filter((c) => c.target === target).map((c) => c.result)
  assert.deepEqual(returns(onePath, 'flow.read(flow.Box)'), ['red', 'blue', 'blue', 'red'])
  const write = onePath.writes.find((w) => w.caller === 'flow.Shelf.replace(flow.Paint)')
  assert.equal(write.owner, onePath.writes[0].owner)
  assert.notEqual(write.owner, onePath.writes[1].owner)
  assert.deepEqual(
    onePath.calls.filter((c) => c.caller === 'flow.read(flow.Box)').map((c) => c.target),
    ['flow.Red.color()', 'flow.Blue.color()', 'flow.Blue.color()', 'flow.Red.color()']
  )
  assert.deepEqual(returns(onePath, 'flow.maybe(flow.Paint?)'), ['empty', 'blue'])
  assert.deepEqual(returns(onePath, 'flow.classify(flow.Paint)'), ['cool'])
  assert.equal(onePath.calls.filter((c) => c.caller === 'flow.maybe(flow.Paint?)').length, 1)
  assert.deepEqual(
    onePath.calls.slice(-2).map((c) => c.result),
    ['blue', 'blue']
  )
  console.log('PASS per-instance fields, alias mutation, when, nullable let, apply, also, with and run')
  assert.deepEqual(returns(onePath, 'flow.onlyRed(flow.Paint)'), ['miss', 'red'])
  assert.deepEqual(returns(onePath, 'flow.requireColor(flow.Paint?)'), ['red'])
  const control = run('control', 'control')
  const path0 = control.flow.paths[0]
  assert.equal(control.flow.paths.length, 1)
  assert.equal(path0.status, 'returned')
  assert.deepEqual(returns(path0, 'control.loop()'), [9])
  assert.deepEqual(returns(path0, 'control.count()'), [6])
  assert.deepEqual(returns(path0, 'control.pick(kotlin.Boolean)'), ['no'])
  assert.deepEqual(returns(path0, 'control.recover()'), ['live'])
  assert.deepEqual(returns(path0, 'control.cleaned()'), ['cleaned'])
  assert.deepEqual(returns(path0, 'control.live()'), ['live'])
  assert.ok(!control.flow.observed.includes('control.dead()'))
  assert.ok(control.controlFlow['control.pick(kotlin.Boolean)'].some((i) => i.dead && i.op === 'Call'))
  assert.ok(control.controlFlow['control.loop()'].some((i, index) => i.next.some((t) => t < index)))
  for (const graph of Object.values(control.controlFlow))
    for (const i of graph) {
      assert.ok(i.next.every((j) => Number.isInteger(j) && j >= 0 && j < graph.length))
      if (i.op === 'ConditionalJump') assert.ok(i.next.includes(i.yes) && i.next.includes(i.no))
    }
  console.log('PASS compiler CFG, loop backedges, break/continue, short circuit, dead calls, catch and finally')
  assert.deepEqual(returns(path0, 'control.assertNull(kotlin.String?)'), ['caught'])
  const g = control.controlFlow['control.loop()']
  const origins = (graph, local, line) =>
    graph
      .find((i) => i.local === local && i.at.line === line && i.op === 'ReadValue')
      .definitions.map((id) => graph[id].at.line)
  assert.deepEqual(origins(g, 'i', 8), [6, 9])
  assert.deepEqual(origins(g, 'sum', 15), [14])
  const joined = run('join', 'join')
  const join = joined.flow
  assert.deepEqual(origins(joined.controlFlow['join.choose(kotlin.Boolean)'], 'label', 8), [7, 7])
  for (const path of join.paths) {
    const result = returns(path, 'join.choose(kotlin.Boolean)')[0]
    assert.equal(returns(path, 'join.read(join.Cell)')[0], result === 'yes' ? 'first' : 'second')
  }
  console.log('PASS safe casts, null assertions, constructor CFG, reaching definitions and correlated Boolean reads')
  assert.equal(join.paths.length, 2)
  assert.deepEqual(join.paths.map((p) => returns(p, 'join.read(join.Cell)')[0]).sort(), ['first', 'second'])
  assert.ok(join.paths.every((p) => returns(p, 'join.read(join.Cell)')[1] === 'stable'))
  assert.ok(Object.values(join.results).some((v) => v.join(',') === 'first,second'))
  console.log('PASS forked external condition, path isolation and call-site join')
  const budget = run('budget', 'budget').flow
  assert.equal(budget.paths[0].status, 'limited')
  assert.deepEqual(budget.notices, ['call depth'])
  console.log('PASS explicit recursion limit')
  const both = 'kotlin_reachability,kotlin_unreachable_call'
  const advanced = run('advanced', 'advanced', [], '', both)
  assert.deepEqual(advanced.flow.notices, [])
  const values = advanced.flow.paths[0].calls.filter((c) => c.caller === 'advanced.main()').map((c) => c.result)
  assert.deepEqual(values, [38, 3, 20, 792, 6, 136, 231, 43, 12, 456])
  assert.deepEqual(read(path.join(work, 'advanced', 'report.sarif')).runs[0].results, [])
  const summary = read(path.join(work, 'advanced', 'scan_summary.json'))
  assert.equal(summary.findingCount, 0)
  assert.equal(summary.entryPointCount, 1)
  console.log(
    'PASS generics, higher-order calls, captured mutation, named/default order, data copy, destructuring and lists'
  )
  const [file] = run('advanced-ast', 'advanced', ['--dumpAllAST'])
  const id = file.body.find((n) => n._meta.kotlinSymbol === 'advanced.identity(T)')
  assert.deepEqual(id._meta.kotlinGenerics.T, ['kotlin.Any'])
  const generic = file.body.find((n) => n._meta.kotlinSymbol === 'advanced.generic()')
  assert.equal(generic.body.body[1].argument._meta.kotlinBinding.types.T, 'kotlin.Int')
  console.log('PASS generic upper bound and inferred type retained in UAST')
  const sarif = run('quality', 'control/Control.kt', [], '', 'kotlin_unreachable_call')
  assert.equal(sarif.version, '2.1.0')
  const findings = sarif.runs[0].results
  assert.equal(findings.length, 1)
  assert.equal(findings[0].ruleId, 'kotlin_unreachable_call')
  assert.equal(findings[0].locations[0].physicalLocation.artifactLocation.uri, 'Control.kt')
  assert.deepEqual(findings[0].locations[0].physicalLocation.region, {
    startLine: 20,
    startColumn: 5,
    endLine: 20,
    endColumn: 9,
  })
  assert.equal(read(path.join(work, 'quality', 'scan_summary.json')).findingCount, 1)
  assert.ok(!fs.existsSync(path.join(work, 'quality', 'kotlin-reachability.json')))
  console.log('PASS standalone Checker, SARIF region, summary counts and clean mixed run')
  const multi = run('multi', 'quality', [], '', 'kotlin_unreachable_call')
  const locs = multi.runs[0].results.map((r) => r.locations[0].physicalLocation)
  assert.equal(locs.length, 2)
  assert.deepEqual(locs.map((l) => l.artifactLocation.uri).sort(), ['A.kt', 'B%20Sample.kt'])
  assert.ok(locs.every((l) => l.region.startLine === 4))
  console.log('PASS separate same-line sites, URI encoding and reachable negative controls')
  const entries = run('entries', 'oop', ['--dumpEntrypoint'])
  assert.deepEqual(
    entries.entryPoints.map((e) => e.functionName),
    ['sample.main()']
  )
  console.log('PASS common entrypoint export')
  run('missing', 'negative', [], 'unresolved reference')
  run('unsupported', 'unsupported', [], 'Unsupported declaration')
  console.log('PASS missing dependencies and unsupported syntax fail explicitly')
} finally {
  fs.rmSync(work, { recursive: true, force: true })
}
