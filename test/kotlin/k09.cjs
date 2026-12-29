// Only the optional oracle executes the fixed Tree.kt fixture.
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os')
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const bin = process.env.YASA_KOTLIN_BIN
const home = bin ? path.resolve(path.dirname(fs.realpathSync(bin)), '..') : path.resolve(__dirname, '../..')
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa graph '))
const base = path.join(__dirname, 'k09')
const lib = path.join(home, 'tools/kotlin/k2')
const jar = path.join(lib, 'kotlinx-coroutines-core-jvm.jar')
const rule = 'kotlin_recursive_cycle'
const read = (file) => JSON.parse(fs.readFileSync(file, 'utf8'))
function run(name, mode = 'fir', solo = false) {
  const out = path.resolve(process.env.KOTLIN_GRAPH_REPORT || tmp, [name, mode, solo ? 'single' : 'all'].join('-'))
  const observer = path.join(base, 'checkpoints.cjs')
  const events = path.join(tmp, 'events.json')
  const flags = [
    '--language',
    'kotlin',
    '--kotlinFrontend',
    mode,
    '--sourcePath',
    path.join(base, name),
    '--report',
    out,
    '--checkerIds',
    solo ? rule : rule + ',kotlin_unreachable_call,kotlin_reachability',
  ]
  if (name === 'tasks') flags.push('--kotlinClasspath', jar)
  execFileSync(
    process.execPath,
    ['--require', observer, bin ? fs.realpathSync(bin) : path.join(home, 'dist/main.js'), ...flags],
    { env: { ...process.env, KOTLIN_TEST_HOME: home, KOTLIN_EVENTS: events }, timeout: 120000 }
  )
  const sarif = read(path.join(out, 'report.sarif')).runs[0]
  assert(sarif.tool.driver.rules.some((r) => r.id === rule))
  const results = sarif.results
  assert.equal(read(path.join(out, 'scan_summary.json')).findingCount, results.length)
  const hits = results.filter((r) => r.ruleId === rule)
  if (name === 'cycle') {
    assert.deepEqual(hits.map((r) => r.locations[0].physicalLocation.region.startLine).sort(), [2, 3, 4])
    assert.equal(results.length, solo ? 3 : 4)
  } else assert.equal(results.length, 0)
  const log = read(events)
  const count = (key) => log.filter((e) => e.checkpoint === key).length
  for (const key of ['CompileUnit', 'FunctionDefinition', 'FuncCallSyntax', 'SymbolInterpretOfEntryPointBefore'])
    assert(count(key) > 0, key)
  assert.equal(count('CompileUnit'), count('EndOfCompileUnit'))
  assert.equal(count('SymbolInterpretOfEntryPointBefore'), count('SymbolInterpretOfEntryPointAfter'))
  const before = log
    .filter((e) => e.checkpoint === 'FunctionCallBefore')
    .map((e) => e.id)
    .sort()
  const after = log.filter((e) => e.checkpoint === 'FunctionCallAfter')
  assert(before.length)
  assert.deepEqual(before, after.map((e) => e.id).sort())
  if (name === 'bridge') assert(after.some((e) => e.exit === 'throw' && e.target === 'bridge.risky(kotlin.Int)'))
  if (name === 'tasks') assert(after.some((e) => e.exit === 'throw' && e.target === 'tree.blocked(tree.State)'))
  fs.copyFileSync(events, path.join(out, 'observed-hooks.json'))
  if (solo) {
    assert(!fs.existsSync(path.join(out, 'kotlin-icfg.json')))
    console.log('PASS standalone', name, hits.length)
    return
  }
  const g = read(path.join(out, 'kotlin-icfg.json'))
  const r = read(path.join(out, 'kotlin-reachability.json'))
  for (const e of g.edges) assert(g.nodes[e.from] && g.nodes[e.to])
  for (const site of g.sites) {
    const matched = g.edges.filter((e) => e.site === site.id)
    for (const key of site.targets) {
      const fn = g.procedures[key]
      assert(matched.some((e) => e.kind === 'call' && e.from === site.id && e.to === fn.entry))
      assert(matched.some((e) => e.kind === 'return' && e.from === fn.normal && e.to === site.normal))
      assert(
        matched.some((e) => e.kind === 'exception-return' && e.from === fn.exceptional && e.to === site.exceptional)
      )
      assert(!g.edges.some((e) => e.kind === 'local' && e.from === site.id))
    }
  }
  console.log('PASS', name, mode, g.nodes.length, 'nodes', g.edges.length, 'edges', before.length, 'paired hooks')
  return { g, r }
}
function oracle(expected) {
  const cp = [tmp, path.join(lib, 'kotlin-stdlib.jar'), jar].join(path.delimiter)
  const file = path.join(tmp, 'Tree.kt')
  fs.writeFileSync(
    file,
    fs
      .readFileSync(path.join(base, 'tasks/Tree.kt'), 'utf8')
      .replace('fun checkValue(n: Int) = n', 'fun checkValue(n: Int) = n.also { println(it) }')
  )
  execFileSync(
    'java',
    [
      '-cp',
      path.join(lib, '*'),
      'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler',
      '-no-reflect',
      '-no-stdlib',
      '-classpath',
      cp,
      '-d',
      tmp,
      file,
    ],
    { timeout: 90000 }
  )
  const actual = execFileSync('java', ['-cp', cp, 'tree.TreeKt'], { timeout: 15000, encoding: 'utf8' })
    .trim()
    .split(/\s+/)
    .map(Number)
  assert.deepEqual(actual, expected)
  console.log('PASS JVM', actual)
}
try {
  for (const mode of ['fir', 'k1']) {
    const { g } = run('cycle', mode)
    assert.deepEqual(g.procedures['cycles.self(kotlin.Int)'].exits, [])
    assert.deepEqual(g.procedures['cycles.safe(kotlin.Int)'].exits, ['normal'])
    assert.deepEqual(g.procedures['cycles.throws(kotlin.Int)'].exits, ['exceptional'])
    assert.equal(g.procedures['cycles.dead()'].reachableFromRoots, false)
  }
  run('cycle', 'fir', true)
  run('bridge', 'fir', true)
  const { g, r } = run('bridge')
  const calls = g.sites.filter((s) => s.targets.includes('bridge.Worker.call(int)'))
  assert.equal(calls.length, 2)
  assert.notEqual(calls[0].normal, calls[1].normal)
  for (const s of calls) assert(!g.edges.some((e) => e.site === s.id && e.kind === 'return' && e.to !== s.normal))
  const risky = g.sites.find((s) => s.targets.includes('bridge.risky(kotlin.Int)'))
  assert.equal(g.nodes[risky.exceptional].op, 'CatchDispatch')
  assert(
    g.edges.some(
      (e) => e.from === risky.exceptional && e.kind === 'catch' && e.type === 'java.lang.ArithmeticException'
    )
  )
  assert(g.edges.some((e) => e.from === risky.exceptional && e.kind === 'uncaught'))
  assert.deepEqual(
    r.flow.paths[0].calls.filter((c) => c.target === 'bridge.Worker.call(int)').map((c) => c.result),
    [-1, 4]
  )
  const task = run('tasks')
  const p = task.r.flow.paths[0]
  assert.equal(p.status, 'returned')
  assert.equal(task.g.edges.filter((e) => e.kind === 'spawn').length, 10)
  assert(p.jobs.some((j) => j.state === 'joining'))
  assert(p.jobs.some((j) => j.state === 'completing'))
  assert(p.jobs.some((j) => j.parent === 1 && j.state === 'cancelled'))
  assert(p.jobs.some((j) => j.parent === 8 && j.state === 'cancelled'))
  const actual = p.calls.filter((c) => c.target === 'tree.checkValue(kotlin.Int)').map((c) => c.result)
  assert.deepEqual(actual, [11, 17, 111, 132])
  if (process.env.KOTLIN_GRAPH_ORACLE === '1') oracle(actual)
} finally {
  fs.rmSync(tmp, { recursive: true, force: true })
}
