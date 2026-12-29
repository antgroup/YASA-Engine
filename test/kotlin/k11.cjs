// Only compile fixed synthetic fixtures when explicitly requested.
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os')
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const bin = process.env.YASA_KOTLIN_BIN
const home = bin ? path.resolve(path.dirname(fs.realpathSync(bin)), '..') : path.resolve(__dirname, '../..')
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa graph '))
const base = path.join(__dirname, 'k11')
const lib = path.join(home, 'tools/kotlin/k2')
const jar = path.join(lib, 'kotlinx-coroutines-core-jvm.jar')
const read = (file) => JSON.parse(fs.readFileSync(file, 'utf8'))
const rule = 'value_flow_summary'
const reports = path.resolve(process.env.KOTLIN_VALUE_REPORT || tmp)
function run(name, mode = 'fir', solo = false) {
  const out = path.join(reports, name + '-' + mode + (solo ? '-solo' : ''))
  fs.mkdirSync(out, { recursive: true })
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
    solo ? rule : rule + ',kotlin_reachability',
  ]
  if (['jobs', 'race'].includes(name)) flags.push('--kotlinClasspath', jar)
  if (solo) flags.push('--dataflowDbMode', 'full')
  execFileSync(process.execPath, [bin ? fs.realpathSync(bin) : path.join(home, 'dist/main.js'), ...flags], {
    timeout: 120000,
  })
  const [flow] = read(path.join(out, 'value-flow.json'))
  assert.equal(flow.partial, false)
  if (solo) {
    assert(!fs.existsSync(path.join(out, 'kotlin-reachability.json')))
    checkMixed(out, flow)
    return flow
  }
  const graph = read(path.join(out, 'kotlin-icfg.json'))
  const analysis = read(path.join(out, 'kotlin-reachability.json')).flow
  if (name === 'exceptions') {
    for (const fn of ['original', 'cleanup'])
      assert.deepEqual(graph.procedures['ctx.' + fn + '()'].typedExits, {
        normal: false,
        throws: ['java.lang.NumberFormatException'],
      })
    const filter = graph.edges.find((e) => e.kind === 'catch' && e.type === 'java.lang.RuntimeException')
    assert.deepEqual(filter.exceptionTypes, [])
    assert.deepEqual(analysis.results['ctx.main():24:14'], [27])
    for (const k of ['catch', 'exception_return']) assert(flow.edges.some((e) => e.kind === k))
  }
  if (name === 'indirect') {
    const invokes = graph.nodes.filter((n) => n.indirect)
    assert.equal(invokes.length, 1)
    assert.deepEqual(invokes[0].targets, ['indirect.plus(kotlin.Int)', 'indirect.times(kotlin.Int)'])
    assert.deepEqual(analysis.results['indirect.main():11:14'], [612])
    assert.deepEqual(
      flow.nodes.filter((p) => p.role === 'call' && p.owner.startsWith('indirect.apply')).map((p) => p.name),
      invokes[0].targets
    )
  }
  if (name === 'race') {
    assert.equal(analysis.paths.length, 2)
    assert.deepEqual(analysis.results['tie.main():10:9'], [31, 37])
    const terminal = analysis.paths.map((p) =>
      p.jobs.filter((e) => ['completed', 'cancelled'].includes(e.state)).map((e) => [e.state, e.time])
    )
    assert.deepEqual(terminal, [[['cancelled', 10]], [['completed', 10]]])
    const join = flow.nodes.find((n) => n.role === 'join' && n.name === 'tie.mark(kotlin.Int)')
    assert.deepEqual(join.value.values.map((v) => v.value).sort(), [31, 37])
  }
  if (name === 'jobs') {
    assert.deepEqual(Object.values(analysis.results).flat(), [3, 7, 11, 13, 17, 21])
    const events = analysis.paths[0].jobs
    assert.deepEqual(
      events.filter((e) => e.state === 'expired').map((e) => e.time),
      [50, 85, 85, 125]
    )
    assert.deepEqual(
      events.filter((e) => e.state === 'cancelled').map((e) => e.job),
      [1]
    )
    assert(!events.some((e) => e.job === 1 && e.state === 'completed'))
  }
  console.log('PASS', name, mode)
  return flow
}
function checkMixed(out, { nodes, edges, joins }) {
  const results = nodes.filter((n) => n.role === 'join' && n.name === 'mixed.read(mixed.Box)')
  assert.equal(results.length, 2)
  const [vary, stable] = results
  assert.equal(vary.value.type, 'union')
  assert.deepEqual(
    vary.value.values.map((v) => v.value),
    [19, 9]
  )
  assert.deepEqual(stable.value, { type: 'primitive', value: 4 })
  for (const join of joins)
    assert.deepEqual(
      join.inputs.map((i) => nodes[i].path),
      [0, 1]
    )
  const reach = (start) => {
    const ids = new Set([start])
    for (const id of ids) for (const e of edges) if (e.from === id) ids.add(e.to)
    return ids
  }
  for (const pathId of [0, 1]) {
    const x = nodes.find((n) => n.path === pathId && n.role === 'assign' && n.name === 'x')
    const selected = reach(x.id)
    for (const role of ['argument', 'parameter', 'field_write', 'field_read'])
      assert([...selected].some((id) => nodes[id].role === role))
    for (const owner of ['mixed.Worker.relay(int)', 'mixed.scale(kotlin.Int)'])
      assert([...selected].some((id) => nodes[id].owner === owner))
    assert(selected.has(vary.id))
    assert(!selected.has(stable.id))
    assert(![...selected].some((id) => nodes[id].path === 1 - pathId))
  }
  const DB = require(path.join(home, 'node_modules/better-sqlite3'))
  const db = new DB(path.join(out, 'dataflow.db'), { readonly: true })
  try {
    assert.equal(db.pragma('integrity_check', { simple: true }), 'ok')
    const rows = db
      .prepare(
        "select a.callsite_id as src,b.callsite_id as dst,e.edge_type as kind from edges e join nodes a on a.id=e.from_node_id join nodes b on b.id=e.to_node_id where e.edge_type!='slot_bind'"
      )
      .all()
    const key = (a, b, k) => [a, b, k].join(':')
    const id = (s) => {
      const [root, i, n] = JSON.parse(s)
      assert.equal(root, 'mixed.main()')
      assert.equal(nodes[n].path, i)
      return n
    }
    assert.deepEqual(
      rows.map((e) => key(id(e.src), id(e.dst), e.kind)).sort(),
      edges.map((e) => key(e.from, e.to, e.kind)).sort()
    )
    const returned = db
      .prepare('select n.callsite_id as stamp from callgraph c join nodes n on c.return_node_id=n.id')
      .all()
    assert.equal(returned.length, 14)
    assert(returned.every((r) => nodes[id(r.stamp)].role === 'call'))
    console.log(
      'PASS standalone mixed Java/Kotlin',
      nodes.length,
      'nodes',
      rows.length,
      'edges',
      joins.length,
      'joins',
      returned.length,
      'returns'
    )
  } finally {
    db.close()
  }
}
function oracle() {
  const cp = [tmp, path.join(lib, 'kotlin-stdlib.jar'), jar].join(path.delimiter)
  const files = []
  function fixture(name, transform) {
    const dest = path.join(tmp, path.basename(name))
    fs.writeFileSync(dest, transform(fs.readFileSync(path.join(base, name), 'utf8')))
    files.push(dest)
  }
  fixture('mixed/Entry.kt', (s) =>
    s
      .replace('external fun flag(): Boolean', 'var branch = false\nfun flag() = branch')
      .replace('fun read(b: Box) = b.n', 'fun read(b: Box) = b.n.also { println(it) }')
  )
  fixture('jobs/Timers.kt', (s) => s.replace('fun mark(n: Int) = n', 'fun mark(n: Int) = n.also { println(it) }'))
  const main = path.join(tmp, 'Oracle.kt')
  fs.writeFileSync(
    main,
    'fun main(){mixed.main(); mixed.branch=true; mixed.main(); println(ctx.run()); println(indirect.run()); timers.main()}'
  )
  const java = path.join(base, 'mixed/Worker.java')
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
      main,
      ...files,
      java,
      path.join(base, 'exceptions/Context.kt'),
      path.join(base, 'indirect/Calls.kt'),
    ],
    { timeout: 90000 }
  )
  execFileSync('javac', ['-cp', cp, '-d', tmp, java])
  const values = execFileSync('java', ['-cp', cp, 'OracleKt'], { timeout: 15000, encoding: 'utf8' })
    .trim()
    .split(/\s+/)
    .map(Number)
  assert.deepEqual(values, [19, 4, 9, 4, 27, 612, 3, 7, 11, 13, 17, 21])
  console.log('PASS JVM', values)
}
try {
  const independent = run('mixed', 'fir', true)
  assert.deepEqual(run('mixed'), independent)
  if (process.env.KOTLIN_VALUE_ORACLE === '1') oracle()
  for (const mode of ['fir', 'k1']) for (const name of ['exceptions', 'indirect', 'jobs', 'race']) run(name, mode)
} finally {
  fs.rmSync(tmp, { recursive: true, force: true })
}
