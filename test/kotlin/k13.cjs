// Only compile fixed synthetic fixtures when explicitly requested.
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os')
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const bin = process.env.YASA_KOTLIN_BIN
const home = bin ? path.resolve(path.dirname(fs.realpathSync(bin)), '..') : path.resolve(__dirname, '../..')
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa graph '))
const base = path.join(__dirname, 'k13')
const lib = path.join(home, 'tools/kotlin/k2')
const jar = path.join(lib, 'kotlinx-coroutines-core-jvm.jar')
const read = (file) => JSON.parse(fs.readFileSync(file, 'utf8'))
const rule = 'kotlin_infeasible_call'
const root = path.resolve(process.env.KOTLIN_SUMMARY_REPORT || tmp)
function scan(mode, solo = false) {
  const java = mode === 'java'
  const out = path.join(root, mode + (solo ? '-solo' : ''))
  const args = ['--sourcePath', path.join(base, java ? 'java' : 'summary'), '--report', out]
  if (java) args.push('--language', 'java', '--checkerIds', 'value_flow_summary', '--dataflowDbMode', 'full')
  else
    args.push(
      '--language',
      'kotlin',
      '--kotlinFrontend',
      mode,
      '--checkerIds',
      solo ? rule : rule + ',kotlin_reachability,kotlin_unreachable_call'
    )
  execFileSync(process.execPath, [bin ? fs.realpathSync(bin) : path.join(home, 'dist/main.js'), ...args], {
    timeout: 120000,
  })
  return out
}
function kotlin(mode) {
  const out = scan(mode)
  const g = read(path.join(out, 'kotlin-icfg.json'))
  const flow = read(path.join(out, 'kotlin-reachability.json')).flow
  const findings = (dir) =>
    read(path.join(dir, 'report.sarif'))
      .runs[0].results.filter((r) => r.ruleId === rule)
      .map((r) => r.locations[0].physicalLocation.region.startLine)
      .sort((a, b) => a - b)
  const expected = [21, 29, 32, 34, 43, 60]
  assert.deepEqual(findings(out), expected)
  const solo = scan(mode, true)
  assert.deepEqual(findings(solo), expected)
  assert(!fs.existsSync(path.join(solo, 'kotlin-icfg.json')))
  assert.equal(read(path.join(solo, 'scan_summary.json')).findingCount, expected.length)
  const at = (line) =>
    g.nodes.find((n) => n.at.line === line && n.op === 'Call' && n.target.startsWith('transfer.mark(')).normalState
  for (const line of expected) assert.equal(at(line).reachable, false)
  for (const line of [13, 22, 33, 44, 50, 59, 61]) assert.equal(at(line).reachable, true)
  assert.deepEqual(at(33).values.newValue.slice(0, 2), [10, 10])
  assert.deepEqual(at(59).values.sum.slice(0, 2), [10, 10])
  assert(!Object.keys(at(50).values).some((k) => k.startsWith('#')))
  assert(g.summaries.some((s) => s.name === 'transfer.forget()' && s.invalidated))
  assert(
    g.summaries.some(
      (s) =>
        s.name.startsWith('transfer.relay(') &&
        Object.keys(s.effects).length === 1 &&
        Object.values(s.effects).some((v) => v[0] === 10 && v[1] === 10)
    )
  )
  assert(
    g.summaries.some(
      (s) => s.name.startsWith('transfer.either(') && s.generic && s.result[0] === 3 && s.result[1] === 7
    )
  )
  assert(g.summaryHits > 0)
  assert.equal(flow.paths.length, 2)
  assert.equal(flow.pruned, 1)
  assert(g.edges.some((e) => e.feasible === false && g.nodes[e.from].at.line === 43))
  const result = flow.paths.map((p) =>
    p.calls.filter((c) => c.target === 'transfer.mark(kotlin.Int)').map((c) => c.result)
  )
  assert.deepEqual(result, [
    [10, 9, 13, 16, 17, 3, 3],
    [10, 9, 13, 14, 16, 17, 3, 3],
  ])
  console.log(
    'PASS',
    mode,
    g.summaries.length,
    'summaries',
    g.summaryHits,
    'cache hits',
    expected.length,
    'standalone and combined findings'
  )
  return result
}
function native() {
  const out = scan('java')
  const [g] = read(path.join(out, 'value-flow.json'))
  const { nodes, edges } = g
  const get = (line, role) => nodes.find((n) => n.line === line && n.role === role)
  const reach = (line, to) => {
    const visited = new Set([get(line, 'field_write').id])
    for (const id of visited) for (const e of edges) if (e.from === id) visited.add(e.to)
    return visited.has(get(to, 'call').id)
  }
  assert(reach(10, 15) && reach(11, 16))
  assert(!reach(10, 16) && !reach(11, 15))
  assert(reach(11, 18) && !reach(10, 18))
  assert.deepEqual(
    nodes.filter((n) => n.role === 'field_read').map((n) => n.line),
    [12, 15, 16, 17]
  )
  for (const line of [12, 13, 17]) assert(get(line, 'assign'))
  const ops = nodes
    .filter((n) => n.line === 13 && n.role === 'expression' && n.name)
    .map((n) => n.name)
    .sort()
  assert.deepEqual(ops, ['*', '+', '-'])
  const deep = get(13, 'call')
  const parent = nodes.find((n) => n.name === '*')
  assert(edges.some((e) => e.from === parent.id && e.to === deep.id))
  const Database = require(path.join(home, 'node_modules/better-sqlite3'))
  const db = new Database(path.join(out, 'dataflow.db'), { readonly: true })
  try {
    assert.equal(db.pragma('integrity_check', { simple: true }), 'ok')
    const sql = db
      .prepare(
        "select e.edge_type as kind,a.callsite_id as src,b.callsite_id as dst from edges e join nodes a on a.id=e.from_node_id join nodes b on b.id=e.to_node_id where a.callsite_id like '[%'"
      )
      .all()
    const decode = (s) => {
      const [name, p, i] = JSON.parse(s)
      assert.equal(name, g.root)
      assert.equal(p, 0)
      return i
    }
    assert.deepEqual(
      sql.map((e) => [e.kind, decode(e.src), decode(e.dst)]).sort(),
      edges.map((e) => [e.kind, e.from, e.to]).sort()
    )
  } finally {
    db.close()
  }
  console.log(
    'PASS native Java alias isolation, declaration, assignment, deep expression and SQLite',
    edges.length,
    'edges'
  )
}
function oracle(expected) {
  const input = path.join(tmp, 'Transfer.kt')
  const original = fs.readFileSync(path.join(base, 'summary/Transfer.kt'), 'utf8')
  const cp = [tmp, path.join(lib, 'kotlin-stdlib.jar')].join(path.delimiter)
  fs.writeFileSync(
    input,
    original
      .replace('external fun input(): Int', 'var choice=0\nfun input()=choice')
      .replace('fun mark(n: Int) = n', 'fun mark(n: Int) = n.also { println(it) }')
  )
  const entry = path.join(tmp, 'Check.kt')
  fs.writeFileSync(entry, 'fun main(){transfer.choice=0;transfer.main();transfer.choice=9;transfer.main()}')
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
      entry,
      input,
    ],
    { timeout: 90000 }
  )
  const actual = execFileSync('java', ['-cp', cp, 'CheckKt'], { encoding: 'utf8', timeout: 15000 })
    .trim()
    .split(/\s+/)
    .map(Number)
  assert.deepEqual(actual, expected.flat())
  console.log('PASS JVM', actual.length, 'observations across two inputs')
}
try {
  native()
  const result = kotlin('fir')
  assert.deepEqual(kotlin('k1'), result)
  if (process.env.KOTLIN_SUMMARY_ORACLE === '1') oracle(result)
} finally {
  fs.rmSync(tmp, { recursive: true, force: true })
}
