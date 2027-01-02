// Only compile fixed synthetic fixtures when explicitly requested.
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os')
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const bin = process.env.YASA_KOTLIN_BIN
const home = bin ? path.resolve(path.dirname(fs.realpathSync(bin)), '..') : path.resolve(__dirname, '../..')
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa graph '))
const base = path.join(__dirname, 'k10')
const lib = path.join(home, 'tools/kotlin/k2')
const jar = path.join(lib, 'kotlinx-coroutines-core-jvm.jar')
const rule = 'kotlin_recursive_cycle'
const read = (file) => JSON.parse(fs.readFileSync(file, 'utf8'))
function run(name, mode = 'fir') {
  const out = path.resolve(process.env.KOTLIN_TYPED_REPORT || tmp, name + '-' + mode)
  fs.mkdirSync(out, { recursive: true })
  const observer = path.join(__dirname, 'k09/checkpoints.cjs')
  const events = path.join(out, 'events.json')
  const args = [
    '--language',
    'kotlin',
    '--kotlinFrontend',
    mode,
    '--sourcePath',
    path.join(base, name),
    '--report',
    out,
    '--checkerIds',
    rule + ',kotlin_reachability,kotlin_unreachable_call',
  ]
  if (name === 'async') args.push('--kotlinClasspath', jar)
  if (name === 'values') args.push('--dataflowDbMode', 'full')
  execFileSync(
    process.execPath,
    ['--require', observer, bin ? fs.realpathSync(bin) : path.join(home, 'dist/main.js'), ...args],
    { env: { ...process.env, KOTLIN_TEST_HOME: home, KOTLIN_EVENTS: events }, timeout: 120000 }
  )
  const g = read(path.join(out, 'kotlin-icfg.json'))
  const results = read(path.join(out, 'kotlin-reachability.json')).flow.results
  const after = read(events).filter((e) => e.checkpoint === 'FunctionCallAfter')
  const numbers = Object.values(results)
    .flat()
    .filter((x) => typeof x === 'number')
  if (name === 'exceptions') {
    const number = 'java.lang.NumberFormatException'
    const state = 'java.lang.IllegalStateException'
    for (const [fn, type] of [['signal', number], ['relay', number], ['replace', state], ['recover'], ['outer']]) {
      assert.deepEqual(
        g.procedures['errors.' + fn + '()'].typedExits,
        { normal: !type, throws: type ? [type] : [] },
        fn
      )
    }
    const catches = g.edges.filter((e) => e.kind === 'catch')
    assert.equal(catches.length, 6)
    assert.deepEqual(
      catches
        .filter((e) => e.exceptionTypes.length)
        .map((e) => [e.type, ...e.exceptionTypes])
        .sort(),
      [
        [number, number],
        [state, state],
        ['java.lang.IllegalArgumentException', number],
      ].sort()
    )
    assert(g.nodes.filter((n) => n.target === 'errors.miss()').every((n) => !n.typedReachable))
    assert(numbers.includes(41) && !numbers.includes(99))
    assert(after.some((e) => e.target === 'errors.relay()' && e.thrown === 'object'))
    assert.deepEqual(
      numbers.filter((n) => n > 10 && n !== 41),
      [17, 23]
    )
  }
  if (name === 'higher') {
    const invoke = g.nodes.filter((n) => n.indirect)
    assert.equal(invoke.length, 1)
    const site = g.sites.find((s) => s.id === invoke[0].id)
    assert.equal(site.external, false)
    assert.deepEqual(site.targets, ['higher.maker(kotlin.Int)#<lambda@5:40>', 'higher.run()#<lambda@10:23>'])
    for (const key of site.targets) {
      const fn = g.procedures[key]
      for (const [kind, from, to] of [
        ['call', site.id, fn.entry],
        ['return', fn.normal, site.normal],
        ['exception-return', fn.exceptional, site.exceptional],
      ])
        assert(g.edges.some((e) => e.site === site.id && e.kind === kind && e.from === from && e.to === to))
    }
    assert(numbers.includes(710))
  }
  if (name === 'async') {
    const tasks = g.nodes.filter((n) => n.tasks)
    assert.equal(tasks.length, 4)
    for (const n of tasks) {
      const line = { 9: 10, 14: 7, 26: 6, 19: 13 }[n.at.column]
      assert.equal(n.tasks.length, 1)
      assert(n.tasks[0].includes('<lambda@' + line + ':'))
      const fn = g.procedures[n.tasks[0]]
      const op = line === 10 ? 'join' : 'await'
      const edges = g.edges.filter((e) => e.site === n.id && e.kind.startsWith(op + '-'))
      assert.equal(edges.length, 2)
      assert(edges.some((e) => e.kind === op + '-complete' && e.from === fn.normal && e.to === n.normal))
      assert(
        edges.some(
          (e) =>
            e.kind === op + '-failure' && e.from === fn.exceptional && e.to === (line === 10 ? n.normal : n.exceptional)
        )
      )
    }
    assert.deepEqual(numbers, [15, 7, 11])
  }
  if (name === 'values') {
    const result = after.find((e) => e.target.startsWith('values.result'))
    assert.equal(result.ret, 637)
    assert.deepEqual(result.args, [
      ['c', 7, null],
      ['a', 6, null],
    ])
    assert.deepEqual(result.params, [
      ['a', true, [1]],
      ['b', false, []],
      ['c', true, [0]],
    ])
    const echoes = after.filter((e) => e.target.startsWith('values.echo'))
    assert.deepEqual(
      echoes.map((e) => e.args[0][2]),
      [1, 6, 8, 9]
    )
    const DB = require(path.join(home, 'node_modules/better-sqlite3'))
    const db = new DB(path.join(out, 'dataflow.db'), { readonly: true })
    const rows = db
      .prepare('select callee_dotted_path as name, return_node_id as id from callgraph order by callgraph.id asc')
      .all()
    assert.equal(rows.length, 8)
    assert(rows.every((row) => row.id != null))
    const ids = rows.filter((r) => r.name === 'values.echo').map((r) => r.id)
    assert.equal(ids[0], ids[1])
    assert.equal(new Set(ids).size, 3)
    assert.deepEqual(
      db
        .prepare(
          "select a.arg_name from call_args a join callgraph c on c.call_node_id=a.call_node_id where c.callee_dotted_path='values.result' order by a.arg_index"
        )
        .all()
        .map((r) => r.arg_name),
      ['a', 'c']
    )
    db.close()
  }
  console.log('PASS', name, mode, numbers)
}
function oracle() {
  const file = path.join(tmp, 'Tasks.kt')
  fs.writeFileSync(
    file,
    fs
      .readFileSync(path.join(base, 'async/Tasks.kt'), 'utf8')
      .replace('fun mark(x: Int) = x', 'fun mark(x: Int) = x.also { println(it) }')
  )
  const main = path.join(tmp, 'Check.kt')
  fs.writeFileSync(
    main,
    'fun main(){ println(errors.recover()); println(errors.outer()); println(higher.run()); println(values.result(c=7,a=6)); jobs.main() }'
  )
  const cp = [tmp, path.join(lib, 'kotlin-stdlib.jar'), jar].join(path.delimiter)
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
      file,
      ...['exceptions/Types.kt', 'higher/Higher.kt', 'values/Values.kt'].map((f) => path.join(base, f)),
    ],
    { timeout: 90000 }
  )
  const actual = execFileSync('java', ['-cp', cp, 'CheckKt'], { timeout: 15000, encoding: 'utf8' })
    .trim()
    .split(/\s+/)
    .map(Number)
  assert.deepEqual(actual, [17, 23, 710, 637, 15, 7, 11])
  console.log('PASS JVM', actual)
}
try {
  for (const name of ['values', 'exceptions', 'higher', 'async']) run(name)
  run('exceptions', 'k1')
  if (process.env.KOTLIN_TYPED_ORACLE === '1') oracle()
} finally {
  fs.rmSync(tmp, { recursive: true, force: true })
}
