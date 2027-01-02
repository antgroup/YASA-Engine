// CLI checks plus optional JVM comparison restricted to these trusted synthetic fixtures.
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os')
const { execFileSync } = require('node:child_process')
const assert = require('node:assert/strict')
const bin = process.env.YASA_KOTLIN_BIN
const home = bin ? path.resolve(path.dirname(fs.realpathSync(bin)), '..') : path.resolve(__dirname, '../..')
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa coroutine '))
const base = path.join(__dirname, 'k08')
const lib = path.join(home, 'tools/kotlin/k2')
const jar = path.join(lib, 'kotlinx-coroutines-core-jvm.jar')
function run(name) {
  const dest = path.resolve(process.env.KOTLIN_ADVANCED_REPORT || tmp, name)
  const flags = [
    '--sourcePath',
    path.join(base, name),
    '--language',
    'kotlin',
    '--kotlinFrontend',
    'fir',
    '--checkerIds',
    'kotlin_reachability,kotlin_unreachable_call',
    '--report',
    dest,
  ]
  if (name === 'async') flags.push('--kotlinClasspath', jar)
  execFileSync(bin || process.execPath, bin ? flags : ['dist/main.js', ...flags], { timeout: 120000 })
  const report = require(path.join(dest, 'kotlin-reachability.json'))
  assert.equal(report.frontend, 'k2-fir')
  assert.equal(report.flow.paths.length, 1)
  assert.equal(report.flow.paths[0].status, 'returned')
  return report
}
function numbers(a) {
  const p = a.flow.paths[0]
  return p.calls.filter((c) => c.caller === p.root && Number.isInteger(c.result)).map((c) => c.result)
}
function oracle(expected) {
  const cp = [tmp, path.join(lib, 'kotlin-stdlib.jar'), jar].join(path.delimiter)
  const runner = path.join(tmp, 'Check.kt')
  const tasks = path.join(tmp, 'Tasks.kt')
  fs.writeFileSync(
    tasks,
    fs
      .readFileSync(path.join(base, 'async/Tasks.kt'), 'utf8')
      .replace('fun mark(v: Int) = v', 'fun mark(v: Int) = v.also { println(it) }')
  )
  fs.writeFileSync(
    runner,
    `import types.*
fun main(){
  println(loops.run(8)); println(loops.run(1)); println(loops.guarded())
  println(animals(Cats())); println(cats(All())); println(any(Text()))
  println(producer(DogBox())); println(consumer(AnimalBox())); println(star(CatBox()))
  tasks.main()
}`
  )
  const java = path.join(base, 'java/Loop.java')
  execFileSync(
    'java',
    [
      '-cp',
      path.join(lib, '*'),
      'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler',
      '-no-reflect',
      '-no-stdlib',
      '-jvm-target',
      '17',
      '-classpath',
      cp,
      '-d',
      tmp,
      runner,
      tasks,
      java,
      path.join(base, 'java/Entry.kt'),
      path.join(base, 'variance/Types.kt'),
    ],
    { timeout: 90000 }
  )
  execFileSync('javac', ['-proc:none', '--release', '17', '-cp', cp, '-d', tmp, java], { timeout: 30000 })
  const actual = execFileSync('java', ['-cp', cp, 'CheckKt'], { timeout: 15000, encoding: 'utf8' })
    .trim()
    .split(/\s+/)
    .map(Number)
  assert.deepEqual(actual, expected)
  console.log('PASS K2/JVM', actual.join(', '))
}
try {
  const j = run('java')
  assert.deepEqual(numbers(j), [17, 10, 12])
  assert(j.reachable.includes('loops.Loop.<clinit>()'))
  assert.deepEqual(
    j.flow.paths[0].writes.filter((w) => w.field === 'start').map((w) => w.value),
    [2, 4]
  )
  const transfers = j.flow.paths[0].calls.map((c) => c.boundary).filter(Boolean)
  assert(
    transfers.some(
      (e) =>
        e.from === 'java' && e.to === 'kotlin' && e.exit === 'throw' && e.exception === 'java.lang.ArithmeticException'
    )
  )
  assert(transfers.some((e) => e.from === 'kotlin' && e.to === 'java' && e.exit === 'return'))
  const g = j.controlFlow['loops.Loop.run(int)']
  for (const [key, graph] of Object.entries(j.controlFlow)) {
    if (!key.startsWith('loops.Loop.')) continue
    assert.equal(graph[0].op, 'FunctionEnter')
    for (const n of graph) assert(n.next.every((i) => Number.isInteger(i) && i >= 0 && i < graph.length))
  }
  assert(g.some((n) => n.op === 'Continue') && g.some((n) => n.op === 'Break'))
  const read = g.find((n) => n.op === 'ReadValue' && n.local === 'sum' && n.at.line === 14)
  assert.deepEqual(read.definitions.map((i) => g[i].at.line).sort(), [10, 14])
  const guard = j.controlFlow['loops.Loop.guarded()']
  assert(
    guard.some(
      (n) =>
        n.op === 'Call' && n.target === 'loops.crash(kotlin.Int)' && n.next.some((i) => guard[i].op === 'CatchDispatch')
    )
  )
  console.log('PASS Java CFG, reaching definitions, initialization, loops and finally')
  const v = run('variance')
  assert.deepEqual(numbers(v), [1, 4, 3, 9, 7, 8])
  const expected = {
    animals: ['Cats', 'Dogs'],
    cats: ['All', 'JustCats'],
    any: ['Cats', 'Dogs', 'Text'],
    producer: ['AnimalBox', 'CatBox', 'DogBox'],
    consumer: ['AnimalBox', 'CatBox'],
    star: ['AnimalBox', 'CatBox', 'DogBox'],
  }
  for (const [caller, names] of Object.entries(expected)) {
    const selected = v.edges
      .filter((e) => e.caller.startsWith('types.' + caller + '('))
      .map((e) => e.target.split('.')[1])
      .sort()
    assert.deepEqual(selected, names)
  }
  console.log('PASS six declaration/use-site variance and star-projection sets')
  const a = run('async'),
    p = a.flow.paths[0]
  assert.deepEqual(numbers(a), [3, 12, 11, 3, 23])
  assert.deepEqual(
    p.writes.map((w) => w.value),
    [1, 3]
  )
  assert.deepEqual(
    p.jobs.filter((j) => j.state === 'completed').map((j) => [j.job, j.time]),
    [
      [3, 2],
      [2, 10],
      [4, 13],
    ]
  )
  assert.deepEqual(
    p.jobs.filter((j) => j.state === 'cancelled').map((j) => j.job),
    [1, 5]
  )
  assert.equal(p.jobs.at(-1).state, 'failed')
  assert.equal(p.suspension[0].state, 'resumed')
  console.log(
    'PASS launch, async, await, delayed callback, supervisor failure, cancellation before start and during delay'
  )
  if (process.env.KOTLIN_ADVANCED_ORACLE === '1') oracle([...numbers(j), ...numbers(v), ...numbers(a)])
} finally {
  fs.rmSync(tmp, { recursive: true, force: true })
}
