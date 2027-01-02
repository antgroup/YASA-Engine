// Source-mode integration checks. Only the optional oracle executes fixed synthetic fixtures.
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os')
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const bin = process.env.YASA_KOTLIN_BIN
const root = path.resolve(__dirname, '../..')
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'source tests '))
const base = path.join(__dirname, 'source')
const runtime = (args) => execFileSync('java', args, { timeout: 60000, encoding: 'utf8' })
function analyze(name, build) {
  const input = path.join(base, name)
  const dest = path.resolve(process.env.KOTLIN_SOURCE_REPORT || tmp, build || name)
  const args = [
    '--language',
    'kotlin',
    '--sourcePath',
    input,
    '--kotlinFrontend',
    'fir',
    '--report',
    dest,
    '--checkerIds',
    'kotlin_reachability,kotlin_unreachable_call',
  ]
  if (build) args.push('--kotlinBuild', build)
  execFileSync(bin || process.execPath, bin ? args : ['dist/main.js', ...args], { timeout: 120000 })
  const a = require(path.join(dest, 'kotlin-reachability.json'))
  assert.equal(a.frontend, 'k2-fir')
  return a
}
function oracle(expected) {
  const lib = path.join(root, 'tools/kotlin/k2')
  const std = path.join(lib, 'kotlin-stdlib.jar')
  const cp = [tmp, std].join(path.delimiter)
  const harness = path.join(tmp, 'Check.kt')
  fs.writeFileSync(
    harness,
    `import kotlin.coroutines.*
suspend fun main(){
    println(cross.roundTrip())
    println(cross.recover())
    println(contract.use(impl.Add(5),3))
    println(contract.use(impl.Twice(),3))
    println(contract.use(impl.Minus(),3))
    val t=resume.Trace(2)
    println(resume.twice())
    println(resume.work(t))
    println(resume.step(t.value))
    val pause:suspend ()->Int = { resume.pending(t) }
    pause.startCoroutine(object:Continuation<Int>{
        override val context = EmptyCoroutineContext
        override fun resumeWith(result: Result<Int>) { error("unexpected completion") }
    })
    println(t.value)
}`
  )
  const files = [
    'mixed/Entry.kt',
    'mixed/Bridge.java',
    'modules/api/src/main/kotlin/Api.kt',
    'modules/impl/src/main/kotlin/Impl.kt',
    'modules/impl/src/main/java/impl/Minus.java',
    'suspend/Resume.kt',
  ].map((f) => path.join(base, f))
  runtime([
    '-cp',
    path.join(lib, '*'),
    'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler',
    '-no-reflect',
    '-no-stdlib',
    '-jvm-target',
    '17',
    '-classpath',
    std,
    '-d',
    tmp,
    ...files,
    harness,
  ])
  execFileSync(
    'javac',
    ['-proc:none', '--release', '17', '-cp', cp, '-d', tmp, ...files.filter((f) => f.endsWith('.java'))],
    { timeout: 30000 }
  )
  const actual = runtime(['-cp', cp, 'CheckKt']).trim().split(/\s+/).map(Number)
  assert.deepEqual(actual, expected)
  console.log('PASS K2/JVM runtime', actual.join(', '))
}
function values(flow, root) {
  return flow.paths
    .find((p) => p.root === root)
    .calls.filter((c) => c.caller === root && typeof c.result === 'number')
    .map((c) => c.result)
}
try {
  const mixed = analyze('mixed')
  assert.deepEqual(mixed.sources.map((s) => s.language).sort(), ['java', 'kotlin'])
  const x = values(mixed.flow, 'cross.main()')
  assert.deepEqual(x, [918, 12])
  assert.deepEqual(values(mixed.flow, 'cross.Bridge.main(java.lang.String[])'), [918])
  for (const p of mixed.flow.paths)
    assert.deepEqual(
      p.writes.filter((w) => w.owner === 'cross.Cell#1').map((w) => w.value),
      [5, 6, 9]
    )
  assert(mixed.unreached.includes('cross.Bridge.run(cross.Cell,java.lang.String)'))
  assert.deepEqual(mixed.flow.notices, [])
  console.log('PASS bidirectional calls, field aliasing, overloads, exception crossing Java finally')
  const asyncCase = analyze('suspend')
  const p = asyncCase.flow.paths[0]
  assert.equal(p.status, 'suspended')
  assert.deepEqual(
    p.suspension.map((e) => e.state),
    ['aborted', 'resumed', 'failed', 'resumed', 'pending']
  )
  assert.deepEqual(
    p.writes.map((w) => w.value),
    [2, 3, 5, 15, 19]
  )
  const z = values(asyncCase.flow, 'resume.main()')
  assert.deepEqual(z, [42, 15, 20])
  assert.equal(p.calls.at(-1).target, 'resume.pending(resume.Trace)')
  console.log('PASS resume, double completion, rethrow, nested finally and pending continuation')
  for (const build of ['gradle', 'maven']) {
    const mod = analyze('modules', build)
    const y = values(mod.flow, 'app.main()')
    assert.deepEqual(y, [8, 6, 2])
    assert.deepEqual(mod.flow.notices, [])
    assert.deepEqual(
      mod.edges
        .filter((e) => e.caller.startsWith('contract.use('))
        .map((e) => e.target)
        .sort(),
      ['impl.Add.apply(kotlin.Int)', 'impl.Minus.apply(java.lang.Integer)', 'impl.Twice.apply(kotlin.Int)']
    )
    console.log('PASS', build, 'generic dispatch over three modules, excludes StringOp')
    if (build === 'gradle' && process.env.KOTLIN_SOURCE_ORACLE === '1')
      oracle([...x, ...y, ...z, p.writes.at(-1).value])
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true })
}
