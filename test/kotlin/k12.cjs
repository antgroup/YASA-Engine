// Only compile fixed synthetic fixtures when explicitly requested.
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os')
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const bin = process.env.YASA_KOTLIN_BIN
const home = bin ? path.resolve(path.dirname(fs.realpathSync(bin)), '..') : path.resolve(__dirname, '../..')
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa graph '))
const base = path.join(__dirname, 'k12')
const lib = path.join(home, 'tools/kotlin/k2')
const jar = path.join(lib, 'kotlinx-coroutines-core-jvm.jar')
const read = (file) => JSON.parse(fs.readFileSync(file, 'utf8'))
const rule = 'value_flow_summary'
const reports = path.resolve(process.env.KOTLIN_CFG_REPORT || tmp)
function run(name, mode) {
  const folder = path.join(reports, name + '-' + mode)
  fs.mkdirSync(folder, { recursive: true })
  const args = ['--sourcePath', path.join(base, name), '--report', folder]
  if (name === 'java') args.push('--language', 'java', '--checkerIds', rule)
  else args.push('--language', 'kotlin', '--kotlinFrontend', mode, '--checkerIds', rule + ',kotlin_reachability')
  if (name === 'resume') args.push('--kotlinClasspath', jar)
  execFileSync(process.execPath, [bin ? fs.realpathSync(bin) : path.join(home, 'dist/main.js'), ...args], {
    timeout: 150000,
  })
  const [g] = read(path.join(folder, 'value-flow.json'))
  const { nodes, edges } = g
  assert.equal(g.partial, false)
  const reachable = (start, end) => {
    const seen = new Set([start.id])
    for (const id of seen) for (const e of edges) if (e.from === id) seen.add(e.to)
    return seen.has(end.id)
  }
  const find = (role, value) => nodes.find((n) => n.role === role && n.value.value === value)
  const outputs = nodes.filter((n) => n.role === 'call' && n.name.includes('.mark('))
  if (name === 'java') {
    assert(!fs.existsSync(path.join(folder, 'kotlin-icfg.json')))
    assert(g.root.endsWith('demo.Plain.main'))
    const calls = nodes.filter((n) => n.role === 'call')
    assert.deepEqual(
      calls.map((n) => n.name.split('.').pop()),
      ['identity', 'plus']
    )
    assert.equal(Number(calls[0].value.value), 7)
    assert(reachable(calls[0], calls[1]))
    assert.deepEqual(
      edges.map((e) => e.kind),
      ['parameter', 'return', 'assign', 'argument', 'parameter', 'operand', 'operand']
    )
  }
  if (name === 'solver') {
    const graph = read(path.join(folder, 'kotlin-icfg.json'))
    const at = (line, op) => graph.nodes.find((n) => n.at.line === line && n.op === op).abstractState
    assert.deepEqual(at(9, 'Return').ranges.x, [3, 7])
    for (const [loop, exit, key, limit, result] of [
      [13, 15, 'i', 1000000, 1000000],
      [27, 29, 'j', 500000, 0],
    ]) {
      const header = at(loop, 'ConditionalJump')
      assert(header.loop && header.visits >= 2 && header.visits <= 6)
      assert.deepEqual(header.ranges[key], [0, limit])
      assert.deepEqual(at(exit, 'Return').ranges[key], [result, result])
    }
    for (const line of [7, 8, 14, 19, 28]) assert.equal(at(line, 'Call').reachable, false, 'line ' + line)
    assert.deepEqual(at(20, 'Call').ranges.n, [5, 9])
    assert.deepEqual(at(35, 'Call').ranges.x, [11, 11])
    assert.deepEqual(at(43, 'Return').ranges.k, [105, 105])
    assert.equal(at(41, 'ConditionalJump').strides.k, 7)
    assert.equal(at(42, 'Call').reachable, false)
    assert.deepEqual(at(19, 'ConditionalJump').branch, { yes: false, no: true })
  }
  if (name === 'storage') {
    assert.deepEqual(
      outputs.map((p) => p.value.value),
      [2, 9, 9, 13]
    )
    const old = find('index_write', 3),
      updated = find('index_write', 9)
    assert(reachable(find('index_write', 2), outputs[0]))
    assert(!reachable(updated, outputs[0]))
    assert(reachable(updated, outputs[1]) && reachable(updated, outputs[2]))
    assert(!reachable(old, outputs[1]) && !reachable(find('index_write', 4), outputs[2]))
    assert(
      reachable(
        nodes.find((n) => n.role === 'implicit_receiver'),
        outputs[3]
      )
    )
    assert(reachable(find('field_write', 13), outputs[3]))
  }
  if (name === 'resume') {
    assert.deepEqual(
      outputs.map((p) => p.value.value),
      [17, 31, 23]
    )
    for (const [i, origin] of [17, 30, 23].entries()) {
      for (const [j, result] of outputs.entries())
        assert.equal(reachable(find('Literal', origin), result), i === j, origin + ' -> ' + result.value.value)
    }
    assert(reachable(find('resume', 17), find('suspend_result', 17)))
    for (const n of [23, 31]) assert(reachable(find('task_result', n), find('await', n)))
  }
  console.log('PASS', name, mode, nodes.length, 'observations', edges.length, 'transfers')
}
function oracle() {
  const cp = [tmp, path.join(lib, 'kotlin-stdlib.jar'), jar].join(path.delimiter)
  const main = path.join(tmp, 'Oracle.kt')
  fs.writeFileSync(
    main,
    'fun main(){println(bounds.merged(true));println(bounds.merged(false));println(bounds.count());println(bounds.descending());println(bounds.reset(3));println(bounds.stride());storage.main();resumed.main()}'
  )
  const fixtures = ['storage/Store.kt', 'resume/Resume.kt'].map((file) => {
    const dest = path.join(tmp, path.basename(file))
    fs.writeFileSync(
      dest,
      fs
        .readFileSync(path.join(base, file), 'utf8')
        .replace('fun mark(n: Int) = n', 'fun mark(n: Int) = n.also { println(it) }')
    )
    return dest
  })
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
      ...fixtures,
      path.join(base, 'solver/Bounds.kt'),
    ],
    { timeout: 90000 }
  )
  const actual = execFileSync('java', ['-cp', cp, 'OracleKt'], { encoding: 'utf8', timeout: 15000 })
    .trim()
    .split(/\s+/)
    .map(Number)
  assert.deepEqual(actual, [3, 7, 1000000, 0, 11, 105, 2, 9, 9, 13, 17, 31, 23])
  console.log('PASS JVM', actual)
}
try {
  run('java', 'native')
  for (const mode of ['fir', 'k1']) for (const name of ['solver', 'storage', 'resume']) run(name, mode)
  if (process.env.KOTLIN_CFG_ORACLE === '1') oracle()
} finally {
  fs.rmSync(tmp, { recursive: true, force: true })
}
