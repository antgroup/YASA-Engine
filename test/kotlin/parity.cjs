const assert = require('node:assert/strict')
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os')
const exec = require('node:util').promisify(require('node:child_process').execFile)
const bin = process.env.YASA_KOTLIN_BIN
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-parity-'))
const out = path.resolve(process.env.KOTLIN_PARITY_REPORT || tmp)
async function run(name, mode) {
  const dest = path.join(out, name, mode)
  const args = [
    '--sourcePath',
    path.join(__dirname, name),
    '--language',
    'kotlin',
    '--kotlinFrontend',
    mode,
    '--checkerIds',
    'kotlin_reachability,kotlin_unreachable_call',
    '--report',
    dest,
  ]
  await exec(bin || process.execPath, bin ? args : ['dist/main.js', ...args], { timeout: 120000 })
  const a = require(path.join(dest, 'kotlin-reachability.json'))
  assert.equal(a.frontend, mode === 'fir' ? 'k2-fir' : 'k1-source')
  const nodes = Object.values(a.controlFlow).flat()
  if (mode === 'fir') assert(nodes.some((n) => n.firOp))
  for (const g of Object.values(a.controlFlow))
    for (const n of g) assert(n.next.every((i) => Number.isInteger(i) && i >= 0 && i < g.length))
  function origins(key, local, line, expected) {
    const graph = a.controlFlow[key]
    const read = graph.find((n) => n.local === local && n.at.line === line && n.op === 'ReadValue')
    assert.deepEqual(
      read.definitions.map((i) => graph[i].at.line),
      expected
    )
  }
  if (name === 'control') {
    origins('control.loop()', 'i', 8, [6, 9])
    origins('control.loop()', 'sum', 15, [14])
    assert(a.controlFlow['control.loop()'].some((n, i) => n.next.some((j) => j < i)))
    assert(a.controlFlow['control.pick(kotlin.Boolean)'].some((n) => n.dead && n.op === 'Call' && n.at.line === 20))
  }
  if (name === 'join') origins('join.choose(kotlin.Boolean)', 'label', 8, [7, 7])
  const sarif = JSON.parse(fs.readFileSync(path.join(dest, 'report.sarif'), 'utf8'))
  const results = sarif.runs.flatMap((r) => r.results || [])
  if (name === 'control') assert(results.length)
  return {
    flow: a.flow,
    symbols: a.symbols,
    reachable: a.reachable,
    unreached: a.unreached,
    results,
    internal: a.edges.filter((e) => a.symbols.includes(e.target)),
  }
}
async function compare(name) {
  const [a, b] = await Promise.all(['k1', 'fir'].map((m) => run(name, m)))
  assert.deepEqual(
    JSON.parse(JSON.stringify(a).replaceAll('kotlin.IllegalStateException', 'java.lang.IllegalStateException')),
    b,
    name
  )
  console.log('PASS', name)
}
async function main() {
  const names =
    process.argv.length > 2
      ? process.argv.slice(2)
      : [
          'control',
          'flow',
          'advanced',
          'join',
          'budget',
          'positive',
          'nullable',
          'oop',
          'dispatch',
          'diamond',
          'quality',
          'standalone',
        ]
  for (let i = 0; i < names.length; i += 2) await Promise.all(names.slice(i, i + 2).map(compare))
  const modern = await run('jvm/k2', 'fir')
  assert.deepEqual(
    Object.entries(modern.flow.results)
      .filter(([k]) => k.startsWith('modern.main()'))
      .map(([, v]) => v),
    [['ready'], ['empty'], ['empty']]
  )
  console.log('PASS FIR when guard')
}
main()
  .catch((e) => {
    console.error(e)
    process.exitCode = 1
  })
  .finally(() => fs.rmSync(tmp, { recursive: true, force: true }))
