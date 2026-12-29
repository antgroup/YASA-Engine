const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { spawnSync, execFileSync } = require('node:child_process')
const assert = require('node:assert/strict')
const root = path.resolve(__dirname, '../..')
const bin = process.env.YASA_KOTLIN_BIN
const home = bin ? path.resolve(path.dirname(fs.realpathSync(bin)), '..') : root
const out = process.env.KOTLIN_JVM_REPORT
  ? fs.mkdtempSync(path.resolve(process.env.KOTLIN_JVM_REPORT) + '-')
  : fs.mkdtempSync(path.join(os.tmpdir(), 'yasa jvm '))
const dir = path.join(out, 'classes dir')
const jar = path.join(out, 'external library.jar')
const src = path.join(__dirname, 'jvm')
const kotlinJar = path.join(out, 'kotlin api.jar')
const run = (name, input, flags = [], error) => {
  const dest = path.join(out, name)
  const args = [
    '--language',
    'kotlin',
    '--sourcePath',
    path.resolve(src, input),
    '--checkerIds',
    'kotlin_reachability,kotlin_unreachable_call',
    '--report',
    dest,
    ...flags,
  ]
  const exe = bin || process.execPath
  if (!bin)
    args.unshift(
      ...(process.env.KOTLIN_TEST_DIST === '1'
        ? [path.join(root, 'dist/main.js')]
        : ['-r', require.resolve('tsx/cjs'), path.join(root, 'src/main.ts')])
    )
  const r = spawnSync(exe, args, { cwd: out, encoding: 'utf8', timeout: 110000 })
  assert.ifError(r.error)
  const log = r.stdout + r.stderr
  fs.writeFileSync(path.join(out, name + '.log'), log)
  const file = path.join(dest, 'kotlin-reachability.json')
  if (error) {
    assert.notEqual(r.status, 0, log)
    assert.match(log, error)
    assert.ok(!fs.existsSync(file))
    assert.ok(!fs.existsSync(path.join(dest, 'report.sarif')))
    return
  }
  assert.equal(r.status, 0, log)
  const read = (f) => JSON.parse(fs.readFileSync(f, 'utf8'))
  return {
    graph: read(file),
    summary: read(path.join(dest, 'scan_summary.json')),
    warnings: read(path.join(dest, 'report.sarif')).runs[0].results,
  }
}
try {
  console.log('Artifacts', out)
  fs.mkdirSync(dir)
  execFileSync('javac', ['-proc:none', '-d', dir, path.join(src, 'dependency/vendor/Formatter.java')])
  execFileSync('jar', ['cf', jar, '-C', dir, '.'])
  const base = run('k1', 'k1', ['--kotlinClasspath', jar])
  assert.equal(base.graph.frontend, 'k1-source')
  assert.ok(base.graph.edges.some((e) => e.target === 'vendor.Formatter.show(kotlin.Int)' && !e.internal))
  console.log('PASS K1 external Java JAR')
  const mixed = run('mixed', 'mixed', ['--kotlinClasspath', path.basename(jar)])
  assert.equal(mixed.graph.frontend, 'k2-jvm')
  assert.equal(mixed.graph.flow.status, 'unavailable')
  assert.deepEqual(
    mixed.graph.sources.map((s) => s.language),
    ['kotlin', 'java']
  )
  assert.equal(mixed.summary.fileCount, 2)
  assert.deepEqual(mixed.graph.roots, ['app.EntryKt.main()V'])
  assert.equal(mixed.summary.entryPointCount, 1)
  const edges = mixed.graph.edges
  const str = 'bridge.Adapter.render(Ljava/lang/String;)Ljava/lang/String;'
  const int = 'bridge.Adapter.render(I)Ljava/lang/String;'
  assert.ok(edges.some((e) => e.internal && e.caller === 'app.EntryKt.main()V' && e.target === str && e.line === 7))
  assert.ok(edges.some((e) => e.internal && e.target === int && e.line === 8))
  assert.ok(
    edges.some(
      (e) => e.internal && e.caller === str && e.target === 'app.EntryKt.prefix(Ljava/lang/String;)Ljava/lang/String;'
    )
  )
  assert.ok(
    edges.some((e) => !e.internal && e.caller === int && e.target === 'vendor.Formatter.show(I)Ljava/lang/String;')
  )
  assert.ok(mixed.graph.unreached.includes('bridge.Adapter.render(Z)Ljava/lang/String;'))
  assert.equal(mixed.warnings.length, 0)
  console.log('PASS Kotlin -> Java -> Kotlin, overloads, one source main and relative JAR with spaces')
  const loose = run('directory', 'mixed', ['--kotlinFrontend', 'k2', '--kotlinClasspath', dir])
  assert.deepEqual(loose.graph, mixed.graph)
  console.log('PASS class directory equivalent to JAR')
  const k2 = ['--kotlinFrontend', 'k2']
  const modern = run('guard', 'k2/Guard.kt', k2)
  assert.ok(modern.graph.reachable.some((s) => s.startsWith('modern.GuardKt.accept(')))
  console.log('PASS Kotlin 2.2 when guard and single-file mode')
  const lib = path.join(home, 'tools/kotlin/k2')
  execFileSync(
    'java',
    [
      '-cp',
      path.join(lib, '*'),
      'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler',
      '-no-reflect',
      '-no-stdlib',
      '-classpath',
      path.join(lib, 'kotlin-stdlib.jar'),
      '-d',
      kotlinJar,
      path.join(src, 'binary/Api.kt'),
    ],
    { timeout: 90000 }
  )
  const binary = run('binaries', 'consumer', [...k2, '--kotlinClasspath', [jar, kotlinJar, jar].join(path.delimiter)])
  assert.ok(binary.graph.edges.some((e) => !e.internal && e.target.startsWith('vendor.ApiKt.wrap(')))
  console.log('PASS Kotlin 2.2 metadata JAR and Java JAR on one classpath')
  const quality = run('quality', '../control', k2)
  assert.equal(quality.warnings.length, 1)
  assert.equal(quality.warnings[0].locations[0].physicalLocation.region.startLine, 20)
  assert.equal(quality.summary.findingCount, 1)
  console.log('PASS K2 unreachable call and SARIF')
  run('absent', 'mixed', ['--kotlinClasspath', 'nowhere.jar'], /Invalid Kotlin classpath/)
  run('unbound', 'mixed', [], /Unresolved reference|UNRESOLVED_REFERENCE/i)
  run('invalid', 'broken', k2, /doesNotExist/)
  run('forced', 'mixed', ['--kotlinFrontend', 'k1'], /Mixed Java/)
  run('unknown', 'k1', ['--kotlinFrontend', 'unknown'], /Expected --kotlinFrontend/)
  console.log('PASS five invalid configurations and compiler failures do not create clean reports')
} finally {
  if (!process.env.KOTLIN_JVM_REPORT) fs.rmSync(out, { recursive: true, force: true })
}
