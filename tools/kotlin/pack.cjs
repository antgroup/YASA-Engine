// Stage a self-contained private npm archive. No publishing or mutation of the working manifest.
const fs = require('node:fs')
const path = require('node:path')
const os = require('node:os')
const { execFileSync } = require('node:child_process')
const root = path.resolve(__dirname, '../..')
const output = path.resolve(process.argv[2] || path.join(root, 'dist/kotlin-release'))
const stage = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-kotlin-pack-'))
const copy = (file) =>
  fs.cpSync(path.join(root, file), path.join(stage, file), { recursive: true, verbatimSymlinks: true })
try {
  const spec = require('@ant-yasa/uast-spec')
  spec.compileUnit([], 'kotlin', '2.2', 'Check.kt', '1')
  execFileSync('bash', ['tools/kotlin/setup.sh'], { cwd: root, stdio: 'inherit' })
  execFileSync(path.join(root, 'node_modules/.bin/tsc'), ['--outDir', path.join(stage, 'dist')], {
    cwd: root,
    stdio: 'inherit',
  })
  for (const file of [
    'LICENSE',
    'resource',
    'tools/kotlin/README.md',
    'tools/kotlin/SHA256SUMS',
    'tools/kotlin/K2-SHA256SUMS',
    'tools/kotlin/classes/fir',
  ])
    copy(file)
  for (const dir of ['lib', 'k2', 'classes']) {
    const base = 'tools/kotlin/' + dir
    const files =
      dir === 'classes'
        ? fs
            .readdirSync(path.join(root, base))
            .filter((n) => /^(KotlinFrontend|JvmFrontend|SourceExpressions)(\$\w+)?\.class$/.test(n))
        : fs
            .readFileSync(path.join(root, 'tools/kotlin', dir === 'lib' ? 'SHA256SUMS' : 'K2-SHA256SUMS'), 'utf8')
            .trim()
            .split('\n')
            .map((line) => path.basename(line.split(/\s+/)[1]))
    for (const file of files) copy(base + '/' + file)
  }
  const main = path.join(stage, 'dist/main.js')
  fs.writeFileSync(main, '#!/usr/bin/env node\n' + fs.readFileSync(main, 'utf8'))
  fs.chmodSync(main, 0o755)
  const original = require(path.join(root, 'package.json'))
  const dependencies = {
    ...original.dependencies,
    '@ant-yasa/uast-spec': require('@ant-yasa/uast-spec/package.json').version,
  }
  const pkg = {
    name: '@ant-yasa/yasa-engine-kotlin-preview',
    version: '0.0.0-k14',
    private: true,
    main: original.main,
    bin: { 'yasa-kotlin': 'dist/main.js' },
    files: ['dist', 'resource', 'tools/kotlin'],
    dependencies,
    bundleDependencies: Object.keys(dependencies),
  }
  fs.writeFileSync(path.join(stage, 'package.json'), JSON.stringify(pkg, null, 2))
  copy('node_modules')
  // npm honors the bundled dependency's own files list. Include only the
  // current ABI's release binding, without changing the installed dependency.
  const binding = 'build/Release/better_sqlite3.node'
  const sqlite = path.join(stage, 'node_modules/better-sqlite3')
  fs.accessSync(path.join(sqlite, binding))
  const manifest = path.join(sqlite, 'package.json')
  const native = JSON.parse(fs.readFileSync(manifest, 'utf8'))
  native.files.push(binding)
  fs.writeFileSync(manifest, JSON.stringify(native, null, 2))
  fs.mkdirSync(output, { recursive: true })
  execFileSync('npm', ['pack', '--silent', '--ignore-scripts', '--offline', '--pack-destination', output], {
    cwd: stage,
    stdio: 'inherit',
  })
  const archive = path.join(output, 'ant-yasa-yasa-engine-kotlin-preview-' + pkg.version + '.tgz')
  execFileSync('tar', ['-tzf', archive, 'package/node_modules/better-sqlite3/' + binding])
} finally {
  fs.rmSync(stage, { recursive: true, force: true })
}
