// Optional JVM check for the two fixed, repository-owned synthetic fixtures.
// The engine itself never compiles or executes an analyzed project.
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const root = path.resolve(__dirname, '../..')
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-kotlin-oracle-'))
const lib = path.join(root, 'tools/kotlin/lib')
const std = path.join(lib, 'kotlin-stdlib.jar')
try {
  const fixtures = ['flow', 'control', 'advanced']
  const files = fixtures.map((pkg) => {
    const file = pkg[0].toUpperCase() + pkg.slice(1) + '.kt'
    let code = fs.readFileSync(path.join(__dirname, pkg, file), 'utf8')
    if (pkg === 'flow') {
      code = code.replace(
        'fun read(b: Box) = b.paint.color()',
        'fun read(b: Box) = b.paint.color().also { println(it) }'
      )
      code = code.replace(/^    ((?:maybe|classify|onlyRed|requireColor)\(.*\))$/gm, '    println($1)')
    } else {
      code = code.replace(/fun main\(\) \{[\s\S]+$/, (block) => block.replace(/^    (.+)$/gm, '    println($1)'))
    }
    const target = path.join(tmp, file)
    fs.writeFileSync(target, code)
    return target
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
      std,
      '-d',
      tmp,
      ...files,
    ],
    { timeout: 60000 }
  )
  for (const pkg of fixtures) {
    const name = pkg[0].toUpperCase() + pkg.slice(1) + 'Kt'
    const actual = execFileSync('java', ['-cp', [tmp, std].join(path.delimiter), pkg + '.' + name], {
      encoding: 'utf8',
      timeout: 10000,
    })
      .trim()
      .split(/\r?\n/)
    const out = path.join(tmp, pkg + '-analysis')
    execFileSync(
      process.execPath,
      [
        'dist/main.js',
        '--kotlinFrontend',
        process.env.KOTLIN_ORACLE_FRONTEND || 'auto',
        '--language',
        'kotlin',
        '--sourcePath',
        path.join(__dirname, pkg),
        '--checkerIds',
        'kotlin_reachability',
        '--report',
        out,
      ],
      { cwd: root, timeout: 60000 }
    )
    const report = JSON.parse(fs.readFileSync(path.join(out, 'kotlin-reachability.json'), 'utf8'))
    assert.equal(report.flow.paths.length, 1)
    const predicted = report.flow.paths[0].calls
      .filter((c) =>
        pkg !== 'flow'
          ? c.caller === pkg + '.main()'
          : /^flow\.(read|maybe|classify|onlyRed|requireColor)\(/.test(c.target)
      )
      .map((c) => String(c.result))
    assert.deepEqual(predicted, actual)
    console.log('PASS', pkg, actual.length, actual.join(', '))
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true })
}
