const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { test } = require('node:test')

assert.ok(process.argv[2], 'Usage: node test/php/test-php-release.js <path-to-packaged-engine>')
const engine = path.resolve(process.argv[2])

function runEngine(t, ...options) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-release-'))
  t.after(() => fs.rmSync(work, { recursive: true, force: true }))
  const source = path.join(work, 'src')
  const report = path.join(work, 'report')
  fs.mkdirSync(source)
  fs.writeFileSync(path.join(source, 'add.php'), '<?php function add($a, $b) { return $a + $b; }\n')

  execFileSync(engine, ['--sourcePath', source, '--language', 'php', '--report', report, ...options], {
    cwd: work,
    stdio: 'inherit',
    timeout: 60000,
  })
  return (file) => JSON.parse(fs.readFileSync(path.join(report, file), 'utf8'))
}

test('packaged PHP parser loads its WASM grammar and exports the function AST', (t) => {
  const readReport = runEngine(t, '--dumpAllAST')
  const files = readReport('astList.json')
  assert.ok(Array.isArray(files))
  assert.equal(files.length, 1)
  const ast = readReport(files[0])
  assert.equal(ast.type, 'CompileUnit')
  assert.ok(ast.body.some((node) => node.type === 'FunctionDefinition' && node.id?.name === 'add'))
})

test('packaged PHP directory scan counts the input file', (t) => {
  const rules = path.join(path.dirname(engine), 'example-rule-config', 'rule_config_php.json')
  const readReport = runEngine(t, '--checkerPackIds', 'callchain-php', '--ruleConfigFile', rules)
  // PHP 解析失败时，扫描仍可能正常退出，但 fileCount 为 0。
  assert.equal(readReport('scan_summary.json').fileCount, 1)
})
