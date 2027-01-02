import { strict as assert } from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { before, describe, it } from 'mocha'

const PhpAnalyzer = require('../../src/engine/analyzer/php/common/php-analyzer')
const parser = require('../../src/engine/parser/parser')
const builder = require('../../src/engine/parser/php/php-ast-builder')

describe('PHP dirname imports', () => {
  before(async () => {
    await builder.ensureInitialized()
  })

  function parse(file: string, code: string) {
    const analyzer = Object.create(PhpAnalyzer.prototype)
    analyzer.sourceCodeCache = new Map([[file, code.split('\n')]])
    analyzer.options = { language: 'php', sourcefile: file }
    const ast = parser.parseSingleFile(file, analyzer.options, analyzer.sourceCodeCache)
    const nodes = ast.body.map((s: any) => s.expression).filter((n: any) => n?.from?._meta?.dynamicFrom)
    return { analyzer, nodes }
  }

  it('loads the source-relative file and reuses it for __DIR__', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'php-dir-'))
    try {
      const dep = path.join(dir, 'dep.php')
      fs.writeFileSync(dep, '<?php function selected() {}')
      const { analyzer, nodes } = parse(path.join(dir, 'main.php'), `<?php
        require dirname(__FILE__) . '/dep.php';
        include __DIR__ . '/dep.php';
        require dirname(__FILE__) . '/missing.php';`)
      const members = new Map()
      analyzer.topScope = { context: { modules: { members } } }
      const loaded = {}
      let loads = 0
      analyzer.processModule = (ast: any, file: string) => {
        loads++
        assert.equal(ast.body[0].name, 'selected')
        assert.equal(file, dep)
        members.set(file, loaded)
        return loaded
      }
      const load = (node: any) => analyzer.processImportDirect({}, node, {})
      assert.equal(load(nodes[0]), loaded, 'dirname import')
      assert.equal(load(nodes[1]), loaded)
      assert.equal(load(nodes[2]).vtype, 'undefine')
      assert.equal(loads, 1)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('distinguishes a global call from a namespaced function', () => {
    const file = path.resolve('demo.php')
    const { analyzer, nodes } = parse(file, `<?php namespace App;
      function dirname($file) { return 'other'; }
      require dirname(__FILE__) . '/dep.php';
      require \\dirname(__FILE__) . '/dep.php';`)
    const expected = path.dirname(file) + '/dep.php'
    assert.notEqual(analyzer.resolvePhpImportPath(nodes[0]), expected)
    assert.equal(analyzer.resolvePhpImportPath(nodes[1]), expected, 'global dirname')
  })

  it('leaves aliases, variable calls and other arguments unresolved', () => {
    const file = path.resolve('demo.php')
    for (const expr of [
      '$dirname(__FILE__)', 'dirname($__FILE__)', 'dirname($file)', 'dirname(__FILE__, 2)',
      "dirname('__FILE__')", 'App\\dirname(__FILE__)',
    ]) {
      const { analyzer, nodes } = parse(file, `<?php require ${expr} . '/dep.php';`)
      assert.notEqual(analyzer.resolvePhpImportPath(nodes[0]), path.dirname(file) + '/dep.php', expr)
    }
    const { analyzer, nodes } = parse(file, "<?php use function Lib\\other as dirname; require dirname(__FILE__) . '/dep.php';")
    assert.notEqual(analyzer.resolvePhpImportPath(nodes[0]), path.dirname(file) + '/dep.php')
  })
})
