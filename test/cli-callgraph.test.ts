import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

const checker = 'taint_flow_php_input'

// Keep the shared Config local to one invocation and let the graph stream finish on exit.
if (require.main === module) {
  const { execute } = require('../src/interface/starter')
  execute(null, ['project', '--language', 'php', '--report', 'report', ...process.argv.slice(2)])
    .then(() => fs.writeFileSync('selection.json', JSON.stringify(require('../src/config').checkerIds)))
    .catch((error: Error) => {
      console.error(error)
      process.exitCode = 1
    })
} else {
  describe('CLI call graph selection', function () {
    this.timeout(65000)

    for (const flag of ['--dumpCG', '--dumpAllCG']) {
      it('exports with ' + flag + ' before --checkerIds', () => {
        checkScan([flag, '--checkerIds', checker], [checker, 'callgraph'])
      })

      it('exports with ' + flag + ' after --checkerIds', () => {
        checkScan(['--checkerIds=' + checker, flag], [checker, 'callgraph'])
      })
    }

    it('keeps an explicit callgraph checker once with both flags', () => {
      checkScan(['--checkerIds', checker + ',callgraph', '--dumpCG', '--dumpAllCG'], [checker, 'callgraph'])
    })

    it('keeps multiple checkers passed with an equals sign', () => {
      checkScan(['--dumpCG', '--checkerIds=' + checker + ',callchain_php'], [checker, 'callchain_php', 'callgraph'])
    })

    it('leaves the selection alone without an export flag', () => {
      checkScan(['--checkerIds', checker], [checker])
    })

    it('respects a later configuration replacing the checker list', () => {
      checkScan(['--dumpCG', '--configFilePath', 'settings.json'], [checker])
    })
  })
}

function checkScan(args: string[], expected: string[]) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-cg-'))
  try {
    fs.mkdirSync(path.join(cwd, 'project'))
    fs.writeFileSync(
      path.join(cwd, 'project', 'base.php'),
      '<?php function stamp() {echo 1;} function demo() { stamp(); stamp(); } demo(); demo();'
    )
    fs.writeFileSync(path.join(cwd, 'settings.json'), JSON.stringify({ checkerIds: [checker] }))
    const child = spawnSync(process.execPath, ['-r', require.resolve('tsx/cjs'), __filename, ...args], {
      cwd,
      encoding: 'utf8',
      timeout: 60000,
    })
    if (child.error) throw child.error
    assert.strictEqual(child.status, 0, child.stdout + child.stderr)
    const ids = JSON.parse(fs.readFileSync(path.join(cwd, 'selection.json'), 'utf8'))
    const graph = path.join(cwd, 'report', 'callgraph.json')
    assert.ok(fs.existsSync(path.join(cwd, 'report', 'scan_summary.json')))
    const exported = fs.existsSync(graph)
    assert.strictEqual(exported, expected.includes('callgraph'), 'unexpected callgraph.json for ' + args.join(' '))
    assert.deepStrictEqual(ids, expected, 'unexpected checker selection: ' + JSON.stringify(ids))
    if (exported) {
      const { edges } = JSON.parse(fs.readFileSync(graph, 'utf8'))
      const calls = Object.values<{ sourceNodeId: string; targetNodeId: string }>(edges)
        .filter(edge => edge.sourceNodeId.startsWith('demo ') && edge.targetNodeId.startsWith('stamp '))
      assert.strictEqual(calls.length, 2)
    }
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true })
  }
}
