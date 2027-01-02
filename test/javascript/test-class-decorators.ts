import { strict as assert } from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

describe('TypeScript class decorators', () => {
  it('records factory and argument calls at the declaration sites', function () {
    this.timeout(30000)
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-decorators-'))
    try {
      const input = path.join(root, 'input')
      const report = path.join(root, 'report')
      fs.mkdirSync(input)
      fs.writeFileSync(path.join(input, 'sample.ts'), [
        'function pick(n: number) { return n }',
        'function mark(n: number) { return (target: Function) => {} }',
        'function unused() {',
        '  @mark(pick(1)) class Idle {}',
        '}',
        'function twice() {',
        '  @mark(pick(2)) @mark(pick(3)) class Box {}',
        '  new Box(); new Box()',
        '}',
        'function direct() { mark(pick(4)) }',
        'unused(); twice(); direct()',
      ].join('\n'))
      execFileSync(process.execPath, [
        '-r', 'tsx/cjs', 'src/main.ts', input, '--language', 'typescript', '--dumpAllCG', '--report', report,
      ])
      const graph = JSON.parse(fs.readFileSync(path.join(report, 'callgraph.json'), 'utf8'))
      const calls = Object.values(graph.edges).map((edge: any) => {
        const caller = graph.nodes[edge.sourceNodeId].funcDef?.name
        const target = graph.nodes[edge.targetNodeId].funcDef?.name
        const start = edge.callSite?.loc?.start
        return { caller, target, start }
      })
      const sites = (caller: string) => calls
        .filter(c => c.caller === caller && (c.target === 'mark' || c.target === 'pick'))
        .map(c => [c.target, c.start.line, c.start.column])
        .sort((a, b) => a[2] - b[2])

      assert.deepEqual(sites('direct'), [['mark', 10, 21], ['pick', 10, 26]])
      assert.deepEqual(sites('unused'), [['mark', 4, 3], ['pick', 4, 8]], 'missing uninstantiated class calls')
      assert.deepEqual(sites('twice'), [['mark', 7, 3], ['pick', 7, 8], ['mark', 7, 18], ['pick', 7, 23]])
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })
})
