import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import Database from 'better-sqlite3'
import { describe, it } from 'mocha'
import { ChangeImpactLookup } from '../tools/change-impact/impact-lookup'

function scan(file: string, source: string, options: string[], check: (dbPath: string) => void) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dataflow-entrypoint-'))
  const input = path.join(root, 'shop')
  const report = path.join(root, 'out')
  try {
    fs.mkdirSync(path.dirname(path.join(input, file)), { recursive: true })
    fs.writeFileSync(path.join(input, file), source)
    execFileSync(process.execPath, [
      '-r', 'tsx/cjs', 'src/main.ts', input, '--workerCount', '1', '--report', report, ...options,
    ], { cwd: path.resolve(__dirname, '..'), stdio: 'pipe' })
    check(path.join(report, 'dataflow.db'))
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
}

describe('dataflow entry point ownership', function () {
  this.timeout(60000)

  it('finds both endpoints affected by a change in a shared helper', () => {
    const file = 'src/main/java/shop/Orders.java'
    const source = `package shop;
import org.springframework.web.bind.annotation.*;
@RestController
public class Orders {
  int nearest(double value) { return (int)Math.round(value); }
  @GetMapping("/order")
  public int order(double net, double tax) { return nearest(net) + nearest(tax); }
  @PostMapping("/refund")
  public int refund(double net) { return nearest(net); }
  @GetMapping("/count")
  public int count() { return 1; }
}
`
    scan(file, source, ['--language', 'java', '--analyzer', 'SpringAnalyzer', '--checkerIds', 'callchain_java', '--dataflowDb'], dbPath => {
      const lookup = new ChangeImpactLookup(dbPath)
      try {
        const result = lookup.lookup([{ file, startLine: 5, endLine: 5 }])
        assert.deepEqual(result.entrypoints.map(ep => ep.func_name).sort(), ['order', 'refund'])
        assert.equal(result.stats.candidate_counts.decl_use_impact_edges, 2)
      } finally {
        lookup.dispose()
      }
    })
  })

  it('keeps distinct same-line calls, return nodes and declaration uses within one entry point', () => {
    const source = 'export function amount(net, tax) {\n  return Math.round(net) + Math.round(tax);\n}\n'
    scan('money.js', source, ['--language', 'javascript', '--checkerIds', 'callchain_js', '--dataflowDbMode', 'full'], dbPath => {
      const db = new Database(dbPath, { readonly: true, fileMustExist: true })
      try {
        const calls = db.prepare(`
          SELECT count(*) AS sites, count(DISTINCT c.call_site_col) AS cols,
                 count(DISTINCT c.return_node_id) AS returns, count(DISTINCT d.callgraph_id) AS uses
          FROM callgraph c JOIN entrypoints ep ON ep.id = c.ep_id
          LEFT JOIN decl_use_impact_edges d ON d.callgraph_id = c.id AND d.consumer_ep_id = ep.id
          WHERE ep.func_name = 'amount' AND c.callee_dotted_path = 'Math.round'
        `).get()
        assert.deepEqual(calls, { sites: 2, cols: 2, returns: 2, uses: 2 })
        const preScan = db.prepare("SELECT ep_id FROM callgraph WHERE caller_func = 'YASADefault'").all()
        assert.ok(preScan.length > 0 && preScan.every(row => row.ep_id === null))
      } finally {
        db.close()
      }
    })
  })
})
