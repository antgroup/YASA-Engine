import { strict as assert } from 'node:assert'
import { execFileSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { before, describe, it } from 'mocha'

type Position = { sourcefile: string; start: { line: number } }
type Graph = {
  nodes: Record<string, { funcDef?: { loc: Position; name: string } }>
  edges: Record<string, { targetNodeId: string; callSite: { loc: Position } }>
}

const jobs = `local M = {}
local function upper(text)
  return string.upper(text)
end
function M:render(s)
  return upper(s)
end
function M:run(f, name)
  return f(self:render(name))
end
return M
`
const main = `local jobs = require "lib.jobs"
local function log(s) print(s) end
local function pair() return jobs, log end
local a, b = pair()
local run = a.run
run(a,b,"weekly")
local duplicate = { key = 1, ["key"] = 2 }
`

describe('Lua CLI', function () {
  this.timeout(60000)
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-lua-'))
  const project = path.join(dir, 'sample')
  const entry = path.join(project, 'main.lua')
  const moduleFile = path.join(project, 'lib', 'jobs', 'init.lua')
  const report = (file: string) => JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8'))

  function analyze(src: string, out: string, ...options: string[]) {
    execFileSync(
      process.execPath,
      [
        '--require',
        'tsx/cjs',
        'src/main.ts',
        '--sourcePath',
        src,
        '--report',
        path.join(dir, out),
        '--workerCount',
        '1',
        ...options,
      ],
      { cwd: path.resolve(__dirname, '../..'), timeout: 50000 }
    )
  }

  before(() => {
    fs.mkdirSync(path.dirname(moduleFile), { recursive: true })
    fs.writeFileSync(moduleFile, jobs)
    fs.writeFileSync(entry, main)
    fs.writeFileSync(path.join(project, 'ignored.js'), 'const unrelated = {}')
  })

  it('detects the file extension and defaults to the table key checker', () => {
    analyze(entry, 'single')
    const findings = report('single/quality.json')
    assert.equal(findings.length, 1)
    assert.equal(findings[0].checkerId, 'lua_duplicate_table_key')
    assert.equal(findings[0].key, 'key')
    assert.equal(findings[0].firstKey.line, 7)
    assert.ok(findings[0].start.column > findings[0].firstKey.column)
  })

  it('dumps the UAST with a source location for the module call', () => {
    analyze(entry, 'main.json', '--dumpAST')
    const unit = report('main.json')
    assert.equal(unit.language, 'lua')
    assert.equal(unit.body[0].init.callee.name, 'require')
    assert.equal(unit.body[0].init.loc.start.line, 1)
  })

  it('keeps valid chunks in a project that also contains malformed Lua', () => {
    const mixed = path.join(dir, 'mixed')
    fs.mkdirSync(mixed)
    fs.writeFileSync(path.join(mixed, 'broken.lua'), 'local x = ')
    fs.writeFileSync(path.join(mixed, 'jobs.lua'), main)
    analyze(mixed, 'partial', '--language', 'lua')
    const findings = report('partial/quality.json')
    assert.equal(findings.length, 1)
    assert.equal(path.basename(findings[0].sourcefile), 'jobs.lua')
  })

  it('discovers only Lua chunks and exported functions', () => {
    analyze(project, 'entries', '--analyzer', 'LuaAnalyzer', '--dumpEntrypoint')
    const entries: { functionName: string; attribute: string; location: Position }[] =
      report('entries/entrypoints.json').entryPoints
    assert.equal(entries.filter((e) => e.attribute === 'lua-chunk').length, 2)
    assert.deepEqual(
      entries
        .filter((e) => e.attribute === 'lua-export')
        .map((e) => [e.functionName, e.location.start.line])
        .sort(),
      [
        ['render', 5],
        ['run', 8],
      ]
    )
  })

  it('links the imported method, receiver and callback across both files', () => {
    analyze(project, 'graph', '--language', 'lua', '--dumpAllCG', '--checkerIds', 'lua_duplicate_table_key')
    const graph: Graph = report('graph/callgraph.json')
    const resolved = Object.values(graph.edges).flatMap(({ targetNodeId, callSite }) => {
      const def = graph.nodes[targetNodeId].funcDef
      if (!def) return []
      const from = path.basename(callSite.loc.sourcefile) + ':' + callSite.loc.start.line
      const to = path.basename(def.loc.sourcefile) + ':' + def.loc.start.line
      return [from + ' -> ' + to]
    })
    assert.deepEqual(resolved.sort(), [
      'init.lua:6 -> init.lua:2',
      'init.lua:9 -> init.lua:5',
      'init.lua:9 -> main.lua:2',
      'main.lua:4 -> main.lua:3',
      'main.lua:6 -> init.lua:8',
    ])
    assert.equal(report('graph/quality.json').length, 1)
  })
})
