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

const jobs = `class Base
  def render
    "ok"
  end
end
class Job < Base
  def initialize(value)
    @value = value
  end
  def run
    yield @value
  end
end
`
const main = `require_relative 'jobs'
job = Job.new(Base.new)
job.run { |item| item.render }
config = { mode: 1, :mode => 2, "mode" => 3 }
`

describe('Ruby CLI', function () {
  this.timeout(60000)
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-ruby-'))
  const project = path.join(dir, 'sample')
  const entry = path.join(project, 'main.rb')
  const moduleFile = path.join(project, 'jobs.rb')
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

  it('detects the file extension and defaults to the hash key checker', () => {
    analyze(entry, 'single')
    const findings = report('single/quality.json')
    assert.equal(findings.length, 1)
    assert.equal(findings[0].checkerId, 'ruby_duplicate_hash_key')
    assert.equal(findings[0].key, 'mode')
    assert.equal(findings[0].firstKey.line, 4)
    assert.ok(findings[0].start.column > findings[0].firstKey.column)
  })

  it('dumps the UAST with a source location for the module call', () => {
    analyze(entry, 'main.json', '--dumpAST')
    const unit = report('main.json')
    assert.equal(unit.language, 'ruby')
    assert.equal(unit.body[0].expression.callee.name, 'require_relative')
    assert.equal(unit.body[0].expression.loc.start.line, 1)
  })

  it('keeps valid files in a project that also contains malformed Ruby', () => {
    const mixed = path.join(dir, 'mixed')
    fs.mkdirSync(mixed)
    fs.writeFileSync(path.join(mixed, 'broken.rb'), 'def broken(')
    fs.writeFileSync(path.join(mixed, 'jobs.rb'), main)
    analyze(mixed, 'partial', '--language', 'ruby')
    const findings = report('partial/quality.json')
    assert.equal(findings.length, 1)
    assert.equal(path.basename(findings[0].sourcefile), 'jobs.rb')
  })

  it('discovers only Ruby files and method definitions', () => {
    analyze(project, 'entries', '--analyzer', 'RubyAnalyzer', '--dumpEntrypoint')
    const entries: { functionName: string; attribute: string; location: Position }[] =
      report('entries/entrypoints.json').entryPoints
    assert.equal(entries.filter((e) => e.attribute === 'ruby-file').length, 2)
    assert.deepEqual(
      entries
        .filter((e) => e.attribute === 'ruby-method')
        .map((e) => [e.functionName, e.location.start.line])
        .sort(),
      [
        ['Base#render', 2],
        ['Job#initialize', 7],
        ['Job#run', 10],
      ]
    )
  })

  it('links the imported method, receiver and callback across both files', () => {
    analyze(project, 'graph', '--language', 'ruby', '--dumpAllCG', '--checkerIds', 'ruby_duplicate_hash_key')
    const graph: Graph = report('graph/callgraph.json')
    const resolved = Object.values(graph.edges).flatMap(({ targetNodeId, callSite }) => {
      const def = graph.nodes[targetNodeId].funcDef
      if (!def?.loc) return []
      const from = path.basename(callSite.loc.sourcefile) + ':' + callSite.loc.start.line
      const to = path.basename(def.loc.sourcefile) + ':' + def.loc.start.line
      return [from + ' -> ' + to]
    })
    assert.deepEqual(resolved.sort(), [
      'jobs.rb:11 -> main.rb:3',
      'main.rb:2 -> jobs.rb:7',
      'main.rb:3 -> jobs.rb:10',
      'main.rb:3 -> jobs.rb:2',
    ])
    assert.equal(report('graph/quality.json').length, 1)
  })
})
