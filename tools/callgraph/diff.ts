/**
 * node -r tsx/cjs tools/callgraph/diff.ts before/callgraph.json after/callgraph.json
 *
 * Compare exports from the same source root using exact file names and start positions.
 * Counts are excess occurrences. Unmatched edge IDs lack usable locations or definitions
 * and are excluded on each side. A moved call can appear as both removed and added.
 */
import { readFileSync } from 'fs'

type Point = { sourcefile: string; start: { line: number; column: number } }
type Definition = { name: string; loc: Point }
type Call = { caller: Definition; site: Point; target: Definition }
type Change = Call & { count: number; warnings: string[] }
type Group = { call: Call; before: number; after: number }

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function point(loc: unknown): Point | undefined {
  if (!record(loc) || !record(loc.start)) return
  const { sourcefile } = loc
  const { line, column } = loc.start
  if (typeof sourcefile !== 'string' || !sourcefile.trim()) return
  if (typeof line !== 'number' || !Number.isSafeInteger(line) || line < 1) return
  if (typeof column !== 'number' || !Number.isSafeInteger(column) || column < 0) return
  return { sourcefile, start: { line, column } }
}

function compare(before: string, after: string) {
  const groups = new Map<string, Group>()
  const unmatched = { before: [] as string[], after: [] as string[] }
  const ambiguous = new Set<string>()
  const definitions = new Map<string, string>()

  function collect(file: string, side: 'before' | 'after') {
    const graph: unknown = JSON.parse(readFileSync(file, 'utf8'))
    if (!record(graph) || !record(graph.nodes) || !record(graph.edges)) {
      throw new Error('Expected nodes and edges objects in ' + file)
    }

    const nodes = new Map<string, Definition>()
    const names = new Set<string>()
    for (const [id, node] of Object.entries(graph.nodes)) {
      if (!record(node) || !record(node.funcDef)) continue
      const name = node.funcDef.name
      if (typeof name !== 'string' || !name.trim()) continue
      if (names.has(name)) ambiguous.add(name)
      names.add(name)
      const loc = point(node.funcDef.loc)
      if (!loc) continue
      const position = JSON.stringify(loc)
      if (definitions.has(name) && definitions.get(name) !== position) ambiguous.add(name)
      definitions.set(name, position)
      nodes.set(id, { name, loc })
    }

    for (const [id, edge] of Object.entries(graph.edges)) {
      if (!record(edge)) throw new Error('Invalid edge in ' + file + ': ' + id)
      const caller = typeof edge.sourceNodeId === 'string' && nodes.get(edge.sourceNodeId)
      const target = typeof edge.targetNodeId === 'string' && nodes.get(edge.targetNodeId)
      const site = record(edge.callSite) && point(edge.callSite.loc)
      if (!caller || !target || !site) {
        unmatched[side].push(id)
        continue
      }

      // Export IDs are local references. Use only the normalized definition and call coordinates across files.
      const call = { caller, site, target }
      const key = JSON.stringify(call)
      const group = groups.get(key) ?? { call, before: 0, after: 0 }
      group[side]++
      groups.set(key, group)
    }
  }

  collect(before, 'before')
  collect(after, 'after')
  const added: Change[] = []
  const removed: Change[] = []
  for (const { call, before, after } of groups.values()) {
    if (before === after) continue
    const warnings = []
    if (ambiguous.has(call.caller.name) || ambiguous.has(call.target.name)) warnings.push('same-name')
    if (before > 1 || after > 1) warnings.push('duplicate')
    const changes = after > before ? added : removed
    changes.push({ ...call, count: Math.abs(after - before), warnings })
  }
  return { added, removed, unmatched }
}

try {
  const args = process.argv.slice(2)
  if (args.length !== 2) throw new Error('Usage: node -r tsx/cjs tools/callgraph/diff.ts <before.json> <after.json>')
  console.log(JSON.stringify(compare(args[0], args[1]), null, 2))
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error))
  process.exitCode = 1
}
