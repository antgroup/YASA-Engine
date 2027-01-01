/**
 * node -r tsx/cjs tools/ast/gaps.ts <directory containing astList.json>
 *
 * Summarize Noop origins for review. Counts use distinct starts within each
 * manifest file. Occurrences without a start cannot be deduplicated.
 */
import { lstatSync, readFileSync } from 'fs'
import { join } from 'path'

type Example = { file: string; line: number; column: number }
type Summary = { count: number; missingLocation: number; examples: Example[] }

const typeOnly = new Set(['TSTypeAliasDeclaration', 'TSInterfaceDeclaration', 'TSDeclareFunction', 'TSDeclareMethod'])
const exampleLimit = 5

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function readJson(path: string): unknown {
  if (!lstatSync(path).isFile()) throw new Error('Expected a regular file')
  return JSON.parse(readFileSync(path, 'utf8'))
}

function originType(node: Record<string, unknown>): string | null {
  const origin = record(node._meta) && node._meta.origin
  const kind = record(origin) && origin.type
  return typeof kind === 'string' && /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(kind) ? kind : null
}

function summarize(directory: string) {
  const manifest = readJson(join(directory, 'astList.json'))
  if (!Array.isArray(manifest)) throw new Error('Expected an AST list')
  const files = new Set<unknown>(manifest)
  const missingOrigin: Summary = { count: 0, missingLocation: 0, examples: [] }
  const groups = new Map<string, Summary>()

  for (const file of files) {
    // Both file and package exports use flat, hashed names. Never follow a path from a node.
    if (typeof file !== 'string' || !/^[a-f0-9]{32}\.json$/.test(file)) throw new Error('Invalid AST name')
    const root = readJson(join(directory, file))
    if (!record(root) || typeof root.type !== 'string') throw new Error('Expected an AST root')
    const stack: unknown[] = [root]
    const seen = new Set<string>()
    while (stack.length) {
      const node = stack.pop()
      if (Array.isArray(node)) {
        for (let i = node.length - 1; i >= 0; i--) stack.push(node[i])
        continue
      }
      if (!record(node)) continue
      if (node.type !== 'Noop') {
        for (const [key, child] of Object.entries(node)) {
          if (key !== '_meta' && key !== 'parent' && key !== 'loc') stack.push(child)
        }
        continue
      }

      const type = originType(node)
      const group: Summary = type === null ? missingOrigin : groups.get(type) ?? { count: 0, missingLocation: 0, examples: [] }
      if (type !== null) groups.set(type, group)
      const start = record(node.loc) && node.loc.start
      const { line, column } = record(start) ? start : {}
      if (
        typeof line !== 'number' || !Number.isSafeInteger(line) || line < 1 ||
        typeof column !== 'number' || !Number.isSafeInteger(column) || column < 0
      ) {
        group.missingLocation++
        continue
      }
      const key = JSON.stringify([type, line, column])
      if (seen.has(key)) continue
      seen.add(key)
      group.count++
      if (group.examples.length < exampleLimit) group.examples.push({ file, line, column })
    }
  }

  const rows = Array.from(groups.keys()).sort().map((type) => ({ type, ...groups.get(type)! }))
  return {
    files: files.size,
    review: rows.filter(({ type }) => !typeOnly.has(type)),
    typeOnly: rows.filter(({ type }) => typeOnly.has(type)),
    missingOrigin,
  }
}

if (process.argv.length !== 3) {
  console.error('Usage: node -r tsx/cjs tools/ast/gaps.ts <report-directory>')
  process.exitCode = 1
} else {
  try {
    console.log(JSON.stringify(summarize(process.argv[2]), null, 2))
  } catch {
    // JSON parser errors may quote source text from the dump.
    console.error('Invalid AST report: check astList.json and the listed AST files.')
    process.exitCode = 1
  }
}
