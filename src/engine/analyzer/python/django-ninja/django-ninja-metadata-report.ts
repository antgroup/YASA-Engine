import { writeFileSync } from 'fs'
import { join, posix } from 'path'
import { collectDjangoNinjaProjectRoutes } from './entrypoint-collector/django-ninja-entrypoint'
import type { DjangoNinjaProjectRoute } from './entrypoint-collector/django-ninja-entrypoint'

type Project = Parameters<typeof collectDjangoNinjaProjectRoutes>[0]
type AstNode = Project[string]
type ParsedFile = { astNode?: AstNode }

export interface DjangoNinjaMetadataReport {
  schemaVersion: 1
  kind: 'django-ninja-route-declarations'
  declarations: DjangoNinjaProjectRoute[]
}

/**
 * Normalize host separators.
 * @param path Host filesystem path.
 * @returns {string} Normalized forward-slash path.
 */
function normalized(path: string): string {
  return posix.normalize(path.replace(/\\/g, '/'))
}

/**
 * Establish a module name only for a Python file inside the supplied analysis root.
 * @param filename Parsed source filename.
 * @param root Analysis root.
 * @returns {string|undefined} Relative module name, if known.
 */
function moduleName(filename: string, root: string): string | undefined {
  if (!root) return undefined
  const file = normalized(filename)
  const base = normalized(root)
  const windows = /^[A-Za-z]:\//.test(base)
  const singleFile = base.endsWith('.py') && (windows ? base.toLowerCase() === file.toLowerCase() : base === file)
  const directory = base.endsWith('/') ? base : `${base}/`
  const inside = windows ? file.toLowerCase().startsWith(directory.toLowerCase()) : file.startsWith(directory)
  let relative: string | undefined
  if (singleFile) relative = posix.basename(file)
  else if (inside) relative = file.slice(directory.length)
  if (!relative || !relative.endsWith('.py')) return undefined
  const parts = relative.slice(0, -3).split('/')
  // Without Python import semantics for non-identifier paths, omit the ambiguous file.
  if (parts.some((part) => !/^[\p{L}_][\p{L}\p{N}_]*$/u.test(part))) return undefined
  return parts.join('.')
}

/**
 * Build a diagnostic from already parsed Python files. This function performs no filesystem
 * discovery or code execution and makes no assertion about deployed URLs or security findings.
 * @param files Parsed file manager entries.
 * @param root Analysis root.
 * @returns {DjangoNinjaMetadataReport} Versioned declaration report.
 */
export function buildDjangoNinjaMetadataReport(
  files: Readonly<Record<string, ParsedFile>> | null | undefined,
  root: string
): DjangoNinjaMetadataReport {
  const project: Record<string, AstNode> = Object.create(null)
  const names = new Map<string, string>()
  const ambiguous = new Set<string>()
  for (const [filename, entry] of Object.entries(files || {})) {
    const module = moduleName(filename, root)
    const ast = entry?.astNode
    if (!module || !ast || ast.type !== 'CompileUnit') continue
    const canonical = module.endsWith('.__init__') ? module.slice(0, -9) : module
    if (names.has(canonical)) {
      ambiguous.add(canonical)
      delete project[names.get(canonical)!]
    } else if (!ambiguous.has(canonical)) {
      names.set(canonical, module)
      project[module] = ast
    }
  }
  // If a local ninja name is ambiguous, avoid claiming any external Ninja provenance.
  const declarations = ambiguous.has('ninja') ? [] : collectDjangoNinjaProjectRoutes(project)
  return { schemaVersion: 1, kind: 'django-ninja-route-declarations', declarations }
}

/**
 * Write the fixed, versioned sidecar into an existing diagnostic report directory.
 * @param files Parsed file manager entries.
 * @param root Analysis root.
 * @param reportDir Existing output directory.
 */
export function writeDjangoNinjaMetadataReport(
  files: Readonly<Record<string, ParsedFile>> | null | undefined,
  root: string,
  reportDir: string
): void {
  const report = buildDjangoNinjaMetadataReport(files, root)
  writeFileSync(join(reportDir, 'django-ninja-metadata.json'), JSON.stringify(report, null, 2), 'utf8')
}
