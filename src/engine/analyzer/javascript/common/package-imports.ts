import { lstatSync, readFileSync, realpathSync } from 'node:fs'
import * as path from 'node:path'

type ImportMap = Record<string, unknown>
type Scope = { directory: string; imports: ImportMap }
type Mode = 'import' | 'require'
type Literal = { type?: string; value?: unknown; sourcefile?: string; loc?: { sourcefile?: string } }
type ScannedModule = { file: string; ast: unknown }

const isRecord = (value: unknown): value is ImportMap =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

/**
 * Follow matching conditions in declaration order, including nested node conditions.
 * @param value Selected imports entry
 * @param mode Syntax used by the caller
 * @returns {string | null | undefined} Path, blocked target or inactive branch
 */
function selectTarget(value: unknown, mode: Mode): string | null | undefined {
  if (typeof value === 'string') return value
  if (!isRecord(value)) return null
  for (const [condition, branch] of Object.entries(value)) {
    if (condition === mode || condition === 'node' || condition === 'default') {
      const result = selectTarget(branch, mode)
      if (result !== undefined) return result
    }
  }
  return undefined
}

/**
 * Select a single exact or most-specific pattern before evaluating its target.
 * @param imports Package-local mappings
 * @param name Literal hash specifier
 * @param mode Syntax used by the caller
 * @returns {string | undefined} Mapped target if active
 */
function matchImport(imports: ImportMap, name: string, mode: Mode): string | undefined {
  if (Object.prototype.hasOwnProperty.call(imports, name)) return selectTarget(imports[name], mode) ?? undefined

  // Node prioritizes the longest prefix, then the longest key. A blocked match wins too.
  let best = ''
  let capture = ''
  for (const key of Object.keys(imports)) {
    const [prefix, suffix, extra] = key.split('*')
    if (!prefix.startsWith('#') || suffix === undefined || extra !== undefined || name.length < key.length) continue
    if (!name.startsWith(prefix) || !name.endsWith(suffix)) continue
    const rank = prefix.length - best.indexOf('*')
    if (rank > 0 || (rank === 0 && key.length > best.length)) {
      best = key
      capture = name.slice(prefix.length, name.length - suffix.length)
    }
  }
  if (!best) return undefined
  return selectTarget(imports[best], mode)?.replaceAll('*', () => capture)
}

const validPath = (source: string) =>
  !/[\\%?#:*\0]/.test(source) && source.split('/').every((part) => part && !/^(?:\.{1,2}|node_modules)$/i.test(part))

/**
 * Resolve local package.json imports against this JavaScript project's parsed files.
 * Only package metadata is read from disk. No source is loaded or executed here.
 */
export default class PackageImports {
  private readonly root: string

  private readonly scopes = new Map<string, Scope | undefined>()

  private readonly checkedFiles = new Set<string>()

  private realRoot?: string

  /**
   * Bind the resolver to one project scan.
   * @param directory Root passed to the project parser
   * @param modules ASTs already returned by that parser
   */
  constructor(
    directory: string,
    private readonly modules: Record<string, unknown>
  ) {
    this.root = path.resolve(directory)
  }

  /**
   * Reject escapes and aliases through symlinks, including linked parent directories.
   * @param file Absolute source path
   * @returns {boolean} Whether the path denotes the same file under the physical project root
   */
  private inProject(file: string): boolean {
    if (this.checkedFiles.has(file)) return true
    const relative = path.relative(this.root, file)
    if (relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) return false
    this.realRoot ??= realpathSync(this.root)
    if (realpathSync(file) !== path.join(this.realRoot, relative)) return false
    this.checkedFiles.add(file)
    return true
  }

  /**
   * Stop at the nearest package even if it has no imports or is unreadable.
   * @param directory Directory of the importing file or one of its parents
   * @returns {Scope | undefined} Nearest usable imports map
   */
  private findScope(directory: string): Scope | undefined {
    if (!this.scopes.has(directory)) {
      try {
        this.scopes.set(directory, this.readScope(directory))
      } catch {
        // A malformed or unreadable package still blocks inheritance from a parent.
        this.scopes.set(directory, undefined)
      }
    }
    return this.scopes.get(directory)
  }

  /**
   * Read one package boundary or reuse the enclosing package.
   * @param directory Current in-project directory
   * @returns {Scope | undefined} Imports scoped to their declaring directory
   */
  private readScope(directory: string): Scope | undefined {
    const file = path.join(directory, 'package.json')
    const stat = lstatSync(file, { throwIfNoEntry: false })
    if (!stat) {
      const parent = path.dirname(directory)
      if (parent === directory || !path.relative(this.root, directory)) return undefined
      return this.findScope(parent)
    }
    if (!stat.isFile() || !this.inProject(file)) return undefined
    const manifest: unknown = JSON.parse(readFileSync(file, 'utf8').replace(/^\uFEFF/, ''))
    if (!isRecord(manifest) || !isRecord(manifest.imports)) return undefined
    return { directory, imports: manifest.imports }
  }

  /**
   * Accept only string literals from import expressions and CommonJS require calls.
   * @param node Import expression or require argument
   * @returns {ScannedModule | undefined} Existing AST and its key in the module cache
   */
  resolveLiteral(node?: Literal & { from?: Literal }): ScannedModule | undefined {
    const literal = node?.from ?? node
    const name = literal?.value
    if (literal?.type !== 'Literal' || typeof name !== 'string' || !name.startsWith('#')) return undefined
    const importer = literal.sourcefile ?? literal.loc?.sourcefile
    if (typeof importer !== 'string' || !path.isAbsolute(importer) || !validPath(name.slice(1))) return undefined
    try {
      return this.resolve(name, path.resolve(importer), node?.from ? 'import' : 'require')
    } catch {
      // Files removed since parsing keep the existing module fallback.
      return undefined
    }
  }

  /**
   * Restrict lookup to the current scan. Never probe extensions or load target files.
   * @param name Literal module specifier
   * @param importer Normalized file containing the import
   * @param mode Syntax at the call site
   * @returns {ScannedModule | undefined} Resolved project module
   */
  private resolve(name: string, importer: string, mode: Mode): ScannedModule | undefined {
    if (!this.modules[importer] || !this.inProject(importer)) return undefined
    const scope = this.findScope(path.dirname(importer))
    if (!scope) return undefined
    const target = matchImport(scope.imports, name, mode)
    if (!target?.startsWith('./') || !validPath(target.slice(2))) return undefined
    const file = path.resolve(scope.directory, target)
    const ast = this.modules[file]
    return ast && this.inProject(file) ? { file, ast } : undefined
  }
}
