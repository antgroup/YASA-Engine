import * as path from 'node:path'
import type { CompileUnit } from '@ant-yasa/uast-spec'

export type PythonFiles = Record<string, { astNode?: CompileUnit }>

interface ModuleIndex {
  units: Map<string, CompileUnit>
  packages: Map<CompileUnit, string>
  namespaces: Set<string>
  root: string
}

const addUnit = (index: ModuleIndex, relative: string, unit: CompileUnit) => {
  const parts = relative.slice(0, -3).split(path.sep)
  const leaf = parts.pop()
  const isPackage = leaf === '__init__'
  const name = isPackage ? parts.join('.') : [...parts, leaf].join('.')
  // Python prefers views/__init__.py over views.py when both exist.
  if (isPackage || !index.units.has(name)) index.units.set(name, unit)
  index.packages.set(unit, parts.join('.'))
  while (parts.length) {
    index.namespaces.add(parts.join('.'))
    parts.pop()
  }
}

/**
 * Index only the Python files the analyzer has already loaded.
 * @param files Python analyzer file table.
 * @param dir Project root.
 * @returns {ModuleIndex} Module definitions and their enclosing packages.
 */
export function indexPythonModules(files: PythonFiles, dir: string): ModuleIndex {
  const index: ModuleIndex = {
    units: new Map(),
    packages: new Map(),
    namespaces: new Set(),
    root: path.basename(path.resolve(dir)),
  }
  for (const [filename, file] of Object.entries(files)) {
    const unit = file?.astNode
    if (!unit || !Array.isArray(unit.body) || !filename.endsWith('.py')) continue
    const relative = path.relative(dir, filename)
    if (relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) continue
    addUnit(index, relative, unit)
  }
  return index
}

const relativeName = (specifier: string, currentPackage: string, rootIsPackage: boolean): string | undefined => {
  const dots = specifier.match(/^\.+/)?.[0].length || 0
  const parts = currentPackage ? currentPackage.split('.') : []
  if (dots > parts.length + Number(rootIsPackage)) return undefined
  const parent = parts.slice(0, parts.length + 1 - dots)
  const suffix = specifier.slice(dots)
  if (suffix) parent.push(suffix)
  return parent.join('.')
}

/**
 * Resolve relative imports from the package that contains the importing file.
 * For absolute imports, check the project root before trying the src layout.
 * @param index Modules in this project.
 * @param unit File containing the import.
 * @param specifier Module name, including any leading dots.
 * @returns {string | undefined} Qualified name within the project.
 */
export function resolveModule(index: ModuleIndex, unit: CompileUnit, specifier: string): string | undefined {
  const { units, namespaces, root, packages } = index
  if (specifier.startsWith('.')) return relativeName(specifier, packages.get(unit) || '', units.has(''))
  if (units.has(specifier) || namespaces.has(specifier)) return specifier
  if (units.has('') && (specifier === root || specifier.startsWith(`${root}.`))) return specifier.slice(root.length + 1)
  const srcName = `src.${specifier}`
  return units.has(srcName) || namespaces.has(srcName) ? srcName : undefined
}
