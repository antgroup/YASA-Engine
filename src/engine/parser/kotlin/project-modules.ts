import fs from 'node:fs'
import path from 'node:path'
import glob from 'fast-glob'

const { parseString } = require('xml2js')

type Dependency = { id: string; exported: boolean }
export interface ModulePlan {
  id: string
  files: string[]
  requires: string[]
  visible: string[]
}

/** Resolve a module beneath the reactor root
 * @param root Project root
 * @param relative Relative module path
 * @returns {any} Resolve a module beneath the reactor root
 */
function directory(root: string, relative: string) {
  const dir = fs.realpathSync(path.resolve(root, relative))
  if (!dir.startsWith(root + path.sep)) throw Error(`Module escapes project: ${relative}`)
  return dir
}
/** Collect production JVM source files
 * @param dir Module directory
 * @returns {any} Collect production JVM source files
 */
function sources(dir: string) {
  return glob
    .sync(
      ['src/main/kotlin/**/*.kt', 'src/main/java/**/*.java', 'src/main/java/**/*.kt', 'src/main/kotlin/**/*.java'],
      { cwd: dir, absolute: true, followSymbolicLinks: false }
    )
    .sort()
}
/** Read static Gradle declarations
 * @param dir Module directory
 * @param base Gradle script basename
 * @returns {any} Read static Gradle declarations
 */
function gradleText(dir: string, base: string) {
  const file = ['.gradle.kts', '.gradle'].map((ext) => path.join(dir, base + ext)).find((f) => fs.existsSync(f))
  if (!file) throw Error(`Missing ${base}.gradle(.kts) in ${dir}`)
  return fs
    .readFileSync(file, 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\n]*/g, '')
}
/** Extract Gradle project dependencies
 * @param root Project root
 * @returns {any} Extract Gradle project dependencies
 */
function gradle(root: string) {
  const settings = gradleText(root, 'settings')
  if (/\b(includeBuild|projectDir)\b/.test(settings)) throw Error('Unsupported Gradle module remapping')
  const ids: string[] = []
  for (const match of settings.matchAll(/\binclude\s*(?:\(([^)]*)\)|([^\n;]+))/g)) {
    for (const arg of (match[1] ?? match[2])
      .split(',')
      .map((v) => v.trim())
      .filter(Boolean)) {
      const name = arg.match(/^["']:?([\w.:-]+)["']$/)
      if (!name) throw Error('Gradle includes must use literal project names')
      ids.push(name[1])
    }
  }
  return ids.map((id) => {
    const dir = directory(root, id.replaceAll(':', '/'))
    const build = gradleText(dir, 'build')
    const deps: Dependency[] = []
    for (const m of build.matchAll(
      /\b(api|implementation|compileOnly)\s*\(?\s*project\s*\(\s*(?:path\s*[:=]\s*)?["']:([\w.:-]+)["']\s*\)/g
    ))
      deps.push({ id: m[2], exported: m[1] === 'api' })
    return { id, files: sources(dir), deps }
  })
}
/** Parse a literal project model
 * @param dir Module directory
 * @returns {any} Parse a literal project model
 */
function pom(dir: string) {
  const text = fs.readFileSync(path.join(dir, 'pom.xml'), 'utf8')
  if (/<!DOCTYPE|<!ENTITY/i.test(text)) throw Error('External XML declarations are unsupported')
  let parsed: any
  parseString(text, { async: false, trim: true }, (err: Error, result: any) => {
    if (err) throw err
    parsed = result.project
  })
  if (!parsed?.artifactId?.[0]) throw Error('Invalid project POM')
  return parsed
}
/** Resolve local Maven coordinates
 * @param root Project root
 * @returns {any} Resolve local Maven coordinates
 */
function maven(root: string) {
  const parent = pom(root)
  const info = (parent.modules?.[0]?.module ?? []).map((name: string) => {
    const dir = directory(root, name)
    const project = pom(dir)
    if (project.modules) throw Error('Nested Maven reactors are unsupported')
    const group = project.groupId?.[0] ?? project.parent?.[0]?.groupId?.[0]
    if (!group) throw Error('Maven module missing groupId')
    return { id: `${group}:${project.artifactId[0]}`, dir, project, group }
  })
  const names = new Set(info.map((m: any) => m.id))
  return info.map(({ id, dir, project, group }: any) => {
    const deps: Dependency[] = []
    for (const dep of project.dependencies?.[0]?.dependency ?? []) {
      const scope = dep.scope?.[0] ?? 'compile'
      if (!['compile', 'provided'].includes(scope)) continue
      const g = /^\$\{project\.groupId\}$/.test(dep.groupId[0]) ? group : dep.groupId[0]
      const target = `${g}:${dep.artifactId[0]}`
      if (names.has(target)) deps.push({ id: target, exported: scope === 'compile' && dep.optional?.[0] !== 'true' })
    }
    return { id, files: sources(dir), deps }
  })
}

/** Build a static compile order. Never load project plugins or execute build scripts.
 * @param source Reactor root
 * @param kind Explicit build layout
 * @returns {ModulePlan[]} Topological order and compile-visible dependencies
 */
export function planModules(source: string, kind: string): ModulePlan[] {
  const root = fs.realpathSync(source)
  if (!['gradle', 'maven'].includes(kind)) throw Error('Expected --kotlinBuild gradle or maven')
  const modules: Array<{ id: string; files: string[]; deps: Dependency[] }> =
    kind === 'gradle' ? gradle(root) : maven(root)
  if (!modules.length) throw Error('No declared modules')
  const byId = new Map(modules.map((m) => [m.id, m]))
  if (byId.size !== modules.length) throw Error('Duplicate project module')
  const order: ModulePlan[] = []
  const active = new Set<string>()
  const exportsByModule = new Map<string, string[]>()
  const visit = (id: string): string[] => {
    if (active.has(id)) throw Error(`Cyclic module dependency: ${[...active, id].join(' -> ')}`)
    const done = exportsByModule.get(id)
    if (done) return done
    const module = byId.get(id)
    if (!module) throw Error(`Unknown project dependency: ${id}`)
    if (!module.files.length) throw Error(`No main JVM sources for module ${id}`)
    active.add(id)
    const visible = new Set<string>()
    const exposed = new Set([id])
    for (const dep of module.deps)
      for (const name of visit(dep.id)) {
        visible.add(name)
        if (dep.exported) exposed.add(name)
      }
    active.delete(id)
    order.push({ id, files: module.files, requires: module.deps.map((dep) => dep.id), visible: [...visible] })
    exportsByModule.set(id, [...exposed])
    return [...exposed]
  }
  for (const m of modules) visit(m.id)
  return order
}
