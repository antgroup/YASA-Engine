import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import * as u from '@ant-yasa/uast-spec'
import kotlinLanguage from './language'
import { planModules } from './project-modules'

const Config = require('../../../config')

const tools = path.resolve(__dirname, '../../../../tools/kotlin')

/** Pair the JVM with javac even on machines where java points to a different JRE.
 * @returns {string} JDK launcher
 */
function javaLauncher() {
  const suffix = process.platform === 'win32' ? '.exe' : ''
  const dirs = process.env.JAVA_HOME
    ? [path.join(process.env.JAVA_HOME, 'bin')]
    : (process.env.PATH ?? '').split(path.delimiter)
  for (const dir of dirs) {
    const compiler = path.join(dir, `javac${suffix}`)
    if (dir && fs.existsSync(compiler)) return path.join(path.dirname(fs.realpathSync(compiler)), `java${suffix}`)
  }
  throw Error('Kotlin requires JDK 17+ with javac. Set JAVA_HOME to the JDK root.')
}

/** Validate the project classpath separately from the bridge's own runtime.
 * @returns {string[]} Canonical paths in user-specified order
 */
function classpath() {
  if (!Config.kotlinClasspath) return []
  const entries: string[] = Config.kotlinClasspath.split(path.delimiter)
  return [
    ...new Set(
      entries.map((entry) => {
        if (!entry || entry.includes('*') || !fs.existsSync(entry))
          throw Error(`Invalid Kotlin classpath entry: ${entry}`)
        const file = fs.realpathSync(entry)
        const stat = fs.statSync(file)
        if (!stat.isDirectory() && !(stat.isFile() && file.toLowerCase().endsWith('.jar')))
          throw Error(`Expected JAR or class directory: ${entry}`)
        return file
      })
    ),
  ]
}

/** Run the selected compiler in a separate JVM
 * @param main Compiler entry class
 * @param files Absolute source paths
 * @param cp Ordered compile classpath
 * @param output Temporary output directory
 * @returns {any} Run the selected compiler in a separate JVM
 */
function runCompiler(main: string, files: string[], cp: string[], output: string) {
  const fir = main === 'FirFrontend' || main === 'JavaSource'
  const k2 = main === 'JvmFrontend'
  const result = spawnSync(
    javaLauncher(),
    [
      '-Dfile.encoding=UTF-8',
      '-cp',
      [fir ? 'classes/fir' : 'classes', fir || k2 ? 'k2/*' : 'lib/*'].join(path.delimiter),
      main,
    ],
    {
      cwd: tools,
      input: JSON.stringify({ files, classpath: cp, output }),
      encoding: 'utf8',
      timeout: 90000,
      maxBuffer: 64 * 1024 * 1024,
    }
  )
  if (result.error) throw result.error
  if (result.status !== 0) throw Error(result.stderr || 'Kotlin frontend failed')
  const units = Object.entries(JSON.parse(result.stdout))
  if (units.length !== files.length) throw Error('Incomplete Kotlin compile unit set')
  return units
}

/** Select a compiler compatible with all source sets.
 * @param inputs Source files
 * @param build Whether processing modules
 * @returns {object} Compiler entry and mode
 */
function selectFrontend(inputs: string[], build: boolean) {
  if (!inputs.some((f) => f.endsWith('.kt'))) throw Error('Expected .kt sources')
  const mixed = inputs.some((f) => f.endsWith('.java'))
  const requested = Config.kotlinFrontend ?? 'auto'
  if (!['auto', 'k1', 'k2', 'fir'].includes(requested)) throw Error('Expected --kotlinFrontend auto, k1, k2 or fir')
  if (mixed && requested === 'k1') throw Error('Mixed Java/Kotlin projects require --kotlinFrontend fir or k2')
  if (build && requested === 'k1') throw Error('Module analysis requires fir or k2')
  const k2 = requested === 'k2' || (mixed && requested === 'auto')
  const fir = requested === 'fir' || (build && !k2)
  let main = 'KotlinFrontend'
  if (fir) main = 'FirFrontend'
  if (k2) main = 'JvmFrontend'
  return { main, k2, fir }
}

/** Attribute both source languages against the same isolated module output.
 * @param main Selected compiler
 * @param files Production files
 * @param cp Dependency roots
 * @param output Module output
 * @param needed Whether dependents need class files
 * @returns {Array} Source units
 */
function sourceBatch(main: string, files: string[], cp: string[], output: string, needed = false) {
  if (main !== 'FirFrontend') return runCompiler(main, files, cp, output)
  const java = files.filter((f) => f.endsWith('.java'))
  const kt = files.filter((f) => f.endsWith('.kt'))
  if (java.length || needed) runCompiler('JvmFrontend', files, cp, output)
  if (!java.length) return runCompiler(main, kt, cp, output)
  const roots = [output, ...cp]
  return [...(kt.length ? runCompiler(main, kt, roots, output) : []), ...runCompiler('JavaSource', java, roots, output)]
}

/** Analyze a single source set or an isolated module graph.
 * @param files Explicit single-source-set inputs
 * @param root Project root
 * @returns {object} Project units and selected lowering
 */
export function compileSources(files: string[], root: string) {
  const build = Config.kotlinBuild
  const modules = build ? planModules(root, build) : []
  const inputs = build ? modules.flatMap((m) => m.files) : files
  const { main, k2 } = selectFrontend(inputs, Boolean(build))
  const cp = classpath()
  const output = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-jvm-'))
  try {
    if (!build) return { units: sourceBatch(main, files, cp, output), k2 }
    const units: Array<[string, unknown]> = []
    const outputs = new Map<string, string>()
    const needed = new Set(modules.flatMap((m) => m.visible))
    for (const m of modules) {
      const dest = fs.mkdtempSync(path.join(output, 'module-'))
      const dependencies = [...m.visible.map((id) => outputs.get(id)!), ...cp]
      try {
        const batch = sourceBatch(main, m.files, dependencies, dest, needed.has(m.id))

        outputs.set(m.id, dest)
        for (const [file, unit] of batch) {
          Object.assign(unit as object, { moduleInfo: { id: m.id, requires: m.requires, visible: m.visible, build } })
          units.push([file, unit])
        }
      } catch (err) {
        throw Error(`Module ${m.id}: ${err}`)
      }
    }
    return { units, k2 }
  } finally {
    fs.rmSync(output, { recursive: true, force: true })
  }
}

/** Project emitted JVM method references into UAST without inventing source values.
 * @param file Physical source path
 * @param input Ordered class files for this source
 * @returns {object} Class and invocation projection with JVM descriptors
 */
export function jvmUnit(file: string, input: any) {
  const at = (node: any, line: number) => {
    node.loc = { sourcefile: file, start: { line, column: 1 }, end: { line, column: 1 } }
    return node
  }
  const classes = input.classes.map((cls: any) => {
    const methods = cls.methods.map((method: any) => {
      const body = method.calls.map((edge: any) => {
        const call = u.callExpression(u.identifier(edge.target), [])
        call._meta.kotlinTarget = edge.target
        call._meta.kotlinDispatch = edge.dispatch
        return at(u.expressionStatement(at(call, edge.line)), edge.line)
      })
      const fn = u.functionDefinition(
        u.identifier(method.name),
        [],
        u.scopedType(u.identifier(method.key.split(')')[1]), null),
        u.scopedStatement(body),
        []
      )
      fn._meta.kotlinSymbol = method.key
      fn._meta.kotlinAbstract = method.abstractMethod
      fn._meta.jvmEntry = method.entry
      return at(fn, method.line)
    })
    const node = u.classDefinition(
      u.identifier(cls.name),
      methods,
      cls.supers.map((s: string) => u.identifier(s))
    )
    node._meta.kotlinClass = cls.name
    node._meta.isInterface = cls.isInterface
    return at(node, 1)
  })
  const java = file.endsWith('.java')
  const unit = u.compileUnit(classes, java ? 'java' : kotlinLanguage(), java ? '17' : '2.2', file, '1')
  unit._meta.kotlinFrontend = 'k2-jvm'
  unit._meta.kotlinDiagnostics = input.diagnostics
  return at(unit, 1)
}
