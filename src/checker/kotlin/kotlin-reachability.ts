import fs from 'node:fs'
import path from 'node:path'

const Checker = require('../common/checker')
const Config = require('../../config')

/** Check structural reachability from top-level main() within one module. */
class KotlinReachability extends Checker {
  /** Register the report checker.
   * @param manager YASA result manager
   */
  constructor(manager: any) {
    super(manager, 'kotlin_reachability')
  }

  /** Emit a separate structural report after graph construction.
   * @param analyzer Current Kotlin analyzer
   */
  triggerAtEndOfAnalyze(analyzer: any) {
    if (!analyzer.symbols || !analyzer.edges || Config.dumpEntrypoint) return
    const symbols: string[] = [...analyzer.symbols.keys()].sort()
    const reachable = new Set<string>(analyzer.roots)
    const classes = Array.from(analyzer.classes.values(), (cls: any) => ({
      name: cls._meta.kotlinClass,
      isInterface: cls._meta.isInterface,
      modality: cls._meta.kotlinModality,
      supers: cls.supers.map((id: any) => id.name),
    }))
    const edges = analyzer.edges.map((edge: any) => ({
      ...edge,
      file: path.relative(Config.single ? path.dirname(analyzer.units[0].uri) : Config.maindir, edge.file),
      internal:
        edge.dispatch !== 'unresolved' &&
        analyzer.symbols.has(edge.target) &&
        !analyzer.abstractSymbols.has(edge.target),
    }))
    const outgoing = new Map<string, Set<string>>()
    for (const edge of edges) {
      if (!edge.internal) continue
      if (!outgoing.has(edge.caller)) outgoing.set(edge.caller, new Set())
      outgoing.get(edge.caller)!.add(edge.target)
    }
    for (const caller of reachable) for (const target of outgoing.get(caller) ?? []) reachable.add(target)
    const report = {
      language: 'kotlin',
      frontend: analyzer.units[0]?._meta.kotlinFrontend ?? 'k1-source',
      flow: analyzer.flow ?? {
        status: 'unavailable',
        reason: 'K2 JVM projection contains method references, not source values',
      },
      sources: analyzer.units.map((u: any) => ({
        module: u._meta.kotlinModule,
        language: u.language,
        file: path.relative(Config.single ? path.dirname(u.uri) : Config.maindir, u.uri),
      })),
      controlFlow: Object.fromEntries(
        symbols
          .filter((s) => analyzer.symbols.get(s)._meta.kotlinCFG)
          .map((s) => [s, analyzer.symbols.get(s)._meta.kotlinCFG])
      ),
      units: analyzer.units.length,
      classes,
      roots: [...analyzer.roots].sort(),
      abstractSymbols: [...analyzer.abstractSymbols].sort(),
      symbols,
      edges,
      reachable: [...reachable].sort(),
      unreached: symbols.filter((s) => !reachable.has(s) && !analyzer.abstractSymbols.has(s)),
    }
    fs.mkdirSync(Config.reportDir, { recursive: true })
    if (analyzer.icfg) {
      const base = Config.single ? path.dirname(analyzer.units[0].uri) : Config.maindir
      const graph = JSON.stringify(
        analyzer.icfg,
        (key, value) => (key === 'file' ? path.relative(base, value) : value),
        2
      )
      fs.writeFileSync(path.join(Config.reportDir, 'kotlin-icfg.json'), graph)
    }
    fs.writeFileSync(path.join(Config.reportDir, 'kotlin-reachability.json'), JSON.stringify(report, null, 2))
  }
}
export = KotlinReachability
