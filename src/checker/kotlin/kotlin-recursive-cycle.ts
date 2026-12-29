import path from 'node:path'
import Output = require('../common/output/kotlin-output-strategy')

const Checker = require('../common/checker')
const Config = require('../../config')

/** A non-returning caller is reportable only if it participates in the cycle. */
class KotlinRecursiveCycle extends Checker {
  private indexed = false

  private outgoing = new Map<string, Map<string, any>>()

  /** Register with the shared manager.
   * @param manager Result manager
   */
  constructor(manager: any) {
    super(manager, 'kotlin_recursive_cycle')
  }

  /** Collect reachable internal edges between procedures lacking both exits.
   * @param analyzer Current analyzer
   */
  triggerAtCompileUnit(analyzer: any) {
    if (!analyzer.icfg || this.indexed) return
    this.indexed = true
    const { nodes, sites, procedures } = analyzer.icfg
    for (const site of sites) {
      const { caller, id } = site
      if (!nodes[id].reachableFromEntry || procedures[caller].exits.length || site.external) continue
      for (const target of site.targets) {
        if (procedures[target].exits.length) continue
        if (!this.outgoing.has(caller)) this.outgoing.set(caller, new Map())
        this.outgoing.get(caller)!.set(target, nodes[id])
      }
    }
  }

  /** Check for a return to the original symbol, excluding callers above the cycle.
   * @param origin Procedure
   * @returns {object} Participating site
   */
  private cycle(origin: string) {
    const seen = new Map<string, any>(this.outgoing.get(origin))
    for (const [target, first] of seen) {
      if (target === origin) return first
      for (const next of this.outgoing.get(target)?.keys() ?? []) if (!seen.has(next)) seen.set(next, first)
    }
    return undefined
  }

  /** Report one participating Kotlin call per definition.
   * @param analyzer Analyzer
   * @param scope Compilation unit
   * @param node Function definition
   * @param state Analysis state
   * @param info Source summary
   */
  triggerAtFunctionDefinition(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (!info?.procedure || Config.dumpEntrypoint || !node.loc.sourcefile.endsWith('.kt')) return
    const site = this.cycle(info.symbol)
    if (!site) return
    const file = node.loc.sourcefile
    const root = Config.single ? path.dirname(file) : Config.maindir
    const uri = path.relative(root, file).split(path.sep).map(encodeURIComponent).join('/')
    this.resultManager.newFinding(
      {
        ruleId: this.checkerId,
        uri,
        symbol: info.symbol,
        description: `Recursive cycle in ${info.symbol} has no modeled normal or exceptional exit.`,
        region: {
          startLine: site.at.line,
          startColumn: site.at.column,
          endLine: site.end.line,
          endColumn: site.end.column,
        },
      },
      Output.outputStrategyId
    )
  }

  /** Ensure clean scans also produce a valid SARIF file. */
  triggerAtEndOfAnalyze() {
    if (!Config.dumpEntrypoint) this.resultManager.getFindings()[Output.outputStrategyId] ??= []
    this.outgoing.clear()
    this.indexed = false
  }
}
export = KotlinRecursiveCycle
