import path from 'node:path'
import Output = require('../common/output/kotlin-output-strategy')

const Checker = require('../common/checker')
const Config = require('../../config')

/** Quality diagnostics derived from normal-edge interval proofs. */
class InfeasibleCall extends Checker {
  /** Register the opt-in proof consumer.
   * @param manager Result manager
   */
  constructor(manager: any) {
    super(manager, 'kotlin_infeasible_call')
  }

  /** Exclude calls already dead in the structural graph and unknown contexts.
   * @param analyzer Kotlin analyzer
   */
  triggerAtEndOfAnalyze(analyzer: any) {
    const graph = analyzer.icfg
    if (!graph || Config.dumpEntrypoint) return
    const strategy = Output.outputStrategyId
    this.resultManager.getFindings()[strategy] ??= []
    const blocked = new Map<string, any>()
    const live = new Set<string>()
    for (const n of graph.nodes) {
      if (n.op !== 'Call' || !n.at || !n.end) continue
      const { file } = graph.procedures[n.owner]
      const key = [file, n.at.line, n.at.column].join(':')
      if (n.normalState?.reachable !== false) live.add(key)
      else if (n.reachableFromEntry) blocked.set(key, { file, n })
    }
    for (const [key, { file, n }] of blocked) {
      if (live.has(key)) continue
      const uri = path
        .relative(Config.single ? path.dirname(file) : Config.maindir, file)
        .split(path.sep)
        .map(encodeURIComponent)
        .join('/')
      this.resultManager.newFinding(
        {
          ruleId: this.checkerId,
          uri,
          symbol: n.owner,
          call: n.target,
          description: `Normal-flow constraints exclude the call to ${n.target} in ${n.owner}.`,
          region: { startLine: n.at.line, startColumn: n.at.column, endLine: n.end.line, endColumn: n.end.column },
        },
        strategy
      )
    }
  }
}
export = InfeasibleCall
