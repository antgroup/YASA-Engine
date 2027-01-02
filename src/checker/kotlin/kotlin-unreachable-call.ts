import path from 'node:path'
import Output = require('../common/output/kotlin-output-strategy')

const Checker = require('../common/checker')
const Config = require('../../config')

/** Report explicit calls only when every compiler copy of that site is dead. */
class KotlinUnreachableCall extends Checker {
  /** Register a quality rule independent of the diagnostic graph.
   * @param manager YASA result manager
   */
  constructor(manager: any) {
    super(manager, 'kotlin_unreachable_call')
  }

  /** Read K2 source diagnostics before bytecode optimization drops dead code.
   * @param units JVM compilation units
   * @param strategy Output strategy id
   */
  private compilerDiagnostics(units: any[], strategy: string) {
    for (const unit of units) {
      const root = Config.single ? path.dirname(unit.uri) : Config.maindir
      const uri = path.relative(root, unit.uri).split(path.sep).map(encodeURIComponent).join('/')
      for (const { line, column, call } of unit._meta.kotlinDiagnostics ?? []) {
        this.resultManager.newFinding(
          {
            ruleId: this.checkerId,
            uri,
            symbol: uri,
            call,
            region: { startLine: line, startColumn: column, endLine: line, endColumn: column + call.length },
          },
          strategy
        )
      }
    }
  }

  /** Aggregate copied instructions before emitting one finding per source site.
   * @param analyzer Kotlin analyzer
   */
  triggerAtEndOfAnalyze(analyzer: any) {
    if (!analyzer.classes || !analyzer.symbols || Config.dumpEntrypoint) return
    const strategy = Output.outputStrategyId
    this.resultManager.getFindings()[strategy] ??= []
    this.compilerDiagnostics(analyzer.units, strategy)
    const sites = new Map<string, any>()
    const live = new Set<string>()
    for (const [symbol, fn] of analyzer.symbols) {
      const file = fn.loc.sourcefile
      const root = Config.single ? path.dirname(file) : Config.maindir
      const uri = path.relative(root, file).split(path.sep).map(encodeURIComponent).join('/')
      for (const op of fn._meta.kotlinCFG ?? []) {
        if (!op.call) continue
        const key = [uri, op.at.line, op.at.column].join(':')
        if (!op.dead) live.add(key)
        else
          sites.set(key, {
            uri,
            symbol,
            call: op.call,
            region: {
              startLine: op.at.line,
              startColumn: op.at.column,
              endLine: op.end.line,
              endColumn: op.end.column,
            },
          })
      }
    }
    for (const [key, site] of sites)
      if (!live.has(key)) this.resultManager.newFinding({ ruleId: this.checkerId, ...site }, strategy)
  }
}
export = KotlinUnreachableCall
