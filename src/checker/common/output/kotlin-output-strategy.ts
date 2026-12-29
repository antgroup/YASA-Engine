import fs from 'node:fs'
import path from 'node:path'
import type { IResultManager } from '../../../engine/analyzer/common/result-manager'

const OutputStrategy = require('../../../engine/analyzer/common/output-strategy')

/** Emit code-quality diagnostics in the CLI report directory. */
class KotlinOutput extends OutputStrategy {
  static outputStrategyId = 'kotlin_quality'

  /** Use a separate file for mixed runs with other SARIF producers.
   */
  constructor() {
    super()
    this.outputFilePath = 'report.sarif'
  }

  /** Serialize deterministic findings including clean runs.
   * @param manager Shared result manager
   * @param file Default report file
   * @param config CLI configuration
   * @returns {object} SARIF log
   */
  outputFindings(manager: IResultManager, file: string, config: any) {
    const all = manager.getFindings()
    const results = (all[KotlinOutput.outputStrategyId] ?? []).map(
      ({ ruleId, uri, region, symbol, call, description }) => ({
        ruleId,
        level: 'warning',
        message: { text: description ?? `Call to ${call} is unreachable in ${symbol}.` },
        locations: [{ physicalLocation: { artifactLocation: { uri }, region } }],
      })
    )
    const rules = [
      {
        id: 'kotlin_unreachable_call',
        name: 'KotlinUnreachableCall',
        shortDescription: { text: 'Unreachable Kotlin call' },
        properties: { tags: ['maintainability'] },
      },
    ]
    rules.push({
      id: 'kotlin_recursive_cycle',
      name: 'KotlinRecursiveCycle',
      shortDescription: { text: 'Recursive call cycle without a modeled exit' },
      properties: { tags: ['reliability'] },
    })
    rules.push({
      id: 'kotlin_infeasible_call',
      name: 'KotlinInfeasibleCall',
      shortDescription: { text: 'Call excluded by source constraints' },
      properties: { tags: ['maintainability'] },
    })
    const log = {
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'YASA', rules } }, columnKind: 'utf16CodeUnits', results }],
    }
    fs.mkdirSync(config.reportDir, { recursive: true })
    fs.writeFileSync(
      path.join(config.reportDir, all.taintflow ? 'kotlin-quality.sarif' : file),
      JSON.stringify(log, null, 2)
    )
    return log
  }
}
export = KotlinOutput
