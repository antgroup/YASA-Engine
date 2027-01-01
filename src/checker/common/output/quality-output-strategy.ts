import type { IResultManager } from '../../../engine/analyzer/common/result-manager'
import type { IConfig } from '../../../config'

const path = require('path')
const OutputStrategy = require('../../../engine/analyzer/common/output-strategy')
const FileUtil = require('../../../util/file-util')

class QualityOutputStrategy extends OutputStrategy {
  static outputStrategyId = 'quality'
  outputFilePath = 'quality.json'

  outputFindings(resultManager: IResultManager, outputFilePath: string, config: IConfig): void {
    const findings = resultManager.getFindings()[QualityOutputStrategy.outputStrategyId]
    if (config.reportDir && findings) {
      FileUtil.writeJSONfile(path.join(config.reportDir, outputFilePath), findings)
    }
  }
}

module.exports = QualityOutputStrategy
