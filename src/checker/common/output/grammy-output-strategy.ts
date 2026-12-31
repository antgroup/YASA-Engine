import type { IResultManager } from '../../../engine/analyzer/common/result-manager'
import type { IConfig } from '../../../config'

const OutputStrategy = require('../../../engine/analyzer/common/output-strategy')
const FileUtil = require('../../../util/file-util')
const path = require('path')

class GrammyOutputStrategy extends OutputStrategy {
  static outputStrategyId = 'grammy_messages'
  outputFilePath = 'grammy-messages.json'

  outputFindings(manager: IResultManager, filename: string, config: IConfig): void {
    if (!config.reportDir) return
    const messages = manager.getFindings()[GrammyOutputStrategy.outputStrategyId] || []
    FileUtil.writeJSONfile(path.join(config.reportDir, filename), messages)
  }
}

module.exports = GrammyOutputStrategy
