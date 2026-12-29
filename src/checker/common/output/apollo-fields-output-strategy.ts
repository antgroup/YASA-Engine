import type { IResultManager } from '../../../engine/analyzer/common/result-manager'
import type { IConfig } from '../../../config'

const path = require('path')
const OutputStrategy = require('../../../engine/analyzer/common/output-strategy')
const FileUtil = require('../../../util/file-util')

class ApolloFieldsOutputStrategy extends OutputStrategy {
  static outputStrategyId = 'apollo_fields'
  outputFilePath = 'apollo-fields.json'

  outputFindings(manager: IResultManager, filename: string, config: IConfig): void {
    if (config.reportDir) {
      // A memory-guard flush moves previous batches out of getFindings().
      const id = ApolloFieldsOutputStrategy.outputStrategyId
      const fields = [...(manager.dedupIndex[id] ?? []), ...(manager.getFindings()[id] ?? [])]
      FileUtil.writeJSONfile(path.join(config.reportDir, filename), fields)
    }
  }
}

module.exports = ApolloFieldsOutputStrategy
