import { closeSync, openSync, writeFileSync } from 'fs'
import type { IResultManager } from '../../../engine/analyzer/common/result-manager'
import type { IConfig } from '../../../config'

const path = require('path')
const OutputStrategy = require('../../../engine/analyzer/common/output-strategy')
const logger = require('../../../util/logger')(__filename)

/**
 *
 */
class CallgraphOutputStrategy extends OutputStrategy {
  static outputStrategyId = 'callgraph'

  /**
   *
   */
  constructor() {
    super()
    this.outputFilePath = 'callgraph.json'
  }

  /**
   * 同步分批写入调用图，确保输出策略返回时文件已关闭，写入错误可由报告生成流程捕获。
   * @param cgContent - 调用图内容，包含 nodes 和 edges
   * @param filePath - 输出文件路径
   */
  private writeCgContentToFile(
    cgContent: { nodes: Record<string, any>; edges: Record<string, any> },
    filePath: string
  ): void {
    const bufferSize = 1024 * 1024 // 1MB 缓冲区
    const chunks: string[] = []
    let currentSize = 0

    // 批量写入缓冲区，减少系统调用
    const flush = (): void => {
      if (chunks.length > 0) {
        writeFileSync(fd, chunks.join(''), 'utf8')
        chunks.length = 0
        currentSize = 0
      }
    }

    const append = (str: string): void => {
      chunks.push(str)
      currentSize += str.length
      if (currentSize >= bufferSize) {
        flush()
      }
    }

    // JSON.stringify 的 replacer：排除 parent 属性，将 undefined 转为空字符串
    const replacer = (key: string, value: any): any => {
      // 排除 parent 属性
      if (key === 'parent') {
        return undefined
      }
      // 将 undefined 转为空字符串
      if (value === undefined) {
        return ''
      }
      return value
    }

    const appendEntries = (entries: Record<string, unknown>): void => {
      const keys = Object.keys(entries)
      for (let i = 0; i < keys.length; i++) {
        if (i > 0) append(',')
        const key = keys[i]
        append(`${JSON.stringify(key)}:${JSON.stringify(entries[key], replacer)}`)
      }
    }

    const fd = openSync(filePath, 'w')
    try {
      append('{"nodes":{')
      appendEntries(cgContent.nodes)
      append('},"edges":{')
      appendEntries(cgContent.edges)
      append('}}')
      flush()
    } finally {
      closeSync(fd)
    }
  }

  /**
   * output callgraph findings
   *
   * @param resultManager - 结果管理器
   * @param outputFilePath - 输出文件路径
   * @param config - 配置对象
   * @param printf - 打印函数（未使用）
   */
  outputFindings(resultManager: IResultManager, outputFilePath: string, config: IConfig, printf: any): void {
    const allFindings = resultManager.getFindings()
    if (allFindings) {
      const findings = allFindings[CallgraphOutputStrategy.outputStrategyId]
      if (config.reportDir) {
        // dump Call Graph to file
        if (config.dumpCG || config.dumpAllCG) {
          const callgraph = findings
          if (Array.isArray(callgraph) && callgraph.length > 0) {
            // 从 finding 中获取 astManager 和 symbolTable（在 triggerAtEndOfAnalyze 中已设置）
            const astManager = (callgraph[0] as any).astManager
            const symbolTable = (callgraph[0] as any).symbolTable
            const cgContent = callgraph[0].dumpGraph(astManager, symbolTable)

            if (cgContent) {
              const cgFilePath = path.join(config.reportDir, outputFilePath)
              logger.info(`start dump CG to ${cgFilePath}`)
              this.writeCgContentToFile(cgContent, cgFilePath)
              logger.info(`CG info is write to ${cgFilePath}`)
            }
          } else {
            logger.warn('dumpCG is not available for callgraph is not found in checker printings')
          }
        }
      } else {
        logger.warn('There is no report directory specified for reporting results')
      }
    }
  }
}

module.exports = CallgraphOutputStrategy
