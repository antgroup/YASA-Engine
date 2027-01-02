/* eslint-disable import/no-commonjs, @typescript-eslint/no-unused-vars */
const { findFlaskEntryPointAndSource } = require('../../flask/entrypoint-collector/flask-default-entrypoint')
const { findFastApiEntryPointAndSource } = require('../../fastapi/entrypoint-collector/fastapi-entrypoint')
const {
  findInferenceAiStudioTplEntryPointAndSource,
  findInferenceTritonEntryPointAndSource,
} = require('../../inference/entrypoint-collector/inference-default-entrypoint')
const { findMcpEntryPointAndSource } = require('../../mcp/entrypoint-collector/mcp-default-entrypoint')
const { findHttpServerEntryPointAndSource } = require('../../httpserver/entrypoint-collector/httpserver-entrypoint')
const { findTornadoEntryPointAndSource } = require('../../tornado/entrypoint-collector/tornado-entrypoint')
const { findGradioEntryPointAndSource } = require('../../gradio/entrypoint-collector/gradio-default-entrypoint')
const {
  findAgentUniverseEntryPointAndSource,
} = require('../../agentuniverse/entrypoint-collector/agentuniverse-entrypoint')
const { findLlamaIndexEntryPointAndSource } = require('../../llamaindex/entrypoint-collector/llamaindex-entrypoint')
const { findFunctionToolEntryPointAndSource } = require('./function-tool-entrypoint')
const BasicRuleHandler = require('../../../../../checker/common/rules-basic-handler')
const { loadPythonDefaultRule } = require('../../../../../checker/taint/python/python-taint-abstract-checker')
const AstUtil = require('../../../../../util/ast-util')

const NULL_KEY_SENTINEL = '@@NULL@@'
const UNDEFINED_KEY_SENTINEL = '@@UNDEFINED@@'

type FileManager = Record<string, any>

interface FindEntryPointResult {
  pyFcEntryPointArray: any[]
  pyFcEntryPointSourceArray: any[]
  lifespanGlobalAssignments: any[]
}

/**
 * 从文件管理器提取有效 UAST 节点字典
 * @param fileManager 分析器文件管理器
 * @returns {*} 文件路径到 AST 节点映射
 */
function buildFilenameAstMap(fileManager: FileManager): Record<string, any> {
  const filenameAstObj: Record<string, any> = {}
  for (const filename in fileManager) {
    const fileEntry = fileManager[filename]
    if (fileEntry?.astNode?._meta?.nodehash !== undefined) {
      filenameAstObj[filename] = fileEntry.astNode
    }
  }
  return filenameAstObj
}

/**
 * 将单个框架采集器产出的入口点、污点源与生命周期全局赋值合并到总结果集
 * @param target 汇总结果对象
 * @param entryPoints 待合并入口数组
 * @param sources 待合并污点源数组
 * @param lifespanAssignments 待合并生命周期赋值数组
 */
function mergeCollectorOutput(
  target: FindEntryPointResult,
  entryPoints?: any[],
  sources?: any[],
  lifespanAssignments?: any[]
): void {
  if (Array.isArray(entryPoints) && entryPoints.length > 0) {
    target.pyFcEntryPointArray.push(...entryPoints)
  }
  if (Array.isArray(sources) && sources.length > 0) {
    target.pyFcEntryPointSourceArray.push(...sources)
  }
  if (Array.isArray(lifespanAssignments) && lifespanAssignments.length > 0) {
    target.lifespanGlobalAssignments.push(...lifespanAssignments)
  }
}

/**
 * 汇总采集全部已适配 Python 框架的函数级入口点与污点源
 * @param dir 扫描项目根目录
 * @param fileManager 文件管理器
 * @param analyzer Python 分析器实例
 * @returns {*} 汇总的入口点、污点源与生命周期全局赋值对象
 */
function findPythonFcEntryPointAndSource(dir: string, fileManager: FileManager, analyzer: any): FindEntryPointResult {
  const result: FindEntryPointResult = {
    pyFcEntryPointArray: [],
    pyFcEntryPointSourceArray: [],
    lifespanGlobalAssignments: [],
  }
  const filenameAstObj = buildFilenameAstMap(fileManager)

  const flaskRes = findFlaskEntryPointAndSource(filenameAstObj, dir)
  mergeCollectorOutput(
    result,
    flaskRes.flaskEntryPointArray,
    flaskRes.flaskEntryPointSourceArray,
    flaskRes.flaskLifespanGlobalAssignments
  )

  const fastApiRes = findFastApiEntryPointAndSource(filenameAstObj, dir)
  mergeCollectorOutput(
    result,
    fastApiRes.fastApiEntryPointArray,
    fastApiRes.fastApiEntryPointSourceArray,
    fastApiRes.lifespanGlobalAssignments
  )

  const aiStudioRes = findInferenceAiStudioTplEntryPointAndSource(filenameAstObj, dir)
  mergeCollectorOutput(
    result,
    aiStudioRes.inferenceAiStudioTplEntryPointArray,
    aiStudioRes.inferenceAiStudioTplEntryPointSourceArray
  )

  const tritonRes = findInferenceTritonEntryPointAndSource(filenameAstObj, dir)
  mergeCollectorOutput(result, tritonRes.inferenceTritonEntryPointArray, tritonRes.inferenceTritonEntryPointSourceArray)

  const mcpRes = findMcpEntryPointAndSource(filenameAstObj, dir)
  mergeCollectorOutput(result, mcpRes.mcpEntryPointArray, mcpRes.mcpEntryPointSourceArray)

  const httpRes = findHttpServerEntryPointAndSource(filenameAstObj, dir)
  mergeCollectorOutput(result, httpRes.httpServerEntryPointArray, httpRes.httpServerEntryPointSourceArray)

  const tornadoRes = findTornadoEntryPointAndSource(filenameAstObj, dir)
  mergeCollectorOutput(result, tornadoRes.tornadoEntryPointArray, tornadoRes.tornadoEntryPointSourceArray)

  const gradioRes = findGradioEntryPointAndSource(filenameAstObj, dir)
  mergeCollectorOutput(result, gradioRes.gradioEntryPointArray, gradioRes.gradioEntryPointSourceArray)

  const auRes = findAgentUniverseEntryPointAndSource(filenameAstObj, dir)
  mergeCollectorOutput(result, auRes.agentUniverseEntryPointArray, auRes.agentUniverseEntryPointSourceArray)

  const llamaIndexRes = findLlamaIndexEntryPointAndSource(filenameAstObj, dir)
  mergeCollectorOutput(result, llamaIndexRes.llamaIndexEntryPointArray, llamaIndexRes.llamaIndexEntryPointSourceArray)

  const fnToolRes = findFunctionToolEntryPointAndSource(filenameAstObj, dir)
  mergeCollectorOutput(result, fnToolRes.functionToolEntryPointArray, fnToolRes.functionToolEntryPointSourceArray)

  return result
}

/**
 * 返回文件级入口映射
 * @param fileManager 文件管理器
 * @returns {*} 文件管理器自身
 */
function findPythonFileEntryPoint(fileManager: FileManager): FileManager {
  return fileManager
}

/**
 * 从规则配置数组中提取 TaintSource 列表并追加到输出数组
 * @param rules 规则对象数组
 * @param out 输出列表
 */
function collectTaintSourcesFromRules(rules: any, out: any[]): void {
  if (!Array.isArray(rules)) return
  for (const rule of rules) {
    if (Array.isArray(rule?.sources?.TaintSource)) {
      out.push(...rule.sources.TaintSource)
    }
  }
}

/**
 * 获取当前规则与默认规则中配置的污点源路径名列表
 * @returns {*} 去重后的污点源路径数组
 */
function getSourceNameList(): string[] {
  const sourceNameList: string[] = []
  const sourceList: any[] = []
  collectTaintSourcesFromRules(BasicRuleHandler.getRules(), sourceList)
  collectTaintSourcesFromRules(loadPythonDefaultRule(), sourceList)

  for (const source of sourceList) {
    if (!sourceNameList.includes(source.path)) {
      sourceNameList.push(source.path)
    }
  }
  return sourceNameList
}

/**
 * 将可能为 null 或 undefined 的键值编码为唯一字符串标识
 * @param raw 原始字符串或空值
 * @returns {*} 编码后的索引键片段
 */
function encodeIndexKeyPart(raw: string | null | undefined): string {
  if (raw === null) return NULL_KEY_SENTINEL
  if (raw === undefined) return UNDEFINED_KEY_SENTINEL
  return raw
}

/**
 * 构建 fclos 索引：遍历 moduleManager 一次，建立 (filePath, functionName) -> fclos[] 映射
 * @param moduleManager 模块管理器
 * @param dir 基础目录
 * @param extractRelPath 相对路径提取函数
 * @returns {*} fclos 索引 Map
 */
function buildFclosIndex(
  moduleManager: any,
  dir: string,
  extractRelPath: (filePath: string, baseDir: string) => string | null
): Map<string, any[]> {
  const allFclos = AstUtil.satisfy(
    moduleManager,
    (n: any) => n.vtype === 'fclos',
    (node: any, prop: any) => prop === '_field',
    null,
    true
  )

  const fclosIndex = new Map<string, any[]>()
  if (!Array.isArray(allFclos)) return fclosIndex

  for (const fclos of allFclos) {
    const sourcefile = extractRelPath(fclos?.ast?.node?.loc?.sourcefile, dir)
    const funcName = fclos?.ast?.node?.id?.name
    const compositeKey = `${encodeIndexKeyPart(sourcefile)}::${encodeIndexKeyPart(funcName)}`
    let bucket = fclosIndex.get(compositeKey)
    if (!bucket) {
      bucket = []
      fclosIndex.set(compositeKey, bucket)
    }
    bucket.push(fclos)
  }

  return fclosIndex
}

/**
 * 从索引中按文件路径和函数名查找 fclos 列表
 * @param fclosIndex fclos 索引 Map
 * @param filePath 相对文件路径
 * @param functionName 函数名
 * @returns {*} fclos 数组或 undefined
 */
function lookupFclos(
  fclosIndex: Map<string, any[]>,
  filePath: string | null | undefined,
  functionName: string
): any[] | undefined {
  const compositeKey = `${encodeIndexKeyPart(filePath)}::${encodeIndexKeyPart(functionName)}`
  return fclosIndex.get(compositeKey)
}

export = {
  findPythonFcEntryPointAndSource,
  findPythonFileEntryPoint,
  getSourceNameList,
  buildFclosIndex,
  lookupFclos,
}
