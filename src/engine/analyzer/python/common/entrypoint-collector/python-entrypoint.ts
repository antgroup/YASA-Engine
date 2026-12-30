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
const { findAgentUniverseEntryPointAndSource } = require('../../agentuniverse/entrypoint-collector/agentuniverse-entrypoint')
const { findLangChainEntryPointAndSource } = require('../../langchain/entrypoint-collector/langchain-entrypoint')
const { findFunctionToolEntryPointAndSource } = require('./function-tool-entrypoint')
const BasicRuleHandler = require('../../../../../checker/common/rules-basic-handler')
const { loadPythonDefaultRule } = require('../../../../../checker/taint/python/python-taint-abstract-checker')
const AstUtil = require('../../../../../util/ast-util')

type FileManager = Record<string, any>

interface FindEntryPointResult {
  pyFcEntryPointArray: any[]
  pyFcEntryPointSourceArray: any[]
  lifespanGlobalAssignments: any[]
}

/**
 *
 * @param dir
 * @param fileManager
 * @param analyzer
 */
function findPythonFcEntryPointAndSource(dir: string, fileManager: FileManager, analyzer: any): FindEntryPointResult {
  const pyFcEntryPointArray: any[] = []
  const pyFcEntryPointSourceArray: any[] = []
  const lifespanGlobalAssignments: any[] = []
  const filenameAstObj: Record<string, any> = {}
  for (const filename in fileManager) {
    const fileEntry = fileManager[filename]
    if (fileEntry?.astNode?._meta?.nodehash !== undefined) {
      filenameAstObj[filename] = fileEntry.astNode
    }
  }


  const { flaskEntryPointArray, flaskEntryPointSourceArray, flaskLifespanGlobalAssignments } = findFlaskEntryPointAndSource(filenameAstObj, dir)
  if (flaskEntryPointArray) {
    pyFcEntryPointArray.push(...flaskEntryPointArray)
  }
  if (flaskEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...flaskEntryPointSourceArray)
  }
  // Flask 应用级生命周期钩子（@app.before_request 等）函数 body 内对全局对象 g 的属性赋值，
  // 复用 lifespan 通道在模块作用域预执行，使跨文件路由内 g.cu/g.db 解析到 sqlite3 类型链
  if (Array.isArray(flaskLifespanGlobalAssignments) && flaskLifespanGlobalAssignments.length > 0) {
    lifespanGlobalAssignments.push(...flaskLifespanGlobalAssignments)
  }

  const { fastApiEntryPointArray, fastApiEntryPointSourceArray, lifespanGlobalAssignments: fastApiLifespanAssignments } = findFastApiEntryPointAndSource(filenameAstObj, dir)
  if (fastApiEntryPointArray) {
    pyFcEntryPointArray.push(...fastApiEntryPointArray)
  }
  if (fastApiEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...fastApiEntryPointSourceArray)
  }
  if (fastApiLifespanAssignments) {
    lifespanGlobalAssignments.push(...fastApiLifespanAssignments)
  }

  const { inferenceAiStudioTplEntryPointArray, inferenceAiStudioTplEntryPointSourceArray } =
    findInferenceAiStudioTplEntryPointAndSource(filenameAstObj, dir)
  if (inferenceAiStudioTplEntryPointArray) {
    pyFcEntryPointArray.push(...inferenceAiStudioTplEntryPointArray)
  }
  if (inferenceAiStudioTplEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...inferenceAiStudioTplEntryPointSourceArray)
  }

  const { inferenceTritonEntryPointArray, inferenceTritonEntryPointSourceArray } =
    findInferenceTritonEntryPointAndSource(filenameAstObj, dir)
  if (inferenceTritonEntryPointArray) {
    pyFcEntryPointArray.push(...inferenceTritonEntryPointArray)
  }
  if (inferenceTritonEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...inferenceTritonEntryPointSourceArray)
  }

  const { mcpEntryPointArray, mcpEntryPointSourceArray } = findMcpEntryPointAndSource(filenameAstObj, dir)
  if (mcpEntryPointArray) {
    pyFcEntryPointArray.push(...mcpEntryPointArray)
  }
  if (mcpEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...mcpEntryPointSourceArray)
  }

  const { httpServerEntryPointArray, httpServerEntryPointSourceArray } = findHttpServerEntryPointAndSource(
    filenameAstObj,
    dir
  )
  if (httpServerEntryPointArray) {
    pyFcEntryPointArray.push(...httpServerEntryPointArray)
  }
  if (httpServerEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...httpServerEntryPointSourceArray)
  }

const { tornadoEntryPointArray, tornadoEntryPointSourceArray } = findTornadoEntryPointAndSource(filenameAstObj, dir)
  if (tornadoEntryPointArray) {
    pyFcEntryPointArray.push(...tornadoEntryPointArray)
  }
  if (tornadoEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...tornadoEntryPointSourceArray)
  }

  const { gradioEntryPointArray, gradioEntryPointSourceArray } = findGradioEntryPointAndSource(filenameAstObj, dir)
  if (gradioEntryPointArray) {
    pyFcEntryPointArray.push(...gradioEntryPointArray)
  }
  if (gradioEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...gradioEntryPointSourceArray)
  }

  const { agentUniverseEntryPointArray, agentUniverseEntryPointSourceArray } = findAgentUniverseEntryPointAndSource(filenameAstObj, dir)
  if (agentUniverseEntryPointArray) {
    pyFcEntryPointArray.push(...agentUniverseEntryPointArray)
  }
  if (agentUniverseEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...agentUniverseEntryPointSourceArray)
  }

  const { langChainEntryPointArray, langChainEntryPointSourceArray } = findLangChainEntryPointAndSource(
    filenameAstObj,
    dir
  )
  if (langChainEntryPointArray) {
    pyFcEntryPointArray.push(...langChainEntryPointArray)
  }
  if (langChainEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...langChainEntryPointSourceArray)
  }

  // 通用装饰器入口点 collector：识别 @function_tool / @tool / @mcp.tool / @app.tool
  const { functionToolEntryPointArray, functionToolEntryPointSourceArray } = findFunctionToolEntryPointAndSource(filenameAstObj, dir)
  if (functionToolEntryPointArray) {
    pyFcEntryPointArray.push(...functionToolEntryPointArray)
  }
  if (functionToolEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...functionToolEntryPointSourceArray)
  }

  return { pyFcEntryPointArray, pyFcEntryPointSourceArray, lifespanGlobalAssignments }
}

/**
 *
 * @param fileManager
 * @returns {*}
 */
function findPythonFileEntryPoint(fileManager: FileManager): FileManager {
  return fileManager
}

/**
 *
 */
function getSourceNameList(): string[] {
  const sourceNameList: string[] = []

  const sourceList: any[] = []
  if (Array.isArray(BasicRuleHandler.getRules()) && BasicRuleHandler.getRules().length > 0) {
    for (const rule of BasicRuleHandler.getRules()) {
      if (Array.isArray(rule.sources?.TaintSource)) {
        sourceList.push(...rule.sources.TaintSource)
      }
    }
  }
  const defaultRule = loadPythonDefaultRule()
  if (Array.isArray(defaultRule) && defaultRule.length > 0) {
    for (const rule of defaultRule) {
      if (Array.isArray(rule.sources?.TaintSource)) {
        sourceList.push(...rule.sources.TaintSource)
      }
    }
  }
  if (!sourceList) {
    return sourceNameList
  }
  for (const source of sourceList) {
    if (sourceNameList.includes(source.path)) {
      continue
    }
    sourceNameList.push(source.path)
  }
  return sourceNameList
}

/**
 * 构建 fclos 索引
 * 遍历 moduleManager 一次，建立 (filePath, functionName) -> fclos[] 的映射
 * 用于加速后续的 entrypoint 查找
 * 
 * @param moduleManager 模块管理器
 * @param dir 基础目录
 * @param extractRelativePath 路径提取函数
 * @returns fclos 索引 Map
 */
function buildFclosIndex(
  moduleManager: any,
  dir: string,
  extractRelativePath: (path: string, dir: string) => string | null
): Map<string, any[]> {
  // 一次性遍历所有 fclos
  const allFclos = AstUtil.satisfy(
    moduleManager,
    (n: any) => n.vtype === 'fclos',
    (node: any, prop: any) => prop === '_field',
    null,
    true
  )

  // 构建索引：(filePath + '::' + functionName) -> fclos[]
  const fclosIndex = new Map<string, any[]>()

  if (Array.isArray(allFclos)) {
    for (const fclos of allFclos) {
      const sourcefile = extractRelativePath(fclos?.ast?.node?.loc?.sourcefile, dir)
      const funcName = fclos?.ast?.node?.id?.name
      
      // 构建复合 key，需要区分 null, undefined, 空字符串和正常字符串
      let fileKey
      if (sourcefile === null) {
        fileKey = '@@NULL@@'
      } else if (sourcefile === undefined) {
        fileKey = '@@UNDEFINED@@'
      } else {
        fileKey = sourcefile  // 保留空字符串和正常字符串
      }
      
      const funcKey = funcName === null ? '@@NULL@@' : (funcName === undefined ? '@@UNDEFINED@@' : funcName)
      const compositeKey = `${fileKey}::${funcKey}`
      
      if (!fclosIndex.has(compositeKey)) {
        fclosIndex.set(compositeKey, [])
      }
      fclosIndex.get(compositeKey)!.push(fclos)
    }
  }

  return fclosIndex
}

/**
 * 从索引中查找 fclos
 * 
 * @param fclosIndex fclos 索引
 * @param filePath 文件路径
 * @param functionName 函数名
 * @returns fclos 数组或 undefined
 */
function lookupFclos(
  fclosIndex: Map<string, any[]>,
  filePath: string | null | undefined,
  functionName: string
): any[] | undefined {
  // 与 buildFclosIndex 保持完全一致的 key 构建逻辑
  let fileKey
  if (filePath === null) {
    fileKey = '@@NULL@@'
  } else if (filePath === undefined) {
    fileKey = '@@UNDEFINED@@'
  } else {
    fileKey = filePath  // 保留空字符串和正常字符串
  }
  
  const funcKey = functionName === null ? '@@NULL@@' : (functionName === undefined ? '@@UNDEFINED@@' : functionName)
  const compositeKey = `${fileKey}::${funcKey}`
  
  return fclosIndex.get(compositeKey)
}

export = {
  findPythonFcEntryPointAndSource,
  findPythonFileEntryPoint,
  getSourceNameList,
  buildFclosIndex,
  lookupFclos,
}
