/* eslint-disable import/no-commonjs, @typescript-eslint/no-unused-vars */
const lodash = require('lodash')
const { PythonTaintAbstractChecker, loadPythonDefaultRule } = require('./python-taint-abstract-checker')
const CommonUtil = require('../../../util/common-util')
const {
  findMcpEntryPointAndSource,
} = require('../../../engine/analyzer/python/mcp/entrypoint-collector/mcp-default-entrypoint')
const {
  buildFclosIndex,
  lookupFclos,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Config = require('../../../config')
const { extractRelativePath } = require('../../../util/file-util')

const TAINT_TAG_FASTMCP = 'PYTHON_INPUT'

/**
 * 从文件管理器构建有效 AST 映射
 * @param fileManager 分析器文件管理器
 * @returns {*} 文件名到 AST 节点字典
 */
function extractAstMapFromFileManager(fileManager: Record<string, any>): Record<string, any> {
  const filenameAstObj: Record<string, any> = {}
  for (const filename of Object.keys(fileManager || {})) {
    const fileEntry = fileManager[filename]
    if (fileEntry?.astNode?._meta?.nodehash !== undefined) {
      filenameAstObj[filename] = fileEntry.astNode
    }
  }
  return filenameAstObj
}

/**
 * 当嵌套注册函数内的 @mcp.tool 函数尚未实例化为 fclos 时，按需在所属模块作用域生成 fclos
 * @param analyzer Python 分析器实例
 * @param dir 扫描根目录
 * @param moduleManager 模块管理器
 * @param fileManager 文件管理器
 * @param ep 待解析入口点对象
 * @returns {*} 函数闭包数组
 */
function synthesizeNestedMcpFclos(analyzer: any, dir: string, moduleManager: any, fileManager: any, ep: any): any[] {
  if (!ep?.funcDefNode || typeof analyzer?.processInstruction !== 'function') return []
  const fullFp = `${dir}${ep.filePath}`.replace('//', '/')
  const fileEntry = fileManager?.[fullFp]
  const fileUuid = typeof fileEntry === 'string' ? fileEntry : fileEntry?.uuid
  const fileScope = (fileUuid && analyzer.symbolTable?.get(fileUuid)) || moduleManager
  const synthesized = analyzer.processInstruction(fileScope, ep.funcDefNode, analyzer.initState(fileScope))
  return synthesized?.vtype === 'fclos' ? [synthesized] : []
}

/**
 * Python FastMCP / MCP Server SDK (mcp.server.fastmcp & fastmcp) 专属污点分析 Checker
 */
class FastMcpTaintChecker extends PythonTaintAbstractChecker {
  entryPoints: any[]

  /**
   * 构造 FastMCP 污点检查器
   * @param resultManager 结果管理器实例
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_fastmcp_input')
    this.entryPoints = []
  }

  /**
   * 分析启动时自动采集 FastMCP 工具/资源/Prompt 入口点并初始化污点源
   * @param analyzer Python 分析器实例
   * @param scope 顶层作用域
   * @param node AST 节点
   * @param state 分析状态
   * @param info 附加上下文信息
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const moduleManager = analyzer.topScope.context.modules
    const fileManager = analyzer.topScope.context.files
    this.prepareEntryPoints(analyzer, Config.maindir, moduleManager, fileManager)
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAINT_TAG_FASTMCP, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_FASTMCP, this.checkerRuleConfigContent)
  }

  /**
   * 确保 checkerRuleConfigContent.sources.TaintSource 归一化为数组
   * @returns {*} TaintSource 数组引用
   */
  private ensureTaintSourceArray(): any[] {
    this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
    const raw = this.checkerRuleConfigContent.sources.TaintSource
    if (Array.isArray(raw)) return raw
    const arr = raw ? [raw] : []
    this.checkerRuleConfigContent.sources.TaintSource = arr
    return arr
  }

  /**
   * 收集并实例化 FastMCP 入口函数闭包与参数级污点源
   * @param analyzer Python 分析器实例
   * @param dir 项目根目录
   * @param moduleManager 模块符号管理器
   * @param fileManager 文件管理器
   */
  prepareEntryPoints(analyzer: any, dir: string, moduleManager: any, fileManager: any): void {
    const funCallEntryPoints: any[] = []
    const taintSources = this.ensureTaintSourceArray()

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const pythonDefaultRule = loadPythonDefaultRule()
      const defaultSources = pythonDefaultRule?.[0]?.sources?.TaintSource
      if (pythonDefaultRule?.[0]?.checkerIds?.includes(this.getCheckerId()) && Array.isArray(defaultSources)) {
        taintSources.push(...defaultSources)
      }
      const filenameAstObj = extractAstMapFromFileManager(fileManager)
      const { mcpEntryPointArray, mcpEntryPointSourceArray } = findMcpEntryPointAndSource(filenameAstObj, dir)
      if (Array.isArray(mcpEntryPointArray)) funCallEntryPoints.push(...mcpEntryPointArray)
      if (Array.isArray(mcpEntryPointSourceArray)) taintSources.push(...mcpEntryPointSourceArray)
    }

    this.appendCustomRuleEntryPoints(funCallEntryPoints)
    this.bindEntryPointsFromFclos(analyzer, dir, moduleManager, fileManager, funCallEntryPoints)
    CommonUtil.initSourceScopeByTaintSourceWithLoc(this.sourceScope, taintSources)
  }

  /**
   * 追加规则文件中显式配置的自定义入口点
   * @param funCallEntryPoints 待填充入口数组
   */
  private appendCustomRuleEntryPoints(funCallEntryPoints: any[]): void {
    const ruleEps = this.checkerRuleConfigContent.entrypoints
    if (Config.entryPointMode === 'SELF_COLLECT' || !Array.isArray(ruleEps)) return
    for (const ep of ruleEps) {
      if (!ep.functionName) continue
      const entry = new EntryPoint(Constant.ENGIN_START_FUNCALL)
      entry.filePath = ep.filePath
      entry.functionName = ep.functionName
      entry.attribute = ep.attribute || 'MCPTool'
      funCallEntryPoints.push(entry)
    }
  }

  /**
   * 将收集到的抽象入口绑定至符号表中的具体 fclos 实例
   * @param analyzer Python 分析器实例
   * @param dir 扫描根目录
   * @param moduleManager 模块管理器
   * @param fileManager 文件管理器
   * @param funCallEntryPoints 抽象入口列表
   */
  private bindEntryPointsFromFclos(
    analyzer: any,
    dir: string,
    moduleManager: any,
    fileManager: any,
    funCallEntryPoints: any[]
  ): void {
    const fclosIndex = buildFclosIndex(moduleManager, dir, extractRelativePath)
    for (const ep of funCallEntryPoints) {
      let valFuncs = lookupFclos(fclosIndex, ep.filePath, ep.functionName)
      if (lodash.isEmpty(valFuncs)) {
        valFuncs = synthesizeNestedMcpFclos(analyzer, dir, moduleManager, fileManager, ep)
      }
      if (lodash.isEmpty(valFuncs)) continue
      const uniqFuncs = lodash.uniqBy(valFuncs, (v: any) => v.ast?.fdef || v.ast?.node)
      for (const valFunc of uniqFuncs) {
        const resolvedEp = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        resolvedEp.filePath = ep.filePath
        resolvedEp.functionName = ep.functionName
        resolvedEp.attribute = ep.attribute
        resolvedEp.entryPointSymVal = valFunc
        resolvedEp.scopeVal = valFunc.parent
        this.entryPoints.push(resolvedEp)
      }
    }
  }
}

module.exports = FastMcpTaintChecker
