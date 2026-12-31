/* eslint-disable import/no-commonjs, @typescript-eslint/no-unused-vars */
const lodash = require('lodash')
const { PythonTaintAbstractChecker, loadPythonDefaultRule } = require('./python-taint-abstract-checker')
const CommonUtil = require('../../../util/common-util')
const {
  findPythonFcEntryPointAndSource,
  buildFclosIndex,
  lookupFclos,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Config = require('../../../config')
const { extractRelativePath } = require('../../../util/file-util')
const logger = require('../../../util/logger')(__filename)
const fullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')

const TAINT_TAG_NAME_PYTHON_DEFAULT = 'PYTHON_INPUT'

/**
 * 在所属模块作用域内按需实例化嵌套入口函数闭包
 * @param analyzer Python 分析器实例
 * @param dir 项目根目录
 * @param moduleManager 模块管理器
 * @param fileManager 文件管理器
 * @param funCallEntryPoint 抽象函数入口点
 * @returns {*} 实例化出的 fclos 数组
 */
function synthesizeEntryPointFclos(
  analyzer: any,
  dir: any,
  moduleManager: any,
  fileManager: any,
  funCallEntryPoint: any
): any[] {
  if (!funCallEntryPoint?.funcDefNode || typeof analyzer?.processInstruction !== 'function') return []
  const fullFp = `${dir}${funCallEntryPoint.filePath}`.replace('//', '/')
  const fileEntry = fileManager?.[fullFp]
  const fileUuid = typeof fileEntry === 'string' ? fileEntry : fileEntry?.uuid
  const fileScope = (fileUuid && analyzer.symbolTable?.get(fileUuid)) || moduleManager
  const synthesized = analyzer.processInstruction(
    fileScope,
    funCallEntryPoint.funcDefNode,
    analyzer.initState(fileScope)
  )
  return synthesized && synthesized.vtype === 'fclos' ? [synthesized] : []
}

/**
 * Python 默认污点分析 Checker
 */
class PythonDefaultTaintChecker extends PythonTaintAbstractChecker {
  /**
   * 构造 Python 默认污点检查器
   * @param resultManager 结果管理器实例
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_input')
    this.entryPoints = []
  }

  /**
   * 分析启动时收集并绑定全部 Python 框架与调用图入口点及污点源
   * @param analyzer Python 分析器实例
   * @param scope 顶层作用域
   * @param node AST 节点
   * @param state 分析状态
   * @param info 附加信息
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const moduleManager = analyzer.topScope.context.modules
    const fileManager = analyzer.topScope.context.files
    this.prepareEntryPoints(analyzer, Config.maindir, moduleManager, fileManager)
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_PYTHON_DEFAULT, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_PYTHON_DEFAULT, this.checkerRuleConfigContent)
  }

  /**
   * 确保 TaintSource 配置归一化为数组并追加新污点源列表
   * @param sources 待追加的污点源列表
   */
  private appendTaintSources(sources: any[]): void {
    if (!Array.isArray(sources) || sources.length === 0) return
    this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
    const current = this.checkerRuleConfigContent.sources.TaintSource || []
    const normalized = Array.isArray(current) ? current : [current]
    normalized.push(...sources)
    this.checkerRuleConfigContent.sources.TaintSource = normalized
  }

  /**
   * 采集内置各 Python 框架的自动发现入口点与默认污点源
   * @param analyzer Python 分析器实例
   * @param dir 项目根目录
   * @param fileManager 文件管理器
   * @param funCallEntryPoints 输出函数入口数组
   */
  private collectFrameworkEntryPoints(analyzer: any, dir: any, fileManager: any, funCallEntryPoints: any[]): void {
    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    const pythonDefaultRule = loadPythonDefaultRule()
    if (pythonDefaultRule[0].checkerIds.includes(this.getCheckerId())) {
      this.appendTaintSources(pythonDefaultRule[0].sources.TaintSource)
    }
    const { pyFcEntryPointArray, pyFcEntryPointSourceArray } = findPythonFcEntryPointAndSource(
      dir,
      fileManager,
      analyzer
    )
    if (Array.isArray(pyFcEntryPointArray)) {
      funCallEntryPoints.push(...pyFcEntryPointArray)
    }
    if (Array.isArray(pyFcEntryPointSourceArray)) {
      this.appendTaintSources(pyFcEntryPointSourceArray)
    }
  }

  /**
   * 采集规则配置中显式指定的函数级与文件级自定义入口点
   * @param funCallEntryPoints 输出函数入口数组
   * @param fileEntryPoints 输出文件入口数组
   */
  private collectCustomRuleEntryPoints(funCallEntryPoints: any[], fileEntryPoints: any[]): void {
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent
    if (Config.entryPointMode === 'SELF_COLLECT' || lodash.isEmpty(ruleConfigEntryPoints)) return
    for (const entrypoint of ruleConfigEntryPoints) {
      if (entrypoint.functionName) {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        entryPoint.filePath = entrypoint.filePath
        entryPoint.functionName = entrypoint.functionName
        entryPoint.attribute = entrypoint.attribute
        funCallEntryPoints.push(entryPoint)
      } else {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
        entryPoint.filePath = entrypoint.filePath
        entryPoint.attribute = entrypoint.attribute
        fileEntryPoints.push(entryPoint)
      }
    }
  }

  /**
   * 将收集到的函数级抽象入口点绑定到符号表中的具体 fclos
   * @param analyzer Python 分析器实例
   * @param dir 项目根目录
   * @param moduleManager 模块管理器
   * @param fileManager 文件管理器
   * @param funCallEntryPoints 抽象函数入口列表
   */
  private bindFunctionEntryPoints(
    analyzer: any,
    dir: any,
    moduleManager: any,
    fileManager: any,
    funCallEntryPoints: any[]
  ): void {
    const fclosIndex = buildFclosIndex(moduleManager, dir, extractRelativePath)
    let unmatchedEntryPointCount = 0
    for (const funCallEntryPoint of funCallEntryPoints) {
      let valFuncs = lookupFclos(fclosIndex, funCallEntryPoint.filePath, funCallEntryPoint.functionName)
      if (lodash.isEmpty(valFuncs)) {
        valFuncs = synthesizeEntryPointFclos(analyzer, dir, moduleManager, fileManager, funCallEntryPoint)
      }
      if (lodash.isEmpty(valFuncs)) {
        unmatchedEntryPointCount++
        continue
      }
      valFuncs = lodash.uniqBy(valFuncs, (value: any) => value.ast.fdef)
      for (const valFunc of valFuncs) {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        entryPoint.filePath = funCallEntryPoint.filePath
        entryPoint.functionName = funCallEntryPoint.functionName
        entryPoint.attribute = funCallEntryPoint.attribute
        entryPoint.entryPointSymVal = valFunc
        entryPoint.scopeVal = valFunc.parent
        this.entryPoints.push(entryPoint)
      }
    }
    if (unmatchedEntryPointCount > 0) {
      logger.info(`${unmatchedEntryPointCount} entrypoints unmatched`)
    }
  }

  /**
   * 绑定文件级入口点与全调用图边界入口点
   * @param analyzer Python 分析器实例
   * @param fileManager 文件管理器
   * @param fileEntryPoints 文件入口列表
   */
  private bindFileAndCallGraphEntryPoints(analyzer: any, fileManager: any, fileEntryPoints: any[]): void {
    for (const fileEntryPoint of fileEntryPoints) {
      const fullFilePath = `${Config.maindir}${fileEntryPoint.filePath}`.replace('//', '/')
      const fileUuid = fileManager[fullFilePath]
      const file = analyzer.symbolTable.get(fileUuid)
      if (file?.ast?.node?.type === 'CompileUnit') {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
        entryPoint.scopeVal = file
        entryPoint.argValues = undefined
        entryPoint.functionName = undefined
        entryPoint.filePath = file?.ast?.node?.sourcefile || file?.ast?.node?.loc?.sourcefile
        entryPoint.attribute = fileEntryPoint.attribute
        entryPoint.packageName = undefined
        entryPoint.entryPointSymVal = file
        this.entryPoints.push(entryPoint)
      }
    }
    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      fullCallGraphFileEntryPoint.makeFullCallGraph(analyzer)
      const fullCallGraphEntrypoint = fullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph(
        analyzer.ainfo?.callgraph,
        analyzer
      )
      const fullFileEntrypoint = fullCallGraphFileEntryPoint.getAllFileEntryPointsUsingFileManager(analyzer)
      this.entryPoints.push(...fullCallGraphEntrypoint)
      this.entryPoints.push(...fullFileEntrypoint)
    }
  }

  /**
   * 准备并绑定全部 Python 入口点及污点源作用域
   * @param analyzer Python 分析器实例
   * @param dir 项目根目录
   * @param moduleManager 模块管理器
   * @param fileManager 文件管理器
   */
  prepareEntryPoints(analyzer: any, dir: any, moduleManager: any, fileManager: any): void {
    const funCallEntryPoints: any[] = []
    const fileEntryPoints: any[] = []
    this.collectFrameworkEntryPoints(analyzer, dir, fileManager, funCallEntryPoints)
    this.collectCustomRuleEntryPoints(funCallEntryPoints, fileEntryPoints)
    this.bindFunctionEntryPoints(analyzer, dir, moduleManager, fileManager, funCallEntryPoints)
    this.bindFileAndCallGraphEntryPoints(analyzer, fileManager, fileEntryPoints)
    CommonUtil.initSourceScopeByTaintSourceWithLoc(this.sourceScope, this.checkerRuleConfigContent.sources?.TaintSource)
  }
}

module.exports = PythonDefaultTaintChecker
