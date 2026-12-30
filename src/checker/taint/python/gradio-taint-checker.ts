/* eslint-disable import/no-commonjs, @typescript-eslint/no-unused-vars */
const lodash = require('lodash')
const { PythonTaintAbstractChecker, loadPythonDefaultRule } = require('./python-taint-abstract-checker')
const CommonUtil = require('../../../util/common-util')
const { markTaintSource } = require('../common-kit/source-util')
const {
  findGradioEntryPointAndSource,
} = require('../../../engine/analyzer/python/gradio/entrypoint-collector/gradio-default-entrypoint')
const {
  buildFclosIndex,
  lookupFclos,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Config = require('../../../config')
const { extractRelativePath } = require('../../../util/file-util')

const TAINT_TAG_GRADIO = 'PYTHON_INPUT'
const GRADIO_REQUEST_PROPS = new Set(['query_params', 'headers', 'cookies', 'kwargs', 'client'])

/**
 * 提取文件管理器中的有效 AST 映射
 * @param fileManager 分析器文件管理器
 * @returns {*} 文件名到 AST 的映射对象
 */
function buildFilenameAstMap(fileManager: Record<string, any>): Record<string, any> {
  const map: Record<string, any> = {}
  for (const filename of Object.keys(fileManager || {})) {
    const entry = fileManager[filename]
    if (entry?.astNode?._meta?.nodehash !== undefined) {
      map[filename] = entry.astNode
    }
  }
  return map
}

/**
 * 按需在所属文件作用域内实例化嵌套 Gradio 回调函数闭包
 * @param analyzer Python 分析器实例
 * @param dir 扫描根目录
 * @param moduleManager 模块管理器
 * @param fileManager 文件管理器
 * @param ep 抽象入口对象
 * @returns {*} 实例化出的 fclos 数组
 */
function materializeGradioFclos(analyzer: any, dir: string, moduleManager: any, fileManager: any, ep: any): any[] {
  if (!ep?.funcDefNode || typeof analyzer?.processInstruction !== 'function') return []
  const fullFp = `${dir}${ep.filePath}`.replace('//', '/')
  const fileEntry = fileManager?.[fullFp]
  const fileUuid = typeof fileEntry === 'string' ? fileEntry : fileEntry?.uuid
  const fileScope = (fileUuid && analyzer.symbolTable?.get(fileUuid)) || moduleManager
  const synthesized = analyzer.processInstruction(fileScope, ep.funcDefNode, analyzer.initState(fileScope))
  return synthesized?.vtype === 'fclos' ? [synthesized] : []
}

/**
 * 判断属性访问是否读取 gr.Request 请求对象的受污染属性
 * @param node MemberAccess AST 节点
 * @returns {*} 是否匹配请求输入属性
 */
function isGradioRequestAttrAccess(node: any): boolean {
  if (node?.type !== 'MemberAccess') return false
  const objName = node.object?.type === 'Identifier' ? node.object.name : undefined
  const propName = node.property?.name
  if (!objName || !propName) return false
  return (objName === 'request' || objName === 'req') && GRADIO_REQUEST_PROPS.has(propName)
}

/**
 * Python Gradio Web UI 框架专属污点分析 Checker
 */
class GradioTaintChecker extends PythonTaintAbstractChecker {
  entryPoints: any[]

  /**
   * 构造 Gradio 污点检查器
   * @param resultManager 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_gradio_input')
    this.entryPoints = []
  }

  /**
   * 分析启动时收集 Gradio Interface/ChatInterface/Blocks/@gr.on 入口点与污点源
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
    this.addSourceTagForSourceScope(TAINT_TAG_GRADIO, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_GRADIO, this.checkerRuleConfigContent)
  }

  /**
   * 捕获回调内对 gr.Request 属性（如 request.query_params）的访问并标记污点源
   * @param analyzer Python 分析器实例
   * @param scope 当前作用域
   * @param node MemberAccess 节点
   * @param state 分析状态
   * @param info 访问结果信息
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (info?.res && isGradioRequestAttrAccess(node)) {
      markTaintSource(info.res, { path: node, kind: TAINT_TAG_GRADIO })
    }
  }

  /**
   * 归一化 TaintSource 配置数组
   * @returns {*} TaintSource 数组引用
   */
  private ensureTaintSourceList(): any[] {
    this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
    const existing = this.checkerRuleConfigContent.sources.TaintSource
    if (Array.isArray(existing)) return existing
    const list = existing ? [existing] : []
    this.checkerRuleConfigContent.sources.TaintSource = list
    return list
  }

  /**
   * 收集并绑定全部 Gradio 入口点
   * @param analyzer Python 分析器实例
   * @param dir 项目根目录
   * @param moduleManager 模块管理器
   * @param fileManager 文件管理器
   */
  prepareEntryPoints(analyzer: any, dir: string, moduleManager: any, fileManager: any): void {
    const funCallEntryPoints: any[] = []
    const taintSources = this.ensureTaintSourceList()

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const defaultRule = loadPythonDefaultRule()
      const defaultSources = defaultRule?.[0]?.sources?.TaintSource
      if (defaultRule?.[0]?.checkerIds?.includes(this.getCheckerId()) && Array.isArray(defaultSources)) {
        taintSources.push(...defaultSources)
      }
      const astMap = buildFilenameAstMap(fileManager)
      const { gradioEntryPointArray, gradioEntryPointSourceArray } = findGradioEntryPointAndSource(astMap, dir)
      if (Array.isArray(gradioEntryPointArray)) funCallEntryPoints.push(...gradioEntryPointArray)
      if (Array.isArray(gradioEntryPointSourceArray)) taintSources.push(...gradioEntryPointSourceArray)
    }

    this.appendCustomEntryPoints(funCallEntryPoints)
    this.bindGradioEntryPoints(analyzer, dir, moduleManager, fileManager, funCallEntryPoints)
    CommonUtil.initSourceScopeByTaintSourceWithLoc(this.sourceScope, taintSources)
  }

  /**
   * 追加规则文件中自定义配置的入口点
   * @param funCallEntryPoints 待追加入口列表
   */
  private appendCustomEntryPoints(funCallEntryPoints: any[]): void {
    const customEps = this.checkerRuleConfigContent.entrypoints
    if (Config.entryPointMode === 'SELF_COLLECT' || !Array.isArray(customEps)) return
    for (const ep of customEps) {
      if (!ep.functionName) continue
      const entry = new EntryPoint(Constant.ENGIN_START_FUNCALL)
      entry.filePath = ep.filePath
      entry.functionName = ep.functionName
      entry.attribute = ep.attribute || 'GradioEvent'
      funCallEntryPoints.push(entry)
    }
  }

  /**
   * 将抽象 Gradio 入口绑定到符号表中的函数闭包
   * @param analyzer Python 分析器实例
   * @param dir 扫描根目录
   * @param moduleManager 模块管理器
   * @param fileManager 文件管理器
   * @param funCallEntryPoints 抽象入口数组
   */
  private bindGradioEntryPoints(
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
        valFuncs = materializeGradioFclos(analyzer, dir, moduleManager, fileManager, ep)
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

module.exports = GradioTaintChecker
