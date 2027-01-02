/* eslint-disable import/no-commonjs, @typescript-eslint/no-unused-vars */
const lodash = require('lodash')
const { getLegacyArgValues } = require('../../../engine/analyzer/common/call-args')
const { PythonTaintAbstractChecker, loadPythonDefaultRule } = require('./python-taint-abstract-checker')
const CommonUtil = require('../../../util/common-util')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const { markTaintSource, setTaint } = require('../common-kit/source-util')
const {
  findLlamaIndexEntryPointAndSource,
} = require('../../../engine/analyzer/python/llamaindex/entrypoint-collector/llamaindex-entrypoint')
const {
  buildFclosIndex,
  lookupFclos,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const entryPointConfig = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')
const Config = require('../../../config')
const { extractRelativePath } = require('../../../util/file-util')

const TAINT_TAG_LLAMAINDEX = 'PYTHON_INPUT'
const NUMERIC_COERCION_FUNCS = new Set(['int', 'float', 'bool'])
const SANITIZER_PASSTHROUGH_WRAPPERS = new Set([
  'join',
  'normpath',
  'abspath',
  'realpath',
  'relpath',
  'format',
  'strip',
  'lstrip',
  'rstrip',
  'str',
])

/**
 * 从文件管理器构建有效 AST 映射
 * @param fileManager 分析器文件管理器
 * @returns {*} 文件路径到 AST 节点映射
 */
function extractAstMapFromFileManager(fileManager: Record<string, any>): Record<string, any> {
  const astMap: Record<string, any> = {}
  for (const filename of Object.keys(fileManager || {})) {
    const entry = fileManager[filename]
    if (entry?.astNode?._meta?.nodehash !== undefined) {
      astMap[filename] = entry.astNode
    }
  }
  return astMap
}

/**
 * 按精确定义节点或起始行号过滤同名 fclos，防止同一文件内多个类同名方法互相串扰
 * @param valFuncs 候选 fclos 列表
 * @param ep 抽象入口点
 * @returns {*} 精确匹配后的 fclos 列表
 */
function filterMatchingFclos(valFuncs: any[], ep: any): any[] {
  if (!Array.isArray(valFuncs) || valFuncs.length <= 1) return valFuncs
  if (!ep?.funcDefNode && ep?.funcLocStart === undefined) return valFuncs
  const exact = valFuncs.filter(
    (v: any) =>
      (ep.funcDefNode && (v.ast?.node === ep.funcDefNode || v.ast?.fdef === ep.funcDefNode)) ||
      (ep.funcLocStart !== undefined && v.ast?.node?.loc?.start?.line === ep.funcLocStart)
  )
  return exact.length > 0 ? exact : valFuncs
}

/**
 * 当嵌套工厂或局部作用域内的工具函数未出现在顶层索引时，按需在所属模块作用域合成 fclos
 * @param analyzer Python 分析器实例
 * @param dir 扫描根目录
 * @param moduleManager 模块管理器
 * @param fileManager 文件管理器
 * @param ep 待实例化入口点
 * @returns {*} 合成出的 fclos 数组
 */
function synthesizeLlamaIndexFclos(analyzer: any, dir: string, moduleManager: any, fileManager: any, ep: any): any[] {
  if (!ep?.funcDefNode || typeof analyzer?.processInstruction !== 'function') return []
  const fullFp = `${dir}${ep.filePath}`.replace('//', '/')
  const fileEntry = fileManager?.[fullFp]
  const fileUuid = typeof fileEntry === 'string' ? fileEntry : fileEntry?.uuid
  const fileScope = (fileUuid && analyzer.symbolTable?.get(fileUuid)) || moduleManager
  const synthesized = analyzer.processInstruction(fileScope, ep.funcDefNode, analyzer.initState(fileScope))
  return synthesized?.vtype === 'fclos' ? [synthesized] : []
}

/**
 * 提取函数调用末端简单名
 * @param callee 被调表达式 AST 节点
 * @returns {*} 简单函数名或 undefined
 */
function extractSimpleCalleeName(callee: any): string | undefined {
  if (callee?.type === 'Identifier') return callee.name
  if (callee?.type === 'MemberAccess') return callee.property?.name
  return undefined
}

/**
 * 判断当前是否处于 LlamaIndex Workflow Step 入口分析上下文中
 * @returns {*} 是否为 Workflow Step 入口
 */
function isInWorkflowStepEntryPoint(): boolean {
  const currentEp = entryPointConfig.getCurrentEntryPoint()
  return currentEp?.attribute === 'LlamaIndexWorkflowStep'
}

/**
 * 将实参携带的 SanitizerTag 传递到包装函数返回值（如 os.path.join('/safe', os.path.basename(p))）
 * @param callInfo 调用参数信息
 * @param ret 返回符号值
 */
function propagateSanitizerTagsToReturn(callInfo: any, ret: any): void {
  if (!ret?.taint) return
  const argValues = getLegacyArgValues(callInfo)
  if (!Array.isArray(argValues)) return
  for (const arg of argValues) {
    const tags = arg?.taint?.getSanitizerTags?.()
    if (Array.isArray(tags) && tags.length > 0) {
      for (const tag of tags) {
        setTaint(ret, tag)
      }
    }
  }
}

/**
 * 格式化 Sink 规则展示名称（附带 SINK Attribute 标签）
 * @param rule Sink 规则配置对象
 * @returns {*} 规则展示名字符串
 */
function formatSinkRuleDisplayName(rule: any): string {
  let ruleName = rule.fsig
  if (typeof rule.attribute !== 'undefined') {
    const attrStr = Array.isArray(rule.attribute) ? rule.attribute.join(',') : rule.attribute
    ruleName += `\nSINK Attribute: ${attrStr}`
  }
  return ruleName
}

/**
 * Python LlamaIndex (llama_index / llama_index.core) 框架专属污点分析 Checker
 */
class LlamaIndexTaintChecker extends PythonTaintAbstractChecker {
  entryPoints: any[]

  /**
   * 构造 LlamaIndex 污点检查器
   * @param resultManager 结果管理器实例
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_llamaindex_input')
    this.entryPoints = []
  }

  /**
   * 分析启动时重置 Sanitizer 缓存、采集 LlamaIndex 入口点并初始化污点源
   * @param analyzer Python 分析器实例
   * @param scope 顶层作用域
   * @param node AST 节点
   * @param state 分析状态
   * @param info 附加上下文信息
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    SanitizerChecker.sanitizerMap = undefined
    SanitizerChecker.matchSanitizerResultMap.clear()
    const moduleManager = analyzer.topScope.context.modules
    const fileManager = analyzer.topScope.context.files
    this.prepareEntryPoints(analyzer, Config.maindir, moduleManager, fileManager)
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAINT_TAG_LLAMAINDEX, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_LLAMAINDEX, this.checkerRuleConfigContent)
  }

  /**
   * 在 Workflow @step 内读取已污染事件对象属性（如 ev.query / ev.url / ev.cmd / ev.path）时保障污点传播
   * @param analyzer Python 分析器实例
   * @param scope 属性访问接收者对象作用域
   * @param node MemberAccess AST 节点
   * @param state 分析状态
   * @param info 访问结果包装对象
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!info?.res || info.res.taint?.isTaintedRec) return
    if (isInWorkflowStepEntryPoint() && scope?.taint?.isTaintedRec) {
      markTaintSource(info.res, { path: node, kind: TAINT_TAG_LLAMAINDEX })
    }
  }

  /**
   * 函数调用后钩子：处理数值转型净化、路径包装函数净化标签透传及 Workflow 事件字典取值传播
   * @param analyzer Python 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression AST 节点
   * @param state 分析状态
   * @param info 调用上下文与返回值信息
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    const { fclos, ret, callInfo } = info
    if (!ret?.taint) return

    const calleeName = extractSimpleCalleeName(node?.callee)
    if (calleeName && NUMERIC_COERCION_FUNCS.has(calleeName) && node?.callee?.type === 'Identifier') {
      if (typeof ret.taint.clear === 'function') {
        ret.taint.clear()
      }
      return
    }

    if (calleeName && SANITIZER_PASSTHROUGH_WRAPPERS.has(calleeName)) {
      propagateSanitizerTagsToReturn(callInfo, ret)
    }

    if (calleeName === 'get' && isInWorkflowStepEntryPoint() && !ret.taint.isTaintedRec) {
      const receiver = fclos?._this || fclos?.object
      if (receiver?.taint?.isTaintedRec) {
        markTaintSource(ret, { path: node, kind: TAINT_TAG_LLAMAINDEX })
      }
    }
  }

  /**
   * 检查 Sink 实参污点并在未命中有效 Sanitizer 时生成告警（命中 Sanitizer 则抑制误报）
   * @param node CallExpression 节点
   * @param callInfo 调用实参信息
   * @param fclos 被调函数闭包
   * @param rule 命中的 Sink 规则
   * @param state 分析状态
   * @returns {*} 是否记录了新告警
   */
  findArgsAndAddNewFinding(node: any, callInfo: any, fclos: any, rule: any, state?: any): boolean | undefined {
    const args = BasicRuleHandler.prepareArgs(callInfo, fclos, rule)
    const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
    const ndResultArray = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      args,
      null,
      TAINT_TAG_LLAMAINDEX,
      true,
      sanitizers
    )
    if (!Array.isArray(ndResultArray) || ndResultArray.length === 0) return undefined

    let added = false
    const ruleName = formatSinkRuleDisplayName(rule)
    for (const item of ndResultArray) {
      const { nd, matchedSanitizerTags } = item
      if (Array.isArray(matchedSanitizerTags) && matchedSanitizerTags.length > 0) {
        continue
      }
      const finding = this.buildTaintFinding(
        this.getCheckerId(),
        this.desc,
        node,
        nd,
        fclos,
        TAINT_TAG_LLAMAINDEX,
        ruleName,
        matchedSanitizerTags,
        state?.callstack,
        state?.callsites
      )
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
      added = true
    }
    return added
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
   * 采集并绑定 LlamaIndex 入口函数闭包与参数级污点源
   * @param analyzer Python 分析器实例
   * @param dir 项目根目录
   * @param moduleManager 模块管理器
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
      const { llamaIndexEntryPointArray, llamaIndexEntryPointSourceArray } = findLlamaIndexEntryPointAndSource(
        filenameAstObj,
        dir
      )
      if (Array.isArray(llamaIndexEntryPointArray)) funCallEntryPoints.push(...llamaIndexEntryPointArray)
      if (Array.isArray(llamaIndexEntryPointSourceArray)) taintSources.push(...llamaIndexEntryPointSourceArray)
    }

    this.appendCustomRuleEntryPoints(funCallEntryPoints)
    this.bindEntryPointsFromFclos(analyzer, dir, moduleManager, fileManager, funCallEntryPoints)
    CommonUtil.initSourceScopeByTaintSourceWithLoc(this.sourceScope, taintSources)
  }

  /**
   * 追加规则文件中显式声明的自定义入口点
   * @param funCallEntryPoints 待填充入口点数组
   */
  private appendCustomRuleEntryPoints(funCallEntryPoints: any[]): void {
    const ruleEps = this.checkerRuleConfigContent.entrypoints
    if (Config.entryPointMode === 'SELF_COLLECT' || !Array.isArray(ruleEps)) return
    for (const ep of ruleEps) {
      if (!ep.functionName) continue
      const entry = new EntryPoint(Constant.ENGIN_START_FUNCALL)
      entry.filePath = ep.filePath
      entry.functionName = ep.functionName
      entry.attribute = ep.attribute || 'LlamaIndexTool'
      funCallEntryPoints.push(entry)
    }
  }

  /**
   * 将收集到的抽象入口绑定至符号表中的具体函数闭包 fclos
   * @param analyzer Python 分析器实例
   * @param dir 扫描根目录
   * @param moduleManager 模块管理器
   * @param fileManager 文件管理器
   * @param funCallEntryPoints 抽象入口点列表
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
      if (Array.isArray(valFuncs)) {
        valFuncs = filterMatchingFclos(valFuncs, ep)
      }
      if (lodash.isEmpty(valFuncs)) {
        valFuncs = synthesizeLlamaIndexFclos(analyzer, dir, moduleManager, fileManager, ep)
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

module.exports = LlamaIndexTaintChecker
