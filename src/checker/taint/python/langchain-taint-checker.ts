const lodash = require('lodash')
const {
  LANGCHAIN_EXEC_METHODS,
  LANGCHAIN_RESPONSE_PROPS,
  LANGCHAIN_SSRF_WRAPPER_METHODS,
  asRecord,
  classifyLangChainConstructor,
  extractBooleanKeywordArg,
  extractLiteralString,
  extractStringKeywordArg,
  getStringField,
  isLangChainSymbolValue,
  isMarkedLangChainFile,
  resetLangChainRegistry,
  resolveExprToLangChainPath,
} = require('../../../engine/analyzer/python/langchain/langchain-common')
const { setLangChainPipelineSinkReporter } = require('../../../engine/analyzer/python/langchain/langchain-call-model')
const {
  findLangChainEntryPointAndSource,
  indexProjectClassesAndImports,
} = require('../../../engine/analyzer/python/langchain/entrypoint-collector/langchain-entrypoint')
const {
  buildFclosIndex,
  lookupFclos,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const { PythonTaintAbstractChecker, loadPythonDefaultRule } = require('./python-taint-abstract-checker')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const CommonUtil = require('../../../util/common-util')
const Config = require('../../../config')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const { extractRelativePath } = require('../../../util/file-util')

const TAINT_TAG_NAME = 'PYTHON_INPUT'

const KIND_TO_SINK_ATTR: Record<string, string> = {
  code_exec_tool: 'LangChainCodeExec',
  code_exec_chain: 'LangChainCodeExec',
  cmd_exec_tool: 'LangChainCommandExec',
  sql_db: 'LangChainSqlInjection',
  sql_tool: 'LangChainSqlInjection',
  sql_chain: 'LangChainSqlInjection',
  ssrf_loader: 'LangChainSSRF',
  ssrf_tool: 'LangChainSSRF',
  ssrf_wrapper: 'LangChainSSRF',
  deser_loader: 'LangChainDeserialization',
  deser_vectorstore: 'LangChainDeserialization',
  file_loader: 'LangChainPathTraversal',
  file_tool: 'LangChainPathTraversal',
}

/**
 * 读取 AST 节点所属源文件路径
 * @param node AST 节点
 * @returns {string | undefined} 源文件路径
 */
function getSourceFileFromNode(node: unknown): string | undefined {
  const loc = asRecord(asRecord(node)?.loc)
  return typeof loc?.sourcefile === 'string' ? loc.sourcefile : undefined
}

/**
 * 提取 MemberAccess 属性名
 * @param node AST 节点
 * @returns {string | undefined} 属性名
 */
function getMemberPropName(node: unknown): string | undefined {
  const rec = asRecord(node)
  if (rec?.type !== 'MemberAccess') return undefined
  return getStringField(rec.property, 'name') ?? extractLiteralString(rec.property)
}

/**
 * 判断单个 CallArg 是否命中关键字或位置过滤条件
 * @param arg 调用实参条目
 * @param kwFilter 允许的关键字名列表
 * @param posIndices 允许的位置下标列表
 * @returns {boolean} 是否匹配
 */
function matchesArgFilter(arg: any, kwFilter?: string[], posIndices?: number[]): boolean {
  if (!arg?.value) return false
  if (arg.kind === 'keyword') {
    return !kwFilter || Boolean(arg.name && kwFilter.includes(arg.name))
  }
  if (arg.kind === 'positional') {
    return !posIndices || posIndices.includes(arg.index)
  }
  return !kwFilter && !posIndices
}

/**
 * 收集 CallInfo 中所有实参符号值（按指定参数名或全部实参）
 * @param callInfo 调用参数信息
 * @param kwFilter 仅限指定关键字名列表，省略时收集全部实参
 * @param posIndices 允许的位置参数下标列表，省略时收集全部位置参数
 * @returns {unknown[]} 实参符号值数组
 */
function extractTargetArgs(callInfo: any, kwFilter?: string[], posIndices?: number[]): unknown[] {
  const callArgs = callInfo?.callArgs?.args
  if (!Array.isArray(callArgs)) return []
  return callArgs.filter((arg: any) => matchesArgFilter(arg, kwFilter, posIndices)).map((arg: any) => arg.value)
}

/**
 * 解析成员方法调用的接收者对象上的 LangChain 类别与名称
 * @param fclos 函数闭包
 * @param callInfo 调用参数信息
 * @returns {{ kind: string; name: string } | undefined} LangChain 对象信息
 */
function resolveReceiverLangChainInfo(fclos: unknown, callInfo: any): { kind: string; name: string } | undefined {
  const fclosRec = asRecord(fclos)
  const candidates = [callInfo?.callArgs?.receiver, fclosRec?._this, fclosRec?.object, fclosRec?.parent, fclos]
  for (const c of candidates) {
    const rec = asRecord(c)
    if (typeof rec?.__yasaLangChainKind === 'string') {
      return {
        kind: rec.__yasaLangChainKind,
        name: typeof rec.__yasaLangChainName === 'string' ? rec.__yasaLangChainName : rec.__yasaLangChainKind,
      }
    }
  }
  return undefined
}

/**
 * 判断方法调用是否属于对应 LangChain 对象的危险 sink 执行方法
 * @param kind LangChain 对象类别
 * @param methodName 方法名（直接调用对象时为 undefined）
 * @returns {boolean} 是否命中危险方法
 */
function isDangerousReceiverMethod(kind: string, methodName: string | undefined): boolean {
  if (kind === 'sql_db') {
    return methodName === 'run' || methodName === 'run_no_throw'
  }
  if (kind === 'ssrf_wrapper') {
    return methodName !== undefined && LANGCHAIN_SSRF_WRAPPER_METHODS.has(methodName)
  }
  if (
    kind === 'code_exec_tool' ||
    kind === 'code_exec_chain' ||
    kind === 'cmd_exec_tool' ||
    kind === 'sql_tool' ||
    kind === 'sql_chain' ||
    kind === 'ssrf_tool' ||
    kind === 'file_tool'
  ) {
    return methodName === undefined || LANGCHAIN_EXEC_METHODS.has(methodName)
  }
  return false
}

/**
 * 将单值、数组或空值规范化为数组
 * @param value 待规范化值
 * @returns {any[]} 数组结果
 */
function normalizeToArray(value: any): any[] {
  if (Array.isArray(value)) return [...value]
  return value ? [value] : []
}

/**
 * 收集当前已加载规则与 Python 默认规则中的全部 FuncCallTaintSink 条目
 * @returns {any[]} 合并后的 sink 规则列表
 */
function collectAllConfiguredPythonSinks(): any[] {
  const ruleSets: any[] = []
  const loadedRules = BasicRuleHandler.getRules()
  if (Array.isArray(loadedRules)) ruleSets.push(...loadedRules)
  const defaultRules = loadPythonDefaultRule()
  if (Array.isArray(defaultRules)) ruleSets.push(...defaultRules)
  const sinks: any[] = []
  for (const rule of ruleSets) {
    if (Array.isArray(rule?.sinks?.FuncCallTaintSink)) {
      sinks.push(...rule.sinks.FuncCallTaintSink)
    }
  }
  return sinks
}

/**
 * 独立规则包模式下，合并用户传入 ruleConfigFile 与默认 Python 规则中的通用 FuncCallTaintSink，
 * 以便 --checkerPackIds taint-flow-python-langchain 无需挂载 taint_flow_python_input 即可检测通用 Python 汇点。
 * @param ruleConfigContent 当前 Checker 的规则配置对象
 */
function mergeStandalonePythonSinks(ruleConfigContent: any): void {
  ruleConfigContent.sinks = ruleConfigContent.sinks || {}
  const merged = normalizeToArray(ruleConfigContent.sinks.FuncCallTaintSink)
  const seen = new Set<string>(merged.map((r: any) => `${r?.fsig || ''}|${r?.fregex || ''}|${r?.attribute || ''}`))
  for (const sink of collectAllConfiguredPythonSinks()) {
    const key = `${sink?.fsig || ''}|${sink?.fregex || ''}|${sink?.attribute || ''}`
    if (seen.has(key)) continue
    seen.add(key)
    merged.push(sink)
  }
  ruleConfigContent.sinks.FuncCallTaintSink = merged
}

/**
 * 从 fileManager 提取带有有效 AST 的文件映射表
 * @param fileManager 分析器文件管理器
 * @returns {Record<string, any>} 文件路径到 AST 的映射
 */
function buildFilenameAstMap(fileManager: Record<string, any>): Record<string, any> {
  const filenameAstObj: Record<string, any> = {}
  for (const filename in fileManager) {
    if (!Object.prototype.hasOwnProperty.call(fileManager, filename)) continue
    const entry = fileManager[filename]
    if (entry?.astNode?._meta?.nodehash !== undefined) {
      filenameAstObj[filename] = entry.astNode
    }
  }
  return filenameAstObj
}

/**
 * LangChain 框架污点分析 Checker
 *
 * 覆盖能力：
 * 1. LangChain 安全 sink 检测（代码执行、命令执行、SQL 注入、SSRF、反序列化/任意加载、Jinja2 SSTI、路径遍历）
 * 2. 与 langchain-call-model 协同，在 LCEL 管道与 AgentExecutor 内部命中内置危险工具时上报完整证据链
 * 3. 消息/文档属性访问（.content / .text / .page_content / .output）污点透传
 * 4. 独立 checker pack（taint-flow-python-langchain）运行时的 LangChain 入口点与文件入口准备
 */
class LangChainTaintChecker extends PythonTaintAbstractChecker {
  /**
   * 构造 LangChain 污点分析 Checker
   * @param resultManager 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_langchain_input')
    this.entryPoints = []
  }

  /**
   * 分析开始时绑定 LCEL sink 上报器与 PYTHON_INPUT 标签，并在独立/ONLY_CUSTOM 模式下准备 LangChain 索引与入口点
   * @param analyzer Python 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    setLangChainPipelineSinkReporter(
      (kind: string, sinkName: string, taintedArg: any, node: any, fclos: any, state: any) => {
        const attr = KIND_TO_SINK_ATTR[kind]
        if (!attr) return
        this.emitLangChainFinding(node, fclos, [taintedArg], attr, `${sinkName}.invoke`, state)
      }
    )

    const hasDefaultChecker = Boolean(
      analyzer?.checkerManager?.registeredCheckers?.has?.('taint_flow_python_input') ||
      analyzer?.checkerManager?.registeredCheckers?.has?.('taint_flow_python_input_inner')
    )
    if (!hasDefaultChecker && analyzer?.topScope?.context) {
      this.prepareStandaloneEntryPoints(analyzer)
    } else if (Config.entryPointMode === 'ONLY_CUSTOM' && analyzer?.topScope?.context?.files) {
      resetLangChainRegistry()
      indexProjectClassesAndImports(buildFilenameAstMap(analyzer.topScope.context.files), Config.maindir)
    }

    this.addSourceTagForSourceScope(TAINT_TAG_NAME, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME, this.checkerRuleConfigContent)
  }

  /**
   * 将收集到的函数入口描述绑定到符号表闭包并注册至 this.entryPoints
   * @param epList LangChain 入口描述列表
   * @param fclosIndex 函数闭包索引
   */
  bindFuncEntryPoints(epList: any[], fclosIndex: Map<string, any[]>): void {
    for (const ep of epList) {
      let valFuncs = lookupFclos(fclosIndex, ep.filePath, ep.functionName)
      if (lodash.isEmpty(valFuncs)) continue
      valFuncs = lodash.uniqBy(valFuncs, (value: any) => value.ast?.fdef)
      for (const valFunc of valFuncs) {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        entryPoint.filePath = ep.filePath
        entryPoint.functionName = ep.functionName
        entryPoint.attribute = ep.attribute
        entryPoint.framework = 'langchain'
        entryPoint.entryPointSymVal = valFunc
        entryPoint.scopeVal = valFunc.parent
        this.entryPoints.push(entryPoint)
      }
    }
  }

  /**
   * 在独立使用 taint-flow-python-langchain 规则包时准备 LangChain 入口点与文件入口
   * @param analyzer Python 分析器实例
   */
  prepareStandaloneEntryPoints(analyzer: any): void {
    mergeStandalonePythonSinks(this.checkerRuleConfigContent)
    const moduleManager = analyzer.topScope.context.modules
    const filenameAstObj = buildFilenameAstMap(analyzer.topScope.context.files)
    const { langChainEntryPointArray, langChainEntryPointSourceArray } = findLangChainEntryPointAndSource(
      filenameAstObj,
      Config.maindir
    )

    if (Array.isArray(langChainEntryPointSourceArray) && langChainEntryPointSourceArray.length > 0) {
      this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
      const list = normalizeToArray(this.checkerRuleConfigContent.sources.TaintSource)
      list.push(...langChainEntryPointSourceArray)
      this.checkerRuleConfigContent.sources.TaintSource = list
    }

    const fclosIndex = buildFclosIndex(moduleManager, Config.maindir, extractRelativePath)
    this.bindFuncEntryPoints(langChainEntryPointArray, fclosIndex)

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const fullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
      const fullFileEntrypoints = fullCallGraphFileEntryPoint.getAllFileEntryPointsUsingFileManager(analyzer)
      this.entryPoints.push(...fullFileEntrypoints)
    }

    analyzer.entryPoints.push(...this.entryPoints)
    CommonUtil.initSourceScopeByTaintSourceWithLoc(this.sourceScope, this.checkerRuleConfigContent.sources?.TaintSource)
  }

  /**
   * 统一通过 SanitizerChecker 与 TaintOutputStrategy 上报 LangChain 污点告警
   * @param node 调用 AST 节点
   * @param fclos 被调闭包
   * @param args 待检测参数列表
   * @param attribute 漏洞类别属性
   * @param sinkSig Sink 名称签名
   * @param state 当前分析状态
   */
  emitLangChainFinding(node: any, fclos: any, args: unknown[], attribute: string, sinkSig: string, state: any): void {
    if (!Array.isArray(args) || args.length === 0) return
    const matched = SanitizerChecker.findTagAndMatchedSanitizer(node, fclos, args, null, TAINT_TAG_NAME, true, [])
    if (!matched) return

    const ruleName = `${sinkSig}\nSINK Attribute: ${attribute}`
    for (const item of matched) {
      const finding = this.buildTaintFinding(
        this.getCheckerId(),
        this.desc,
        node,
        item.nd,
        fclos,
        TAINT_TAG_NAME,
        ruleName,
        item.matchedSanitizerTags,
        state?.callstack,
        state?.callsites
      )
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }

  /**
   * 检查构造器/工厂函数形式的 LangChain 安全 sink（SSRF Loader、文件 Loader、反序列化、Jinja2 SSTI）
   * @param node CallExpression 节点
   * @param fclos 被调闭包
   * @param callInfo 调用参数信息
   * @param state 当前分析状态
   * @param canonicalPath 规范 LangChain 符号路径
   */
  checkConstructorSinks(node: any, fclos: any, callInfo: any, state: any, canonicalPath: string): void {
    const kind = classifyLangChainConstructor(canonicalPath)
    if (!kind) return

    // 1. SSRF URL Loaders（WebBaseLoader / RecursiveUrlLoader / SitemapLoader 等）
    if (kind === 'ssrf_loader') {
      const args = extractTargetArgs(callInfo, ['web_path', 'web_paths', 'url', 'urls'], [0])
      this.emitLangChainFinding(node, fclos, args, 'LangChainSSRF', canonicalPath, state)
      return
    }

    // 2. 文件路径 Loaders（TextLoader / PyPDFLoader / CSVLoader / DirectoryLoader 等）
    if (kind === 'file_loader') {
      const args = extractTargetArgs(callInfo, ['file_path', 'path'], [0])
      this.emitLangChainFinding(node, fclos, args, 'LangChainPathTraversal', canonicalPath, state)
      return
    }

    // 3. 任意配置加载与反序列化（load_prompt / load_chain / load_agent / langchain_core.load.loads）
    if (kind === 'deser_loader') {
      const args = extractTargetArgs(callInfo, ['path', 'text', 'obj'], [0])
      this.emitLangChainFinding(node, fclos, args, 'LangChainDeserialization', canonicalPath, state)
      return
    }

    // 4. FAISS.load_local 仅在显式开启 allow_dangerous_deserialization=True 时报告反序列化风险
    if (kind === 'deser_vectorstore') {
      if (extractBooleanKeywordArg(node, callInfo, 'allow_dangerous_deserialization') === true) {
        const args = extractTargetArgs(callInfo, ['folder_path'], [0])
        this.emitLangChainFinding(node, fclos, args, 'LangChainDeserialization', canonicalPath, state)
      }
      return
    }

    // 5. PromptTemplate / ChatPromptTemplate 仅在 template_format="jinja2" 时报告模板注入（SSTI）
    if (kind === 'prompt') {
      const fmt = extractStringKeywordArg(node, callInfo, 'template_format')
      if (fmt && fmt.toLowerCase() === 'jinja2') {
        const args = extractTargetArgs(callInfo, ['template'], [0])
        this.emitLangChainFinding(node, fclos, args, 'LangChainTemplateInjection', canonicalPath, state)
      }
    }
  }

  /**
   * 检测已标记 LangChain 实例对象的方法调用 sink（PythonREPLTool / ShellTool / SQLDatabase / RequestsWrapper 等）
   * @param node CallExpression 节点
   * @param fclos 被调闭包
   * @param callInfo 调用参数信息
   * @param state 分析状态
   * @param receiverInfo 接收者 LangChain 元数据
   * @param receiverInfo.kind 对象类别
   * @param receiverInfo.name 对象名称
   */
  checkReceiverMethodSinks(
    node: any,
    fclos: any,
    callInfo: any,
    state: any,
    receiverInfo: { kind: string; name: string }
  ): void {
    const methodName = node?.callee?.type === 'MemberAccess' ? getMemberPropName(node.callee) : undefined
    if (!isDangerousReceiverMethod(receiverInfo.kind, methodName)) return
    const attr = KIND_TO_SINK_ATTR[receiverInfo.kind]
    if (!attr) return
    const args = extractTargetArgs(callInfo)
    const sinkSig = methodName ? `${receiverInfo.name}.${methodName}` : receiverInfo.name
    this.emitLangChainFinding(node, fclos, args, attr, sinkSig, state)
  }

  /**
   * 函数调用前触发：检测 LangChain 构造器 sink 与实例执行方法 sink
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallBefore(analyzer, scope, node, state, info)
    const { fclos, callInfo } = info
    const sourceFile = getSourceFileFromNode(node)
    const inLangChainFile = isMarkedLangChainFile(sourceFile)
    const receiverInfo = resolveReceiverLangChainInfo(fclos, callInfo)

    if (!inLangChainFile && !receiverInfo && !isLangChainSymbolValue(fclos)) return

    if (inLangChainFile) {
      const canonicalPath = resolveExprToLangChainPath(sourceFile, node?.callee)
      if (canonicalPath) this.checkConstructorSinks(node, fclos, callInfo, state, canonicalPath)
    }
    if (receiverInfo) {
      this.checkReceiverMethodSinks(node, fclos, callInfo, state, receiverInfo)
    }
  }

  /**
   * 成员属性访问后触发：保留 AIMessage.content / Document.page_content 等响应属性污点
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node MemberAccess 节点
   * @param state 分析状态
   * @param info 属性访问详情
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const sourceFile = getSourceFileFromNode(node)
    if (!isMarkedLangChainFile(sourceFile)) return
    const propName = getMemberPropName(node)
    if (!propName || !LANGCHAIN_RESPONSE_PROPS.has(propName)) return
    const baseObj = info?.object ?? info?.res?.parent
    if (baseObj?.taint?.isTaintedRec && info?.res?.taint && !info.res.taint.isTaintedRec) {
      info.res.taint.mergeFrom([baseObj])
    }
  }
}

module.exports = LangChainTaintChecker
