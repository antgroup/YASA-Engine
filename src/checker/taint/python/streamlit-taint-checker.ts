const {
  STREAMLIT_HTTP_CONTEXT_PROPS,
  STREAMLIT_IFRAME_SINKS,
  STREAMLIT_QUERY_METHODS,
  STREAMLIT_RAW_HTML_SINKS,
  STREAMLIT_UNSAFE_HTML_SINKS,
  asRecord,
  extractLiteralString,
  getStringField,
  hasStreamlitWidgetKey,
  isMarkedStreamlitFile,
  isStreamlitComponentsValue,
  isStreamlitContainerVar,
  isStreamlitModuleValue,
  resetStreamlitRegistry,
} = require('../../../engine/analyzer/python/streamlit/streamlit-common')
const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const Config = require('../../../config')
const { markTaintSource } = require('../common-kit/source-util')
const entryPointConfig = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')

const TAINT_TAG_NAME = 'PYTHON_INPUT'

/**
 * 提取 AST 节点所属源文件路径
 * @param node AST 节点
 * @returns {string | undefined} 源文件路径
 */
function getSourceFileFromNode(node: unknown): string | undefined {
  const loc = asRecord(asRecord(node)?.loc)
  return typeof loc?.sourcefile === 'string' ? loc.sourcefile : undefined
}

/**
 * 提取 MemberAccess 节点的属性名或字符串下标名
 * @param node MemberAccess 节点
 * @returns {string | undefined} 属性名或键名
 */
function getMemberPropertyName(node: unknown): string | undefined {
  const rec = asRecord(node)
  if (rec?.type !== 'MemberAccess') return undefined
  return getStringField(rec.property, 'name') ?? extractLiteralString(rec.property)
}

/**
 * 提取 MemberAccess 节点的 object 子节点
 * @param node MemberAccess 节点
 * @returns {Record<string, unknown> | undefined} object 节点记录
 */
function getMemberObject(node: unknown): Record<string, unknown> | undefined {
  const rec = asRecord(node)
  if (rec?.type !== 'MemberAccess') return undefined
  return asRecord(rec.object)
}

/**
 * 判断当前访问是否位于 Streamlit 符号对象或已标记的 Streamlit 文件上下文
 * @param value 符号值
 * @param node AST 节点
 * @returns {boolean} 是否处于 Streamlit 上下文
 */
function isStreamlitObjectOrFileContext(value: unknown, node: unknown): boolean {
  if (isStreamlitModuleValue(value)) return true
  return isMarkedStreamlitFile(getSourceFileFromNode(node))
}

/**
 * 判断 MemberAccess 链末尾属性是否匹配期望名称
 * @param node AST 节点
 * @param expectedProp 期望属性名
 * @returns {boolean} 是否匹配
 */
function isMemberChainSuffix(node: unknown, expectedProp: string): boolean {
  const rec = asRecord(node)
  return rec?.type === 'MemberAccess' && getMemberPropertyName(rec) === expectedProp
}

/**
 * 从 AST 关键字参数检查 unsafe_allow_html 布尔字面量
 * @param node CallExpression 节点
 * @returns {boolean | undefined} 显式布尔值或 undefined
 */
function checkUnsafeAllowHtmlInAst(node: unknown): boolean | undefined {
  const args = asRecord(node)?.arguments
  if (!Array.isArray(args)) return undefined
  for (const arg of args) {
    const argRec = asRecord(arg)
    if (argRec?.type !== 'VariableDeclaration' || getStringField(argRec.id, 'name') !== 'unsafe_allow_html') {
      continue
    }
    const initRec = asRecord(argRec.init)
    if (initRec?.type === 'Literal' && typeof initRec.value === 'boolean') {
      return initRec.value
    }
  }
  return undefined
}

/**
 * 检查 st.markdown / st.write / st.caption 是否显式开启 unsafe_allow_html=True
 * @param node CallExpression 节点
 * @param callInfo 调用参数信息
 * @returns {boolean} 是否开启 unsafe_allow_html=True
 */
function isUnsafeAllowHtmlEnabled(node: unknown, callInfo: any): boolean {
  const astFlag = checkUnsafeAllowHtmlInAst(node)
  if (astFlag !== undefined) return astFlag

  const callArgs = callInfo?.callArgs?.args
  if (!Array.isArray(callArgs)) return false
  for (const arg of callArgs) {
    if (arg.kind !== 'keyword' || arg.name !== 'unsafe_allow_html') continue
    const valRec = asRecord(arg.value)
    if (valRec?.value === true) return true
    const astNode = asRecord(asRecord(valRec?.ast)?.node)
    if (astNode?.type === 'Literal' && astNode.value === true) return true
  }
  return false
}

/**
 * 提取调用的首个字符串字面量实参
 * @param node CallExpression 节点
 * @param callInfo 调用参数信息
 * @returns {string | undefined} 首参字符串值
 */
function extractFirstLiteralArg(node: unknown, callInfo: any): string | undefined {
  const args = asRecord(node)?.arguments
  if (Array.isArray(args) && args.length > 0) {
    const lit = extractLiteralString(args[0])
    if (lit) return lit
  }
  const callArgs = callInfo?.callArgs?.args
  if (Array.isArray(callArgs)) {
    const first = callArgs.find((a: any) => a.kind === 'positional' && a.index === 0)
    const valRec = asRecord(first?.value)
    if (typeof valRec?.value === 'string') return valRec.value
  }
  return undefined
}

/**
 * 检查符号闭包链是否指向 streamlit.components.v1
 * @param fclos 函数闭包对象
 * @returns {boolean} 是否为 components.v1 接收者
 */
function isComponentsFclos(fclos: unknown): boolean {
  const rec = asRecord(fclos)
  return (
    isStreamlitComponentsValue(rec?._this) ||
    isStreamlitComponentsValue(rec?.object) ||
    isStreamlitComponentsValue(rec?.parent) ||
    isStreamlitComponentsValue(fclos)
  )
}

/**
 * 检查符号闭包链是否指向 streamlit 模块或容器
 * @param fclos 函数闭包对象
 * @returns {boolean} 是否为 streamlit 接收者
 */
function isStreamlitFclos(fclos: unknown): boolean {
  const rec = asRecord(fclos)
  return (
    isStreamlitModuleValue(rec?._this) ||
    isStreamlitModuleValue(rec?.object) ||
    isStreamlitModuleValue(rec?.parent) ||
    isStreamlitModuleValue(fclos)
  )
}

/**
 * 在已标记的 Streamlit 文件中通过 AST 名称兜底判断是否为 Streamlit 接收者
 * @param node CallExpression 节点
 * @returns {boolean} 是否匹配 Streamlit AST 接收者
 */
function isStreamlitAstFallbackReceiver(node: unknown): boolean {
  const sourcefile = getSourceFileFromNode(node)
  if (!isMarkedStreamlitFile(sourcefile)) return false
  const callee = asRecord(asRecord(node)?.callee)
  if (callee?.type !== 'MemberAccess') return false

  const objRec = asRecord(callee.object)
  const objName = getStringField(objRec, 'name')
  if (objName === 'st' || objName === 'streamlit' || isStreamlitContainerVar(sourcefile, objName)) {
    return true
  }
  if (objRec?.type === 'MemberAccess') {
    const innerProp = getMemberPropertyName(objRec)
    return innerProp === 'sidebar' || innerProp === 'v1'
  }
  return false
}

/**
 * 判断调用接收者是否属于 Streamlit 模块或 streamlit.components.v1
 * @param node CallExpression 节点
 * @param fclos 函数闭包对象
 * @returns {{ isSt: boolean; isComponents: boolean }} 接收者分类结果
 */
function isStreamlitReceiverForCall(node: unknown, fclos: unknown): { isSt: boolean; isComponents: boolean } {
  const isComponents = isComponentsFclos(fclos)
  const isSt = isComponents || isStreamlitFclos(fclos) || isStreamlitAstFallbackReceiver(node)
  return { isSt, isComponents }
}

/**
 * 判断 MemberAccess 节点是否访问 st.context.{headers,cookies,url,ip_address} 及其下级键值
 * @param propName 当前属性名
 * @param objNode object 子节点
 * @returns {boolean} 是否为 st.context HTTP 源属性访问
 */
function isStreamlitHttpContextAccess(
  propName: string | undefined,
  objNode: Record<string, unknown> | undefined
): boolean {
  if (propName && STREAMLIT_HTTP_CONTEXT_PROPS.has(propName) && isMemberChainSuffix(objNode, 'context')) {
    return true
  }
  if (!objNode) return false
  for (const ctxProp of STREAMLIT_HTTP_CONTEXT_PROPS) {
    if (isMemberChainSuffix(objNode, ctxProp)) return true
  }
  return false
}

/**
 * 判断是否为 st.query_params 或 st.context HTTP 源方法调用
 * @param methodName 方法名
 * @param objNode 接收者 AST 节点
 * @returns {boolean} 是否为 HTTP 源方法
 */
function isStreamlitHttpSourceMethod(methodName: string, objNode: Record<string, unknown>): boolean {
  if (STREAMLIT_QUERY_METHODS.has(methodName) && isMemberChainSuffix(objNode, 'query_params')) {
    return true
  }
  return methodName === 'get' && (isMemberChainSuffix(objNode, 'headers') || isMemberChainSuffix(objNode, 'cookies'))
}

/**
 * Python Streamlit 框架污点分析 Checker
 *
 * 核心能力：
 * 1. 属性与容器传播：st.sidebar 容器标记，st.query_params / st.context.{headers,cookies,url,ip_address} 源标记
 * 2. 精准 session_state 传播：仅对已登记为输入组件 key 的 st.session_state["k"] / .k / .get("k") 标记污点，避免对内部安全键误报
 * 3. Streamlit 专属条件敏感汇点：
 *    - st.markdown / st.write / st.caption（仅当 unsafe_allow_html=True 时触发 StreamlitXSS）
 *    - st.html / st.components.v1.html（触发 StreamlitXSS）
 *    - st.components.v1.iframe（触发 StreamlitIframeInjection）
 *    - st.link_button（url 参数触发 StreamlitURLInjection）
 */
class StreamlitTaintChecker extends PythonTaintAbstractChecker {
  /**
   * 初始化 Streamlit 污点检查器
   * @param resultManager 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_streamlit_input')
  }

  /**
   * 分析启动时注册源标签并补充去重后的 Streamlit 文件级入口点
   * @param analyzer 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME, this.checkerRuleConfigContent)
    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    const fullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
    const allFileEntryPoints: Array<{ filePath?: string; type?: string }> =
      fullCallGraphFileEntryPoint.getAllFileEntryPointsUsingFileManager(analyzer) || []
    for (const ep of allFileEntryPoints) {
      if (!isMarkedStreamlitFile(ep.filePath)) continue
      const exists = (analyzer.entryPoints || []).some(
        (existing: { filePath?: string; type?: string }) =>
          existing.type === ep.type && existing.filePath === ep.filePath
      )
      if (!exists) {
        analyzer.entryPoints.push(ep)
      }
    }
  }

  /**
   * 处理成员访问中的 sidebar 容器标记、HTTP 上下文源标记及精准 session_state 键污点标记
   * @param _analyzer 分析器实例
   * @param _scope 当前作用域
   * @param node MemberAccess AST 节点
   * @param _state 执行状态
   * @param info 触发上下文信息
   */
  triggerAtMemberAccess(_analyzer: any, _scope: any, node: any, _state: any, info: any): void {
    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    const res = info?.res
    if (!res || node?.type !== 'MemberAccess') return
    if (!isStreamlitObjectOrFileContext(res, node)) return

    const propName = getMemberPropertyName(node)
    if (propName === 'sidebar') {
      ;(res as Record<string, unknown>).__yasaStreamlitContainer = true
      return
    }

    // 仅在 entrypoint 符号执行期标记共享全局对象，避免 preProcess 阶段跨文件污染全局 st.session_state
    if (!entryPointConfig.getCurrentEntryPoint()) return
    const objNode = getMemberObject(node)

    if (propName === 'query_params' || isMemberChainSuffix(objNode, 'query_params')) {
      markTaintSource(res, { path: node, kind: TAINT_TAG_NAME })
      return
    }

    if (isStreamlitHttpContextAccess(propName, objNode)) {
      markTaintSource(res, { path: node, kind: TAINT_TAG_NAME })
      return
    }

    const sourcefile = getSourceFileFromNode(node)
    if (propName && isMemberChainSuffix(objNode, 'session_state') && hasStreamlitWidgetKey(sourcefile, propName)) {
      markTaintSource(res, { path: node, kind: TAINT_TAG_NAME })
    }
  }

  /**
   * 调用前检测 Streamlit 专属安全汇点（XSS / Iframe / URL 注入）
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression AST 节点
   * @param state 执行状态
   * @param info 触发上下文信息
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallBefore(analyzer, scope, node, state, info)
    if (Config.entryPointMode === 'ONLY_CUSTOM' || node?.type !== 'CallExpression') return

    const { fclos, callInfo } = info
    const callee = asRecord(node.callee)
    const methodName = callee?.type === 'MemberAccess' ? getMemberPropertyName(callee) : getStringField(callee, 'name')
    if (!methodName) return

    const { isSt, isComponents } = isStreamlitReceiverForCall(node, fclos)
    if (!isSt && !isComponents) return

    this.checkStreamlitSink(node, callInfo, fclos, state, methodName, isComponents)
  }

  /**
   * 根据方法名分派 Streamlit 条件敏感汇点判定
   * @param node CallExpression AST 节点
   * @param callInfo 调用参数信息
   * @param fclos 函数闭包对象
   * @param state 执行状态
   * @param methodName Streamlit 方法名
   * @param isComponents 是否为 components.v1 调用
   */
  private checkStreamlitSink(
    node: any,
    callInfo: any,
    fclos: any,
    state: any,
    methodName: string,
    isComponents: boolean
  ): void {
    if (STREAMLIT_UNSAFE_HTML_SINKS.has(methodName)) {
      if (isUnsafeAllowHtmlEnabled(node, callInfo)) {
        this.findArgsAndAddNewFinding(
          node,
          callInfo,
          fclos,
          { fsig: `streamlit.${methodName}`, args: [0], keywordNames: ['body'], attribute: 'StreamlitXSS' },
          state
        )
      }
      return
    }

    if (STREAMLIT_RAW_HTML_SINKS.has(methodName)) {
      this.findArgsAndAddNewFinding(
        node,
        callInfo,
        fclos,
        {
          fsig: isComponents ? 'streamlit.components.v1.html' : 'streamlit.html',
          args: [0],
          keywordNames: ['body', 'html'],
          attribute: 'StreamlitXSS',
        },
        state
      )
      return
    }

    if (STREAMLIT_IFRAME_SINKS.has(methodName)) {
      this.findArgsAndAddNewFinding(
        node,
        callInfo,
        fclos,
        {
          fsig: 'streamlit.components.v1.iframe',
          args: [0],
          keywordNames: ['src'],
          attribute: 'StreamlitIframeInjection',
        },
        state
      )
      return
    }

    if (methodName === 'link_button') {
      this.findArgsAndAddNewFinding(
        node,
        callInfo,
        fclos,
        { fsig: 'streamlit.link_button', args: [1], keywordNames: ['url'], attribute: 'StreamlitURLInjection' },
        state
      )
    }
  }

  /**
   * 调用后处理 query_params / context.headers / session_state.get 返回值污点源标记
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression AST 节点
   * @param state 执行状态
   * @param info 触发上下文信息
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    if (Config.entryPointMode === 'ONLY_CUSTOM' || !entryPointConfig.getCurrentEntryPoint()) return
    const { ret, callInfo } = info
    if (!ret?.taint || node?.type !== 'CallExpression') return

    const callee = asRecord(node.callee)
    if (callee?.type !== 'MemberAccess') return
    const methodName = getMemberPropertyName(callee)
    const objNode = getMemberObject(callee)
    if (!methodName || !objNode) return

    const sourcefile = getSourceFileFromNode(node)
    if (!isMarkedStreamlitFile(sourcefile) && !isStreamlitModuleValue(info?.fclos)) return

    if (isStreamlitHttpSourceMethod(methodName, objNode)) {
      markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME })
      return
    }

    if (methodName === 'get' && isMemberChainSuffix(objNode, 'session_state')) {
      const key = extractFirstLiteralArg(node, callInfo)
      if (key && hasStreamlitWidgetKey(sourcefile, key)) {
        markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME })
      }
    }
  }
}

module.exports = StreamlitTaintChecker
module.exports.resetStreamlitRegistry = resetStreamlitRegistry
