const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const Config = require('../../../config')
const logger = require('../../../util/logger')(__filename)
const CommonUtil = require('../../../util/common-util')
const AstUtil = require('../../../util/ast-util')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const Loader = require('../../../util/loader')
const IntroduceTaint = require('../common-kit/source-util')
const { getLegacyArgValues } = require('../../../engine/analyzer/common/call-args')
const {
  valueUtil: {
    ValueUtil: { Scoped },
  },
} = require('../../../engine/analyzer/common')
const FullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
const ServletEntryPoint = require('../../../engine/analyzer/java/servlet/entrypoint-collector/servlet-default-entrypoint')

const TAINT_TAG_NAME_JAVA = 'JAVA_INPUT'

/**
 * 攻击者可控的 HttpServletRequest / ServletRequest 读取方法白名单
 * 显式排除安全元数据方法（如 getContextPath / getScheme / getProtocol / getLocalPort / isSecure 等），
 * 避免直接污染整颗 req 对象带来的大量误报。
 */
const SERVLET_REQUEST_TAINT_METHODS = new Set([
  'getParameter',
  'getParameterValues',
  'getParameterMap',
  'getParameterNames',
  'getHeader',
  'getHeaders',
  'getHeaderNames',
  'getIntHeader',
  'getDateHeader',
  'getQueryString',
  'getPathInfo',
  'getPathTranslated',
  'getRequestURI',
  'getRequestURL',
  'getServletPath',
  'getCookies',
  'getInputStream',
  'getReader',
  'getPart',
  'getParts',
  'getRemoteHost',
  'getRemoteUser',
  'getRequestedSessionId',
  'getServerName',
])

/** 明确安全的请求元数据方法（绝不引入污点） */
const SERVLET_REQUEST_SAFE_METHODS = new Set([
  'getContextPath',
  'getScheme',
  'getProtocol',
  'getMethod',
  'getLocalPort',
  'getLocalAddr',
  'getLocalName',
  'getServerPort',
  'getContentLength',
  'getContentLengthLong',
  'getCharacterEncoding',
  'isSecure',
  'getDispatcherType',
  'getServletContext',
  'getAuthType',
  'getAsyncContext',
  'isAsyncStarted',
  'isAsyncSupported',
])

/** javax.servlet.http.Cookie / jakarta.servlet.http.Cookie 攻击者可控读取方法 */
const SERVLET_COOKIE_TAINT_METHODS = new Set(['getValue', 'getName', 'getComment', 'getPath', 'getDomain'])

/** javax.servlet.http.Part / jakarta.servlet.http.Part 上传文件可控读取方法 */
const SERVLET_PART_TAINT_METHODS = new Set([
  'getSubmittedFileName',
  'getInputStream',
  'getHeader',
  'getHeaders',
  'getHeaderNames',
  'getName',
  'getContentType',
])

const COOKIE_TYPE_SIMPLE_NAMES = new Set(['Cookie'])
const PART_TYPE_SIMPLE_NAMES = new Set(['Part'])
const SESSION_TYPE_SIMPLE_NAMES = new Set(['HttpSession'])

/**
 * 将单个类型字符串归一化并去重推入候选类型列表
 * @param raw 原始类型字符串
 * @param types 目标候选列表
 */
function pushNormalizedType(raw: unknown, types: string[]): void {
  if (typeof raw !== 'string' || !raw.trim()) return
  const simple = ServletEntryPoint.toSimpleTypeName(raw)
  if (simple && !types.includes(simple)) types.push(simple)
}

/**
 * 从 rtype 或 AST 类型节点中提取候选短类型名
 * @param rtype 类型描述对象或字符串
 * @param types 目标候选列表
 */
function extractTypesFromRtype(rtype: any, types: string[]): void {
  if (!rtype) return
  if (typeof rtype === 'string') {
    pushNormalizedType(rtype, types)
    return
  }
  const defType = rtype.definiteType
  if (typeof defType === 'string') {
    pushNormalizedType(defType, types)
  } else if (defType?.name) {
    pushNormalizedType(defType.name, types)
  } else if (defType) {
    try {
      pushNormalizedType(AstUtil.prettyPrint(defType), types)
    } catch {
      // 忽略无法打印的类型节点
    }
  }
  if (rtype.id?.name) pushNormalizedType(rtype.id.name, types)
  if (typeof rtype.vagueType === 'string') pushNormalizedType(rtype.vagueType, types)
}

/**
 * 提取某对象或表达式上可推断的 Java 短类型名列表
 * @param receiverVal 运行时 receiver 符号值
 * @param fclos 方法闭包符号值
 * @param receiverNode 调用表达式的 object AST 节点
 * @returns {string[]} 候选短类型名列表
 */
function collectReceiverSimpleTypes(receiverVal: any, fclos: any, receiverNode: any): string[] {
  const types: string[] = []
  extractTypesFromRtype(receiverVal?.rtype, types)
  extractTypesFromRtype(fclos?.rtype, types)
  extractTypesFromRtype(fclos?.object?.rtype, types)
  extractTypesFromRtype(receiverVal?.ast?.node?.varType, types)
  extractTypesFromRtype(fclos?.object?.ast?.node?.varType, types)
  if (receiverNode?.type === 'CastExpression' && receiverNode.as) {
    extractTypesFromRtype(receiverNode.as, types)
  }
  pushNormalizedType(receiverVal?.logicalQid, types)
  pushNormalizedType(receiverVal?.qid, types)
  return types
}

/**
 * 提取调用表达式的目标方法名
 * @param node CallExpression AST 节点
 * @param fclos 方法闭包
 * @returns {string} 方法名
 */
function extractCalledMethodName(node: any, fclos: any): string {
  if (node?.callee?.type === 'MemberAccess' && typeof node.callee.property?.name === 'string') {
    return node.callee.property.name
  }
  return typeof fclos?.sid === 'string' ? fclos.sid : ''
}

/**
 * 提取字符串字面量参数（用于 request.setAttribute / getAttribute 键灵敏传播）
 * @param argVal 运行时参数值
 * @param argNode 参数 AST 节点
 * @returns {string | null} 字符串键名或 null
 */
function extractLiteralKey(argVal: any, argNode: any): string | null {
  if (argVal?.type === 'Literal' && typeof argVal.raw_value === 'string') return argVal.raw_value
  if (argVal?.type === 'Literal' && typeof argVal.value === 'string') return argVal.value
  if (argNode?.type === 'Literal' && typeof argNode.value === 'string') return argNode.value
  return null
}

/**
 * Java Servlet / Filter 框架污点分析 Checker
 *
 * 核心能力：
 * 1. 自动采集 HttpServlet / GenericServlet / Servlet / Filter / HttpFilter / OncePerRequestFilter
 *    以及 @WebServlet / @WebFilter 标注类的生命周期入口方法（含传递继承解析）。
 * 2. 精准方法级 Source 识别：仅对 HttpServletRequest / ServletRequest / Cookie / Part
 *    上的攻击者可控读取 API 注入 JAVA_INPUT 污点，显式排除安全元数据方法与 Response/FilterChain 参数，
 *    避免粗粒度污染整对象导致的误报。
 * 3. 支持跨函数请求对象传递、强制类型转换 (HttpServletRequest) request、链式调用
 *    req.getPart(...).getSubmittedFileName() / req.getCookies()[i].getValue()，
 *    以及键灵敏的 request.setAttribute / getAttribute 与 session.setAttribute / getAttribute 污点传递。
 */
class JavaServletTaintChecker extends JavaTaintAbstractChecker {
  /** 当前入口执行期间跟踪的 Cookie 载体集合（处理数组解包与外部无源码 Cookie 类） */
  private cookieCarriers: WeakSet<object>

  /** 当前入口执行期间跟踪的 Part 载体集合（处理 getPart/getParts 链式调用） */
  private partCarriers: WeakSet<object>

  /** 当前入口执行期间键灵敏的 request/session attribute 污点映射 */
  private requestAttributes: Map<string, any>

  /** 当前入口执行期间显式写入安全值的 request/session attribute 键集合（阻断粗粒度 receiver 串污） */
  private knownSafeAttributeKeys: Set<string>

  /**
   * 构造函数
   * @param resultManager 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_java_servlet_input')
    this.entryPoints = []
    this.cookieCarriers = new WeakSet()
    this.partCarriers = new WeakSet()
    this.requestAttributes = new Map()
    this.knownSafeAttributeKeys = new Set()
  }

  /**
   * 每个入口执行前重置入口级载体跟踪表，避免跨入口状态污染
   */
  triggerAtSymbolInterpretOfEntryPointBefore(): void {
    this.cookieCarriers = new WeakSet()
    this.partCarriers = new WeakSet()
    this.requestAttributes = new Map()
    this.knownSafeAttributeKeys = new Set()
  }

  /**
   * 采集 Java Servlet / Filter 入口点与自定义规则入口点
   * @param analyzer Java / Spring 分析器
   * @param topScope 顶层作用域
   */
  prepareEntryPoints(analyzer: any, topScope: any): void {
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      this.collectSelfEntryPoints(analyzer, topScope)
    }

    if (
      Array.isArray(ruleConfigEntryPoints) &&
      ruleConfigEntryPoints.length > 0 &&
      Config.entryPointMode !== 'SELF_COLLECT'
    ) {
      this.collectCustomEntryPoints(analyzer, topScope, ruleConfigEntryPoints)
    }
  }

  /**
   * 自动采集项目内所有 Servlet / Filter 入口并触发调用图构建
   * @param analyzer Java / Spring 分析器
   * @param topScope 顶层作用域
   */
  private collectSelfEntryPoints(analyzer: any, topScope: any): void {
    logger.info('YASA Servlet checker will collect Servlet/Filter EntryPoints')
    const { selfCollectServletEntryPoints } = ServletEntryPoint.getServletEntryPointAndSource(
      topScope.context.packages,
      analyzer
    )

    if (Array.isArray(selfCollectServletEntryPoints)) {
      selfCollectServletEntryPoints.forEach((handlerSymVal: any) => {
        if (!handlerSymVal) return
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        entryPoint.scopeVal = handlerSymVal.parent
        entryPoint.argValues = []
        entryPoint.entryPointSymVal = handlerSymVal
        entryPoint.filePath = handlerSymVal.filePath
        entryPoint.functionName = handlerSymVal.functionName
        entryPoint.attribute = handlerSymVal.attribute || 'HTTP_SERVLET'
        entryPoint.funcReceiverType = handlerSymVal.funcReceiverType
        this.entryPoints.push(entryPoint)
      })
    }

    // 构建全量调用图，确保 Servlet 入口可跨函数追踪至 Service / Helper / Utils
    if (Config.cgAlgo === 'CHA' && analyzer.typeResolver) {
      FullCallGraphFileEntryPoint.makeFullCallGraphByType(analyzer, analyzer.typeResolver)
    } else {
      FullCallGraphFileEntryPoint.makeFullCallGraph(analyzer)
    }
  }

  /**
   * 注册用户在 RuleConfig 中显式配置的自定义入口点
   * @param analyzer Java / Spring 分析器
   * @param topScope 顶层作用域
   * @param ruleConfigEntryPoints 自定义入口配置列表
   */
  private collectCustomEntryPoints(analyzer: any, topScope: any, ruleConfigEntryPoints: any[]): void {
    for (const entrypoint of ruleConfigEntryPoints) {
      if (entrypoint.packageName == null) continue
      const targetPackage = entrypoint.packageName.startsWith('.')
        ? entrypoint.packageName.slice(1)
        : entrypoint.packageName
      const parts = Loader.getPackageNameProperties(targetPackage)
      let packageManagerT = topScope.context.packages
      parts.forEach((pkgPart: any) => {
        packageManagerT = packageManagerT?.members?.get(pkgPart)
      })
      if (!packageManagerT || packageManagerT.vtype === 'undefine') continue

      const func = entrypoint.functionName
      const entryPointSymVal = CommonUtil.getFclosFromScope(packageManagerT, func)
      if (entryPointSymVal?.vtype !== 'fclos') continue

      this.resolveAndPushEntryPoint(entryPointSymVal, entrypoint, func, analyzer, Scoped, EntryPoint, Constant)
    }
  }

  /**
   * 函数调用后触发：精准识别 Servlet Request / Cookie / Part Source 及 Attribute 传递
   * @param analyzer 分析器
   * @param scope 当前作用域
   * @param node CallExpression AST 节点
   * @param state 分析状态
   * @param info 调用上下文信息（含 fclos、ret、callInfo）
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)

    const { fclos, ret, callInfo, argvalues } = info || {}
    if (!node) return

    const methodName = extractCalledMethodName(node, fclos)
    if (!methodName) return

    const receiverNode = node.callee?.type === 'MemberAccess' ? node.callee.object : undefined
    const receiverVal = fclos?.object ?? (typeof fclos?.getThisObj === 'function' ? fclos.getThisObj() : undefined)
    const receiverTypes = collectReceiverSimpleTypes(receiverVal, fclos, receiverNode)
    const isRequestReceiver = receiverTypes.some((t) => ServletEntryPoint.isServletRequestTypeName(t))
    const isSessionReceiver = receiverTypes.some((t) => SESSION_TYPE_SIMPLE_NAMES.has(t))
    const effectiveArgs = Array.isArray(argvalues) ? argvalues : getLegacyArgValues(callInfo)

    if (
      (isRequestReceiver || isSessionReceiver) &&
      this.tryHandleAttributeMethod(methodName, node, effectiveArgs, receiverVal, fclos, ret)
    ) {
      return
    }

    if (!ret) return

    if (isRequestReceiver && this.tryHandleRequestMethod(methodName, node, ret)) {
      return
    }

    this.tryHandleCarrierOrChainedMethod(methodName, node, receiverNode, receiverVal, receiverTypes, ret)
  }

  /**
   * 尝试处理 request/session 的 setAttribute 与 getAttribute 调用
   * @param methodName 目标方法名
   * @param node CallExpression AST 节点
   * @param args 归一化后的参数值数组
   * @param receiverVal receiver 符号值
   * @param fclos 方法闭包
   * @param ret 返回值符号
   * @returns {boolean} 是否已处理
   */
  private tryHandleAttributeMethod(
    methodName: string,
    node: any,
    args: any[],
    receiverVal: any,
    fclos: any,
    ret: any
  ): boolean {
    if (methodName === 'setAttribute') {
      this.handleSetAttribute(node, args, receiverVal, fclos)
      return true
    }
    if (methodName === 'getAttribute') {
      this.handleGetAttribute(node, args, ret)
      return true
    }
    return false
  }

  /**
   * 尝试处理 HttpServletRequest / ServletRequest 的安全元数据方法或污点读取方法
   * @param methodName 目标方法名
   * @param node CallExpression AST 节点
   * @param ret 返回值符号
   * @returns {boolean} 是否已处理
   */
  private tryHandleRequestMethod(methodName: string, node: any, ret: any): boolean {
    if (SERVLET_REQUEST_SAFE_METHODS.has(methodName)) {
      this.clearCoarseReceiverTaint(ret)
      return true
    }
    if (SERVLET_REQUEST_TAINT_METHODS.has(methodName)) {
      IntroduceTaint.markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME_JAVA, replaceInheritedSource: true })
      if (methodName === 'getCookies' && typeof ret === 'object') {
        this.cookieCarriers.add(ret)
      }
      if ((methodName === 'getPart' || methodName === 'getParts') && typeof ret === 'object') {
        this.partCarriers.add(ret)
      }
      return true
    }
    return false
  }

  /**
   * 尝试处理 Cookie / Multipart Part 载体方法以及链式调用兜底
   * @param methodName 目标方法名
   * @param node CallExpression AST 节点
   * @param receiverNode receiver AST 节点
   * @param receiverVal receiver 符号值
   * @param receiverTypes receiver 候选短类型名列表
   * @param ret 返回值符号
   */
  private tryHandleCarrierOrChainedMethod(
    methodName: string,
    node: any,
    receiverNode: any,
    receiverVal: any,
    receiverTypes: string[],
    ret: any
  ): void {
    const isCookieReceiver =
      receiverTypes.some((t) => COOKIE_TYPE_SIMPLE_NAMES.has(t)) ||
      this.isTrackedCarrier(receiverVal, this.cookieCarriers)
    if (isCookieReceiver && SERVLET_COOKIE_TAINT_METHODS.has(methodName)) {
      IntroduceTaint.markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME_JAVA, replaceInheritedSource: true })
      return
    }

    const isPartReceiver =
      receiverTypes.some((t) => PART_TYPE_SIMPLE_NAMES.has(t)) || this.isTrackedCarrier(receiverVal, this.partCarriers)
    if (isPartReceiver && SERVLET_PART_TAINT_METHODS.has(methodName)) {
      IntroduceTaint.markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME_JAVA, replaceInheritedSource: true })
      return
    }

    if (receiverNode?.type === 'CallExpression') {
      const innerMethod = extractCalledMethodName(receiverNode, undefined)
      if ((innerMethod === 'getPart' || innerMethod === 'getParts') && SERVLET_PART_TAINT_METHODS.has(methodName)) {
        IntroduceTaint.markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME_JAVA, replaceInheritedSource: true })
      }
    }
  }

  /**
   * 判断运行时 receiver（或其容器对象）是否属于已追踪的 Cookie / Part 载体
   * @param receiverVal receiver 符号值
   * @param carrierSet 载体 WeakSet
   * @returns {boolean} 是否命中载体
   */
  private isTrackedCarrier(receiverVal: any, carrierSet: WeakSet<object>): boolean {
    if (!receiverVal || typeof receiverVal !== 'object') return false
    return (
      carrierSet.has(receiverVal) ||
      Boolean(receiverVal.object && typeof receiverVal.object === 'object' && carrierSet.has(receiverVal.object)) ||
      Boolean(receiverVal.parent && typeof receiverVal.parent === 'object' && carrierSet.has(receiverVal.parent))
    )
  }

  /**
   * 清除外部库 arg->this->ret 粗粒度传播给安全返回值或 receiver 附加的污点与载体缓冲
   * @param target 目标符号值
   */
  private clearCoarseReceiverTaint(target: any): void {
    if (!target || typeof target !== 'object') return
    target.taint?.clear?.()
    if (typeof target.setMisc === 'function') {
      target.setMisc('buffer', [])
    }
  }

  /**
   * 处理 request.setAttribute(key, value) / session.setAttribute(key, value)
   * @param node CallExpression AST 节点
   * @param args 调用参数值数组
   * @param receiverVal receiver 符号值
   * @param fclos 方法闭包
   */
  private handleSetAttribute(node: any, args: any[], receiverVal: any, fclos: any): void {
    const key = extractLiteralKey(args?.[0], node.arguments?.[0])
    if (!key) return
    const val = args?.[1]
    if (val?.taint?.isTaintedRec) {
      this.requestAttributes.set(key, val)
      this.knownSafeAttributeKeys.delete(key)
    } else {
      this.requestAttributes.delete(key)
      this.knownSafeAttributeKeys.add(key)
    }
    // 阻断外部库默认 arg->this 传播将整个 req/session 对象粗粒度标污，保证不同 attribute key 严格隔离
    this.clearCoarseReceiverTaint(receiverVal)
    const thisObj = typeof fclos?.getThisObj === 'function' ? fclos.getThisObj() : undefined
    if (thisObj && thisObj !== receiverVal) {
      this.clearCoarseReceiverTaint(thisObj)
    }
  }

  /**
   * 处理 request.getAttribute(key) / session.getAttribute(key)
   * @param node CallExpression AST 节点
   * @param args 调用参数值数组
   * @param ret 返回值符号
   */
  private handleGetAttribute(node: any, args: any[], ret: any): void {
    if (!ret) return
    const key = extractLiteralKey(args?.[0], node.arguments?.[0])
    if (!key) return
    const storedVal = this.requestAttributes.get(key)
    if (storedVal?.taint?.isTaintedRec) {
      this.clearCoarseReceiverTaint(ret)
      if (storedVal.taint.hasTags?.()) {
        ret.taint?.copyFrom?.(storedVal.taint)
      } else {
        ret.taint?.mergeFrom?.([storedVal])
      }
      if (typeof ret.setMisc === 'function') {
        ret.setMisc('buffer', [storedVal])
      }
    } else if (this.knownSafeAttributeKeys.has(key)) {
      this.clearCoarseReceiverTaint(ret)
    }
  }
}

module.exports = JavaServletTaintChecker
