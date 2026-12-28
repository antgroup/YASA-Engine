import type { Scope, State, Value } from '../../../../../types/analyzer'
import type { CallExpression } from '../../../../../types/uast'
import type { GoFrameworkCallContext } from '../../framework-call-model'

const AstUtil = require('../../../../../util/ast-util')
const Config = require('../../../../../config')
const completeEntryPoint = require('../../../../../checker/taint/common-kit/entry-points-util')
const {
  ValueUtil: { ObjectValue, SymbolValue },
} = require('../../../../util/value-util')

export const GO122_HTTP_REQUEST_RETURN_SOURCES = ['PathValue'] as const
export const GO_HTTP_HANDLER_FUNC_FIELD = '__yasa_go_http_handler_func'

const HTTP_METHOD_TOKEN_RE = /^[A-Z][A-Z0-9_-]*$/
const WILDCARD_RE = /\{([^{}]+)\}/g

const SERVEMUX_TYPE_NAMES = new Set(['*http.ServeMux', 'http.ServeMux', '*net/http.ServeMux', 'net/http.ServeMux'])

const SERVEMUX_PTR_RTYPE = {
  type: 'PointerType',
  element: {
    type: 'MemberAccess',
    object: { type: 'Identifier', name: 'http' },
    property: { type: 'Identifier', name: 'ServeMux' },
  },
}

const HTTP_HANDLER_FUNC_RTYPE = {
  type: 'MemberAccess',
  object: { type: 'Identifier', name: 'http' },
  property: { type: 'Identifier', name: 'HandlerFunc' },
}

export interface Go122RoutePattern {
  raw: string
  method?: string
  host?: string
  path: string
  params: string[]
  hasWildcardRemainder: boolean
  hasExactEndAnchor: boolean
}

export type GoHttpRouteRegistrationKind = 'HandleFunc' | 'Handle'

/**
 * 去除 Go 字符串字面量外层引号（双引号或反引号）
 * @param text 原始字符串
 * @returns {string} 去除首尾引号后的字符串
 */
function stripGoStringQuotes(text: string): string {
  if (
    text.length >= 2 &&
    ((text.startsWith('"') && text.endsWith('"')) || (text.startsWith('`') && text.endsWith('`')))
  ) {
    return text.slice(1, -1)
  }
  return text
}

/**
 * 从路径片段提取 Go 1.22 通配参数及锚点信息
 * @param routePath 路由路径部分
 * @returns {object} 提取出的参数列表与通配/锚点标记
 */
function extractRouteWildcardInfo(routePath: string): {
  params: string[]
  hasWildcardRemainder: boolean
  hasExactEndAnchor: boolean
} {
  const params: string[] = []
  let hasWildcardRemainder = false
  let hasExactEndAnchor = false

  WILDCARD_RE.lastIndex = 0
  let match = WILDCARD_RE.exec(routePath)
  while (match !== null) {
    const token = match[1].trim()
    if (token === '$') {
      hasExactEndAnchor = true
    } else if (token.endsWith('...')) {
      const name = token.slice(0, -3).trim()
      if (name) {
        params.push(name)
        hasWildcardRemainder = true
      }
    } else if (token) {
      params.push(token)
    }
    match = WILDCARD_RE.exec(routePath)
  }

  return { params, hasWildcardRemainder, hasExactEndAnchor }
}

/**
 * 解析 Go 1.22+ net/http ServeMux 路由模式：
 * 支持 `[METHOD ][HOST]/[PATH]`、`{id}`、`{path...}` 与 `{$}`。
 * @param rawPattern 原始字符串字面量或模式文本
 * @returns {Go122RoutePattern | null} 解析后的路由模式，非法时返回 null
 */
export function parseGo122RoutePattern(rawPattern: string | null | undefined): Go122RoutePattern | null {
  if (typeof rawPattern !== 'string') return null
  const unquoted = stripGoStringQuotes(rawPattern.trim())
  if (!unquoted) return null

  let method: string | undefined
  let remainder = unquoted

  // Go 1.22 规范：method 与 host/path 之间由空白符（空格或制表符）分隔
  const wsMatch = /^([^\s]+)\s+(.+)$/.exec(unquoted)
  if (wsMatch && HTTP_METHOD_TOKEN_RE.test(wsMatch[1])) {
    const [, matchedMethod, matchedRest] = wsMatch
    method = matchedMethod
    remainder = matchedRest.trim()
  }

  const slashIdx = remainder.indexOf('/')
  if (slashIdx < 0) return null

  const host = slashIdx > 0 ? remainder.slice(0, slashIdx) : undefined
  const path = remainder.slice(slashIdx)
  const { params, hasWildcardRemainder, hasExactEndAnchor } = extractRouteWildcardInfo(path)

  return {
    raw: unquoted,
    method,
    host,
    path,
    params,
    hasWildcardRemainder,
    hasExactEndAnchor,
  }
}

/**
 * 提取值的 qid 或 _qid 字符串
 * @param value 符号值对象
 * @returns {string} qid 字符串，不存在时返回空串
 */
function getValueQid(value: any): string {
  if (typeof value?.qid === 'string') return value.qid
  if (typeof value?._qid === 'string') return value._qid
  return ''
}

/**
 * 检查候选类型列表中是否包含 net/http.ServeMux 类型
 * @param candidates 候选类型列表
 * @returns {boolean} 是否匹配 ServeMux 类型
 */
function hasServeMuxRtype(candidates: any[]): boolean {
  for (const candidate of candidates) {
    if (!candidate) continue
    const printed = typeof candidate === 'string' ? candidate : AstUtil.prettyPrint(candidate)
    if (SERVEMUX_TYPE_NAMES.has(printed)) return true
  }
  return false
}

/**
 * 判断值是否代表 net/http 包对象
 * @param value 待检查的值
 * @returns {boolean} 是否为 net/http 包符号
 */
export function isGoNetHttpPackage(value: any): boolean {
  if (!value || value.vtype !== 'package') return false
  const id = [value.qid, value.sid, value.name].filter((p): p is string => typeof p === 'string').join('.')
  return /(^|\.)net\/http(\.|$)/.test(id)
}

/**
 * 判断调用方法名是否属于 net/http ServeMux / HandlerFunc 内置建模范围
 * @param methodName 调用方法名
 * @returns {boolean} 是否支持内置建模
 */
export function canProcessGoHttpServeMuxBuiltinMethod(methodName: string): boolean {
  return methodName === 'HandlerFunc' || methodName === 'NewServeMux'
}

/**
 * 构造 http.HandlerFunc(fn) 适配器对象，将行号列号拼入 qid 避免匿名闭包碰撞
 * @param scope 当前作用域
 * @param node 调用表达式 AST 节点
 * @param wrappedHandler 被包装的 handler 函数闭包
 * @returns {Value} 带 ServeHTTP 成员的适配器对象
 */
function createHttpHandlerFuncAdapter(scope: Scope, node: CallExpression, wrappedHandler: any): Value {
  const locSuffix = `${node.loc?.start?.line ?? 'x'}_${node.loc?.start?.column ?? 'x'}`
  const handlerSid = wrappedHandler?.sid ?? 'fn'
  const adapter = new ObjectValue(scope.qid, {
    sid: `HandlerFunc(${handlerSid})`,
    qid: `<global>.packageManager.net/http.HandlerFunc(${handlerSid})_${locSuffix}`,
    parent: scope,
    loc: node.loc,
    ast: node,
  })
  adapter.rtype = HTTP_HANDLER_FUNC_RTYPE
  if (wrappedHandler) {
    adapter.members?.set('ServeHTTP', wrappedHandler)
    if (adapter.value && typeof adapter.value === 'object' && !Array.isArray(adapter.value)) {
      adapter.value.ServeHTTP = wrappedHandler
    }
    if (!adapter.misc_) adapter.misc_ = {}
    adapter.misc_[GO_HTTP_HANDLER_FUNC_FIELD] = wrappedHandler
  }
  return adapter
}

/**
 * 对 net/http.NewServeMux() 与 net/http.HandlerFunc(fn) 进行轻量运行时建模：
 * - http.NewServeMux() 赋予 *http.ServeMux 类型信息，确保跨函数/字段传递后仍可识别
 * - http.HandlerFunc(fn) 返回带有 ServeHTTP = fn 的适配器对象，确保中间件调用 next.ServeHTTP(w, r) 连通
 * @param context 框架调用上下文
 * @returns {Value | null} 建模结果值，不适用时返回 null
 */
export function processGoHttpServeMuxBuiltinCall(context: GoFrameworkCallContext): Value | null {
  const { scope, node, methodName, receiver, argvalues } = context
  if (!isGoNetHttpPackage(receiver)) return null

  if (methodName === 'NewServeMux') {
    const muxVal = new SymbolValue({
      sid: 'NewServeMux()',
      qid: '<global>.packageManager.net/http.NewServeMux()',
      type: 'CallExpression',
      loc: node.loc,
      ast: node,
      _skipRegister: true,
    })
    muxVal.rtype = SERVEMUX_PTR_RTYPE
    return muxVal
  }

  if (methodName === 'HandlerFunc' && argvalues.length >= 1) {
    return createHttpHandlerFuncAdapter(scope, node, argvalues[0])
  }

  return null
}

/**
 * 判断对象是否为 net/http.ServeMux 实例（支持 http.NewServeMux()、http.DefaultServeMux、*http.ServeMux 形参/字段与字面量）
 * @param value 待判断的符号值
 * @returns {boolean} 是否为 net/http.ServeMux 实例
 */
export function isGoHttpServeMuxValue(value: any): boolean {
  if (!value || typeof value !== 'object') return false
  const qid = getValueQid(value)
  if (
    /(^|\.)net\/http\.NewServeMux\(\)$/.test(qid) ||
    /(^|\.)net\/http\.DefaultServeMux(\.|$)/.test(qid) ||
    /(^|\.)net\/http\.ServeMux(<instance_|\.|$)/.test(qid)
  ) {
    return true
  }

  return hasServeMuxRtype([value.rtype, value.rtype?.definiteType, value.definiteType])
}

/**
 * 识别是否为 net/http 路由注册调用（包级 http.HandleFunc/Handle 或 ServeMux.HandleFunc/Handle）
 * @param calleeFClos 被调函数闭包或成员访问值
 * @param node 调用表达式 AST 节点
 * @returns {GoHttpRouteRegistrationKind | null} 路由注册类型，非路由注册时返回 null
 */
export function getGoHttpRouteRegistrationKind(calleeFClos: any, node?: any): GoHttpRouteRegistrationKind | null {
  if (!calleeFClos || typeof calleeFClos !== 'object') return null

  // 1. 包级调用：http.HandleFunc(...) / http.Handle(...)
  const calleeQid = getValueQid(calleeFClos)
  if (/(^|\.)net\/http\.HandleFunc$/.test(calleeQid)) return 'HandleFunc'
  if (/(^|\.)net\/http\.Handle$/.test(calleeQid)) return 'Handle'

  // 2. ServeMux 实例方法调用：mux.HandleFunc(...) / mux.Handle(...)
  const propName =
    calleeFClos.property?.name || (node?.callee?.type === 'MemberAccess' ? node.callee.property?.name : undefined)
  if (propName !== 'HandleFunc' && propName !== 'Handle') return null

  const receiver = calleeFClos.object ?? calleeFClos.parent ?? calleeFClos._this
  if (isGoHttpServeMuxValue(receiver)) {
    return propName
  }

  // 回退：检查 fclos 本身继承的 receiver rtype（例如 *http.ServeMux 形参上的 MemberAccess）
  if (hasServeMuxRtype([calleeFClos.rtype, calleeFClos.rtype?.definiteType])) {
    return propName
  }

  return null
}

const STD_HTTP_WRAPPER_SPECS: Array<{
  qidRe: RegExp
  sidRe: RegExp
  argIndex: number
  nextKind: GoHttpRouteRegistrationKind
}> = [
  { qidRe: /(^|\.)net\/http\.HandlerFunc\(/, sidRe: /^HandlerFunc\(/, argIndex: 0, nextKind: 'HandleFunc' },
  { qidRe: /(^|\.)net\/http\.StripPrefix\(/, sidRe: /^StripPrefix\(/, argIndex: 1, nextKind: 'Handle' },
  { qidRe: /(^|\.)net\/http\.TimeoutHandler\(/, sidRe: /^TimeoutHandler\(/, argIndex: 0, nextKind: 'Handle' },
]

/**
 * 解析未建模标准库包装调用中的底层 handler 参数
 * @param handlerArg CallExpression 形态的符号值
 * @returns {object | null} 提取出的内部 handler 参数及对应注册类型
 */
function unwrapStdHttpCallArg(handlerArg: any): { innerArg: any; nextKind: GoHttpRouteRegistrationKind } | null {
  if (handlerArg.vtype !== 'symbol' || handlerArg.type !== 'CallExpression' || !Array.isArray(handlerArg.arguments)) {
    return null
  }
  const qid = typeof handlerArg.qid === 'string' ? handlerArg.qid : ''
  const sid = typeof handlerArg.sid === 'string' ? handlerArg.sid : ''
  for (const spec of STD_HTTP_WRAPPER_SPECS) {
    if (spec.qidRe.test(qid) || spec.sidRe.test(sid)) {
      const innerArg = handlerArg.arguments[spec.argIndex]
      return innerArg ? { innerArg, nextKind: spec.nextKind } : null
    }
  }
  return null
}

/**
 * 从 HandleFunc / Handle 第二个参数中递归解析所有实际 HTTP handler 函数闭包：
 * - 直接函数/匿名闭包/中间件返回闭包（fclos）
 * - http.HandlerFunc(fn) 包装（含建模后 ObjectValue 与未建模 CallExpression SymbolValue）
 * - http.StripPrefix(prefix, h) / http.TimeoutHandler(h, ...) 包装
 * - 实现了 ServeHTTP(w, r) 的结构体实例（*T 或 T）
 * - UnionValue 分支合并
 * @param handlerArg 路由注册的 handler 参数
 * @param kind 路由注册类型（HandleFunc 或 Handle）
 * @param visited 循环引用访问集合
 * @returns {any[]} 提取出的 handler 函数闭包数组
 */
export function extractGoHttpHandlerFunctions(
  handlerArg: any,
  kind: GoHttpRouteRegistrationKind,
  visited: Set<any> = new Set()
): any[] {
  if (!handlerArg || typeof handlerArg !== 'object' || visited.has(handlerArg)) return []
  visited.add(handlerArg)

  if (handlerArg.vtype === 'union' && Array.isArray(handlerArg.value)) {
    return handlerArg.value.flatMap((item: any) => extractGoHttpHandlerFunctions(item, kind, visited))
  }

  if (handlerArg.vtype === 'fclos') {
    return [handlerArg]
  }

  const wrappedFn = handlerArg.misc_?.[GO_HTTP_HANDLER_FUNC_FIELD]
  if (wrappedFn) {
    return extractGoHttpHandlerFunctions(wrappedFn, 'HandleFunc', visited)
  }

  const serveHttpMethod =
    handlerArg.value?.ServeHTTP ?? handlerArg.members?.get?.('ServeHTTP') ?? handlerArg._field?.ServeHTTP
  if (serveHttpMethod) {
    return extractGoHttpHandlerFunctions(serveHttpMethod, 'HandleFunc', visited)
  }

  const unwrappedCall = unwrapStdHttpCallArg(handlerArg)
  if (unwrappedCall) {
    return extractGoHttpHandlerFunctions(unwrappedCall.innerArg, unwrappedCall.nextKind, visited)
  }

  return []
}

/**
 * 从调用参数提取路由模式字面量字符串
 * @param patternArg 路由模式参数符号值
 * @param patternAstNode 路由模式参数 AST 节点
 * @returns {string | null} 提取到的模式字符串
 */
function extractPatternLiteral(patternArg: any, patternAstNode: any): string | null {
  if (patternArg?.vtype === 'primitive' && typeof patternArg.value === 'string') {
    return patternArg.value
  }
  if (typeof patternArg?.rawValue === 'string') {
    return patternArg.rawValue
  }
  if (patternAstNode?.type === 'Literal' && typeof patternAstNode.value === 'string') {
    return patternAstNode.value
  }
  if (typeof patternArg?.sid === 'string' && (patternArg.sid.startsWith('"') || patternArg.sid.startsWith('`'))) {
    return patternArg.sid
  }
  return null
}

/**
 * 获取入口点关联函数的 AST 位置信息
 * @param entryPoint 入口点对象
 * @returns {any} AST 位置对象
 */
function getEntryPointAstLoc(entryPoint: any): any {
  return entryPoint?.entryPointSymVal?.ast?.node?.loc ?? entryPoint?.entryPointSymVal?.ast?.fdef?.loc
}

/**
 * 判断两个 AST 位置是否指向同一函数起始位置
 * @param leftLoc 位置 A
 * @param rightLoc 位置 B
 * @returns {boolean} 是否指向同一函数定义位置
 */
function isSameAstStartLoc(leftLoc: any, rightLoc: any): boolean {
  if (!leftLoc || !rightLoc) return false
  if (leftLoc.sourcefile && rightLoc.sourcefile && leftLoc.sourcefile !== rightLoc.sourcefile) {
    return false
  }
  if (typeof leftLoc.start?.line === 'number' && typeof rightLoc.start?.line === 'number') {
    const sameLine = leftLoc.start.line === rightLoc.start.line
    const leftCol = leftLoc.start.column
    const rightCol = rightLoc.start.column
    if (typeof leftCol === 'number' && typeof rightCol === 'number') {
      return sameLine && leftCol === rightCol
    }
    return sameLine
  }
  return JSON.stringify(leftLoc) === JSON.stringify(rightLoc)
}

/**
 * 判断两个入口点是否具有相同的 filePath + functionName（用于无 AST 位置信息的入口去重）
 * @param existing 已有入口点
 * @param candidate 候选入口点
 * @returns {boolean} 是否为同一命名入口
 */
function isSameNamedEntryPoint(existing: any, candidate: any): boolean {
  if (!candidate.filePath || !candidate.functionName) return false
  if (existing.filePath !== candidate.filePath || existing.functionName !== candidate.functionName) {
    return false
  }
  return !(
    existing.funcReceiverType &&
    candidate.funcReceiverType &&
    existing.funcReceiverType !== candidate.funcReceiverType
  )
}

/**
 * 在已有 analyzer.entryPoints 中查找与候选入口匹配的既有条目，避免重复入队执行
 * @param entryPoints 已有入口点列表
 * @param candidate 候选入口点
 * @param candidateLoc 候选入口点 AST 位置
 * @returns {any} 匹配到的已有入口点，未找到时返回 null
 */
function findExistingEntryPoint(entryPoints: any[], candidate: any, candidateLoc: any): any {
  for (const existing of entryPoints) {
    if (!existing || typeof existing !== 'object') continue
    if (existing.entryPointSymVal && existing.entryPointSymVal === candidate.entryPointSymVal) {
      return existing
    }
    const existingLoc = getEntryPointAstLoc(existing)
    if (isSameAstStartLoc(existingLoc, candidateLoc)) {
      return existing
    }
    if (!existingLoc && isSameNamedEntryPoint(existing, candidate)) {
      return existing
    }
  }
  return null
}

/**
 * 将单个 handler 闭包去重注册到 analyzer.entryPoints，若已存在则仅补充路由元数据
 * @param analyzer Go 分析器实例
 * @param handlerFclos handler 函数闭包
 * @param parsedPattern 解析后的路由模式
 * @param processedRouteRegistry 本轮分析已处理路由注册去重集合
 * @returns {number} 新增入口数量（0 或 1）
 */
function registerOrEnrichServeMuxEntryPoint(
  analyzer: any,
  handlerFclos: any,
  parsedPattern: Go122RoutePattern | null,
  processedRouteRegistry: Set<string>
): number {
  const loc = handlerFclos?.ast?.node?.loc ?? handlerFclos?.ast?.fdef?.loc
  if (!loc) return 0
  const hash = JSON.stringify(loc)
  if (processedRouteRegistry.has(hash)) return 0

  processedRouteRegistry.add(hash)
  const entryPoint = completeEntryPoint(handlerFclos)
  const existingEntryPoint = findExistingEntryPoint(analyzer.entryPoints, entryPoint, loc)
  if (existingEntryPoint) {
    existingEntryPoint.framework = existingEntryPoint.framework || 'net/http'
    if (parsedPattern && !existingEntryPoint.routePattern) {
      existingEntryPoint.routePattern = parsedPattern
    }
    return 0
  }

  entryPoint.framework = 'net/http'
  if (parsedPattern) {
    entryPoint.routePattern = parsedPattern
  }
  analyzer.entryPoints.push(entryPoint)
  return 1
}

/**
 * 在 GoHttpTaintChecker.triggerAtFunctionCallBefore 中采集 Go net/http ServeMux 路由入口点。
 * 注意：不整体污染 *http.Request 参数，保持 r.Context() 洁净，由字段/方法级 source（如 r.PathValue / r.FormValue / r.URL）精确引入污点。
 * @param analyzer Go 分析器实例
 * @param _scope 当前作用域
 * @param node 函数调用 AST 节点
 * @param _state 分析状态
 * @param calleeFClos 被调函数闭包
 * @param argvalues 调用参数值数组
 * @param processedRouteRegistry 本轮分析已处理路由注册去重集合
 * @returns {number} 本次新采集的 entrypoint 数量
 */
export function collectGoHttpServeMuxEntryPoints(
  analyzer: any,
  _scope: Scope,
  node: CallExpression,
  _state: State,
  calleeFClos: any,
  argvalues: any[],
  processedRouteRegistry: Set<string>
): number {
  if (Config.entryPointMode === 'ONLY_CUSTOM') return 0
  if (!analyzer || !Array.isArray(analyzer.entryPoints) || !Array.isArray(argvalues) || argvalues.length < 2) {
    return 0
  }

  const kind = getGoHttpRouteRegistrationKind(calleeFClos, node)
  if (!kind) return 0

  const rawPattern = extractPatternLiteral(argvalues[0], node?.arguments?.[0])
  const parsedPattern = parseGo122RoutePattern(rawPattern)
  const handlerFclosList = extractGoHttpHandlerFunctions(argvalues[1], kind)

  let collectedCount = 0
  for (const handlerFclos of handlerFclosList) {
    collectedCount += registerOrEnrichServeMuxEntryPoint(analyzer, handlerFclos, parsedPattern, processedRouteRegistry)
  }
  return collectedCount
}
