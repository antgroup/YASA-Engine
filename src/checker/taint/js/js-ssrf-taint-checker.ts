/* eslint-disable import/no-commonjs */
import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import type {
  AssignmentExpression,
  BaseNode,
  BinaryExpression,
  CallExpression,
  CompileUnit,
  Identifier,
  IfStatement,
  Literal,
  MemberAccess,
  NewExpression,
  Node,
  ObjectExpression,
  UnaryExpression,
  VariableDeclaration,
} from '../../../types/uast'

const JsTaintChecker = require('./js-taint-checker')
const Config = require('../../../config')
const CommonUtil = require('../../../util/common-util')
const AstUtil = require('../../../util/ast-util')
const IntroduceTaint = require('../common-kit/source-util')
const { getOrBuildCallInfo } = require('../common-kit/call-info-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

const CHECKER_ID = 'taint_flow_js_ssrf'
const CHECKER_DESC = 'Server-Side Request Forgery (CWE-918)'
const JS_ANALYZER_NAME = 'JavaScriptAnalyzer'
const TAINT_TAG_PRIMARY = 'JS_INPUT'
const TAINT_TAG_EXPRESS = 'EXPRESS_INPUT'
const SINK_ATTRIBUTE_SSRF = 'NodejsSSRF,CWE-918'

const NODE_IDENTIFIER = 'Identifier'
const NODE_LITERAL = 'Literal'
const NODE_MEMBER = 'MemberAccess'
const NODE_CALL = 'CallExpression'
const NODE_NEW = 'NewExpression'
const NODE_BINARY = 'BinaryExpression'
const NODE_UNARY = 'UnaryExpression'
const NODE_OBJECT = 'ObjectExpression'
const NODE_VAR_DECL = 'VariableDeclaration'
const NODE_ASSIGN = 'AssignmentExpression'
const NODE_IF = 'IfStatement'
const NODE_FUNC_DEF = 'FunctionDefinition'
const NODE_COMPILE_UNIT = 'CompileUnit'
const NODE_SCOPED = 'ScopedStatement'
const NODE_SEQUENCE = 'Sequence'

const SAFE_HTTP_PROTOCOLS = new Set(['http:', 'https:'])
const SAFE_PATH_ENCODERS = new Set(['encodeURIComponent', 'Number', 'parseInt', 'parseFloat'])
const NUMERIC_COERCION_CALLS = new Set(['Number', 'parseInt', 'parseFloat'])
const URL_TAINTED_PROPS = new Set(['href', 'origin', 'protocol', 'host', 'hostname'])
const URL_STRINGIFY_METHODS = new Set(['toString', 'toJSON'])
const AXIOS_URL_FIRST_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options'])
const AXIOS_NO_BODY_METHODS = new Set(['get', 'delete', 'head', 'options'])
const GOT_URL_FIRST_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'stream'])
const HTTP_MODULES = new Set(['http', 'https', 'node:http', 'node:https'])
const HTTP_METHODS = new Set(['get', 'request'])
const UNDICI_METHODS = new Set(['fetch', 'request', 'stream', 'pipeline'])
const FETCH_GLOBAL_RECEIVERS = new Set(['globalThis', 'window', 'global', 'self'])
const BROWSER_PAGE_NAMES = new Set(['page', 'frame', 'popup', 'tab'])
const CURL_RECEIVERS = new Set(['ctx', 'this.ctx', 'app', 'this.app'])
const EXIT_STMT_TYPES = new Set(['ReturnStatement', 'ThrowStatement', 'BreakStatement', 'ContinueStatement'])
const AST_SKIP_KEYS = new Set(['parent', '_meta', 'loc'])

const DEFAULT_SOURCE_PATHS = [
  'req.query',
  'req.body',
  'req.params',
  'req.headers',
  'req.cookies',
  'req.url',
  'request.query',
  'request.body',
  'request.params',
  'request.headers',
  'ctx.query',
  'ctx.queries',
  'ctx.params',
  'ctx.request.body',
  'ctx.request.query',
  'ctx.headers',
  'this.ctx.query',
  'this.ctx.params',
  'this.ctx.request.body',
  'process.argv',
  'location.search',
  'location.hash',
  'input.url',
  'input.targetUrl',
  'input.webhook',
  'args.url',
  'args.targetUrl',
]

const CONSTANT_ORIGIN_WITH_DELIMITER_RE = /^https?:\/\/[A-Za-z0-9.-]+(?::\d+)?([/?#].*)$/
const CONSTANT_HTTP_ORIGIN_RE = /^https?:\/\/[A-Za-z0-9.-]+(?::\d+)?(\/.*)?$/

interface TaintCarrier {
  vtype?: string
  sid?: string
  qid?: string
  raw_value?: unknown
  value?: Record<string, unknown>
  _field?: Record<string, unknown>
  members?: Map<string, TaintCarrier>
  misc_?: Record<string, unknown>
  taint?: {
    isTainted?: boolean
    isTaintedRec?: boolean
    containsTag?: (tag: string) => boolean
    copyFrom?: (src: unknown) => void
    clear?: () => void
  }
}

interface CallArgEntry {
  index: number
  value?: TaintCarrier
  node?: Node
}

interface CallstackFrameLike {
  vtype?: string
  ast?: { node?: BaseNode; fdef?: BaseNode }
}

interface EvalStateLike {
  callstack?: CallstackFrameLike[]
  callsites?: unknown
}

interface MemberEvalInfo {
  res?: TaintCarrier
}

interface NewAfterInfo {
  fclos?: TaintCarrier
  ret?: TaintCarrier
  callInfo?: CallInfo
}

interface CallBeforeInfo {
  fclos?: TaintCarrier
  callInfo?: CallInfo
}

interface CallAfterInfo {
  fclos?: TaintCarrier
  ret?: TaintCarrier
  callInfo?: CallInfo
}

interface FindingWithTrace {
  trace?: Array<{ line?: unknown }>
}

interface AnalyzerLike {
  entryPoints?: unknown[]
  topScope?: unknown
  fileManager?: Record<string, { astNode?: CompileUnit } | string>
  symbolTable?: Map<string, { ast?: { node?: CompileUnit } }>
}

interface SinkCandidate {
  sinkRule: string
  value: TaintCarrier | undefined
  expr: Node | undefined
}

interface UrlBindingInfo {
  rawVarName?: string
  rawExpr?: Node
  baseExpr?: Node
}

interface LocalBindings {
  varInitializers: Map<string, Node>
  urlVars: Map<string, UrlBindingInfo>
  allowlistLiterals: Map<string, string[]>
}

interface UrlGuardFacts {
  hasStrictHostGuard: boolean
  hasSafeProtocolGuard: boolean
}

interface DominatingGuard {
  cond: Node
  whenTrue: boolean
}

const EMPTY_URL_FACTS: UrlGuardFacts = {
  hasStrictHostGuard: false,
  hasSafeProtocolGuard: false,
}

/**
 * 判断节点是否为 Identifier
 * @param node - 待检查的 AST 节点
 * @returns {boolean} 是否为 Identifier
 */
function isIdentifierNode(node: BaseNode | undefined): node is Identifier {
  return node?.type === NODE_IDENTIFIER
}

/**
 * 判断节点是否为 Literal
 * @param node - 待检查的 AST 节点
 * @returns {boolean} 是否为 Literal
 */
function isLiteralNode(node: BaseNode | undefined): node is Literal {
  return node?.type === NODE_LITERAL
}

/**
 * 判断节点是否为 MemberAccess
 * @param node - 待检查的 AST 节点
 * @returns {boolean} 是否为 MemberAccess
 */
function isMemberNode(node: BaseNode | undefined): node is MemberAccess {
  return node?.type === NODE_MEMBER
}

/**
 * 判断节点是否为 CallExpression
 * @param node - 待检查的 AST 节点
 * @returns {boolean} 是否为 CallExpression
 */
function isCallNode(node: BaseNode | undefined): node is CallExpression {
  return node?.type === NODE_CALL
}

/**
 * 判断节点是否为 NewExpression
 * @param node - 待检查的 AST 节点
 * @returns {boolean} 是否为 NewExpression
 */
function isNewNode(node: BaseNode | undefined): node is NewExpression {
  return node?.type === NODE_NEW
}

/**
 * 判断节点是否为 ObjectExpression
 * @param node - 待检查的 AST 节点
 * @returns {boolean} 是否为 ObjectExpression
 */
function isObjectExprNode(node: BaseNode | undefined): node is ObjectExpression {
  return node?.type === NODE_OBJECT
}

/**
 * 提取属性键节点对应的字符串名称
 * @param key - 属性或成员键节点
 * @returns {string | undefined} 归一化属性名
 */
function extractPropertyKeyName(key: BaseNode | undefined): string | undefined {
  if (isIdentifierNode(key)) return key.name
  if (isLiteralNode(key)) return String(key.value)
  return undefined
}

/**
 * 判断符号值是否携带当前检查器支持的污点标签
 * @param val - 待检查的符号值
 * @returns {string | undefined} 命中的污点标签名
 */
function detectActiveTaintTag(val: TaintCarrier | undefined): string | undefined {
  if (!val?.taint) return undefined
  if (val.misc_?.ssrfSafeConstantOrigin === true || val.misc_?.ssrfNumericSanitized === true) {
    return undefined
  }
  if (val.taint.containsTag?.(TAINT_TAG_PRIMARY)) return TAINT_TAG_PRIMARY
  if (val.taint.containsTag?.(TAINT_TAG_EXPRESS)) return TAINT_TAG_EXPRESS
  if (val.taint.isTaintedRec) return TAINT_TAG_PRIMARY
  return undefined
}

/**
 * 安全读取 ObjectValue 上的具名属性（不触发惰性创建）
 * @param obj - 目标对象符号值
 * @param propName - 属性名称
 * @returns {TaintCarrier | undefined} 属性对应的符号值
 */
function readObjectField(obj: TaintCarrier | undefined, propName: string): TaintCarrier | undefined {
  if (!obj || typeof obj !== 'object') return undefined
  if (obj.members instanceof Map && obj.members.has(propName)) {
    return obj.members.get(propName)
  }
  if (obj._field && Object.prototype.hasOwnProperty.call(obj._field, propName)) {
    return obj._field[propName] as TaintCarrier
  }
  if (obj.value && typeof obj.value === 'object' && Object.prototype.hasOwnProperty.call(obj.value, propName)) {
    return obj.value[propName] as TaintCarrier
  }
  return undefined
}

/**
 * 从 ObjectExpression AST 节点中提取指定属性的值节点
 * @param objExpr - 对象字面量节点
 * @param propName - 属性名称
 * @returns {Node | undefined} 属性值 AST 节点
 */
function readObjectExprProp(objExpr: Node | undefined, propName: string): Node | undefined {
  if (!isObjectExprNode(objExpr)) return undefined
  const props = (objExpr as unknown as { properties?: Array<{ key?: Node; value?: Node }> }).properties
  if (!Array.isArray(props)) return undefined
  const matched = props.find((prop) => extractPropertyKeyName(prop?.key) === propName)
  return matched?.value
}

/**
 * 提取 CallInfo 与 AST 调用节点的位置参数列表
 * @param node - 调用或构造 AST 节点
 * @param callInfo - 引擎构造的调用参数信息
 * @returns {CallArgEntry[]} 归一化位置参数数组
 */
function extractPositionalArgs(node: CallExpression | NewExpression, callInfo: CallInfo | undefined): CallArgEntry[] {
  const astArgs = Array.isArray(node.arguments) ? node.arguments : []
  const rawArgs = (callInfo as { callArgs?: { args?: CallArgEntry[] } } | undefined)?.callArgs?.args ?? []
  const count = Math.max(astArgs.length, rawArgs.length)
  const result: CallArgEntry[] = []
  for (let i = 0; i < count; i++) {
    const matched = rawArgs.find((entry) => entry.index === i) ?? rawArgs[i]
    result.push({
      index: i,
      value: matched?.value,
      node: astArgs[i] ?? (matched?.node as Node | undefined),
    })
  }
  return result
}

/**
 * 从属性或元素值节点列表中提取纯字符串常量集合
 * @param nodes - 待提取的值节点列表
 * @returns {string[] | undefined} 若全部为字符串字面量则返回字符串数组
 */
function collectAllStringLiterals(nodes: Array<Node | undefined>): string[] | undefined {
  const items: string[] = []
  for (const node of nodes) {
    if (!isLiteralNode(node) || typeof node.value !== 'string') return undefined
    items.push(node.value)
  }
  return items
}

/**
 * 提取数组字面量或 `new Set([...])` 中的全部字符串常量列表
 * @param expr - 待提取的 AST 表达式
 * @returns {string[] | undefined} 若全部元素均为字符串字面量则返回该列表
 */
function extractConstantStringCollection(expr: Node | undefined): string[] | undefined {
  if (!expr) return undefined
  if (isNewNode(expr) && isIdentifierNode(expr.callee) && expr.callee.name === 'Set') {
    return extractConstantStringCollection(expr.arguments?.[0])
  }
  if (isObjectExprNode(expr)) {
    const props = (expr as unknown as { properties?: Array<{ value?: Node }> }).properties ?? []
    return collectAllStringLiterals(props.map((p) => p?.value))
  }
  const tupleElements = (expr as unknown as { elements?: Node[] }).elements
  if (Array.isArray(tupleElements)) {
    return collectAllStringLiterals(tupleElements)
  }
  return undefined
}

/**
 * 展开字符串加法拼接表达式树并过滤模板字面量产生的空字符串节点
 * @param expr - 待展开的 AST 表达式
 * @param bindings - 当前作用域变量绑定表
 * @param depth - 递归深度计数
 * @returns {Node[]} 按拼接顺序排列的子表达式列表
 */
function flattenStringConcatParts(expr: Node | undefined, bindings: LocalBindings, depth = 0): Node[] {
  if (!expr || depth > 6) return []
  if (isIdentifierNode(expr)) {
    const init = bindings.varInitializers.get(expr.name)
    if (init && init !== expr) {
      return flattenStringConcatParts(init, bindings, depth + 1)
    }
  }
  if (expr.type === NODE_BINARY && (expr as BinaryExpression).operator === '+') {
    const bin = expr as BinaryExpression
    return [
      ...flattenStringConcatParts(bin.left, bindings, depth + 1),
      ...flattenStringConcatParts(bin.right, bindings, depth + 1),
    ]
  }
  if (isLiteralNode(expr) && expr.value === '') return []
  return [expr]
}

/**
 * 判断动态表达式是否被安全的路径单段编码或数值强转包裹
 * @param expr - 动态拼接子表达式
 * @param bindings - 局部变量绑定表
 * @returns {boolean} 是否无法注入协议、主机或路径分隔符
 */
function isSafeEncodedSegmentExpr(expr: Node | undefined, bindings: LocalBindings): boolean {
  if (!expr) return false
  if (isLiteralNode(expr)) return true
  if (isIdentifierNode(expr)) {
    const init = bindings.varInitializers.get(expr.name)
    return Boolean(init && init !== expr && isSafeEncodedSegmentExpr(init, bindings))
  }
  if (!isCallNode(expr)) return false
  const { callee } = expr
  if (isIdentifierNode(callee) && SAFE_PATH_ENCODERS.has(callee.name)) return true
  if (isMemberNode(callee) && isIdentifierNode(callee.object) && callee.object.name === 'Number') {
    return isIdentifierNode(callee.property) && NUMERIC_COERCION_CALLS.has(callee.property.name)
  }
  return false
}

/**
 * 判断相对路径前缀是否绝不可能在 `new URL(rel, base)` 中覆盖 `base` 的协议与主机
 * @param prefix - 相对路径起始常量字符串
 * @returns {boolean} 是否为安全的非协议相对路径前缀
 */
function isNonOverridingRelativePrefix(prefix: string): boolean {
  if (prefix.startsWith('?') || prefix.startsWith('#') || prefix.startsWith('./')) {
    return prefix.length >= 1
  }
  return prefix.startsWith('/') && prefix.length >= 2 && prefix[1] !== '/' && prefix[1] !== '\\'
}

/**
 * 解析 `new URL(rel, base)` 的第二个参数是否为合法常量 HTTP/HTTPS Origin
 * @param baseExpr - `base` 参数 AST 节点
 * @param bindings - 局部变量绑定表
 * @returns {boolean} 是否为合法常量 HTTP/HTTPS 基础地址
 */
function hasValidConstantHttpBase(baseExpr: Node | undefined, bindings: LocalBindings): boolean {
  if (!baseExpr) return false
  const resolved = isIdentifierNode(baseExpr) ? (bindings.varInitializers.get(baseExpr.name) ?? baseExpr) : baseExpr
  return isLiteralNode(resolved) && typeof resolved.value === 'string' && CONSTANT_HTTP_ORIGIN_RE.test(resolved.value)
}

/**
 * 判断相对路径表达式在传入 `new URL(relPath, constantBase)` 时是否无法覆盖 `constantBase` 的 Origin
 * @param pathExpr - `new URL` 的第 0 个参数
 * @param baseExpr - `new URL` 的第 1 个参数
 * @param bindings - 局部变量绑定表
 * @returns {boolean} 是否锁定为常量基础 Origin
 */
function isSafeNewUrlWithConstantBase(
  pathExpr: Node | undefined,
  baseExpr: Node | undefined,
  bindings: LocalBindings
): boolean {
  if (!pathExpr || !hasValidConstantHttpBase(baseExpr, bindings)) return false
  if (isSafeEncodedSegmentExpr(pathExpr, bindings)) return true
  const parts = flattenStringConcatParts(pathExpr, bindings)
  const first = parts[0]
  if (!isLiteralNode(first) || typeof first.value !== 'string') return false
  return isNonOverridingRelativePrefix(first.value)
}

/**
 * 判断 `URL` 对象构造、引用或 `.toString()` 调用是否关联到安全的常量基础 Origin
 * @param expr - 待检查的 URL 表达式
 * @param bindings - 局部变量绑定表
 * @returns {boolean} 是否关联安全常量 Origin 的 `URL` 实例
 */
function isSafeParsedUrlRefExpr(expr: Node, bindings: LocalBindings): boolean {
  if (isNewNode(expr) && isIdentifierNode(expr.callee) && expr.callee.name === 'URL') {
    return isSafeNewUrlWithConstantBase(expr.arguments?.[0], expr.arguments?.[1], bindings)
  }
  if (isIdentifierNode(expr)) {
    const info = bindings.urlVars.get(expr.name)
    return Boolean(info && isSafeNewUrlWithConstantBase(info.rawExpr, info.baseExpr, bindings))
  }
  if (isCallNode(expr) && isMemberNode(expr.callee) && isIdentifierNode(expr.callee.object)) {
    const method = extractPropertyKeyName(expr.callee.property) ?? ''
    const info = URL_STRINGIFY_METHODS.has(method) ? bindings.urlVars.get(expr.callee.object.name) : undefined
    return Boolean(info && isSafeNewUrlWithConstantBase(info.rawExpr, info.baseExpr, bindings))
  }
  return false
}

/**
 * 提取拼接片段列表头部的连续常量字符串与首个动态片段下标
 * @param parts - 展开后的拼接子项列表
 * @returns {{ prefix: string; firstDynamicIdx: number }} 前缀字符串及首个动态位置
 */
function splitLeadingConstantPrefix(parts: Node[]): { prefix: string; firstDynamicIdx: number } {
  let prefix = ''
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i]
    if (isLiteralNode(part) && (typeof part.value === 'string' || typeof part.value === 'number')) {
      prefix += String(part.value)
    } else {
      return { prefix, firstDynamicIdx: i }
    }
  }
  return { prefix, firstDynamicIdx: parts.length }
}

/**
 * 判断 URL 表达式是否拥有不可覆盖的常量可信 Origin（如固定域名后仅拼接 `?` 查询参数或编码路径段）
 * @param expr - 待评估的 URL AST 表达式
 * @param bindings - 局部变量绑定表
 * @returns {boolean} 是否在语法结构上锁定为常量 Origin
 */
function isConstantOriginSafeUrlExpr(expr: Node | undefined, bindings: LocalBindings): boolean {
  if (!expr) return false
  if (isLiteralNode(expr) && typeof expr.value === 'string') return true
  if (isSafeParsedUrlRefExpr(expr, bindings)) return true

  const parts = flattenStringConcatParts(expr, bindings)
  if (parts.length === 0) return false
  const { prefix, firstDynamicIdx } = splitLeadingConstantPrefix(parts)
  if (firstDynamicIdx === parts.length) return true

  const match = CONSTANT_ORIGIN_WITH_DELIMITER_RE.exec(prefix)
  if (!match) return false
  const suffixAfterHost = match[1]
  if (suffixAfterHost.includes('?') || suffixAfterHost.includes('#')) return true
  return parts.slice(firstDynamicIdx).every((part) => isSafeEncodedSegmentExpr(part, bindings))
}

/**
 * 解析调用点接收者与方法名称
 * @param callee - 调用表达式的 callee 节点
 * @returns {{ receiverName: string; methodName: string }} 归一化的调用标识信息
 */
function parseCalleeNames(callee: Node | undefined): { receiverName: string; methodName: string } {
  if (isIdentifierNode(callee)) {
    return { receiverName: '', methodName: callee.name }
  }
  if (isMemberNode(callee)) {
    const methodName = extractPropertyKeyName(callee.property) ?? ''
    const receiverName = isIdentifierNode(callee.object)
      ? callee.object.name
      : String(AstUtil.prettyPrint(callee.object) || '').trim()
    return { receiverName, methodName }
  }
  return { receiverName: '', methodName: '' }
}

/**
 * 判断符号值或接收者是否具有指定模块导入证据
 * @param fclos - 被调函数闭包对象
 * @param modules - 目标模块集合
 * @returns {boolean} 是否来自目标模块
 */
function hasFclosModuleHint(fclos: TaintCarrier | undefined, modules: Set<string>): boolean {
  const text = [fclos?.qid, fclos?.sid].filter((item): item is string => typeof item === 'string').join(' ')
  for (const mod of modules) {
    if (text === mod || text.includes(`${mod}.`) || text.includes(`.${mod}`)) return true
  }
  return false
}

/**
 * 判断参数值是否为普通配置对象字面量（排除 `new URL(...)` 实例）
 * @param arg - 位置参数项
 * @returns {boolean} 是否应按配置对象解析属性
 */
function isConfigObjectArg(arg: CallArgEntry | undefined): boolean {
  if (!arg || arg.value?.misc_?.ssrfUrlInstance === true) return false
  if (isObjectExprNode(arg.node)) return true
  return arg.value?.vtype === 'object' && !isNewNode(arg.node)
}

/**
 * 从配置对象参数（如 `axios.request(config)` 或 `http.request(opts)`）中提取 URL/Host 候选属性
 * @param arg - 配置对象参数项
 * @param sinkRule - 匹配的 sink 签名
 * @param propNames - 需提取的 URL/Host 属性名列表
 * @returns {SinkCandidate[]} 候选检查项列表
 */
function extractConfigPropCandidates(arg: CallArgEntry, sinkRule: string, propNames: string[]): SinkCandidate[] {
  const candidates: SinkCandidate[] = []
  for (const prop of propNames) {
    const propVal = readObjectField(arg.value, prop)
    const propExpr = readObjectExprProp(arg.node, prop)
    if (propVal !== undefined || propExpr !== undefined) {
      candidates.push({ sinkRule, value: propVal, expr: propExpr })
    }
  }
  return candidates
}

/**
 * 处理首参可为 URL 或配置对象、次参可附带 base/prefix 配置的通用 HTTP 客户端调用
 * @param args - 位置参数数组
 * @param sinkRule - sink 签名
 * @param primaryProps - 首参为配置对象时需检查的属性列表
 * @param secondaryBaseProp - 次参为配置对象时需检查的基地址属性名
 * @returns {SinkCandidate[]} 候选检查项列表
 */
function buildUrlOrConfigCandidates(
  args: CallArgEntry[],
  sinkRule: string,
  primaryProps: string[],
  secondaryBaseProp: string
): SinkCandidate[] {
  const first = args[0]
  if (!first) return []
  if (isConfigObjectArg(first)) {
    return extractConfigPropCandidates(first, sinkRule, primaryProps)
  }
  const list: SinkCandidate[] = [{ sinkRule, value: first.value, expr: first.node }]
  if (isConfigObjectArg(args[1])) {
    list.push(...extractConfigPropCandidates(args[1], sinkRule, [secondaryBaseProp]))
  }
  return list
}

/**
 * 识别 `fetch` / `undici` 系列调用并返回仅针对 URL 首参的候选检查项
 * @param receiverName - 调用接收者名称
 * @param methodName - 调用方法名称
 * @param args - 位置参数列表
 * @returns {SinkCandidate[] | undefined} 命中时返回候选列表
 */
function matchFetchOrUndiciSink(
  receiverName: string,
  methodName: string,
  args: CallArgEntry[]
): SinkCandidate[] | undefined {
  const isGlobalFetch =
    (receiverName === '' && (methodName === 'fetch' || methodName === 'nodeFetch')) ||
    (FETCH_GLOBAL_RECEIVERS.has(receiverName) && methodName === 'fetch')
  const isUndiciCall = receiverName === 'undici' && UNDICI_METHODS.has(methodName)
  if (!isGlobalFetch && !isUndiciCall) return undefined

  const sinkRule = receiverName ? `${receiverName}.${methodName}` : methodName
  const first = args[0]
  if (!first) return []
  if (isConfigObjectArg(first)) {
    return extractConfigPropCandidates(first, sinkRule, ['url', 'href', 'origin'])
  }
  return [{ sinkRule, value: first.value, expr: first.node }]
}

/**
 * 识别 `axios` 系列调用并严格限定检查 URL 与 baseURL（跳过 POST data body / headers / params）
 * @param receiverName - 调用接收者名称
 * @param methodName - 调用方法名称
 * @param args - 位置参数列表
 * @param isAxiosInstance - 接收者是否为 `axios.create()` 实例
 * @returns {SinkCandidate[] | undefined} 命中时返回候选列表
 */
function matchAxiosSink(
  receiverName: string,
  methodName: string,
  args: CallArgEntry[],
  isAxiosInstance: boolean
): SinkCandidate[] | undefined {
  const isDirectAxios = receiverName === '' && methodName === 'axios'
  const isAxiosMember = receiverName === 'axios' || isAxiosInstance
  if (isDirectAxios || (isAxiosMember && methodName === 'request')) {
    const sinkRule = isDirectAxios ? 'axios' : `${receiverName || 'axios'}.request`
    return buildUrlOrConfigCandidates(args, sinkRule, ['url', 'baseURL'], 'baseURL')
  }
  if (!isAxiosMember || !AXIOS_URL_FIRST_METHODS.has(methodName)) return undefined

  const sinkRule = `${receiverName || 'axios'}.${methodName}`
  const first = args[0]
  const list: SinkCandidate[] = first ? [{ sinkRule, value: first.value, expr: first.node }] : []
  const configArg = AXIOS_NO_BODY_METHODS.has(methodName) ? args[1] : args[2]
  if (isConfigObjectArg(configArg)) {
    list.push(...extractConfigPropCandidates(configArg, sinkRule, ['baseURL']))
  }
  return list
}

/**
 * 识别 `got` 系列调用并仅检查 URL 与 `prefixUrl`
 * @param receiverName - 接收者名称
 * @param methodName - 方法名
 * @param args - 位置参数列表
 * @returns {SinkCandidate[] | undefined} 命中时返回候选列表
 */
function matchGotSink(receiverName: string, methodName: string, args: CallArgEntry[]): SinkCandidate[] | undefined {
  const isDirectGot = receiverName === '' && methodName === 'got'
  const isGotMember = receiverName === 'got' && GOT_URL_FIRST_METHODS.has(methodName)
  if (!isDirectGot && !isGotMember) return undefined
  const sinkRule = isDirectGot ? 'got' : `got.${methodName}`
  return buildUrlOrConfigCandidates(args, sinkRule, ['url', 'prefixUrl'], 'prefixUrl')
}

/**
 * 识别 Node 原生 `http`/`https` 的 `get`/`request` 调用
 * @param receiverName - 接收者名称
 * @param methodName - 方法名
 * @param args - 位置参数列表
 * @param fclos - 函数闭包
 * @returns {SinkCandidate[] | undefined} 命中时返回候选列表
 */
function matchNodeHttpSink(
  receiverName: string,
  methodName: string,
  args: CallArgEntry[],
  fclos: TaintCarrier | undefined
): SinkCandidate[] | undefined {
  const isModuleReceiver = HTTP_MODULES.has(receiverName)
  const isDirectImport = receiverName === '' && hasFclosModuleHint(fclos, HTTP_MODULES)
  if (!HTTP_METHODS.has(methodName) || (!isModuleReceiver && !isDirectImport)) return undefined

  const sinkRule = receiverName ? `${receiverName}.${methodName}` : `http.${methodName}`
  const first = args[0]
  if (!first) return []
  if (isConfigObjectArg(first)) {
    return extractConfigPropCandidates(first, sinkRule, ['hostname', 'host', 'href', 'protocol'])
  }
  const list: SinkCandidate[] = [{ sinkRule, value: first.value, expr: first.node }]
  if (isConfigObjectArg(args[1])) {
    list.push(...extractConfigPropCandidates(args[1], sinkRule, ['hostname', 'host', 'protocol']))
  }
  return list
}

/**
 * 识别 Puppeteer/Playwright `page.goto(url)` 与 Egg `ctx.curl(url)` 调用
 * @param receiverName - 接收者名称
 * @param methodName - 方法名
 * @param args - 位置参数列表
 * @param isBrowserPage - 接收者是否标记为浏览器 Page 实例
 * @returns {SinkCandidate[] | undefined} 命中时返回候选列表
 */
function matchBrowserOrCurlSink(
  receiverName: string,
  methodName: string,
  args: CallArgEntry[],
  isBrowserPage: boolean
): SinkCandidate[] | undefined {
  const isPageReceiver = isBrowserPage || BROWSER_PAGE_NAMES.has(receiverName) || receiverName.endsWith('Page')
  if (methodName === 'goto' && isPageReceiver) {
    const first = args[0]
    return first ? [{ sinkRule: `${receiverName || 'page'}.goto`, value: first.value, expr: first.node }] : []
  }
  if (methodName === 'curl' && CURL_RECEIVERS.has(receiverName)) {
    const first = args[0]
    return first ? [{ sinkRule: `${receiverName}.curl`, value: first.value, expr: first.node }] : []
  }
  return undefined
}

/**
 * 判断语句块是否包含无条件退出的控制流（`return` / `throw` / `break` / `continue`）
 * @param stmt - 待检查语句节点
 * @returns {boolean} 执行该分支后是否必定不会继续执行后续兄弟语句
 */
function isUnconditionalExitStmt(stmt: BaseNode | undefined): boolean {
  if (!stmt) return false
  if (EXIT_STMT_TYPES.has(stmt.type)) return true
  if (stmt.type === NODE_SCOPED) {
    const { body } = stmt as unknown as { body?: BaseNode[] }
    return Array.isArray(body) && body.some((item) => isUnconditionalExitStmt(item))
  }
  if (stmt.type === NODE_SEQUENCE) {
    const exprs = (stmt as unknown as { expressions?: BaseNode[] }).expressions
    return Array.isArray(exprs) && exprs.some((item) => isUnconditionalExitStmt(item))
  }
  if (stmt.type === NODE_IF) {
    const ifNode = stmt as IfStatement
    return isUnconditionalExitStmt(ifNode.consequent) && isUnconditionalExitStmt(ifNode.alternative ?? undefined)
  }
  return false
}

/**
 * 回溯父节点映射表构建从 root 到 target 的 AST 祖先链
 * @param target - 目标调用节点
 * @param parentMap - 子节点到父 AST 节点的映射表
 * @returns {BaseNode[]} 从外包根到 target 的节点数组
 */
function reconstructAstSpine(target: BaseNode, parentMap: Map<BaseNode, BaseNode>): BaseNode[] {
  const chain: BaseNode[] = [target]
  let cur: BaseNode | undefined = parentMap.get(target)
  while (cur) {
    chain.push(cur)
    cur = parentMap.get(cur)
  }
  chain.reverse()
  return chain
}

/**
 * 将当前记录或数组中的直接子对象入栈，并在遇到具名 AST 节点时登记父指针
 * @param container - 当前扫描的记录或数组
 * @param currentAstParent - 当前最近的外层 AST 节点
 * @param stack - 待扫描栈
 * @param parentMap - 父指针映射
 */
function enqueueSpineChildren(
  container: unknown,
  currentAstParent: BaseNode,
  stack: Array<{ item: unknown; astParent: BaseNode }>,
  parentMap: Map<BaseNode, BaseNode>
): void {
  if (Array.isArray(container)) {
    for (const child of container) {
      if (child && typeof child === 'object') {
        stack.push({ item: child, astParent: currentAstParent })
      }
    }
    return
  }
  const rec = container as Record<string, unknown>
  for (const [key, val] of Object.entries(rec)) {
    if (AST_SKIP_KEYS.has(key) || !val || typeof val !== 'object') continue
    const childRec = val as Record<string, unknown>
    if (typeof childRec.type === 'string' && !parentMap.has(val as BaseNode)) {
      parentMap.set(val as BaseNode, currentAstParent)
    }
    stack.push({ item: val, astParent: currentAstParent })
  }
}

/**
 * 判断运行期对象是否为具名 UAST 节点（非数组且具有字符串 `type` 字段）
 * @param item - 待检查对象
 * @returns {boolean} 是否为 UAST 节点
 */
function isNamedAstRecord(item: unknown): item is BaseNode {
  if (!item || typeof item !== 'object' || Array.isArray(item)) return false
  return typeof (item as { type?: unknown }).type === 'string'
}

/**
 * 处理祖先搜索栈中的单个候选节点并决定是否匹配成功或继续扩展子节点
 * @param item - 当前候选节点
 * @param astParent - 外层父 AST 节点
 * @param root - 搜索起始根节点
 * @param target - 搜索目标节点
 * @param stack - 待访问栈
 * @param parentMap - 父指针映射表
 * @returns {boolean} 是否已命中 target
 */
function expandSpineCandidate(
  item: object,
  astParent: BaseNode,
  root: BaseNode,
  target: BaseNode,
  stack: Array<{ item: unknown; astParent: BaseNode }>,
  parentMap: Map<BaseNode, BaseNode>
): boolean {
  const isNestedAst = isNamedAstRecord(item) && item !== root
  if (isNestedAst && !parentMap.has(item)) {
    parentMap.set(item, astParent)
  }
  if (item === target) return true
  if (isNestedAst && item.type === NODE_FUNC_DEF) return false
  const nextParent = isNamedAstRecord(item) ? item : astParent
  enqueueSpineChildren(item, nextParent, stack, parentMap)
  return false
}

/**
 * 在外层函数或编译单元 AST 中向下迭代搜索到达目标调用节点的祖先路径（不跨越无关嵌套函数）
 * @param root - 起始函数或编译单元节点
 * @param target - 目标 sink 调用节点
 * @returns {BaseNode[] | undefined} 从 root 到 target 的节点链
 */
function findAstSpineToTarget(root: BaseNode | undefined, target: BaseNode): BaseNode[] | undefined {
  if (!root) return undefined
  const parentMap = new Map<BaseNode, BaseNode>()
  const visited = new Set<unknown>()
  const stack: Array<{ item: unknown; astParent: BaseNode }> = [{ item: root, astParent: root }]

  while (stack.length > 0) {
    const { item, astParent } = stack.pop()!
    if (!item || typeof item !== 'object' || visited.has(item)) continue
    visited.add(item)
    if (expandSpineCandidate(item, astParent, root, target, stack, parentMap)) {
      return reconstructAstSpine(target, parentMap)
    }
  }
  return undefined
}

/**
 * 展开语句列表（打平 UAST 生成的顶层 `Sequence` 包装节点）
 * @param items - 原始语句数组
 * @returns {BaseNode[]} 打平后的语句数组
 */
function flattenStatementList(items: BaseNode[]): BaseNode[] {
  const flat: BaseNode[] = []
  for (const item of items) {
    if (item?.type === NODE_SEQUENCE) {
      const exprs = (item as unknown as { expressions?: BaseNode[] }).expressions
      if (Array.isArray(exprs)) {
        flat.push(...flattenStatementList(exprs))
        continue
      }
    }
    if (item) flat.push(item)
  }
  return flat
}

/**
 * 检查子树是否包含指定的祖先链节点
 * @param subtree - 待检查的子树根节点
 * @param spineNode - 祖先链上的节点
 * @returns {boolean} 是否包含
 */
function subtreeContainsNode(subtree: unknown, spineNode: BaseNode): boolean {
  if (!subtree || typeof subtree !== 'object') return false
  if (subtree === spineNode) return true
  if (Array.isArray(subtree)) {
    return subtree.some((item) => subtreeContainsNode(item, spineNode))
  }
  const rec = subtree as Record<string, unknown>
  if (rec.type === NODE_SEQUENCE) {
    return subtreeContainsNode(rec.expressions, spineNode)
  }
  return false
}

/**
 * 提取块级容器节点（`ScopedStatement`/`CompileUnit`/`Sequence`）内的原始语句数组
 * @param node - 容器 AST 节点
 * @returns {BaseNode[] | undefined} 子语句数组
 */
function extractContainerStatements(node: BaseNode): BaseNode[] | undefined {
  if (node.type === NODE_SCOPED) return (node as unknown as { body?: BaseNode[] }).body
  if (node.type === NODE_COMPILE_UNIT) return (node as CompileUnit).body
  if (node.type === NODE_SEQUENCE) return (node as unknown as { expressions?: BaseNode[] }).expressions
  return undefined
}

/**
 * 从包裹目标节点的 `IfStatement` 中提取对应的分支极性守卫
 * @param ifStmt - 外包 IfStatement
 * @param nextSpineNode - 祖先链下一跳节点
 * @returns {DominatingGuard | undefined} 命中的分支条件
 */
function extractEnclosingIfGuard(ifStmt: IfStatement, nextSpineNode: BaseNode): DominatingGuard | undefined {
  if (ifStmt.consequent === nextSpineNode || subtreeContainsNode(ifStmt.consequent, nextSpineNode)) {
    return { cond: ifStmt.test, whenTrue: true }
  }
  if (
    ifStmt.alternative &&
    (ifStmt.alternative === nextSpineNode || subtreeContainsNode(ifStmt.alternative, nextSpineNode))
  ) {
    return { cond: ifStmt.test, whenTrue: false }
  }
  return undefined
}

/**
 * 从先序兄弟语句中的早退 `IfStatement`（如 `if (bad) throw/return`）提取取反守卫条件
 * @param stmts - 打平后的同级语句列表
 * @param limit - 当前语句所在下标上界
 * @returns {DominatingGuard[]} 早退守卫条件列表
 */
function extractPrecedingEarlyExitGuards(stmts: BaseNode[], limit: number): DominatingGuard[] {
  const guards: DominatingGuard[] = []
  for (let j = 0; j < limit; j++) {
    const sibling = stmts[j]
    if (sibling.type !== NODE_IF) continue
    const ifSib = sibling as IfStatement
    const thenExits = isUnconditionalExitStmt(ifSib.consequent)
    const elseExits = isUnconditionalExitStmt(ifSib.alternative ?? undefined)
    if (thenExits && !elseExits) {
      guards.push({ cond: ifSib.test, whenTrue: false })
    } else if (!thenExits && elseExits) {
      guards.push({ cond: ifSib.test, whenTrue: true })
    }
  }
  return guards
}

/**
 * 从祖先链中收集所有在 sink 调用点处必然成立的前置条件表达式
 * @param spine - 从外层函数到 sink 节点的 AST 祖先链
 * @returns {DominatingGuard[]} 支配该 sink 的有效条件列表
 */
function collectDominatingConditions(spine: BaseNode[]): DominatingGuard[] {
  const guards: DominatingGuard[] = []
  for (let i = 0; i < spine.length - 1; i++) {
    const curr = spine[i]
    const next = spine[i + 1]
    if (curr.type === NODE_IF) {
      const branchGuard = extractEnclosingIfGuard(curr as IfStatement, next)
      if (branchGuard) guards.push(branchGuard)
      continue
    }
    const rawList = extractContainerStatements(curr)
    if (!Array.isArray(rawList)) continue
    const stmts = flattenStatementList(rawList)
    const idx = stmts.findIndex((s) => s === next || spine.includes(s))
    const limit = idx >= 0 ? idx : stmts.length
    guards.push(...extractPrecedingEarlyExitGuards(stmts, limit))
  }
  return guards
}

/**
 * 记录单个局部变量或常量的初始化右值与 `new URL(...)` 解析信息
 * @param bindings - 绑定表
 * @param varName - 变量名
 * @param rhs - 初始化或赋值右值
 */
function recordSingleBinding(bindings: LocalBindings, varName: string, rhs: Node | undefined): void {
  if (!varName || !rhs) return
  bindings.varInitializers.set(varName, rhs)
  const collection = extractConstantStringCollection(rhs)
  if (collection) {
    bindings.allowlistLiterals.set(varName, collection)
  }
  if (isNewNode(rhs) && isIdentifierNode(rhs.callee) && rhs.callee.name === 'URL') {
    const arg0 = rhs.arguments?.[0]
    const arg1 = rhs.arguments?.[1]
    const rawVarName = isIdentifierNode(arg0) ? arg0.name : undefined
    bindings.urlVars.set(varName, { rawVarName, rawExpr: arg0, baseExpr: arg1 })
  }
}

/**
 * 检查单个 AST 记录节点是否为变量声明或赋值并写入绑定表
 * @param bindings - 绑定表
 * @param rec - 当前 AST 记录对象
 */
function extractBindingFromRecord(bindings: LocalBindings, rec: Record<string, unknown>): void {
  if (rec.type === NODE_VAR_DECL) {
    const decl = rec as unknown as VariableDeclaration
    if (isIdentifierNode(decl.id) && decl.init) {
      recordSingleBinding(bindings, decl.id.name, decl.init)
    }
  } else if (rec.type === NODE_ASSIGN) {
    const assign = rec as unknown as AssignmentExpression
    if (isIdentifierNode(assign.left) && assign.right) {
      recordSingleBinding(bindings, assign.left.name, assign.right)
    }
  }
}

/**
 * 将记录节点的有效子对象压入待扫描栈
 * @param rec - 当前记录对象
 * @param stack - 遍历栈
 */
function pushChildObjectsToStack(rec: Record<string, unknown>, stack: unknown[]): void {
  for (const [k, v] of Object.entries(rec)) {
    if (!AST_SKIP_KEYS.has(k) && v && typeof v === 'object') {
      stack.push(v)
    }
  }
}

/**
 * 扫描单个作用域 AST 节点内位于 `sinkLine` 之前的变量绑定（不深入嵌套子函数）
 * @param bindings - 局部绑定表
 * @param root - 待扫描的作用域根节点
 * @param sinkLine - sink 所在行号上界
 */
function scanScopeForBindings(bindings: LocalBindings, root: BaseNode | undefined, sinkLine: number): void {
  if (!root) return
  const stack: unknown[] = [root]
  const visited = new Set<unknown>()
  while (stack.length > 0) {
    const cur = stack.pop()
    if (!cur || typeof cur !== 'object' || visited.has(cur)) continue
    visited.add(cur)
    if (Array.isArray(cur)) {
      stack.push(...cur)
      continue
    }
    const rec = cur as Record<string, unknown>
    if (cur !== root && rec.type === NODE_FUNC_DEF) continue
    const line = (rec.loc as BaseNode['loc'] | undefined)?.start?.line ?? 0
    if (sinkLine > 0 && line > sinkLine) continue
    extractBindingFromRecord(bindings, rec)
    pushChildObjectsToStack(rec, stack)
  }
}

/**
 * 扫描编译单元与当前函数中的变量初始化绑定、`new URL(...)` 解析映射及常量白名单集合
 * @param unitAst - 文件级 CompileUnit 节点
 * @param funcAst - 当前函数节点
 * @param sinkLine - 当前 sink 所在行号
 * @returns {LocalBindings} 提取到的局部与模块级绑定信息
 */
function collectLocalBindings(
  unitAst: CompileUnit | undefined,
  funcAst: BaseNode | undefined,
  sinkLine: number
): LocalBindings {
  const bindings: LocalBindings = {
    varInitializers: new Map(),
    urlVars: new Map(),
    allowlistLiterals: new Map(),
  }
  scanScopeForBindings(bindings, unitAst, sinkLine)
  if (funcAst && funcAst !== unitAst) {
    scanScopeForBindings(bindings, funcAst, sinkLine)
  }
  return bindings
}

/**
 * 从 URL 参数表达式中提取直接引用的接收者或标识符名
 * @param expr - URL 参数表达式
 * @returns {string | undefined} 关联的变量标识符名称
 */
function extractPrimaryReferencedVarName(expr: Node | undefined): string | undefined {
  if (isIdentifierNode(expr)) return expr.name
  if (isMemberNode(expr) && isIdentifierNode(expr.object)) return expr.object.name
  if (isCallNode(expr) && isMemberNode(expr.callee) && isIdentifierNode(expr.callee.object)) {
    return expr.callee.object.name
  }
  return undefined
}

/**
 * 提取与目标 URL 表达式关联的所有 `new URL(...)` 解析变量名
 * @param expr - sink 处的 URL 参数表达式
 * @param value - sink 处的符号值
 * @param bindings - 局部绑定表
 * @returns {Set<string>} 关联的 `URL` 实例变量名集合
 */
function resolveAssociatedParsedUrlVars(
  expr: Node | undefined,
  value: TaintCarrier | undefined,
  bindings: LocalBindings
): Set<string> {
  const result = new Set<string>()
  const taggedVar = value?.misc_?.ssrfUrlVarName
  if (typeof taggedVar === 'string' && taggedVar.length > 0) {
    result.add(taggedVar)
  }
  const refName = extractPrimaryReferencedVarName(expr)
  if (refName && bindings.urlVars.has(refName)) {
    result.add(refName)
  }
  const rawName = isIdentifierNode(expr) ? expr.name : undefined
  const exprText = expr ? String(AstUtil.prettyPrint(expr) || '').trim() : ''
  for (const [urlVar, info] of bindings.urlVars.entries()) {
    const sameRawVar = Boolean(rawName && info.rawVarName === rawName)
    const sameRawText = Boolean(
      exprText && info.rawExpr && String(AstUtil.prettyPrint(info.rawExpr) || '').trim() === exprText
    )
    if (sameRawVar || sameRawText) {
      result.add(urlVar)
    }
  }
  return result
}

/**
 * 检查表达式是否为针对受控 `URL` 实例特定属性的访问（如 `u.hostname`、`u.protocol`、`u.origin`）
 * @param node - 待检查表达式
 * @param parsedUrlVars - 关联的 `URL` 变量名集合
 * @returns {string | undefined} 命中的属性名
 */
function matchParsedUrlProperty(node: Node | undefined, parsedUrlVars: Set<string>): string | undefined {
  if (!isMemberNode(node) || !isIdentifierNode(node.object) || !isIdentifierNode(node.property)) {
    return undefined
  }
  return parsedUrlVars.has(node.object.name) ? node.property.name : undefined
}

/**
 * 判断二元比较运算符在给定条件极性下是否等价于正向相等断言
 * @param operator - 二元运算符
 * @param whenTrue - 条件极性
 * @returns {boolean} 是否等价于 `===` / `==` 成立
 */
function isEffectiveEqualityAssertion(operator: string, whenTrue: boolean): boolean {
  if (operator === '===' || operator === '==') return whenTrue
  if (operator === '!==' || operator === '!=') return !whenTrue
  return false
}

/**
 * 根据 `URL` 属性与对侧比较值计算主机或协议守卫事实
 * @param prop - 命中的 `URL` 属性名
 * @param other - 比较对侧表达式
 * @returns {UrlGuardFacts} 提取到的守卫事实
 */
function evaluateUrlPropEqualityTarget(prop: string, other: Node): UrlGuardFacts {
  if (prop === 'protocol') {
    const isSafeProto = isLiteralNode(other) && typeof other.value === 'string' && SAFE_HTTP_PROTOCOLS.has(other.value)
    return { hasStrictHostGuard: false, hasSafeProtocolGuard: isSafeProto }
  }
  if (prop === 'hostname' || prop === 'host') {
    const isNonEmptyStr = isLiteralNode(other) && typeof other.value === 'string' && other.value.length > 0
    return { hasStrictHostGuard: isNonEmptyStr || isIdentifierNode(other), hasSafeProtocolGuard: false }
  }
  if (prop === 'origin') {
    const isSafeOrigin =
      isLiteralNode(other) && typeof other.value === 'string' && CONSTANT_HTTP_ORIGIN_RE.test(other.value)
    return { hasStrictHostGuard: isSafeOrigin, hasSafeProtocolGuard: isSafeOrigin }
  }
  return EMPTY_URL_FACTS
}

/**
 * 评估二元相等/不等表达式提供的 URL 主机或协议守卫事实
 * @param bin - 二元表达式节点
 * @param parsedUrlVars - 关联的 `URL` 实例变量集合
 * @param whenTrue - 该表达式在 sink 处是否为真
 * @returns {UrlGuardFacts} 提取的守卫事实
 */
function evaluateEqualityUrlGuard(bin: BinaryExpression, parsedUrlVars: Set<string>, whenTrue: boolean): UrlGuardFacts {
  if (!isEffectiveEqualityAssertion(bin.operator, whenTrue)) return EMPTY_URL_FACTS
  const leftProp = matchParsedUrlProperty(bin.left, parsedUrlVars)
  if (leftProp) return evaluateUrlPropEqualityTarget(leftProp, bin.right)
  const rightProp = matchParsedUrlProperty(bin.right, parsedUrlVars)
  if (rightProp) return evaluateUrlPropEqualityTarget(rightProp, bin.left)
  return EMPTY_URL_FACTS
}

/**
 * 解析白名单容器表达式关联的字符串字面量列表
 * @param receiver - 容器表达式
 * @param bindings - 绑定表
 * @returns {string[] | undefined} 常量元素列表
 */
function resolveAllowlistItems(receiver: Node, bindings: LocalBindings): string[] | undefined {
  const inlineItems = extractConstantStringCollection(receiver)
  if (inlineItems) return inlineItems
  return isIdentifierNode(receiver) ? bindings.allowlistLiterals.get(receiver.name) : undefined
}

/**
 * 根据集合元素与被检查的 `URL` 属性名判定白名单成员守卫事实
 * @param prop - `URL` 属性名
 * @param receiver - 白名单容器节点
 * @param items - 解析到的常量集合元素
 * @param parsedUrlVars - 关联的 `URL` 变量名集合
 * @returns {UrlGuardFacts} 提取的守卫事实
 */
function evaluateUrlPropMembershipTarget(
  prop: string,
  receiver: Node,
  items: string[] | undefined,
  parsedUrlVars: Set<string>
): UrlGuardFacts {
  const hasNonEmptyItems = Array.isArray(items) && items.length > 0
  if (prop === 'protocol') {
    const allSafe = hasNonEmptyItems && items.every((p) => SAFE_HTTP_PROTOCOLS.has(p))
    return { hasStrictHostGuard: false, hasSafeProtocolGuard: allSafe }
  }
  if (prop === 'hostname' || prop === 'host') {
    const validNamedSet = isIdentifierNode(receiver) && !parsedUrlVars.has(receiver.name)
    return { hasStrictHostGuard: hasNonEmptyItems || validNamedSet, hasSafeProtocolGuard: false }
  }
  if (prop === 'origin') {
    const allHttp = hasNonEmptyItems && items.every((o) => CONSTANT_HTTP_ORIGIN_RE.test(o))
    return { hasStrictHostGuard: allHttp, hasSafeProtocolGuard: allHttp }
  }
  return EMPTY_URL_FACTS
}

/**
 * 评估白名单集合成员检查（如 `ALLOWED_HOSTS.includes(u.hostname)`、`SAFE_PROTOCOLS.has(u.protocol)`）提供的守卫事实
 * @param callExpr - 调用表达式节点
 * @param parsedUrlVars - 关联的 `URL` 实例变量集合
 * @param bindings - 局部与模块常量绑定表
 * @param whenTrue - 该调用在 sink 处是否为真
 * @returns {UrlGuardFacts} 提取的守卫事实
 */
function evaluateMembershipUrlGuard(
  callExpr: CallExpression,
  parsedUrlVars: Set<string>,
  bindings: LocalBindings,
  whenTrue: boolean
): UrlGuardFacts {
  if (!whenTrue || !isMemberNode(callExpr.callee)) return EMPTY_URL_FACTS
  const method = extractPropertyKeyName(callExpr.callee.property)
  if (method !== 'includes' && method !== 'has') return EMPTY_URL_FACTS

  const prop = matchParsedUrlProperty(callExpr.arguments?.[0], parsedUrlVars)
  const receiver = callExpr.callee.object
  if (!prop || matchParsedUrlProperty(receiver, parsedUrlVars)) return EMPTY_URL_FACTS

  const items = resolveAllowlistItems(receiver, bindings)
  return evaluateUrlPropMembershipTarget(prop, receiver, items, parsedUrlVars)
}

/**
 * 合并逻辑与/逻辑或两侧子表达式的 URL 守卫事实
 * @param left - 左子式事实
 * @param right - 右子式事实
 * @param isConjunctive - 在当前极性下是否为合取（两者同时成立）
 * @returns {UrlGuardFacts} 合并后的守卫事实
 */
function mergeLogicalUrlFacts(left: UrlGuardFacts, right: UrlGuardFacts, isConjunctive: boolean): UrlGuardFacts {
  if (isConjunctive) {
    return {
      hasStrictHostGuard: left.hasStrictHostGuard || right.hasStrictHostGuard,
      hasSafeProtocolGuard: left.hasSafeProtocolGuard || right.hasSafeProtocolGuard,
    }
  }
  return {
    hasStrictHostGuard: left.hasStrictHostGuard && right.hasStrictHostGuard,
    hasSafeProtocolGuard: left.hasSafeProtocolGuard && right.hasSafeProtocolGuard,
  }
}

/**
 * 基于德摩根定律递归求值布尔条件表达式在 `whenTrue` 极性下蕴含的 URL 主机与协议守卫事实
 * @param cond - 条件 AST 表达式
 * @param parsedUrlVars - 关联的 `URL` 实例变量集合
 * @param bindings - 常量与变量绑定表
 * @param whenTrue - 条件极性（true 表示条件成立，false 表示条件不成立）
 * @returns {UrlGuardFacts} 证明成立的守卫事实
 */
function extractGuardFactsFromCondition(
  cond: Node | undefined,
  parsedUrlVars: Set<string>,
  bindings: LocalBindings,
  whenTrue: boolean
): UrlGuardFacts {
  if (!cond || parsedUrlVars.size === 0) return EMPTY_URL_FACTS
  if (cond.type === NODE_UNARY && (cond as UnaryExpression).operator === '!') {
    return extractGuardFactsFromCondition((cond as UnaryExpression).argument, parsedUrlVars, bindings, !whenTrue)
  }
  if (cond.type === NODE_BINARY) {
    const bin = cond as BinaryExpression
    if (bin.operator === '&&' || bin.operator === '||') {
      const left = extractGuardFactsFromCondition(bin.left, parsedUrlVars, bindings, whenTrue)
      const right = extractGuardFactsFromCondition(bin.right, parsedUrlVars, bindings, whenTrue)
      const isConjunctive = (bin.operator === '&&' && whenTrue) || (bin.operator === '||' && !whenTrue)
      return mergeLogicalUrlFacts(left, right, isConjunctive)
    }
    return evaluateEqualityUrlGuard(bin, parsedUrlVars, whenTrue)
  }
  if (isCallNode(cond)) {
    return evaluateMembershipUrlGuard(cond, parsedUrlVars, bindings, whenTrue)
  }
  return EMPTY_URL_FACTS
}

/**
 * 检查单个 AST 记录是否将目标表达式赋值给具名标识符变量
 * @param rec - AST 记录对象
 * @param targetExpr - 待匹配的右值节点
 * @returns {string | undefined} 绑定的左值变量名
 */
function matchAssignedVarFromRecord(rec: Record<string, unknown>, targetExpr: BaseNode): string | undefined {
  if (rec.type === NODE_VAR_DECL && rec.init === targetExpr && isIdentifierNode(rec.id as BaseNode)) {
    return (rec.id as Identifier).name
  }
  if (rec.type === NODE_ASSIGN && rec.right === targetExpr && isIdentifierNode(rec.left as BaseNode)) {
    return (rec.left as Identifier).name
  }
  return undefined
}

/**
 * 从调用栈帧中定位覆盖指定源文件与行号的最内层函数 AST 节点
 * @param frames - 调用栈帧列表
 * @param node - 目标 AST 节点
 * @returns {BaseNode | undefined} 命中的函数定义节点
 */
function findEnclosingAstFromCallstack(frames: CallstackFrameLike[], node: BaseNode): BaseNode | undefined {
  const targetFile = node.loc?.sourcefile
  const targetLine = node.loc?.start?.line ?? 0
  for (let i = frames.length - 1; i >= 0; i--) {
    const candidate = frames[i]?.ast?.fdef ?? frames[i]?.ast?.node
    const loc = candidate?.loc
    if (!candidate || !loc) continue
    const sameFile = !targetFile || !loc.sourcefile || loc.sourcefile === targetFile
    const inRange = targetLine >= (loc.start?.line ?? 0) && targetLine <= (loc.end?.line ?? 0)
    if (sameFile && inRange) return candidate
  }
  return undefined
}

/**
 * JavaScript / TypeScript URL 主机守卫与协议走私感知 SSRF 污点分析检查器（CWE-918）
 */
class JsSsrfTaintChecker extends JsTaintChecker {
  private readonly reportedKeys = new Set<string>()

  /**
   * 构造 JS SSRF 污点检查器并初始化内置默认输入源
   * @param resultManager - 分析结果管理器
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.desc = CHECKER_DESC
    this.ensureDefaultTaintSources()
  }

  /**
   * 确保在未提供外部规则文件时自动注入标准 Web / CLI 污点源配置
   */
  private ensureDefaultTaintSources(): void {
    this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
    const existing: Array<{ path?: string; scopeFile?: string; scopeFunc?: string }> = Array.isArray(
      this.checkerRuleConfigContent.sources.TaintSource
    )
      ? this.checkerRuleConfigContent.sources.TaintSource
      : []
    const seenPaths = new Set(existing.map((item) => item?.path).filter(Boolean))
    for (const srcPath of DEFAULT_SOURCE_PATHS) {
      if (!seenPaths.has(srcPath)) {
        existing.push({ path: srcPath, scopeFile: 'all', scopeFunc: 'all' })
      }
    }
    this.checkerRuleConfigContent.sources.TaintSource = existing
    this.sourceScope = { complete: false, value: [], fillLineValues: [] }
    CommonUtil.initSourceScope(this.sourceScope, existing)
  }

  /**
   * 分析开始钩子：重置去重缓存并注册入口点与污点源标签
   * @param analyzer - JavaScript 分析器实例
   * @param scope - 作用域
   * @param node - AST 节点
   * @param state - 状态
   * @param info - 附加信息
   */
  triggerAtStartOfAnalyze(analyzer: AnalyzerLike, scope: unknown, node: unknown, state: unknown, info: unknown): void {
    if (Config.analyzer !== JS_ANALYZER_NAME) return
    this.reportedKeys.clear()
    this.entryPoints = []
    super.triggerAtStartOfAnalyze(analyzer, scope, node, state, info)
  }

  /**
   * 成员访问钩子：补齐无前缀 qid 的默认污点源标记，并将受污染 `new URL(...)` 的属性污点传播到 `href`/`origin` 等成员
   * @param analyzer - 分析器实例
   * @param scope - 作用域
   * @param node - MemberAccess 节点
   * @param state - 执行状态
   * @param info - 求值结果信息
   */
  triggerAtMemberAccess(
    analyzer: unknown,
    scope: unknown,
    node: MemberAccess,
    state: unknown,
    info: MemberEvalInfo
  ): void {
    if (Config.analyzer !== JS_ANALYZER_NAME) return
    super.triggerAtMemberAccess(analyzer, scope, node, state, info)
    const res = info?.res
    if (!res) return

    const printed = String(AstUtil.prettyPrint(node) || '').trim()
    if (!detectActiveTaintTag(res)) {
      const matchedSource = DEFAULT_SOURCE_PATHS.some(
        (src) => printed === src || printed.startsWith(`${src}.`) || printed.startsWith(`${src}[`)
      )
      if (matchedSource) {
        IntroduceTaint.markTaintSource(res, { path: node, kind: TAINT_TAG_PRIMARY })
        return
      }
    }

    const propName = isIdentifierNode(node.property) ? node.property.name : ''
    if (URL_TAINTED_PROPS.has(propName)) {
      this.propagateUrlMemberAccess(scope, node.object, res)
    }
  }

  /**
   * 构造器调用后钩子：精细建模 `new URL(input, base?)` 与 `new Request(url, init?)` 的污点与常量 Origin 属性
   * @param analyzer - 分析器实例
   * @param scope - 当前作用域
   * @param node - NewExpression 节点
   * @param state - 执行状态
   * @param info - 构造调用信息
   */
  triggerAtNewExprAfter(
    analyzer: AnalyzerLike,
    scope: unknown,
    node: NewExpression,
    state: EvalStateLike,
    info: NewAfterInfo
  ): void {
    if (Config.analyzer !== JS_ANALYZER_NAME) return
    const callInfo = getOrBuildCallInfo(info)
    const args = extractPositionalArgs(node, callInfo)
    const calleeName = isIdentifierNode(node.callee) ? node.callee.name : ''

    if (calleeName === 'URL' && info?.ret) {
      this.modelUrlConstructor(analyzer, node, state, args, info.ret)
      return
    }
    if (calleeName === 'Request' && info?.ret) {
      this.modelRequestConstructor(analyzer, node, state, args, info.ret)
      return
    }
    super.triggerAtNewExprAfter(analyzer, scope, node, state, info)
  }

  /**
   * 函数调用前钩子：针对 HTTP 客户端与无头浏览器导航执行参数位精确与主机/协议守卫感知的 SSRF 检测
   * @param analyzer - 分析器实例
   * @param scope - 当前作用域
   * @param node - CallExpression 节点
   * @param state - 执行状态
   * @param info - 函数调用信息
   */
  triggerAtFunctionCallBefore(
    analyzer: AnalyzerLike,
    scope: unknown,
    node: CallExpression,
    state: EvalStateLike,
    info: CallBeforeInfo
  ): void {
    if (Config.analyzer !== JS_ANALYZER_NAME) return
    const { fclos, callInfo } = info
    const funcCallArgTaintSource = this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(
      (fclos as { object?: unknown } | undefined)?.object,
      node,
      callInfo,
      funcCallArgTaintSource
    )

    const candidates = this.resolveSsrfSinkCandidates(scope, node, fclos, callInfo)
    if (candidates !== undefined) {
      for (const candidate of candidates) {
        this.evaluateAndReportCandidate(analyzer, scope, node, state, fclos, candidate)
      }
      return
    }
    this.checkSinkAtFunctionCall(node, fclos, callInfo, state)
    this.checkByFieldMatch(node, fclos, callInfo, scope, state)
  }

  /**
   * 函数调用后钩子：处理 `axios.create`、`browser.newPage`、`urlObj.toString()` 与数值强转函数传播
   * @param analyzer - 分析器实例
   * @param scope - 当前作用域
   * @param node - CallExpression 节点
   * @param state - 执行状态
   * @param info - 调用返回信息
   */
  triggerAtFunctionCallAfter(
    analyzer: unknown,
    scope: unknown,
    node: CallExpression,
    state: unknown,
    info: CallAfterInfo
  ): void {
    if (Config.analyzer !== JS_ANALYZER_NAME) return
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    const ret = info?.ret
    if (!ret) return

    const { receiverName, methodName } = parseCalleeNames(node.callee)
    if (receiverName === '' && NUMERIC_COERCION_CALLS.has(methodName)) {
      ret.misc_ = { ...(ret.misc_ || {}), ssrfNumericSanitized: true }
      ret.taint?.clear?.()
      return
    }
    if (receiverName === 'axios' && methodName === 'create') {
      ret.misc_ = { ...(ret.misc_ || {}), isAxiosInstance: true }
      return
    }
    if (methodName === 'newPage') {
      ret.misc_ = { ...(ret.misc_ || {}), isBrowserPage: true }
      return
    }
    if (URL_STRINGIFY_METHODS.has(methodName) && isMemberNode(node.callee)) {
      this.propagateUrlStringifyCall(scope, node.callee.object, ret)
    }
  }

  /**
   * 将受污染 `URL` 实例的污点与关联变量名传播到属性读取结果上
   * @param scope - 当前作用域
   * @param receiverNode - 属性访问接收者节点
   * @param res - 属性求值结果
   */
  private propagateUrlMemberAccess(scope: unknown, receiverNode: Node, res: TaintCarrier): void {
    const objVal = this.lookupScopeIdentifierValue(scope, receiverNode)
    const donor = (objVal?.misc_?.ssrfTaintDonor as TaintCarrier | undefined) ?? objVal
    if (objVal?.misc_?.ssrfUrlInstance === true && donor?.taint && detectActiveTaintTag(donor)) {
      res.taint?.copyFrom?.(donor.taint)
      res.misc_ = { ...(res.misc_ || {}), ssrfUrlVarName: objVal.misc_?.ssrfUrlVarName }
    }
  }

  /**
   * 将 `URL` 实例的常量安全标记或污点轨迹传播到 `toString()` / `toJSON()` 返回值
   * @param scope - 当前作用域
   * @param receiverNode - 调用接收者节点
   * @param ret - 调用返回值
   */
  private propagateUrlStringifyCall(scope: unknown, receiverNode: Node, ret: TaintCarrier): void {
    const objVal = this.lookupScopeIdentifierValue(scope, receiverNode)
    if (objVal?.misc_?.ssrfSafeConstantOrigin === true) {
      ret.misc_ = { ...(ret.misc_ || {}), ssrfSafeConstantOrigin: true }
      ret.taint?.clear?.()
      return
    }
    const donor = (objVal?.misc_?.ssrfTaintDonor as TaintCarrier | undefined) ?? objVal
    if (objVal?.misc_?.ssrfUrlInstance === true && donor?.taint && detectActiveTaintTag(donor)) {
      ret.taint?.copyFrom?.(donor.taint)
      ret.misc_ = { ...(ret.misc_ || {}), ssrfUrlVarName: objVal.misc_?.ssrfUrlVarName }
    }
  }

  /**
   * 建模 `new URL(input, base?)`：若具备不可覆盖常量 base 则标记安全，否则保留污点轨迹与实例变量映射
   * @param analyzer - 分析器实例
   * @param node - NewExpression 节点
   * @param state - 执行状态
   * @param args - 位置参数列表
   * @param ret - 构造返回值
   */
  private modelUrlConstructor(
    analyzer: AnalyzerLike,
    node: NewExpression,
    state: EvalStateLike,
    args: CallArgEntry[],
    ret: TaintCarrier
  ): void {
    const unitAst = this.findCompileUnit(analyzer, node)
    const funcAst = this.findEnclosingFuncOrUnit(analyzer, node, state)
    const bindings = collectLocalBindings(unitAst, funcAst, node.loc?.start?.line ?? 0)
    const arg0 = args[0]
    const arg1 = args[1]

    if (isSafeNewUrlWithConstantBase(arg0?.node, arg1?.node, bindings)) {
      ret.misc_ = { ...(ret.misc_ || {}), ssrfUrlInstance: true, ssrfSafeConstantOrigin: true }
      ret.taint?.clear?.()
      return
    }

    if (arg0?.value && detectActiveTaintTag(arg0.value)) {
      if (arg0.value.taint) {
        ret.taint?.copyFrom?.(arg0.value.taint)
      }
      const assignedVarName = this.findAssignedVariableName(funcAst, node)
      ret.misc_ = {
        ...(ret.misc_ || {}),
        ssrfUrlInstance: true,
        ssrfTaintDonor: arg0.value,
        ssrfUrlVarName: assignedVarName,
      }
    }
  }

  /**
   * 建模 `new Request(url, init?)`：仅将首参 `url` 的污点传播到 Request 对象，忽略 `init.body` 与 `init.headers`
   * @param analyzer - 分析器实例
   * @param node - NewExpression 节点
   * @param state - 执行状态
   * @param args - 位置参数列表
   * @param ret - 构造返回值
   */
  private modelRequestConstructor(
    analyzer: AnalyzerLike,
    node: NewExpression,
    state: EvalStateLike,
    args: CallArgEntry[],
    ret: TaintCarrier
  ): void {
    const unitAst = this.findCompileUnit(analyzer, node)
    const funcAst = this.findEnclosingFuncOrUnit(analyzer, node, state)
    const bindings = collectLocalBindings(unitAst, funcAst, node.loc?.start?.line ?? 0)
    const arg0 = args[0]
    if (!arg0?.value || !detectActiveTaintTag(arg0.value) || isConstantOriginSafeUrlExpr(arg0.node, bindings)) {
      ret.taint?.clear?.()
      ret.misc_ = { ...(ret.misc_ || {}), ssrfSafeConstantOrigin: true }
      return
    }
    if (arg0.value.taint) {
      ret.taint?.copyFrom?.(arg0.value.taint)
    }
  }

  /**
   * 根据调用签名匹配内置 SSRF sink 并提取待检查的精确 URL/Host 参数候选列表
   * @param scope - 当前作用域
   * @param node - CallExpression 节点
   * @param fclos - 被调函数闭包
   * @param callInfo - 调用参数信息
   * @returns {SinkCandidate[] | undefined} 命中内置 SSRF sink 时返回候选数组，否则返回 undefined
   */
  private resolveSsrfSinkCandidates(
    scope: unknown,
    node: CallExpression,
    fclos: TaintCarrier | undefined,
    callInfo: CallInfo | undefined
  ): SinkCandidate[] | undefined {
    const { receiverName, methodName } = parseCalleeNames(node.callee)
    const args = extractPositionalArgs(node, callInfo)

    const fetchMatch = matchFetchOrUndiciSink(receiverName, methodName, args)
    if (fetchMatch !== undefined) return fetchMatch

    const receiverVal = isMemberNode(node.callee)
      ? this.lookupScopeIdentifierValue(scope, node.callee.object)
      : undefined
    const axiosMatch = matchAxiosSink(receiverName, methodName, args, receiverVal?.misc_?.isAxiosInstance === true)
    if (axiosMatch !== undefined) return axiosMatch

    const gotMatch = matchGotSink(receiverName, methodName, args)
    if (gotMatch !== undefined) return gotMatch

    const httpMatch = matchNodeHttpSink(receiverName, methodName, args, fclos)
    if (httpMatch !== undefined) return httpMatch

    return matchBrowserOrCurlSink(receiverName, methodName, args, receiverVal?.misc_?.isBrowserPage === true)
  }

  /**
   * 对单个 URL/Host 候选参数执行污点检查、常量 Origin 过滤以及同函数主机白名单+协议守卫消解，确认漏洞后上报
   * @param analyzer - 分析器实例
   * @param scope - 当前作用域
   * @param node - sink 调用节点
   * @param state - 执行状态
   * @param fclos - 函数闭包
   * @param candidate - 候选 URL/Host 参数
   */
  private evaluateAndReportCandidate(
    analyzer: AnalyzerLike,
    scope: unknown,
    node: CallExpression,
    state: EvalStateLike,
    fclos: TaintCarrier | undefined,
    candidate: SinkCandidate
  ): void {
    const taintTag = detectActiveTaintTag(candidate.value)
    if (!taintTag || !candidate.value) return

    const sinkLine = node.loc?.start?.line ?? 0
    const unitAst = this.findCompileUnit(analyzer, node)
    const funcAst = this.findEnclosingFuncOrUnit(analyzer, node, state)
    const bindings = collectLocalBindings(unitAst, funcAst, sinkLine)

    if (isConstantOriginSafeUrlExpr(candidate.expr, bindings)) return
    if (this.isProtectedByHostAndProtocolGuard(funcAst, node, candidate, bindings)) return

    this.reportValidatedSsrfFinding(scope, node, state, fclos, candidate.value, taintTag, candidate.sinkRule)
  }

  /**
   * 构建并向结果管理器注册去重后的 SSRF 污点告警
   * @param scope - 当前作用域
   * @param node - sink 调用节点
   * @param state - 执行状态
   * @param fclos - 函数闭包
   * @param taintedVal - 受污染的 URL 参数值
   * @param taintTag - 污点标签
   * @param sinkRule - 匹配的 sink 规则名称
   */
  private reportValidatedSsrfFinding(
    scope: unknown,
    node: CallExpression,
    state: EvalStateLike,
    fclos: TaintCarrier | undefined,
    taintedVal: TaintCarrier,
    taintTag: string,
    sinkRule: string
  ): void {
    const ndResults = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      [taintedVal],
      scope,
      taintTag,
      true,
      []
    ) as Array<{ nd?: TaintCarrier; matchedSanitizerTags?: unknown }> | undefined
    if (!Array.isArray(ndResults) || ndResults.length === 0) return

    const ruleName = `${sinkRule}\nSINK Attribute: ${SINK_ATTRIBUTE_SSRF}`
    for (const item of ndResults) {
      const finding = this.buildTaintFinding(
        this.getCheckerId(),
        this.desc,
        node,
        item.nd,
        fclos,
        taintTag,
        ruleName,
        item.matchedSanitizerTags,
        state?.callstack,
        state?.callsites
      )
      if (!finding) continue
      const dedupKey = this.buildFindingDedupKey(node, sinkRule, finding as FindingWithTrace)
      if (this.reportedKeys.has(dedupKey)) continue
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.reportedKeys.add(dedupKey)
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }

  /**
   * 判断候选 URL 是否在当前函数内同时受到严格解析后主机白名单与安全 HTTP/HTTPS 协议守卫保护
   * @param funcAst - 外层函数或编译单元 AST
   * @param sinkNode - sink 调用节点
   * @param candidate - 候选 URL 参数
   * @param bindings - 局部与模块绑定表
   * @returns {boolean} 同时具备严格主机守卫与安全协议守卫时返回 true
   */
  private isProtectedByHostAndProtocolGuard(
    funcAst: BaseNode | undefined,
    sinkNode: CallExpression,
    candidate: SinkCandidate,
    bindings: LocalBindings
  ): boolean {
    const parsedUrlVars = resolveAssociatedParsedUrlVars(candidate.expr, candidate.value, bindings)
    if (parsedUrlVars.size === 0 || !funcAst) return false

    const spine = findAstSpineToTarget(funcAst, sinkNode)
    if (!spine) return false

    const dominatingConds = collectDominatingConditions(spine)
    let hasHostGuard = false
    let hasProtocolGuard = false
    for (const { cond, whenTrue } of dominatingConds) {
      const facts = extractGuardFactsFromCondition(cond, parsedUrlVars, bindings, whenTrue)
      hasHostGuard = hasHostGuard || facts.hasStrictHostGuard
      hasProtocolGuard = hasProtocolGuard || facts.hasSafeProtocolGuard
    }
    return hasHostGuard && hasProtocolGuard
  }

  /**
   * 在当前作用域链中查找标识符节点对应的符号值（不触发新字段创建）
   * @param scope - 当前作用域对象
   * @param targetNode - 待查找的标识符节点
   * @returns {TaintCarrier | undefined} 查找到的符号值
   */
  private lookupScopeIdentifierValue(scope: unknown, targetNode: Node | undefined): TaintCarrier | undefined {
    if (!isIdentifierNode(targetNode) || !scope || typeof scope !== 'object') return undefined
    let cur: Record<string, unknown> | undefined = scope as Record<string, unknown>
    let depth = 0
    while (cur && depth < 12) {
      const found = readObjectField(cur as unknown as TaintCarrier, targetNode.name)
      if (found) return found
      cur = cur.parent as Record<string, unknown> | undefined
      depth += 1
    }
    return undefined
  }

  /**
   * 查找 `new URL(...)` 所在声明语句左侧绑定的变量名
   * @param funcAst - 外层函数 AST
   * @param newExpr - `NewExpression` 节点
   * @returns {string | undefined} 绑定的局部变量名
   */
  private findAssignedVariableName(funcAst: BaseNode | undefined, newExpr: NewExpression): string | undefined {
    if (!funcAst) return undefined
    const stack: unknown[] = [funcAst]
    const visited = new Set<unknown>()
    while (stack.length > 0) {
      const cur = stack.pop()
      if (!cur || typeof cur !== 'object' || visited.has(cur)) continue
      visited.add(cur)
      if (Array.isArray(cur)) {
        stack.push(...cur)
        continue
      }
      const rec = cur as Record<string, unknown>
      const matched = matchAssignedVarFromRecord(rec, newExpr)
      if (matched) return matched
      pushChildObjectsToStack(rec, stack)
    }
    return undefined
  }

  /**
   * 获取目标节点所属文件的顶层 CompileUnit AST
   * @param analyzer - 分析器实例
   * @param node - 目标 AST 节点
   * @returns {CompileUnit | undefined} 所属文件的编译单元
   */
  private findCompileUnit(analyzer: AnalyzerLike, node: BaseNode): CompileUnit | undefined {
    const sourcefile = node.loc?.sourcefile
    const entry = sourcefile ? analyzer?.fileManager?.[sourcefile] : undefined
    if (entry && typeof entry === 'object' && entry.astNode?.type === NODE_COMPILE_UNIT) {
      return entry.astNode
    }
    if (typeof entry === 'string') {
      const sym = analyzer.symbolTable?.get(entry)
      if (sym?.ast?.node?.type === NODE_COMPILE_UNIT) return sym.ast.node
    }
    let cur: BaseNode | null | undefined = node
    while (cur) {
      if (cur.type === NODE_COMPILE_UNIT) return cur as CompileUnit
      cur = cur.parent
    }
    return undefined
  }

  /**
   * 获取包含目标调用节点的最内层函数定义或文件顶层 CompileUnit AST
   * @param analyzer - 分析器实例
   * @param node - 目标调用节点
   * @param state - 当前符号执行状态
   * @returns {BaseNode | undefined} 最内层外包函数或编译单元
   */
  private findEnclosingFuncOrUnit(analyzer: AnalyzerLike, node: BaseNode, state: EvalStateLike): BaseNode | undefined {
    let cur: BaseNode | null | undefined = node.parent
    while (cur) {
      if (cur.type === NODE_FUNC_DEF || cur.type === NODE_COMPILE_UNIT) return cur
      cur = cur.parent
    }
    const fromStack = findEnclosingAstFromCallstack(state?.callstack ?? [], node)
    return fromStack ?? this.findCompileUnit(analyzer, node)
  }

  /**
   * 生成跨入口点的物理漏洞去重键，避免同一文件的 `<fileBegin>` 与 `<funcCall>` 重复报告同一行漏洞
   * @param sinkNode - sink 调用节点
   * @param sinkRule - 命中的 sink 规则名
   * @param finding - 构建完成的污点发现对象
   * @returns {string} 唯一去重键
   */
  private buildFindingDedupKey(sinkNode: CallExpression, sinkRule: string, finding: FindingWithTrace): string {
    const file = sinkNode.loc?.sourcefile ?? ''
    const line = sinkNode.loc?.start?.line ?? 0
    const col = sinkNode.loc?.start?.column ?? 0
    const srcLine = Array.isArray(finding.trace) && finding.trace.length > 0 ? String(finding.trace[0]?.line ?? '') : ''
    return `${file}:${line}:${col}:${sinkRule}:${srcLine}`
  }
}

export = JsSsrfTaintChecker
