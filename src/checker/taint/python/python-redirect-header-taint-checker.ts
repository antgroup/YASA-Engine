const lodash = require('lodash')
const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const {
  findPythonFcEntryPointAndSource,
  buildFclosIndex,
  lookupFclos,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const CommonUtil = require('../../../util/common-util')
const Config = require('../../../config')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const { extractRelativePath } = require('../../../util/file-util')

const TAINT_TAG_NAME = 'PYTHON_INPUT'
const REDIRECT_ATTR = 'PythonOpenRedirect'
const HEADER_ATTR = 'PythonHeaderInjection'
const SAFE_PATH_SEG_TAG = 'PYTHON_REDIRECT_SAFE_SEG'
const CRLF_STRIPPED_TAG = 'PYTHON_CRLF_STRIPPED'

const WEB_IMPORT_PREFIXES = ['flask', 'fastapi', 'starlette', 'django', 'werkzeug', 'tornado', 'urllib', 're']

const REDIRECT_CONSTRUCTORS = new Set([
  'flask.redirect',
  'werkzeug.utils.redirect',
  'django.shortcuts.redirect',
  'django.http.HttpResponseRedirect',
  'django.http.HttpResponsePermanentRedirect',
  'fastapi.responses.RedirectResponse',
  'starlette.responses.RedirectResponse',
])

const RESPONSE_CONSTRUCTORS = new Set([
  'flask.Response',
  'flask.make_response',
  'werkzeug.wrappers.Response',
  'fastapi.Response',
  'fastapi.responses.Response',
  'fastapi.responses.JSONResponse',
  'fastapi.responses.HTMLResponse',
  'fastapi.responses.PlainTextResponse',
  'fastapi.responses.RedirectResponse',
  'starlette.responses.Response',
  'starlette.responses.JSONResponse',
  'starlette.responses.HTMLResponse',
  'starlette.responses.PlainTextResponse',
  'starlette.responses.RedirectResponse',
  'django.http.HttpResponse',
  'django.http.JsonResponse',
  'django.http.HttpResponseRedirect',
  'django.http.HttpResponsePermanentRedirect',
])

const SAFE_ENCODERS = new Set(['quote', 'quote_plus', 'int', 'float', 'bool', 'UUID', 'url_for'])
const URL_PARSE_FUNCS = new Set(['urlparse', 'urlsplit'])
const REDIRECT_GUARD_CALL_RE =
  /^(?:url_has_allowed_host_and_scheme|_?(?:is_safe_url|is_safe_redirect_url|validate_redirect(?:_url)?|is_valid_redirect|check_redirect_url))$/i
const ALLOWLIST_HINT_RE = /(allow|white|trusted|safe|valid).*(host|domain|url|origin|redirect)/i
const HEADER_SANITIZER_CALL_RE = /^(?:_?(?:strip_header_value|sanitize_header|clean_header|escape_header))$/i
const SAFE_RELATIVE_PREFIX_RE = /^\/(?!\/)[^\\]*\//
const HEADER_METHOD_SINKS = new Set(['set_header', 'add_header', 'set_cookie'])

type UnknownRecord = Record<string, unknown>

interface MatchedWebSink {
  kind: 'redirect' | 'header'
  sinkSig: string
  targetArgs: unknown[]
  targetAst?: unknown
}

interface RedirectGuardFlags {
  hasUrlParse: boolean
  hasNetlocCheck: boolean
  hasSchemeOrAllowlist: boolean
  hasIfStmt: boolean
  hasDirectGuardCall: boolean
}

const fileWebImportRegistry = new Map<string, Map<string, string>>()

/**
 * 将未知值收窄为键值对象
 * @param value 待检查值
 * @returns {UnknownRecord | undefined} 对象记录或 undefined
 */
function asRecord(value: unknown): UnknownRecord | undefined {
  return value && typeof value === 'object' ? (value as UnknownRecord) : undefined
}

/**
 * 读取对象上的字符串属性
 * @param value 目标对象
 * @param field 属性名
 * @returns {string | undefined} 字符串值或 undefined
 */
function getStringField(value: unknown, field: string): string | undefined {
  const raw = asRecord(value)?.[field]
  return typeof raw === 'string' ? raw : undefined
}

/**
 * 规范化文件路径分隔符
 * @param filePath 原始路径
 * @returns {string} 规范化路径
 */
function normalizePath(filePath: string): string {
  return filePath.replace(/\\/g, '/')
}

/**
 * 提取 AST 节点所属源文件路径
 * @param node AST 节点
 * @returns {string | undefined} 文件路径
 */
function getSourceFile(node: unknown): string | undefined {
  const loc = asRecord(asRecord(node)?.loc)
  return typeof loc?.sourcefile === 'string' ? loc.sourcefile : undefined
}

/**
 * 提取 AST 表达式的点分限定名
 * @param expr AST 表达式
 * @returns {string | undefined} 限定名
 */
function getQualifiedName(expr: unknown): string | undefined {
  const rec = asRecord(expr)
  if (!rec) return undefined
  if (rec.type === 'Identifier') return getStringField(rec, 'name')
  if (rec.type === 'MemberAccess') {
    const obj = getQualifiedName(rec.object)
    const prop = getStringField(rec.property, 'name')
    return obj && prop ? `${obj}.${prop}` : prop || obj
  }
  return undefined
}

/**
 * 提取字符串字面量
 * @param node AST 节点
 * @returns {string | undefined} 字符串值或 undefined
 */
function extractLiteralString(node: unknown): string | undefined {
  const rec = asRecord(node)
  return rec?.type === 'Literal' && typeof rec.value === 'string' ? rec.value : undefined
}

/**
 * 判断模块路径是否属于支持的 Python Web/URL/正则模块
 * @param modPath 模块路径
 * @returns {boolean} 是否命中
 */
function isWebModule(modPath: string): boolean {
  return WEB_IMPORT_PREFIXES.some((p) => modPath === p || modPath.startsWith(`${p}.`))
}

/**
 * 解析单条导入语句是否为支持的 Web/URL 模块导入
 * @param stmt AST 语句
 * @returns {[string, string] | undefined} [本地别名, 规范路径]
 */
function parseWebImport(stmt: unknown): [string, string] | undefined {
  const rec = asRecord(stmt)
  if (rec?.type !== 'VariableDeclaration') return undefined
  const init = asRecord(rec.init)
  if (init?.type !== 'ImportExpression') return undefined
  const local = getStringField(rec.id, 'name')
  if (!local) return undefined

  const fromVal = extractLiteralString(init.from)
  const impRec = asRecord(init.imported)
  const impName = getStringField(impRec, 'name') ?? extractLiteralString(impRec)
  if (!fromVal && impName && isWebModule(impName)) return [local, impName]
  if (fromVal && isWebModule(fromVal)) return [local, impName ? `${fromVal}.${impName}` : fromVal]
  return undefined
}

/**
 * 索引项目中所有文件的 Web 框架与 URL 工具导入表
 * @param fileManager 分析器文件管理器
 * @param maindir 项目根目录
 */
function indexWebImports(fileManager: Record<string, any>, maindir: string): void {
  fileWebImportRegistry.clear()
  for (const filename in fileManager) {
    if (!Object.prototype.hasOwnProperty.call(fileManager, filename)) continue
    const body = fileManager[filename]?.astNode?.body
    if (!Array.isArray(body)) continue
    const imports = new Map<string, string>()
    for (const stmt of body) {
      const parsed = parseWebImport(stmt)
      if (parsed) imports.set(parsed[0], parsed[1])
    }
    if (imports.size === 0) continue
    fileWebImportRegistry.set(normalizePath(filename), imports)
    const rel = extractRelativePath(filename, maindir)
    if (rel) fileWebImportRegistry.set(normalizePath(rel), imports)
  }
}

/**
 * 查找文件对应的 Web 导入表
 * @param filePath 源文件路径
 * @returns {Map<string, string> | undefined} 导入表
 */
function getFileWebImports(filePath: string | undefined): Map<string, string> | undefined {
  if (!filePath) return undefined
  const norm = normalizePath(filePath)
  const direct = fileWebImportRegistry.get(norm)
  if (direct) return direct
  for (const [k, v] of fileWebImportRegistry.entries()) {
    if (norm.endsWith(`/${k}`) || k.endsWith(`/${norm}`)) return v
  }
  return undefined
}

/**
 * 判断文件是否导入了指定的框架前缀
 * @param filePath 源文件路径
 * @param prefix 框架前缀
 * @returns {boolean} 是否导入
 */
function fileImportsFramework(filePath: string | undefined, prefix: string): boolean {
  const imports = getFileWebImports(filePath)
  if (!imports) return false
  for (const canonical of imports.values()) {
    if (canonical === prefix || canonical.startsWith(`${prefix}.`)) return true
  }
  return false
}

/**
 * 判断文件是否导入了任意受支持的 Web 框架
 * @param filePath 源文件路径
 * @returns {boolean} 是否为 Web 文件
 */
function fileImportsAnyWebFramework(filePath: string | undefined): boolean {
  return ['flask', 'fastapi', 'starlette', 'django', 'werkzeug', 'tornado'].some((fw) =>
    fileImportsFramework(filePath, fw)
  )
}

/**
 * 使用最长点分前缀查找解析 callee 的规范符号路径
 * @param filePath 文件路径
 * @param callee callee AST 节点
 * @returns {string | undefined} 规范符号路径
 */
function resolveWebCanonicalPath(filePath: string | undefined, callee: unknown): string | undefined {
  const imports = getFileWebImports(filePath)
  if (!imports) return undefined
  const qname = getQualifiedName(callee)
  if (!qname) return undefined
  const parts = qname.split('.')
  for (let len = parts.length; len >= 1; len--) {
    const prefix = parts.slice(0, len).join('.')
    const mapped = imports.get(prefix)
    if (mapped) {
      const rest = parts.slice(len).join('.')
      return rest ? `${mapped}.${rest}` : mapped
    }
  }
  return undefined
}

/**
 * 按位置下标或关键字名提取单个实参符号值
 * @param callInfo 调用参数信息
 * @param posIndex 位置下标
 * @param kwNames 关键字名列表
 * @returns {unknown} 实参符号值
 */
function pickSingleArg(callInfo: any, posIndex: number, kwNames: string[]): unknown {
  const args = callInfo?.callArgs?.args
  if (!Array.isArray(args)) return undefined
  for (const arg of args) {
    if (arg?.kind === 'keyword' && arg.name && kwNames.includes(arg.name)) return arg.value
  }
  const pos = args.find((a: any) => a?.kind === 'positional' && a.index === posIndex)
  return pos?.value
}

/**
 * 仅提取指定关键字名对应的实参符号值
 * @param callInfo 调用参数信息
 * @param kwName 关键字名
 * @returns {unknown} 实参符号值
 */
function pickKeywordArg(callInfo: any, kwName: string): unknown {
  const args = callInfo?.callArgs?.args
  if (!Array.isArray(args)) return undefined
  const found = args.find((a: any) => a?.kind === 'keyword' && a.name === kwName)
  return found?.value
}

/**
 * 提取指定位置或关键字参数对应的 AST 节点
 * @param astArgs AST 实参列表
 * @param posIndex 位置下标
 * @param kwNames 关键字名列表
 * @returns {unknown} AST 节点
 */
function pickAstArg(astArgs: unknown[], posIndex: number, kwNames: string[]): unknown {
  for (const a of astArgs) {
    const rec = asRecord(a)
    if (rec?.type === 'VariableDeclaration') {
      const name = getStringField(rec.id, 'name')
      if (name && kwNames.includes(name)) return rec.init
    }
  }
  const raw = astArgs[posIndex]
  const rawRec = asRecord(raw)
  if (rawRec?.type === 'VariableDeclaration') return undefined
  return raw
}

/**
 * 判断 AST 表达式是否为安全编码调用或字面量
 * @param expr AST 节点
 * @returns {boolean} 是否安全
 */
function isSafeEncodedExpr(expr: unknown): boolean {
  const rec = asRecord(expr)
  if (!rec) return false
  if (rec.type === 'Literal') return true
  if (rec.type === 'CallExpression') {
    const tail = (getQualifiedName(rec.callee) || '').split('.').pop() || ''
    return SAFE_ENCODERS.has(tail)
  }
  return false
}

/**
 * 检查模板字面量是否为安全相对前缀 + 安全编码插值
 * @param rec TemplateLiteral AST 节点
 * @returns {boolean} 是否安全
 */
function isSafeTemplateRedirect(rec: UnknownRecord): boolean {
  if (!Array.isArray(rec.quasis) || !Array.isArray(rec.expressions)) return false
  const firstQuasi = asRecord(rec.quasis[0])
  const prefix = getStringField(firstQuasi, 'value') ?? getStringField(asRecord(firstQuasi?.value), 'raw') ?? ''
  return SAFE_RELATIVE_PREFIX_RE.test(prefix) && rec.expressions.every((e) => isSafeEncodedExpr(e))
}

/**
 * 判断重定向目标 AST 是否为安全站内相对路径（排除协议相对 //host）
 * @param urlAst URL 实参 AST 节点
 * @returns {boolean} 是否安全站内路径
 */
function isSafeInternalRedirectAst(urlAst: unknown): boolean {
  const rec = asRecord(urlAst)
  if (!rec) return false
  if (rec.type === 'Literal') return typeof rec.value === 'string' && !rec.value.startsWith('//')
  if (rec.type === 'CallExpression') {
    const tail = (getQualifiedName(rec.callee) || '').split('.').pop() || ''
    return tail === 'url_for' || tail === 'reverse'
  }
  if (rec.type === 'BinaryExpression' && rec.operator === '+') {
    const leftLit = extractLiteralString(rec.left)
    return Boolean(leftLit && SAFE_RELATIVE_PREFIX_RE.test(leftLit) && isSafeEncodedExpr(rec.right))
  }
  return rec.type === 'TemplateLiteral' ? isSafeTemplateRedirect(rec) : false
}

/**
 * 判断 URL 表达式是否具备安全站内相对路径前缀（/path/ 且非 //）
 * @param urlAst URL 实参 AST 节点
 * @returns {boolean} 是否具备安全前缀
 */
function hasSafeRelativePrefix(urlAst: unknown): boolean {
  const rec = asRecord(urlAst)
  if (!rec) return false
  if (rec.type === 'BinaryExpression' && rec.operator === '+') {
    const leftLit = extractLiteralString(rec.left)
    return Boolean(leftLit && SAFE_RELATIVE_PREFIX_RE.test(leftLit))
  }
  if (rec.type === 'TemplateLiteral' && Array.isArray(rec.quasis)) {
    const firstQuasi = asRecord(rec.quasis[0])
    const prefix = getStringField(firstQuasi, 'value') ?? getStringField(asRecord(firstQuasi?.value), 'raw') ?? ''
    return SAFE_RELATIVE_PREFIX_RE.test(prefix)
  }
  return false
}

/**
 * 检查单个符号值是否携带 PYTHON_INPUT 污点标签
 * @param val 符号值
 * @returns {boolean} 是否含输入污点
 */
function hasInputTaintTag(val: unknown): boolean {
  const taint = asRecord(asRecord(val)?.taint)
  if (typeof taint?.containsTag === 'function') {
    return Boolean((taint.containsTag as (tag: string) => boolean)(TAINT_TAG_NAME))
  }
  return typeof taint?.isTaintedRec === 'boolean' ? taint.isTaintedRec : false
}

/**
 * 递归检查符号值的所有污点分支是否均携带指定的净化标签
 * @param val 符号值
 * @param tagName 净化标签名
 * @param markerProp 对象自定义标记属性名
 * @param depth 递归深度保护
 * @returns {boolean} 是否全部污点分支均已净化
 */
function isAllTaintSanitizedWithTag(val: unknown, tagName: string, markerProp: string, depth = 0): boolean {
  if (depth > 8) return false
  const rec = asRecord(val)
  if (!rec) return false
  if (rec[markerProp] === true) return true
  const taint = asRecord(rec.taint)
  if (typeof taint?.containsTag === 'function' && (taint.containsTag as (t: string) => boolean)(tagName)) {
    return true
  }
  if (rec.type === 'BinaryExpression') {
    const taintedChildren = [rec.left, rec.right].filter((child) => hasInputTaintTag(child))
    return (
      taintedChildren.length > 0 &&
      taintedChildren.every((child) => isAllTaintSanitizedWithTag(child, tagName, markerProp, depth + 1))
    )
  }
  return false
}

/**
 * 沿作用域链查找包含当前调用的函数定义 AST 节点
 * @param scope 当前作用域
 * @returns {UnknownRecord | undefined} 函数定义节点
 */
function findEnclosingFunctionNode(scope: unknown): UnknownRecord | undefined {
  let cur = asRecord(scope)
  const visited = new Set<unknown>()
  while (cur && !visited.has(cur) && visited.size < 24) {
    visited.add(cur)
    const candidate = asRecord(asRecord(cur.ast)?.fdef) ?? asRecord(asRecord(cur.ast)?.node)
    if (candidate?.type === 'FunctionDefinition') return candidate
    cur = asRecord(cur.parent)
  }
  return undefined
}

/**
 * 判断 AST 节点起始行是否位于目标调用行及之后
 * @param rec AST 节点记录
 * @param callLine 目标调用行号
 * @returns {boolean} 是否跳过
 */
function isAtOrAfterCallLine(rec: UnknownRecord, callLine: number): boolean {
  if (callLine <= 0) return false
  const line = asRecord(asRecord(rec.loc)?.start)?.line
  return typeof line === 'number' && line >= callLine
}

/**
 * 将 AST 子对象压入遍历栈
 * @param rec AST 节点记录
 * @param stack 遍历栈
 */
function pushAstChildren(rec: UnknownRecord, stack: unknown[]): void {
  for (const [k, v] of Object.entries(rec)) {
    if (k !== 'parent' && k !== 'loc' && k !== '_meta' && v && typeof v === 'object') {
      stack.push(v)
    }
  }
}

/**
 * 处理 CallExpression 中的重定向校验信号
 * @param rec CallExpression AST 节点
 * @param flags 重定向校验状态
 */
function recordRedirectCallSignal(rec: UnknownRecord, flags: RedirectGuardFlags): void {
  const tail = (getQualifiedName(rec.callee) || '').toLowerCase().split('.').pop() || ''
  if (URL_PARSE_FUNCS.has(tail)) flags.hasUrlParse = true
  if (REDIRECT_GUARD_CALL_RE.test(tail)) flags.hasDirectGuardCall = true
  if (ALLOWLIST_HINT_RE.test(tail)) flags.hasSchemeOrAllowlist = true
}

/**
 * 记录单个 AST 节点上的重定向校验信号（排除仅靠 startswith("/") 的可绕过检查）
 * @param rec AST 节点记录
 * @param flags 重定向校验状态
 */
function recordRedirectGuardSignal(rec: UnknownRecord, flags: RedirectGuardFlags): void {
  if (rec.type === 'IfStatement') {
    flags.hasIfStmt = true
  } else if (rec.type === 'CallExpression') {
    recordRedirectCallSignal(rec, flags)
  } else if (rec.type === 'MemberAccess') {
    const prop = getStringField(rec.property, 'name') || ''
    if (prop === 'netloc' || prop === 'hostname') flags.hasNetlocCheck = true
    if (prop === 'scheme') flags.hasSchemeOrAllowlist = true
  } else if (rec.type === 'Identifier' && ALLOWLIST_HINT_RE.test(getStringField(rec, 'name') || '')) {
    flags.hasSchemeOrAllowlist = true
  }
}

/**
 * 检查所在函数内是否在重定向调用之前存在有效的目标域名/协议校验防护
 * @param scope 当前作用域
 * @param callLine 当前调用行号
 * @returns {boolean} 是否存在有效前置防护
 */
function hasEnclosingRedirectGuard(scope: unknown, callLine: number): boolean {
  const fnNode = findEnclosingFunctionNode(scope)
  if (!fnNode) return false

  const flags: RedirectGuardFlags = {
    hasUrlParse: false,
    hasNetlocCheck: false,
    hasSchemeOrAllowlist: false,
    hasIfStmt: false,
    hasDirectGuardCall: false,
  }
  const stack: unknown[] = [fnNode.body]
  for (let steps = 0; stack.length > 0 && steps < 400; steps++) {
    const item = stack.pop()
    if (Array.isArray(item)) {
      stack.push(...item)
      continue
    }
    const rec = asRecord(item)
    if (!rec || isAtOrAfterCallLine(rec, callLine)) continue

    recordRedirectGuardSignal(rec, flags)
    const hasParsedHostGuard = flags.hasUrlParse && flags.hasNetlocCheck && flags.hasSchemeOrAllowlist
    const hasExplicitGuard = flags.hasIfStmt && flags.hasDirectGuardCall
    if (hasParsedHostGuard || hasExplicitGuard) return true
    pushAstChildren(rec, stack)
  }
  return false
}

/**
 * 判断单个 AST 节点是否体现 CRLF 控制字符过滤或显式拒绝
 * @param rec AST 节点记录
 * @param flags CRLF 防护标志
 * @param flags.hasIfStmt 是否存在前置条件分支
 * @param flags.hasCrOrLfLiteral 是否校验回车/换行字符
 * @param flags.hasSanitizerCall 是否调用显式 header 净化函数
 */
function recordCrlfGuardSignal(
  rec: UnknownRecord,
  flags: { hasIfStmt: boolean; hasCrOrLfLiteral: boolean; hasSanitizerCall: boolean }
): void {
  if (rec.type === 'IfStatement') {
    flags.hasIfStmt = true
    return
  }
  if (rec.type === 'Literal' && typeof rec.value === 'string') {
    if (rec.value.includes('\r') || rec.value.includes('\n')) flags.hasCrOrLfLiteral = true
    return
  }
  if (rec.type === 'CallExpression') {
    const tail = (getQualifiedName(rec.callee) || '').toLowerCase().split('.').pop() || ''
    if (HEADER_SANITIZER_CALL_RE.test(tail)) flags.hasSanitizerCall = true
  }
}

/**
 * 检查所在函数内是否在响应头写入之前存在显式 CRLF 拦截或 header 净化调用
 * @param scope 当前作用域
 * @param callLine 当前调用行号
 * @returns {boolean} 是否存在前置 CRLF 防护
 */
function hasEnclosingCrlfGuard(scope: unknown, callLine: number): boolean {
  const fnNode = findEnclosingFunctionNode(scope)
  if (!fnNode) return false

  const flags = { hasIfStmt: false, hasCrOrLfLiteral: false, hasSanitizerCall: false }
  const stack: unknown[] = [fnNode.body]
  for (let steps = 0; stack.length > 0 && steps < 400; steps++) {
    const item = stack.pop()
    if (Array.isArray(item)) {
      stack.push(...item)
      continue
    }
    const rec = asRecord(item)
    if (!rec || isAtOrAfterCallLine(rec, callLine)) continue
    recordCrlfGuardSignal(rec, flags)
    if (flags.hasSanitizerCall || (flags.hasIfStmt && flags.hasCrOrLfLiteral)) return true
    pushAstChildren(rec, stack)
  }
  return false
}

/**
 * 解析调用接收者是否已标记为 Web 响应实例
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @returns {string | undefined} 响应类型名
 */
function resolveWebResponseReceiver(fclos: unknown, callInfo: any): string | undefined {
  const fclosRec = asRecord(fclos)
  const candidates = [callInfo?.callArgs?.receiver, fclosRec?._this, fclosRec?.object, fclosRec?.parent]
  for (const c of candidates) {
    const rec = asRecord(c)
    if (typeof rec?.__yasaWebResponseKind === 'string') return rec.__yasaWebResponseKind
  }
  return undefined
}

/**
 * 提取响应头键值对方法调用（set_header/add_header/set_cookie/headers.add）的名称与值参数
 * @param callInfo 调用参数信息
 * @returns {unknown[]} 非空参数列表
 */
function pickHeaderPairArgs(callInfo: any): unknown[] {
  const a0 = pickSingleArg(callInfo, 0, ['name', 'key'])
  const a1 = pickSingleArg(callInfo, 1, ['value'])
  return [a0, a1].filter((x) => x !== undefined)
}

/**
 * 匹配 Tornado self.redirect 成员汇点
 * @param astArgs AST 实参列表
 * @param callInfo 调用参数信息
 * @returns {MatchedWebSink | null} 命中结果或 null
 */
function matchTornadoRedirectSink(astArgs: unknown[], callInfo: any): MatchedWebSink | null {
  const urlArg = pickSingleArg(callInfo, 0, ['url'])
  if (!urlArg) return null
  return {
    kind: 'redirect',
    sinkSig: 'tornado.web.RequestHandler.redirect',
    targetArgs: [urlArg],
    targetAst: pickAstArg(astArgs, 0, ['url']),
  }
}

/**
 * 构造响应头/Cookie 注入汇点列表
 * @param sinkSig 汇点签名
 * @param callInfo 调用参数信息
 * @returns {MatchedWebSink[]} 0 或 1 个汇点
 */
function buildHeaderSinkList(sinkSig: string, callInfo: any): MatchedWebSink[] {
  const targets = pickHeaderPairArgs(callInfo)
  return targets.length > 0 ? [{ kind: 'header', sinkSig, targetArgs: targets }] : []
}

/**
 * 匹配响应实例或 Tornado self 上的成员方法汇点
 * @param filePath 文件路径
 * @param calleeRec MemberAccess AST 节点
 * @param astArgs AST 实参列表
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @returns {MatchedWebSink[]} 命中的成员汇点
 */
function matchMemberWebSinks(
  filePath: string | undefined,
  calleeRec: UnknownRecord,
  astArgs: unknown[],
  fclos: unknown,
  callInfo: any
): MatchedWebSink[] {
  const method = getStringField(calleeRec.property, 'name') || ''
  const objQname = getQualifiedName(calleeRec.object) || ''
  const isTornadoSelf = objQname === 'self' && fileImportsFramework(filePath, 'tornado')

  if (method === 'redirect' && isTornadoSelf) {
    const hit = matchTornadoRedirectSink(astArgs, callInfo)
    return hit ? [hit] : []
  }
  const owner = resolveWebResponseReceiver(fclos, callInfo) || (isTornadoSelf ? 'tornado.web.RequestHandler' : '')
  if (HEADER_METHOD_SINKS.has(method) && owner) {
    return buildHeaderSinkList(`${owner}.${method}`, callInfo)
  }
  if ((method === 'add' || method === 'set') && objQname.endsWith('.headers') && fileImportsAnyWebFramework(filePath)) {
    return buildHeaderSinkList(`headers.${method}`, callInfo)
  }
  return []
}

/**
 * 匹配开放重定向与响应头/Cookie 注入汇点
 * @param node CallExpression 节点
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @returns {MatchedWebSink[]} 命中的汇点列表
 */
function matchWebSinks(node: any, fclos: unknown, callInfo: any): MatchedWebSink[] {
  const filePath = getSourceFile(node)
  const astArgs: unknown[] = Array.isArray(node?.arguments) ? node.arguments : []
  const sinks: MatchedWebSink[] = []
  const canonical = resolveWebCanonicalPath(filePath, node?.callee)

  if (canonical && REDIRECT_CONSTRUCTORS.has(canonical)) {
    const urlArg = pickSingleArg(callInfo, 0, ['url', 'location', 'to', 'redirect_to'])
    const urlAst = pickAstArg(astArgs, 0, ['url', 'location', 'to', 'redirect_to'])
    if (urlArg) sinks.push({ kind: 'redirect', sinkSig: canonical, targetArgs: [urlArg], targetAst: urlAst })
  }
  if (canonical && RESPONSE_CONSTRUCTORS.has(canonical)) {
    const headersArg = pickKeywordArg(callInfo, 'headers')
    if (headersArg) sinks.push({ kind: 'header', sinkSig: `${canonical}(headers=...)`, targetArgs: [headersArg] })
  }

  const calleeRec = asRecord(node?.callee)
  if (calleeRec?.type === 'MemberAccess') {
    sinks.push(...matchMemberWebSinks(filePath, calleeRec, astArgs, fclos, callInfo))
  }
  return sinks
}

/**
 * 判断方法调用是否为剥离回车/换行的字符串 replace 或 re.sub 净化调用
 * @param node CallExpression 节点
 * @param filePath 文件路径
 * @returns {boolean} 是否为 CRLF 剥离调用
 */
function isCrlfStripCall(node: any, filePath: string | undefined): boolean {
  const astArgs: unknown[] = Array.isArray(node?.arguments) ? node.arguments : []
  const calleeRec = asRecord(node?.callee)
  if (calleeRec?.type === 'MemberAccess' && getStringField(calleeRec.property, 'name') === 'replace') {
    const lit = extractLiteralString(astArgs[0])
    return Boolean(lit && (lit.includes('\r') || lit.includes('\n')))
  }
  const canonical = resolveWebCanonicalPath(filePath, node?.callee)
  if (canonical === 're.sub') {
    const pat = extractLiteralString(astArgs[0])
    return Boolean(pat && (pat.includes('\\r') || pat.includes('\\n') || pat.includes('\r') || pat.includes('\n')))
  }
  return false
}

/**
 * Python 校验感知的开放重定向与 HTTP 响应头/CRLF 注入检查器（CWE-601 / CWE-113）
 */
class PythonRedirectHeaderTaintChecker extends PythonTaintAbstractChecker {
  /**
   * 构造检查器实例
   * @param resultManager 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_redirect_header')
    this.entryPoints = []
  }

  /**
   * 分析开始前索引 Web 模块导入、绑定 PYTHON_INPUT 标签，并在独立模式下准备入口点
   * @param analyzer Python 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    const fileManager = analyzer?.topScope?.context?.files
    if (fileManager) indexWebImports(fileManager, Config.maindir)

    const hasDefaultChecker = Boolean(
      analyzer?.checkerManager?.registeredCheckers?.has?.('taint_flow_python_input') ||
      analyzer?.checkerManager?.registeredCheckers?.has?.('taint_flow_python_input_inner')
    )
    if (!hasDefaultChecker && analyzer?.topScope?.context) {
      this.prepareStandaloneEntryPoints(analyzer)
    }

    this.addSourceTagForSourceScope(TAINT_TAG_NAME, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME, this.checkerRuleConfigContent)
  }

  /**
   * 独立运行规则包时收集 Python 框架入口点并注册来源作用域
   * @param analyzer 分析器实例
   */
  prepareStandaloneEntryPoints(analyzer: any): void {
    const { maindir } = Config
    const moduleManager = analyzer.topScope.context.modules
    const fileManager = analyzer.topScope.context.files
    const { pyFcEntryPointArray, pyFcEntryPointSourceArray } = findPythonFcEntryPointAndSource(
      maindir,
      fileManager,
      analyzer
    )
    if (Array.isArray(pyFcEntryPointSourceArray) && pyFcEntryPointSourceArray.length > 0) {
      this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
      const existing = this.checkerRuleConfigContent.sources.TaintSource
      let list: unknown[] = []
      if (Array.isArray(existing)) {
        list = [...existing]
      } else if (existing) {
        list = [existing]
      }
      list.push(...pyFcEntryPointSourceArray)
      this.checkerRuleConfigContent.sources.TaintSource = list
    }

    const fclosIndex = buildFclosIndex(moduleManager, maindir, extractRelativePath)
    for (const ep of pyFcEntryPointArray || []) {
      let valFuncs = lookupFclos(fclosIndex, ep.filePath, ep.functionName)
      if (lodash.isEmpty(valFuncs)) continue
      valFuncs = lodash.uniqBy(valFuncs, (value: any) => value.ast?.fdef)
      for (const valFunc of valFuncs) {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        entryPoint.filePath = ep.filePath
        entryPoint.functionName = ep.functionName
        entryPoint.attribute = ep.attribute
        entryPoint.entryPointSymVal = valFunc
        entryPoint.scopeVal = valFunc.parent
        this.entryPoints.push(entryPoint)
      }
    }

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const fullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
      const fullFileEntrypoints = fullCallGraphFileEntryPoint.getAllFileEntryPointsUsingFileManager(analyzer)
      this.entryPoints.push(...fullFileEntrypoints)
    }

    analyzer.entryPoints.push(...this.entryPoints)
    CommonUtil.initSourceScopeByTaintSourceWithLoc(this.sourceScope, this.checkerRuleConfigContent.sources?.TaintSource)
  }

  /**
   * 判断当前汇点是否已被前置校验或安全 AST 表达式保护
   * @param sink 命中的汇点
   * @param scope 当前作用域
   * @param callLine 调用行号
   * @returns {boolean} 是否安全跳过
   */
  private isSinkGuarded(sink: MatchedWebSink, scope: any, callLine: number): boolean {
    if (sink.kind === 'redirect') {
      return (
        Boolean(sink.targetAst && isSafeInternalRedirectAst(sink.targetAst)) ||
        hasEnclosingRedirectGuard(scope, callLine)
      )
    }
    return hasEnclosingCrlfGuard(scope, callLine)
  }

  /**
   * 判断单个命中污点节点是否已被对应类型的净化标签覆盖
   * @param sink 命中的汇点
   * @param nd 污点节点
   * @param fixedRel 重定向是否具备固定安全相对前缀
   * @returns {boolean} 是否应跳过
   */
  private isMatchedNodeSanitized(sink: MatchedWebSink, nd: unknown, fixedRel: boolean): boolean {
    if (fixedRel && isAllTaintSanitizedWithTag(nd, SAFE_PATH_SEG_TAG, '__yasaRedirectSafeSeg')) return true
    return sink.kind === 'header' && isAllTaintSanitizedWithTag(nd, CRLF_STRIPPED_TAG, '__yasaCrlfStripped')
  }

  /**
   * 评估并上报单个重定向或响应头汇点告警
   * @param sink 命中的汇点描述
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param fclos 被调闭包
   */
  private reportWebSink(sink: MatchedWebSink, scope: any, node: any, state: any, fclos: any): void {
    const callLine = (asRecord(asRecord(node?.loc)?.start)?.line as number | undefined) ?? 0
    if (this.isSinkGuarded(sink, scope, callLine)) return

    const matched = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      sink.targetArgs,
      null,
      TAINT_TAG_NAME,
      true,
      []
    )
    if (!matched) return

    const fixedRel = sink.kind === 'redirect' && Boolean(sink.targetAst && hasSafeRelativePrefix(sink.targetAst))
    const attr = sink.kind === 'redirect' ? REDIRECT_ATTR : HEADER_ATTR
    const ruleName = `${sink.sinkSig}
SINK Attribute: ${attr}`
    for (const item of matched) {
      if (this.isMatchedNodeSanitized(sink, item.nd, fixedRel)) continue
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
   * 函数调用前触发：检测开放重定向与 HTTP 响应头/Cookie 注入
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { fclos, callInfo } = info
    const sinks = matchWebSinks(node, fclos, callInfo)
    for (const sink of sinks) {
      this.reportWebSink(sink, scope, node, state, fclos)
    }
  }

  /**
   * 函数调用后触发：标记响应实例、安全路径编码及 CRLF 剥离返回值
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { ret } = info
    if (!ret) return
    const filePath = getSourceFile(node)
    if (isCrlfStripCall(node, filePath)) {
      ;(ret as UnknownRecord).__yasaCrlfStripped = true
      ret.taint?.addTag?.(CRLF_STRIPPED_TAG)
      return
    }
    const canonical = resolveWebCanonicalPath(filePath, node?.callee)
    if (!canonical) return
    if (RESPONSE_CONSTRUCTORS.has(canonical)) {
      ;(ret as UnknownRecord).__yasaWebResponseKind = canonical
    }
    const tail = canonical.split('.').pop() || ''
    if (tail === 'quote' || tail === 'quote_plus') {
      ;(ret as UnknownRecord).__yasaRedirectSafeSeg = true
      ;(ret as UnknownRecord).__yasaCrlfStripped = true
      ret.taint?.addTag?.(SAFE_PATH_SEG_TAG)
      ret.taint?.addTag?.(CRLF_STRIPPED_TAG)
    }
  }
}

module.exports = PythonRedirectHeaderTaintChecker
