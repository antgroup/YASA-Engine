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
const SSRF_ATTR = 'PythonSSRF'
const SSRF_PATH_ENCODED_TAG = 'PYTHON_SSRF_PATH_ENCODED'

const HTTP_IMPORT_PREFIXES = ['requests', 'httpx', 'aiohttp', 'urllib', 'urllib3', 'http.client', 'http']
const HTTP_DIRECT_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options'])
const HTTP_CLIENT_CLASSES = new Set([
  'Session',
  'Client',
  'AsyncClient',
  'ClientSession',
  'PoolManager',
  'HTTPConnectionPool',
])
const SAFE_PATH_ENCODERS = new Set(['quote', 'quote_plus', 'int', 'float', 'bool', 'UUID'])
const FIXED_ORIGIN_PREFIX_RE = /^https?:\/\/[^/?#@{}]+\//i
const PRIVATE_IP_GUARD_PROPS = new Set([
  'is_private',
  'is_loopback',
  'is_link_local',
  'is_reserved',
  'is_multicast',
  'is_global',
])
const ALLOWLIST_HINT_RE = /(allow|white|trusted|safe|valid).*(host|domain|url|origin)|ssrf.*(ok|guard|check|safe)/i
const DIRECT_GUARD_CALL_RE =
  /^(?:_?(?:is_safe_url|validate_url|check_url|verify_url|ssrf_ok|check_ssrf|validate_ssrf))$/i

type UnknownRecord = Record<string, unknown>

const fileHttpImportRegistry = new Map<string, Map<string, string>>()

/**
 * 将未知值收窄为键值对象
 * @param value 待检查值
 * @returns {UnknownRecord | undefined} 对象记录或 undefined
 */
function asRecord(value: unknown): UnknownRecord | undefined {
  return value && typeof value === 'object' ? (value as UnknownRecord) : undefined
}

/**
 * 读取对象的指定字符串属性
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
 * @returns {string | undefined} 字符串值
 */
function extractLiteralString(node: unknown): string | undefined {
  const rec = asRecord(node)
  return rec?.type === 'Literal' && typeof rec.value === 'string' ? rec.value : undefined
}

/**
 * 判断模块路径是否属于 Python HTTP 客户端库
 * @param modPath 模块路径
 * @returns {boolean} 是否命中
 */
function isHttpLibraryModule(modPath: string): boolean {
  return HTTP_IMPORT_PREFIXES.some((p) => modPath === p || modPath.startsWith(`${p}.`))
}

/**
 * 解析单条导入语句是否为 HTTP 客户端模块导入
 * @param stmt AST 语句
 * @returns {[string, string] | undefined} [本地别名, 规范路径]
 */
function parseHttpImport(stmt: unknown): [string, string] | undefined {
  const rec = asRecord(stmt)
  if (rec?.type !== 'VariableDeclaration') return undefined
  const init = asRecord(rec.init)
  if (init?.type !== 'ImportExpression') return undefined
  const local = getStringField(rec.id, 'name')
  if (!local) return undefined

  const fromVal = extractLiteralString(init.from)
  const impRec = asRecord(init.imported)
  const impName = getStringField(impRec, 'name') ?? extractLiteralString(impRec)
  if (!fromVal && impName && isHttpLibraryModule(impName)) return [local, impName]
  if (fromVal && isHttpLibraryModule(fromVal)) return [local, impName ? `${fromVal}.${impName}` : fromVal]
  return undefined
}

/**
 * 索引项目中所有文件的 HTTP 客户端库导入表
 * @param fileManager 分析器文件管理器
 * @param maindir 项目根目录
 */
function indexHttpImports(fileManager: Record<string, any>, maindir: string): void {
  fileHttpImportRegistry.clear()
  for (const filename in fileManager) {
    if (!Object.prototype.hasOwnProperty.call(fileManager, filename)) continue
    const body = fileManager[filename]?.astNode?.body
    if (!Array.isArray(body)) continue
    const imports = new Map<string, string>()
    for (const stmt of body) {
      const parsed = parseHttpImport(stmt)
      if (parsed) imports.set(parsed[0], parsed[1])
    }
    if (imports.size === 0) continue
    fileHttpImportRegistry.set(normalizePath(filename), imports)
    const rel = extractRelativePath(filename, maindir)
    if (rel) fileHttpImportRegistry.set(normalizePath(rel), imports)
  }
}

/**
 * 查找文件对应的 HTTP 客户端导入表
 * @param filePath 源文件路径
 * @returns {Map<string, string> | undefined} 导入表
 */
function getFileHttpImports(filePath: string | undefined): Map<string, string> | undefined {
  if (!filePath) return undefined
  const norm = normalizePath(filePath)
  const direct = fileHttpImportRegistry.get(norm)
  if (direct) return direct
  for (const [k, v] of fileHttpImportRegistry.entries()) {
    if (norm.endsWith(`/${k}`) || k.endsWith(`/${norm}`)) return v
  }
  return undefined
}

/**
 * 解析调用表达式为规范 HTTP 客户端符号路径
 * @param filePath 文件路径
 * @param callee callee AST 节点
 * @returns {string | undefined} 规范符号路径
 */
function resolveHttpCanonicalPath(filePath: string | undefined, callee: unknown): string | undefined {
  const imports = getFileHttpImports(filePath)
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
 * 提取指定位置下标或关键字名对应的单个实参符号值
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
 * 判断表达式是否仅使用安全的路径段编码函数（quote/quote_plus/int/float/UUID）
 * @param expr AST 节点
 * @returns {boolean} 是否为安全路径段表达式
 */
function isSafePathSegmentExpr(expr: unknown): boolean {
  const rec = asRecord(expr)
  if (!rec) return false
  if (rec.type === 'Literal') return true
  if (rec.type === 'CallExpression') {
    const shortName = (getQualifiedName(rec.callee) || '').split('.').pop() || ''
    return SAFE_PATH_ENCODERS.has(shortName)
  }
  return false
}

/**
 * 检查 URL 表达式是否为硬编码可信源（https://trusted.host/...）+ 安全编码路径段，不构成主机可控 SSRF
 * @param urlAst URL 实参 AST 节点
 * @returns {boolean} 是否为固定源安全 URL
 */
function isFixedOriginSafeUrlAst(urlAst: unknown): boolean {
  const rec = asRecord(urlAst)
  if (!rec) return false
  if (rec.type === 'Literal' && typeof rec.value === 'string') return true
  if (rec.type === 'BinaryExpression' && rec.operator === '+') {
    const leftLit = extractLiteralString(rec.left)
    return Boolean(leftLit && FIXED_ORIGIN_PREFIX_RE.test(leftLit) && isSafePathSegmentExpr(rec.right))
  }
  if (rec.type === 'TemplateLiteral' && Array.isArray(rec.quasis) && Array.isArray(rec.expressions)) {
    const firstQuasi = asRecord(rec.quasis[0])
    const prefix = getStringField(firstQuasi, 'value') ?? getStringField(asRecord(firstQuasi?.value), 'raw') ?? ''
    if (!FIXED_ORIGIN_PREFIX_RE.test(prefix)) return false
    return rec.expressions.every((e) => isSafePathSegmentExpr(e))
  }
  return false
}

/**
 * 判断 URL 表达式是否以硬编码可信源（https://host/）开头
 * @param urlAst URL 实参 AST 节点
 * @returns {boolean} 是否具备固定可信源前缀
 */
function hasFixedOriginPrefix(urlAst: unknown): boolean {
  const rec = asRecord(urlAst)
  if (!rec) return false
  if (rec.type === 'BinaryExpression' && rec.operator === '+') {
    const leftLit = extractLiteralString(rec.left)
    return Boolean(leftLit && FIXED_ORIGIN_PREFIX_RE.test(leftLit))
  }
  if (rec.type === 'TemplateLiteral' && Array.isArray(rec.quasis)) {
    const firstQuasi = asRecord(rec.quasis[0])
    const prefix = getStringField(firstQuasi, 'value') ?? getStringField(asRecord(firstQuasi?.value), 'raw') ?? ''
    return FIXED_ORIGIN_PREFIX_RE.test(prefix)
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
  const containsTag = taint?.containsTagRec ?? taint?.hasTagRec ?? taint?.hasTag
  if (typeof containsTag === 'function') {
    return Boolean((containsTag as (tag: string) => boolean).call(taint, TAINT_TAG_NAME))
  }
  return false
}

/**
 * 检查污点节点（含 f-string/拼接生成的二元表达式）的所有污点分支是否均已由 quote/quote_plus 编码
 * @param val 符号值
 * @param depth 递归深度保护
 * @returns {boolean} 是否全部污点分支已安全编码
 */
function isPathEncodedValue(val: unknown, depth = 0): boolean {
  if (depth > 8) return false
  const rec = asRecord(val)
  if (!rec) return false
  if (rec.__yasaSsrfPathEncoded === true) return true
  const taint = asRecord(rec.taint)
  if (
    typeof taint?.containsTag === 'function' &&
    (taint.containsTag as (t: string) => boolean)(SSRF_PATH_ENCODED_TAG)
  ) {
    return true
  }
  if (rec.type === 'BinaryExpression') {
    const taintedChildren = [rec.left, rec.right].filter((child) => hasInputTaintTag(child))
    return taintedChildren.length > 0 && taintedChildren.every((child) => isPathEncodedValue(child, depth + 1))
  }
  return false
}

/**
 * 沿作用域链查找包含当前调用的函数定义节点
 * @param scope 当前作用域
 * @returns {UnknownRecord | undefined} 函数定义 AST 节点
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

const URL_PARSE_FUNCS = new Set(['urlparse', 'urlsplit', 'ip_address', 'ip_network'])

type GuardAstFlags = {
  hasUrlParse: boolean
  hasGuardCheck: boolean
  hasIfStmt: boolean
  hasDirectGuardCall: boolean
}

/**
 * 识别 CallExpression 中的 URL 解析或显式 SSRF 校验辅助调用
 * @param rec CallExpression AST 节点
 * @param flags 防护迹象状态对象
 */
function recordCallGuardSignal(rec: UnknownRecord, flags: GuardAstFlags): void {
  const tail = (getQualifiedName(rec.callee) || '').toLowerCase().split('.').pop() || ''
  if (URL_PARSE_FUNCS.has(tail)) flags.hasUrlParse = true
  if (ALLOWLIST_HINT_RE.test(tail)) flags.hasGuardCheck = true
  if (DIRECT_GUARD_CALL_RE.test(tail)) flags.hasDirectGuardCall = true
}

/**
 * 识别单个 AST 节点中的 URL 解析或主机/内网 IP 校验迹象
 * @param rec AST 节点记录
 * @param flags 防护迹象状态对象
 */
function recordGuardAstSignal(rec: UnknownRecord, flags: GuardAstFlags): void {
  if (rec.type === 'IfStatement') {
    flags.hasIfStmt = true
  } else if (rec.type === 'CallExpression') {
    recordCallGuardSignal(rec, flags)
  } else if (rec.type === 'MemberAccess') {
    if (PRIVATE_IP_GUARD_PROPS.has(getStringField(rec.property, 'name') || '')) flags.hasGuardCheck = true
  } else if (rec.type === 'Identifier' && ALLOWLIST_HINT_RE.test(getStringField(rec, 'name') || '')) {
    flags.hasGuardCheck = true
  }
}

/**
 * 判断 AST 节点起始行是否位于目标调用行及之后
 * @param rec AST 节点记录
 * @param callLine 目标调用行号
 * @returns {boolean} 是否应跳过该节点
 */
function isAtOrAfterCallLine(rec: UnknownRecord, callLine: number): boolean {
  if (callLine <= 0) return false
  const line = asRecord(asRecord(rec.loc)?.start)?.line
  return typeof line === 'number' && line >= callLine
}

/**
 * 将 AST 节点的子对象压入遍历栈（跳过父指针与元信息）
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
 * 检查所在函数 AST 中是否包含位于当前调用行之前的显式主机白名单或内网 IP 校验防护
 * @param scope 当前作用域
 * @param callLine 当前调用行号
 * @returns {boolean} 是否存在前置 SSRF 防护校验
 */
function hasEnclosingHostGuard(scope: unknown, callLine: number): boolean {
  const fnNode = findEnclosingFunctionNode(scope)
  if (!fnNode) return false

  const flags = { hasUrlParse: false, hasGuardCheck: false, hasIfStmt: false, hasDirectGuardCall: false }
  const stack: unknown[] = [fnNode.body]
  for (let steps = 0; stack.length > 0 && steps < 400; steps++) {
    const item = stack.pop()
    if (Array.isArray(item)) {
      stack.push(...item)
      continue
    }
    const rec = asRecord(item)
    if (!rec || isAtOrAfterCallLine(rec, callLine)) continue

    recordGuardAstSignal(rec, flags)
    if ((flags.hasUrlParse && flags.hasGuardCheck) || (flags.hasIfStmt && flags.hasDirectGuardCall)) return true
    pushAstChildren(rec, stack)
  }
  return false
}

/**
 * 解析客户端实例接收者是否标记为已知 HTTP 客户端对象
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @returns {string | undefined} HTTP 客户端类别名
 */
function resolveHttpClientReceiver(fclos: unknown, callInfo: any): string | undefined {
  const fclosRec = asRecord(fclos)
  const candidates = [callInfo?.callArgs?.receiver, fclosRec?._this, fclosRec?.object, fclosRec?.parent]
  for (const c of candidates) {
    const rec = asRecord(c)
    if (typeof rec?.__yasaHttpClientKind === 'string') return rec.__yasaHttpClientKind
  }
  return undefined
}

const URLLIB_URL_SINKS = new Set(['urllib.request.urlopen', 'urllib.request.Request', 'urllib.request.urlretrieve'])
const HTTP_CONN_SINKS = new Set(['http.client.HTTPConnection', 'http.client.HTTPSConnection'])

const DIRECT_HTTP_MODULES = new Set(['requests', 'httpx'])
const REQUEST_HTTP_MODULES = new Set(['requests', 'httpx', 'urllib3'])

/**
 * 构造单个参数位命中的 SSRF 汇点对象
 * @param sinkSig 汇点签名
 * @param callInfo 调用参数信息
 * @param astArgs AST 实参列表
 * @param posIndex 位置参数下标
 * @param kwNames 关键字参数名列表
 * @returns {{ sinkSig: string; urlArg: unknown; urlAst: unknown } | null} 命中信息或 null
 */
function buildMatchedSsrfSink(
  sinkSig: string,
  callInfo: any,
  astArgs: unknown[],
  posIndex: number,
  kwNames: string[]
): { sinkSig: string; urlArg: unknown; urlAst: unknown } | null {
  const urlArg = pickSingleArg(callInfo, posIndex, kwNames)
  return urlArg ? { sinkSig, urlArg, urlAst: astArgs[posIndex] } : null
}

/**
 * 匹配模块级 HTTP 客户端直接调用（requests/httpx/urllib.request/urllib3/http.client）
 * @param canonical 规范符号路径
 * @param callInfo 调用参数信息
 * @param astArgs AST 实参列表
 * @returns {{ sinkSig: string; urlArg: unknown; urlAst: unknown } | null} 命中信息或 null
 */
function matchModuleSsrfSink(
  canonical: string,
  callInfo: any,
  astArgs: unknown[]
): { sinkSig: string; urlArg: unknown; urlAst: unknown } | null {
  const parts = canonical.split('.')
  const rootMod = parts[0] || ''
  const tail = parts[parts.length - 1] || ''
  if (HTTP_DIRECT_METHODS.has(tail) && DIRECT_HTTP_MODULES.has(rootMod)) {
    return buildMatchedSsrfSink(canonical, callInfo, astArgs, 0, ['url'])
  }
  if (tail === 'request' && REQUEST_HTTP_MODULES.has(rootMod)) {
    return buildMatchedSsrfSink(canonical, callInfo, astArgs, 1, ['url'])
  }
  if (URLLIB_URL_SINKS.has(canonical)) {
    return buildMatchedSsrfSink(canonical, callInfo, astArgs, 0, ['url'])
  }
  if (HTTP_CONN_SINKS.has(canonical)) {
    return buildMatchedSsrfSink(canonical, callInfo, astArgs, 0, ['host'])
  }
  return null
}

/**
 * 匹配 HTTP 客户端实例方法调用（Session / Client / AsyncClient / ClientSession / PoolManager）
 * @param node CallExpression 节点
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @param astArgs AST 实参列表
 * @returns {{ sinkSig: string; urlArg: unknown; urlAst: unknown } | null} 命中信息或 null
 */
function matchClientInstanceSsrfSink(
  node: any,
  fclos: any,
  callInfo: any,
  astArgs: unknown[]
): { sinkSig: string; urlArg: unknown; urlAst: unknown } | null {
  const calleeRec = asRecord(node?.callee)
  if (calleeRec?.type !== 'MemberAccess') return null
  const methodName = getStringField(calleeRec.property, 'name')
  const clientKind = resolveHttpClientReceiver(fclos, callInfo)
  if (!methodName || !clientKind) return null

  if (HTTP_DIRECT_METHODS.has(methodName)) {
    const urlArg = pickSingleArg(callInfo, 0, ['url'])
    return urlArg ? { sinkSig: `${clientKind}.${methodName}`, urlArg, urlAst: astArgs[0] } : null
  }
  if (methodName === 'request') {
    const urlArg = pickSingleArg(callInfo, 1, ['url'])
    return urlArg ? { sinkSig: `${clientKind}.request`, urlArg, urlAst: astArgs[1] } : null
  }
  return null
}

/**
 * 匹配 Python HTTP 客户端调用并仅提取 URL / Host 参数（严格忽略 params/headers/data/json）
 * @param node CallExpression 节点
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @returns {{ sinkSig: string; urlArg: unknown; urlAst: unknown } | null} 命中信息或 null
 */
function matchSsrfSink(
  node: any,
  fclos: any,
  callInfo: any
): { sinkSig: string; urlArg: unknown; urlAst: unknown } | null {
  const astArgs = Array.isArray(node?.arguments) ? node.arguments : []
  const canonical = resolveHttpCanonicalPath(getSourceFile(node), node?.callee)
  if (canonical) {
    const modMatch = matchModuleSsrfSink(canonical, callInfo, astArgs)
    if (modMatch) return modMatch
  }
  return matchClientInstanceSsrfSink(node, fclos, callInfo, astArgs)
}

/**
 * Python URL 参数与主机校验感知 SSRF 检查器（CWE-918）
 *
 * 覆盖 requests / httpx / aiohttp / urllib.request / urllib3 / http.client；
 * 仅检查 URL/Host 参数位置（不对传给固定可信域名的 params/headers/json/data 误报），
 * 识别固定源 + 安全编码路径段及同函数内前置 urlparse + 白名单/内网 IP 防护逻辑。
 */
class PythonSsrfTaintChecker extends PythonTaintAbstractChecker {
  /**
   * 构造 Python SSRF 检查器
   * @param resultManager 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_ssrf_input')
    this.entryPoints = []
  }

  /**
   * 分析开始时索引 HTTP 库导入、绑定 PYTHON_INPUT 标签，并在独立模式下准备入口点
   * @param analyzer Python 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    const fileManager = analyzer?.topScope?.context?.files
    if (fileManager) indexHttpImports(fileManager, Config.maindir)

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
   * 独立运行 taint-flow-python-ssrf 规则包时收集 Python 框架入口与参数污点源
   * @param analyzer Python 分析器实例
   */
  prepareStandaloneEntryPoints(analyzer: any): void {
    const moduleManager = analyzer.topScope.context.modules
    const fileManager = analyzer.topScope.context.files
    const { pyFcEntryPointArray, pyFcEntryPointSourceArray } = findPythonFcEntryPointAndSource(
      Config.maindir,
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

    const fclosIndex = buildFclosIndex(moduleManager, Config.maindir, extractRelativePath)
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
   * 函数调用前触发：按 URL/Host 参数精确位置与防护校验感知逻辑检测 SSRF
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { fclos, callInfo } = info
    const matchedSink = matchSsrfSink(node, fclos, callInfo)
    if (!matchedSink) return

    if (matchedSink.urlAst && isFixedOriginSafeUrlAst(matchedSink.urlAst)) return
    const callLine = (asRecord(asRecord(node?.loc)?.start)?.line as number | undefined) ?? 0
    if (hasEnclosingHostGuard(scope, callLine)) return

    const matched = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      [matchedSink.urlArg],
      null,
      TAINT_TAG_NAME,
      true,
      []
    )
    if (!matched) return

    const fixedOrigin = Boolean(matchedSink.urlAst && hasFixedOriginPrefix(matchedSink.urlAst))
    const ruleName = `${matchedSink.sinkSig}\nSINK Attribute: ${SSRF_ATTR}`
    for (const item of matched) {
      if (fixedOrigin && isPathEncodedValue(item.nd)) continue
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
   * 函数调用后触发：标记 HTTP 客户端实例对象（Session / Client / AsyncClient / ClientSession / PoolManager）
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { ret } = info
    if (!ret) return
    const canonical = resolveHttpCanonicalPath(getSourceFile(node), node?.callee)
    if (!canonical) return
    const tail = canonical.split('.').pop() || ''
    if (HTTP_CLIENT_CLASSES.has(tail)) {
      ;(ret as UnknownRecord).__yasaHttpClientKind = canonical
    }
    if (tail === 'quote' || tail === 'quote_plus') {
      ;(ret as UnknownRecord).__yasaSsrfPathEncoded = true
      ret.taint?.addTag?.(SSRF_PATH_ENCODED_TAG)
    }
  }
}

module.exports = PythonSsrfTaintChecker
