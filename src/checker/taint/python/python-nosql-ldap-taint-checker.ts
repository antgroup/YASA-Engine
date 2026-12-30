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
const NOSQL_ATTR = 'PythonNoSQLInjection'
const LDAP_ATTR = 'PythonLDAPInjection'
const NOSQL_LDAP_SANITIZER_TAG = 'PYTHON_NOSQL_LDAP_SANITIZED'

const MONGO_IMPORT_PREFIXES = ['pymongo', 'motor', 'mongoengine', 'bson']
const LDAP_IMPORT_PREFIXES = ['ldap3', 'ldap']

const MONGO_CLIENT_CTORS = new Set(['MongoClient', 'AsyncIOMotorClient'])
const MONGO_CHAIN_METHODS = new Set(['get_database', 'get_collection', 'get_default_database'])
const MONGO_DISTINCT_FILTER_METHODS = new Set([
  'find_one',
  'find_one_and_delete',
  'find_one_and_update',
  'find_one_and_replace',
  'delete_one',
  'delete_many',
  'update_one',
  'update_many',
  'replace_one',
  'count_documents',
  'aggregate',
])
const DANGEROUS_MONGO_OPERATORS = new Set(['$where', '$regex', '$expr', '$function', '$accumulator'])
const SAFE_SCALAR_CASTS = new Set(['int', 'float', 'bool', 'len', 'ObjectId', 'UUID'])
const LDAP_SANITIZER_FUNCS = new Set([
  'escape_filter_chars',
  'escape_rdn',
  'escape_dn_chars',
  'int',
  'float',
  'bool',
  'UUID',
])
const PYTHON_LDAP_SEARCH_METHODS = new Set(['search_s', 'search_ext', 'search_ext_s'])
const PYTHON_LDAP_BIND_METHODS = new Set(['simple_bind_s', 'bind_s', 'simple_bind'])

type UnknownRecord = Record<string, unknown>

interface MatchedTarget {
  sinkSig: string
  attr: string
  candidates: Array<{ val: unknown; ast: unknown }>
  kind: 'nosql' | 'ldap'
}

const fileImportRegistry = new Map<string, Map<string, string>>()

/**
 * 将未知值收窄为键值对象
 * @param value 待检查值
 * @returns {UnknownRecord | undefined} 对象记录或 undefined
 */
function asRecord(value: unknown): UnknownRecord | undefined {
  return value && typeof value === 'object' ? (value as UnknownRecord) : undefined
}

/**
 * 读取对象的字符串属性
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
 * 提取字符串字面量内容
 * @param node AST 节点
 * @returns {string | undefined} 字面量字符串
 */
function extractLiteralString(node: unknown): string | undefined {
  const rec = asRecord(node)
  return rec?.type === 'Literal' && typeof rec.value === 'string' ? rec.value : undefined
}

/**
 * 判断模块路径是否命中指定前缀列表
 * @param modPath 模块路径
 * @param prefixes 前缀列表
 * @returns {boolean} 是否命中
 */
function matchesPrefixList(modPath: string, prefixes: string[]): boolean {
  return prefixes.some((p) => modPath === p || modPath.startsWith(`${p}.`))
}

/**
 * 解析单条导入语句是否为 MongoDB / LDAP 相关模块导入
 * @param stmt AST 语句
 * @returns {[string, string] | undefined} [本地别名, 规范路径]
 */
function parseTargetImport(stmt: unknown): [string, string] | undefined {
  const rec = asRecord(stmt)
  if (rec?.type !== 'VariableDeclaration') return undefined
  const init = asRecord(rec.init)
  if (init?.type !== 'ImportExpression') return undefined
  const local = getStringField(rec.id, 'name')
  if (!local) return undefined

  const fromVal = extractLiteralString(init.from)
  const impRec = asRecord(init.imported)
  const impName = getStringField(impRec, 'name') ?? extractLiteralString(impRec)
  const isTarget = (m: string): boolean =>
    matchesPrefixList(m, MONGO_IMPORT_PREFIXES) || matchesPrefixList(m, LDAP_IMPORT_PREFIXES)
  if (!fromVal && impName && isTarget(impName)) return [local, impName]
  if (fromVal && isTarget(fromVal)) return [local, impName ? `${fromVal}.${impName}` : fromVal]
  return undefined
}

/**
 * 为项目所有文件建立 MongoDB / LDAP 导入索引
 * @param fileManager 分析器文件管理器
 * @param maindir 项目根目录
 */
function indexTargetImports(fileManager: Record<string, any>, maindir: string): void {
  fileImportRegistry.clear()
  for (const filename in fileManager) {
    if (!Object.prototype.hasOwnProperty.call(fileManager, filename)) continue
    const body = fileManager[filename]?.astNode?.body
    if (!Array.isArray(body)) continue
    const imports = new Map<string, string>()
    for (const stmt of body) {
      const parsed = parseTargetImport(stmt)
      if (parsed) imports.set(parsed[0], parsed[1])
    }
    if (imports.size === 0) continue
    fileImportRegistry.set(normalizePath(filename), imports)
    const rel = extractRelativePath(filename, maindir)
    if (rel) fileImportRegistry.set(normalizePath(rel), imports)
  }
}

/**
 * 查找文件对应的 MongoDB / LDAP 导入表
 * @param filePath 源文件路径
 * @returns {Map<string, string> | undefined} 导入表
 */
function getFileImports(filePath: string | undefined): Map<string, string> | undefined {
  if (!filePath) return undefined
  const norm = normalizePath(filePath)
  const direct = fileImportRegistry.get(norm)
  if (direct) return direct
  for (const [k, v] of fileImportRegistry.entries()) {
    if (norm.endsWith(`/${k}`) || k.endsWith(`/${norm}`)) return v
  }
  return undefined
}

/**
 * 检查文件是否导入了指定生态前缀的库
 * @param filePath 文件路径
 * @param prefixes 前缀数组
 * @returns {boolean} 是否包含
 */
function fileImportsAnyPrefix(filePath: string | undefined, prefixes: string[]): boolean {
  const imports = getFileImports(filePath)
  if (!imports) return false
  for (const val of imports.values()) {
    if (matchesPrefixList(val, prefixes)) return true
  }
  return false
}

/**
 * 按最长点分前缀将调用表达式解析为规范导入路径
 * @param filePath 文件路径
 * @param callee callee AST 节点
 * @returns {string | undefined} 规范符号路径
 */
function resolveCanonicalPath(filePath: string | undefined, callee: unknown): string | undefined {
  const imports = getFileImports(filePath)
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
 * 提取指定位置下标或关键字名对应的单个实参符号值与对应 AST 节点
 * @param node CallExpression 节点
 * @param callInfo 调用参数信息
 * @param posIndex 位置下标
 * @param kwNames 关键字名列表
 * @returns {{ val: unknown; ast: unknown } | undefined} 实参信息
 */
function pickArgWithAst(
  node: any,
  callInfo: any,
  posIndex: number,
  kwNames: string[]
): { val: unknown; ast: unknown } | undefined {
  const astArgs = Array.isArray(node?.arguments) ? node.arguments : []
  const args = callInfo?.callArgs?.args
  if (!Array.isArray(args)) return undefined
  for (const arg of args) {
    if (arg?.kind !== 'keyword' || !arg.name || !kwNames.includes(arg.name)) continue
    const kwAst = astArgs.find(
      (a: unknown) =>
        asRecord(a)?.type === 'VariableDeclaration' && getStringField(asRecord(a)?.id, 'name') === arg.name
    )
    return { val: arg.value, ast: asRecord(kwAst)?.init }
  }
  const pos = args.find((a: any) => a?.kind === 'positional' && a.index === posIndex)
  return pos ? { val: pos.value, ast: astArgs[posIndex] } : undefined
}

/**
 * 判断符号值是否已被净化（如 escape_filter_chars / ObjectId / int）
 * @param val 符号值
 * @returns {boolean} 是否已净化
 */
function isSanitizedValue(val: unknown): boolean {
  const rec = asRecord(val)
  if (!rec) return false
  if (rec.__yasaNoSqlLdapSanitized === true) return true
  const taint = asRecord(rec.taint)
  const tags = typeof taint?.getSanitizerTags === 'function' ? (taint.getSanitizerTags() as unknown[]) : []
  return Array.isArray(tags) && tags.includes(NOSQL_LDAP_SANITIZER_TAG)
}

/**
 * 检查单个 MongoDB 字典字面量属性是否为安全的标量等值约束（不含 $where/$regex 等操作符）
 * @param prop ObjectProperty AST 节点
 * @param checkVal 递归检查值节点的回调
 * @returns {boolean} 是否安全
 */
function isSafeMongoDictProperty(prop: unknown, checkVal: (node: unknown) => boolean): boolean {
  const rec = asRecord(prop)
  if (!rec) return false
  const keyLit = extractLiteralString(rec.key)
  if (!keyLit || keyLit.startsWith('$') || DANGEROUS_MONGO_OPERATORS.has(keyLit)) return false
  return checkVal(rec.value)
}

/**
 * 检查 MongoDB 过滤表达式 AST 是否为纯字面量或安全标量强转（ObjectId/int/float/bool/UUID）字典
 * @param astNode AST 节点
 * @param depth 递归深度
 * @returns {boolean} 是否安全
 */
function isSafeMongoFilterAst(astNode: unknown, depth = 0): boolean {
  if (!astNode || depth > 12) return false
  const rec = asRecord(astNode)
  if (!rec) return false
  if (rec.type === 'Literal') return true
  if (rec.type === 'CallExpression') {
    const shortName = (getQualifiedName(rec.callee) || '').split('.').pop() || ''
    return SAFE_SCALAR_CASTS.has(shortName)
  }
  if (rec.type === 'ObjectExpression' && Array.isArray(rec.properties)) {
    return rec.properties.every((p) => isSafeMongoDictProperty(p, (v) => isSafeMongoFilterAst(v, depth + 1)))
  }
  return false
}

/**
 * 检查 LDAP 过滤/DN 表达式 AST 是否全部由字面量或 escape_filter_chars/escape_rdn 等净化调用组成
 * @param astNode AST 节点
 * @param depth 递归深度
 * @returns {boolean} 是否安全
 */
function isSafeLdapExprAst(astNode: unknown, depth = 0): boolean {
  if (!astNode || depth > 16) return false
  const rec = asRecord(astNode)
  if (!rec) return false
  if (rec.type === 'Literal') return true
  if (rec.type === 'CallExpression') {
    const shortName = (getQualifiedName(rec.callee) || '').split('.').pop() || ''
    return LDAP_SANITIZER_FUNCS.has(shortName)
  }
  if (rec.type === 'BinaryExpression') {
    return isSafeLdapExprAst(rec.left, depth + 1) && isSafeLdapExprAst(rec.right, depth + 1)
  }
  if (rec.type === 'TemplateLiteral' && Array.isArray(rec.expressions)) {
    return rec.expressions.length > 0 && rec.expressions.every((e) => isSafeLdapExprAst(e, depth + 1))
  }
  return false
}

/**
 * 解析调用接收者标记（MongoDB 集合/客户端 或 LDAP 连接）
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @param field 标记字段名
 * @returns {string | undefined} 标记值
 */
function resolveReceiverTag(fclos: unknown, callInfo: any, field: string): string | undefined {
  const fclosRec = asRecord(fclos)
  const candidates = [callInfo?.callArgs?.receiver, fclosRec?._this, fclosRec?.object, fclosRec?.parent]
  for (const c of candidates) {
    const val = asRecord(c)?.[field]
    if (typeof val === 'string') return val
  }
  return undefined
}

/**
 * 匹配 MongoDB (PyMongo / Motor) 过滤/聚合汇点
 * @param node CallExpression 节点
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @param filePath 源文件路径
 * @param methodName 方法名
 * @returns {MatchedTarget | null} 命中目标或 null
 */
function matchMongoSink(
  node: any,
  fclos: any,
  callInfo: any,
  filePath: string | undefined,
  methodName: string
): MatchedTarget | null {
  const mongoKind = resolveReceiverTag(fclos, callInfo, '__yasaMongoKind')
  const hasMongoImport = fileImportsAnyPrefix(filePath, MONGO_IMPORT_PREFIXES)
  const isGenericFind = methodName === 'find' && Boolean(mongoKind)
  const isDistinctMongo = MONGO_DISTINCT_FILTER_METHODS.has(methodName) && (Boolean(mongoKind) || hasMongoImport)
  if (!isGenericFind && !isDistinctMongo) return null

  const kwNames = methodName === 'aggregate' ? ['pipeline'] : ['filter', 'spec']
  const arg = pickArgWithAst(node, callInfo, 0, kwNames)
  if (!arg) return null
  return {
    sinkSig: `mongodb.${methodName}`,
    attr: NOSQL_ATTR,
    candidates: [arg],
    kind: 'nosql',
  }
}

/**
 * 匹配 LDAP (ldap3 / python-ldap) 搜索与绑定汇点
 * @param node CallExpression 节点
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @param filePath 源文件路径
 * @param methodName 方法名
 * @returns {MatchedTarget | null} 命中目标或 null
 */
function matchLdapSink(
  node: any,
  fclos: any,
  callInfo: any,
  filePath: string | undefined,
  methodName: string
): MatchedTarget | null {
  const ldapKind = resolveReceiverTag(fclos, callInfo, '__yasaLdapKind')
  const hasLdapImport = fileImportsAnyPrefix(filePath, LDAP_IMPORT_PREFIXES)
  if (!ldapKind && !hasLdapImport) return null

  if (methodName === 'search' && ldapKind === 'ldap3') {
    const base = pickArgWithAst(node, callInfo, 0, ['search_base'])
    const filter = pickArgWithAst(node, callInfo, 1, ['search_filter'])
    const list = [base, filter].filter((x): x is { val: unknown; ast: unknown } => Boolean(x))
    return list.length > 0
      ? { sinkSig: 'ldap3.Connection.search', attr: LDAP_ATTR, candidates: list, kind: 'ldap' }
      : null
  }
  if ((methodName === 'search' && ldapKind === 'ldap') || PYTHON_LDAP_SEARCH_METHODS.has(methodName)) {
    const base = pickArgWithAst(node, callInfo, 0, ['base'])
    const filter = pickArgWithAst(node, callInfo, 2, ['filterstr'])
    const list = [base, filter].filter((x): x is { val: unknown; ast: unknown } => Boolean(x))
    return list.length > 0 ? { sinkSig: `ldap.${methodName}`, attr: LDAP_ATTR, candidates: list, kind: 'ldap' } : null
  }
  if (PYTHON_LDAP_BIND_METHODS.has(methodName)) {
    const who = pickArgWithAst(node, callInfo, 0, ['who'])
    return who ? { sinkSig: `ldap.${methodName}`, attr: LDAP_ATTR, candidates: [who], kind: 'ldap' } : null
  }
  return null
}

/**
 * 匹配 Python NoSQL 与 LDAP 注入汇点
 * @param node CallExpression 节点
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @returns {MatchedTarget | null} 命中目标或 null
 */
function matchNoSqlOrLdapSink(node: any, fclos: any, callInfo: any): MatchedTarget | null {
  const calleeRec = asRecord(node?.callee)
  if (calleeRec?.type !== 'MemberAccess') return null
  const methodName = getStringField(calleeRec.property, 'name') || ''
  if (!methodName) return null
  const filePath = getSourceFile(node)
  return (
    matchMongoSink(node, fclos, callInfo, filePath, methodName) ??
    matchLdapSink(node, fclos, callInfo, filePath, methodName)
  )
}

/**
 * Python NoSQL（PyMongo / Motor）与 LDAP（ldap3 / python-ldap）注入检查器（CWE-943 / CWE-90）
 *
 * 通过文件导入表与客户端/集合对象链追踪门控：
 * - 覆盖 PyMongo/Motor 查询过滤与聚合管道，识别原始受控字典、$where/$regex 操作符注入，跳过 projection 等辅助参数与 ObjectId/int 安全标量约束；
 * - 覆盖 ldap3.Connection.search 与 python-ldap search/search_s/simple_bind_s，仅检查 DN 与 filter 参数位，识别 escape_filter_chars/escape_rdn/escape_dn_chars 净化；
 * - 对 str.find()、re.search() 及非数据库/LDAP 自定义类方法保持零干扰。
 */
class PythonNoSqlLdapTaintChecker extends PythonTaintAbstractChecker {
  /**
   * 构造 Python NoSQL 与 LDAP 注入检查器
   * @param resultManager 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_nosql_ldap_input')
    this.entryPoints = []
  }

  /**
   * 分析开始时索引 MongoDB/LDAP 导入、绑定 PYTHON_INPUT 标签，并在独立模式下准备入口点
   * @param analyzer Python 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    const fileManager = analyzer?.topScope?.context?.files
    if (fileManager) indexTargetImports(fileManager, Config.maindir)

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
   * 独立运行 taint-flow-python-nosql-ldap 规则包时收集 Python 框架入口与参数污点源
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
   * 成员访问触发：沿 client["db"]["users"] / client.db.users 传播 MongoDB 客户端与集合标记
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node MemberAccess 节点
   * @param state 分析状态
   * @param info 成员访问详情
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const objRec = asRecord(info?.object) ?? asRecord(info?.res?.object) ?? asRecord(info?.res?.parent)
    const resRec = asRecord(info?.res)
    if (!objRec || !resRec) return
    if (objRec.__yasaMongoKind === 'client') {
      resRec.__yasaMongoKind = 'db'
    } else if (objRec.__yasaMongoKind === 'db' || objRec.__yasaMongoKind === 'collection') {
      resRec.__yasaMongoKind = 'collection'
    }
  }

  /**
   * 过滤掉已被净化或满足安全 AST 形态的候选实参
   * @param matchedSink 命中的汇点目标
   * @returns {unknown[]} 仍需做污点校验的实参列表
   */
  filterUnsafeCandidates(matchedSink: MatchedTarget): unknown[] {
    const unsafeArgs: unknown[] = []
    for (const c of matchedSink.candidates) {
      if (isSanitizedValue(c.val)) continue
      if (matchedSink.kind === 'nosql' && c.ast && isSafeMongoFilterAst(c.ast)) continue
      if (matchedSink.kind === 'ldap' && c.ast && isSafeLdapExprAst(c.ast)) continue
      unsafeArgs.push(c.val)
    }
    return unsafeArgs
  }

  /**
   * 函数调用前触发：按参数位与净化感知逻辑检测 NoSQL 与 LDAP 注入
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { fclos, callInfo } = info
    const matchedSink = matchNoSqlOrLdapSink(node, fclos, callInfo)
    if (!matchedSink) return

    const unsafeArgs = this.filterUnsafeCandidates(matchedSink)
    if (unsafeArgs.length === 0) return

    const matched = SanitizerChecker.findTagAndMatchedSanitizer(node, fclos, unsafeArgs, null, TAINT_TAG_NAME, true, [])
    if (!matched) return

    const ruleName = `${matchedSink.sinkSig}\nSINK Attribute: ${matchedSink.attr}`
    for (const item of matched) {
      if (isSanitizedValue(item.nd)) continue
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
   * 函数调用后触发：标记 MongoDB/LDAP 客户端实例，传播 get_database/get_collection 及净化函数返回值
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { fclos, callInfo, ret } = info
    if (!ret) return

    const filePath = getSourceFile(node)
    const canonical = resolveCanonicalPath(filePath, node?.callee)
    const tail = (canonical || getQualifiedName(node?.callee) || '').split('.').pop() || ''

    if (canonical && MONGO_CLIENT_CTORS.has(tail)) {
      ;(ret as UnknownRecord).__yasaMongoKind = 'client'
    } else if (MONGO_CHAIN_METHODS.has(tail) && resolveReceiverTag(fclos, callInfo, '__yasaMongoKind')) {
      ;(ret as UnknownRecord).__yasaMongoKind = 'collection'
    } else if (canonical === 'ldap3.Connection') {
      ;(ret as UnknownRecord).__yasaLdapKind = 'ldap3'
    } else if (canonical === 'ldap.initialize' || canonical === 'ldap.open') {
      ;(ret as UnknownRecord).__yasaLdapKind = 'ldap'
    }

    if (LDAP_SANITIZER_FUNCS.has(tail) || SAFE_SCALAR_CASTS.has(tail)) {
      ;(ret as UnknownRecord).__yasaNoSqlLdapSanitized = true
      ret.taint?.addSanitizerTag?.(NOSQL_LDAP_SANITIZER_TAG)
    }
  }
}

module.exports = PythonNoSqlLdapTaintChecker
