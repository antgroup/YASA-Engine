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
const SQLI_ATTR = 'PythonSqlInjection'
const NUMERIC_SANITIZER_TAG = 'PYTHON_SQLI_NUMERIC_CAST'

const SQL_IMPORT_PREFIXES = [
  'sqlite3',
  'psycopg',
  'psycopg2',
  'pymysql',
  'MySQLdb',
  'mysql',
  'asyncpg',
  'aiosqlite',
  'pyodbc',
  'cx_Oracle',
  'oracledb',
  'sqlalchemy',
  'sqlmodel',
  'django.db',
  'peewee',
  'tortoise',
  'databases',
]

const NUMERIC_CAST_FUNCS = new Set(['int', 'float', 'bool', 'len', 'UUID'])
const DBAPI_EXEC_METHODS = new Set(['execute', 'executemany', 'executescript', 'execute_sql', 'exec_driver_sql'])
const ASYNCPG_FETCH_METHODS = new Set(['fetch', 'fetchrow', 'fetchval'])
const SQL_RECEIVER_HINTS = new Set([
  'cursor',
  'cur',
  'conn',
  'connection',
  'db',
  'session',
  'engine',
  'pool',
  'tx',
  'transaction',
  'database',
])
const DJANGO_EXTRA_DANGEROUS_KWS = ['select', 'where', 'tables', 'order_by']

type UnknownRecord = Record<string, unknown>

const fileImportRegistry = new Map<string, Map<string, string>>()

/**
 * 将未知值安全收窄为对象记录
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
 * 从节点提取源文件路径
 * @param node AST 节点
 * @returns {string | undefined} 文件路径
 */
function getSourceFile(node: unknown): string | undefined {
  const loc = asRecord(asRecord(node)?.loc)
  return typeof loc?.sourcefile === 'string' ? loc.sourcefile : undefined
}

/**
 * 提取 UAST 表达式的点分限定名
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
 * 判断 Python 模块路径是否属于已知 SQL / ORM 库
 * @param modPath 模块路径
 * @returns {boolean} 是否为 SQL 相关模块
 */
function isSqlLibraryModule(modPath: string): boolean {
  return SQL_IMPORT_PREFIXES.some((prefix) => modPath === prefix || modPath.startsWith(`${prefix}.`))
}

/**
 * 解析单条导入语句是否为 SQL/ORM 模块导入
 * @param stmt AST 语句
 * @returns {[string, string] | undefined} [本地别名, 规范路径]
 */
function parseSqlImport(stmt: unknown): [string, string] | undefined {
  const rec = asRecord(stmt)
  if (rec?.type !== 'VariableDeclaration') return undefined
  const init = asRecord(rec.init)
  if (init?.type !== 'ImportExpression') return undefined
  const local = getStringField(rec.id, 'name')
  if (!local) return undefined

  const fromRec = asRecord(init.from)
  const fromVal = fromRec?.type === 'Literal' && typeof fromRec.value === 'string' ? fromRec.value : undefined
  const impRec = asRecord(init.imported)
  const impName = getStringField(impRec, 'name') ?? (typeof impRec?.value === 'string' ? impRec.value : undefined)

  if (!fromVal && impName && isSqlLibraryModule(impName)) return [local, impName]
  if (fromVal && isSqlLibraryModule(fromVal)) {
    return [local, impName ? `${fromVal}.${impName}` : fromVal]
  }
  return undefined
}

/**
 * 收集项目中所有文件的 SQL/ORM 导入表
 * @param fileManager 分析器文件管理器
 * @param maindir 项目根目录
 */
function indexSqlImports(fileManager: Record<string, any>, maindir: string): void {
  fileImportRegistry.clear()
  for (const filename in fileManager) {
    if (!Object.prototype.hasOwnProperty.call(fileManager, filename)) continue
    const body = fileManager[filename]?.astNode?.body
    if (!Array.isArray(body)) continue
    const imports = new Map<string, string>()
    for (const stmt of body) {
      const parsed = parseSqlImport(stmt)
      if (parsed) imports.set(parsed[0], parsed[1])
    }
    if (imports.size === 0) continue
    fileImportRegistry.set(normalizePath(filename), imports)
    const rel = extractRelativePath(filename, maindir)
    if (rel) fileImportRegistry.set(normalizePath(rel), imports)
  }
}

/**
 * 查找文件对应的 SQL 导入别名表
 * @param filePath 源文件路径
 * @returns {Map<string, string> | undefined} 导入表
 */
function getFileSqlImports(filePath: string | undefined): Map<string, string> | undefined {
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
 * 将调用表达式解析为规范 SQL 库符号路径
 * @param filePath 文件路径
 * @param callee callee AST 节点
 * @returns {string | undefined} 规范符号路径
 */
function resolveSqlCanonicalPath(filePath: string | undefined, callee: unknown): string | undefined {
  const imports = getFileSqlImports(filePath)
  if (!imports) return undefined
  const qname = getQualifiedName(callee)
  if (!qname) return undefined
  const parts = qname.split('.')
  const root = imports.get(parts[0])
  if (!root) return undefined
  return parts.length > 1 ? `${root}.${parts.slice(1).join('.')}` : root
}

/**
 * 提取指定位置下标或关键字名称对应的实参符号值列表
 * @param callInfo 调用参数信息
 * @param posIndices 允许的位置下标列表
 * @param kwNames 允许的关键字名列表
 * @returns {unknown[]} 匹配到的实参值列表
 */
function pickArgs(callInfo: any, posIndices: number[], kwNames: string[]): unknown[] {
  const args = callInfo?.callArgs?.args
  if (!Array.isArray(args)) return []
  const out: unknown[] = []
  for (const arg of args) {
    if (!arg?.value) continue
    const matchPos = arg.kind === 'positional' && posIndices.includes(arg.index)
    const matchKw = arg.kind === 'keyword' && arg.name && kwNames.includes(arg.name)
    if (matchPos || matchKw) out.push(arg.value)
  }
  return out
}

/**
 * 判断符号值是否已通过数值强制转换（int/float/bool/UUID）净化，不再构成 SQL 注入
 * @param val 符号值
 * @returns {boolean} 是否安全
 */
function isNumericSanitizedValue(val: unknown): boolean {
  const rec = asRecord(val)
  if (!rec) return false
  if (rec.__yasaSqliNumericSafe === true) return true
  const taint = asRecord(rec.taint)
  const tags = typeof taint?.getSanitizerTags === 'function' ? (taint.getSanitizerTags() as unknown[]) : []
  return Array.isArray(tags) && tags.includes(NUMERIC_SANITIZER_TAG)
}

/**
 * 检查 AST 表达式内部所有变量引用是否均被 int/float/bool/len/UUID 包裹
 * @param astNode SQL 参数的 AST 节点
 * @param depth 递归深度
 * @returns {boolean} 是否全部非字面量片段均受数值转换保护
 */
function isAstWrappedOnlyInNumericCasts(astNode: unknown, depth = 0): boolean {
  if (!astNode || depth > 16) return false
  const rec = asRecord(astNode)
  if (!rec) return false
  if (rec.type === 'Literal') return true
  if (rec.type === 'CallExpression') {
    const qname = getQualifiedName(rec.callee)
    const shortName = qname?.split('.').pop() || ''
    return NUMERIC_CAST_FUNCS.has(shortName)
  }
  if (rec.type === 'BinaryExpression') {
    return isAstWrappedOnlyInNumericCasts(rec.left, depth + 1) && isAstWrappedOnlyInNumericCasts(rec.right, depth + 1)
  }
  if (rec.type === 'TemplateLiteral' && Array.isArray(rec.expressions)) {
    return rec.expressions.length > 0 && rec.expressions.every((e) => isAstWrappedOnlyInNumericCasts(e, depth + 1))
  }
  return false
}

/**
 * 判断给定接收者或闭包是否具备 SQL/ORM 语义证据
 * @param filePath 文件路径
 * @param callee callee AST 节点
 * @param fclos 函数闭包
 * @returns {boolean} 是否为 SQL 接收者
 */
function hasSqlReceiverEvidence(filePath: string | undefined, callee: unknown, fclos: unknown): boolean {
  if (getFileSqlImports(filePath)) return true
  const calleeRec = asRecord(callee)
  if (calleeRec?.type === 'MemberAccess') {
    const objName = getQualifiedName(calleeRec.object)?.toLowerCase() || ''
    const tail = objName.split('.').pop() || ''
    if (
      SQL_RECEIVER_HINTS.has(tail) ||
      tail.endsWith('cursor') ||
      tail.endsWith('session') ||
      tail.endsWith('engine')
    ) {
      return true
    }
  }
  const fclosRec = asRecord(fclos)
  for (const field of ['qid', 'sid', 'logicalQid']) {
    const text = getStringField(fclosRec, field)
    if (text && SQL_IMPORT_PREFIXES.some((p) => text.includes(p))) return true
  }
  return false
}

/**
 * 匹配函数形式的 SQL 构造汇点（SQLAlchemy text/literal_column、Django RawSQL、psycopg2.sql.SQL）
 * @param canonical 规范符号路径
 * @param callInfo 调用参数信息
 * @param astArgs AST 实参数组
 * @returns {{ sinkSig: string; sqlArgs: unknown[]; sqlAstArg: unknown } | null} 命中结果或 null
 */
function matchDirectSqlConstructorSink(
  canonical: string | undefined,
  callInfo: any,
  astArgs: unknown[]
): { sinkSig: string; sqlArgs: unknown[]; sqlAstArg: unknown } | null {
  if (!canonical) return null
  const tail = canonical.split('.').pop() || ''
  if (tail === 'text' || tail === 'literal_column') {
    return { sinkSig: canonical, sqlArgs: pickArgs(callInfo, [0], ['text']), sqlAstArg: astArgs[0] }
  }
  if (tail === 'RawSQL') {
    return { sinkSig: canonical, sqlArgs: pickArgs(callInfo, [0], ['sql']), sqlAstArg: astArgs[0] }
  }
  if (tail === 'SQL' && (canonical.includes('psycopg') || canonical.includes('.sql.'))) {
    return { sinkSig: canonical, sqlArgs: pickArgs(callInfo, [0], ['string']), sqlAstArg: astArgs[0] }
  }
  return null
}

/**
 * 判断方法调用是否命中 SQLAlchemy / Django / DB-API 2.0 SQL 执行汇点并返回仅含 SQL 文本的参数集合
 * @param node CallExpression 节点
 * @param fclos 函数闭包
 * @param callInfo 调用参数信息
 * @returns {{ sinkSig: string; sqlArgs: unknown[]; sqlAstArg: unknown } | null} 命中信息或 null
 */
function matchParameterizedAwareSqlSink(
  node: any,
  fclos: any,
  callInfo: any
): { sinkSig: string; sqlArgs: unknown[]; sqlAstArg: unknown } | null {
  const filePath = getSourceFile(node)
  const astArgs = Array.isArray(node?.arguments) ? node.arguments : []
  const directHit = matchDirectSqlConstructorSink(resolveSqlCanonicalPath(filePath, node?.callee), callInfo, astArgs)
  if (directHit) return directHit

  const calleeRec = asRecord(node?.callee)
  if (calleeRec?.type !== 'MemberAccess') return null
  const methodName = getStringField(calleeRec.property, 'name')
  if (!methodName || !hasSqlReceiverEvidence(filePath, node.callee, fclos)) return null

  if (methodName === 'extra') {
    const extraArgs = pickArgs(callInfo, [0, 1, 3, 4], DJANGO_EXTRA_DANGEROUS_KWS)
    return extraArgs.length > 0 ? { sinkSig: 'QuerySet.extra', sqlArgs: extraArgs, sqlAstArg: undefined } : null
  }
  if (methodName === 'raw') {
    return { sinkSig: 'QuerySet.raw', sqlArgs: pickArgs(callInfo, [0], ['raw_query']), sqlAstArg: astArgs[0] }
  }
  const isDbApi = DBAPI_EXEC_METHODS.has(methodName)
  const isAsyncpg = ASYNCPG_FETCH_METHODS.has(methodName) && Boolean(getFileSqlImports(filePath))
  if (isDbApi || isAsyncpg) {
    return {
      sinkSig: `sql.${methodName}`,
      sqlArgs: pickArgs(callInfo, [0], ['sql', 'statement', 'operation', 'query']),
      sqlAstArg: astArgs[0],
    }
  }
  return null
}

/**
 * Python 参数化感知 SQL / ORM 注入 Checker（CWE-89）
 *
 * 覆盖 SQLAlchemy（text / literal_column / session.execute / engine.execute / exec_driver_sql）、
 * Django ORM（RawSQL / QuerySet.raw / QuerySet.extra / cursor.execute）及 DB-API 2.0 / asyncpg；
 * 严格区分 SQL 文本参数与绑定参数（params），避免对安全参数化查询误报，并识别 int/float/bool/UUID 数值净化。
 */
class PythonSqliTaintChecker extends PythonTaintAbstractChecker {
  /**
   * 构造 Python SQL 注入检查器
   * @param resultManager 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_sqli_input')
    this.entryPoints = []
  }

  /**
   * 分析启动时建立项目 SQL/ORM 导入索引、绑定 PYTHON_INPUT 标签，并在独立模式下准备入口点
   * @param analyzer Python 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    const fileManager = analyzer?.topScope?.context?.files
    if (fileManager) {
      indexSqlImports(fileManager, Config.maindir)
    }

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
   * 独立运行 taint-flow-python-sqli 规则包时收集 Python 框架入口与参数污点源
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
      let list: any[] = []
      if (Array.isArray(existing)) list = [...existing]
      else if (existing) list = [existing]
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
   * 函数调用前触发：按参数化感知逻辑检测 SQL/ORM 注入汇点
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { fclos, callInfo } = info
    const matchedSink = matchParameterizedAwareSqlSink(node, fclos, callInfo)
    if (!matchedSink || matchedSink.sqlArgs.length === 0) return

    if (matchedSink.sqlAstArg && isAstWrappedOnlyInNumericCasts(matchedSink.sqlAstArg)) return
    const candidateArgs = matchedSink.sqlArgs.filter((arg) => !isNumericSanitizedValue(arg))
    if (candidateArgs.length === 0) return

    const matched = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      candidateArgs,
      null,
      TAINT_TAG_NAME,
      true,
      []
    )
    if (!matched) return

    const ruleName = `${matchedSink.sinkSig}\nSINK Attribute: ${SQLI_ATTR}`
    for (const item of matched) {
      if (isNumericSanitizedValue(item.nd)) continue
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
   * 函数调用后触发：记录数值强转净化标记，并在 text(tainted) 返回值上保留污点以便传递至 session.execute(stmt)
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { ret, callInfo } = info
    if (!ret) return

    const calleeName = getQualifiedName(node?.callee)
    const shortName = calleeName?.split('.').pop() || ''
    if (NUMERIC_CAST_FUNCS.has(shortName)) {
      ;(ret as UnknownRecord).__yasaSqliNumericSafe = true
      ret.taint?.addSanitizerTag?.(NUMERIC_SANITIZER_TAG)
      return
    }

    // 保留 sqlalchemy.text(tainted) / RawSQL(tainted) / psycopg2.sql.SQL(tainted) 返回对象的污点传播
    const canonical = resolveSqlCanonicalPath(getSourceFile(node), node?.callee)
    if (!canonical) return
    const tail = canonical.split('.').pop() || ''
    if (tail === 'text' || tail === 'literal_column' || tail === 'RawSQL' || tail === 'SQL') {
      const firstArgs = pickArgs(callInfo, [0], ['text', 'sql', 'string'])
      const taintedFirst = firstArgs.filter((v: any) => v?.taint?.isTaintedRec)
      if (taintedFirst.length > 0 && ret.taint && !ret.taint.isTaintedRec) {
        ret.taint.mergeFrom(taintedFirst)
      }
    }
  }
}

module.exports = PythonSqliTaintChecker
