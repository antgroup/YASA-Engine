const lodash = require('lodash')
const path = require('path')
const GoEntryPoint = require('../../../engine/analyzer/golang/common/entrypoint-collector/go-default-entrypoint')
const GoHttpEntryPoint = require('../../../engine/analyzer/golang/common/entrypoint-collector/go-http-default-entrypoint')
const GinEntryPoint = require('../../../engine/analyzer/golang/gin/entrypoint-collector/gin-default-entrypoint')
const completeEntryPoint = require('../common-kit/entry-points-util')
const Config = require('../../../config')
const AstUtil = require('../../../util/ast-util')
const IntroduceTaint = require('../common-kit/source-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const FullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
const TaintChecker = require('../taint-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

const CHECKER_ID = 'taint_flow_go_sql_concat'
const TAINT_TAG_NAME = 'GO_INPUT'

const PKG_DATABASE_SQL = 'database/sql'
const PKG_SQLX = 'github.com/jmoiron/sqlx'
const PKG_GORM_V2 = 'gorm.io/gorm'
const PKG_GORM_V1 = 'github.com/jinzhu/gorm'
const PKG_STRINGS = 'strings'
const PKG_FMT = 'fmt'

const LIB_DATABASE_SQL: SqlLibraryKind = PKG_DATABASE_SQL
const DYN_SPRINTF: DynamicSqlKind = 'fmt.Sprintf'
const DYN_JOIN: DynamicSqlKind = 'strings.Join'
const DYN_BUILDER: DynamicSqlKind = 'strings.Builder'
const DYN_CONCAT: DynamicSqlKind = 'StringConcat'
const TYPE_BYTES_BUFFER = 'bytes.Buffer'

const AST_IDENTIFIER = 'Identifier'
const AST_MEMBER_ACCESS = 'MemberAccess'
const AST_CALL_EXPRESSION = 'CallExpression'
const AST_CLASS_DEFINITION = 'ClassDefinition'
const AST_FUNCTION_DEFINITION = 'FunctionDefinition'
const AST_VARIABLE_DECLARATION = 'VariableDeclaration'

type SqlLibraryKind = 'database/sql' | 'sqlx' | 'gorm'

type DynamicSqlKind = 'StringConcat' | 'fmt.Sprintf' | 'strings.Join' | 'strings.Builder' | 'DirectClauseInput'

const DATABASE_SQL_QUERY_ARG_INDEX: Record<string, number> = {
  Query: 0,
  QueryRow: 0,
  Exec: 0,
  Prepare: 0,
  QueryContext: 1,
  QueryRowContext: 1,
  ExecContext: 1,
  PrepareContext: 1,
}

const SQLX_QUERY_ARG_INDEX: Record<string, number> = {
  Query: 0,
  QueryRow: 0,
  Queryx: 0,
  QueryRowx: 0,
  Exec: 0,
  MustExec: 0,
  NamedExec: 0,
  NamedQuery: 0,
  Prepare: 0,
  Preparex: 0,
  PrepareNamed: 0,
  QueryContext: 1,
  QueryRowContext: 1,
  QueryxContext: 1,
  QueryRowxContext: 1,
  ExecContext: 1,
  MustExecContext: 1,
  NamedExecContext: 1,
  NamedQueryContext: 1,
  PrepareContext: 1,
  PreparexContext: 1,
  PrepareNamedContext: 1,
  Select: 1,
  Get: 1,
  SelectContext: 2,
  GetContext: 2,
}

const GORM_QUERY_ARG_INDEX: Record<string, number> = {
  Raw: 0,
  Exec: 0,
  Where: 0,
  Or: 0,
  Not: 0,
  Order: 0,
  Group: 0,
  Having: 0,
  Select: 0,
  Joins: 0,
}

/** GORM 中无法使用 ? 参数化绑定的子句：非字面量污点直接流入即构成 CWE-89 */
const GORM_DIRECT_TAINT_METHODS = new Set(['Order', 'Group', 'Having'])

const SQL_DB_TYPE_NAMES = new Set(['DB', 'Tx', 'Conn'])
const SQL_OPEN_METHODS = new Set(['Open', 'OpenDB'])
const SQLX_OPEN_METHODS = new Set(['Open', 'Connect', 'MustOpen', 'MustConnect', 'NewDb'])
const SQL_TX_METHODS = new Set(['Begin', 'BeginTx', 'Conn'])
const SQLX_TX_METHODS = new Set(['Begin', 'Beginx', 'BeginTxx', 'Connx'])
const STMT_TYPE_NAMES = new Set(['sql.Stmt', 'database/sql.Stmt', 'sqlx.Stmt', 'sqlx.NamedStmt'])
const GORM_CHAIN_METHODS = new Set([
  'WithContext',
  'Table',
  'Model',
  'Session',
  'Debug',
  'Begin',
  'Scopes',
  'Preload',
  'Joins',
  'Where',
  'Or',
  'Not',
  'Select',
  'Order',
  'Group',
  'Having',
  'Limit',
  'Offset',
  'Unscoped',
])

const BUILDER_WRITE_METHODS = new Set(['WriteString', 'Write', 'WriteByte', 'WriteRune'])
const HTTP_REQ_GETTERS = new Set(['FormValue', 'PostFormValue', 'Cookie'])
const GIN_CTX_GETTERS = new Set([
  'Query',
  'DefaultQuery',
  'GetQuery',
  'Param',
  'PostForm',
  'DefaultPostForm',
  'GetPostForm',
  'GetHeader',
  'Cookie',
  'FullPath',
])

type AstLoc = {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

type AstNodeLike = {
  type?: string
  name?: string
  value?: unknown
  operator?: string
  id?: AstNodeLike
  init?: AstNodeLike
  left?: AstNodeLike
  right?: AstNodeLike
  object?: AstNodeLike
  property?: AstNodeLike
  callee?: AstNodeLike
  arguments?: AstNodeLike[]
  argument?: AstNodeLike
  parameters?: AstNodeLike[]
  varType?: AstNodeLike
  element?: AstNodeLike
  elements?: AstNodeLike[]
  expressions?: AstNodeLike[]
  body?: AstNodeLike | AstNodeLike[]
  from?: AstNodeLike
  loc?: AstLoc
  _meta?: { nodehash?: string; ReceiveCls?: string }
  [key: string]: unknown
}

type CallArgLike = {
  index: number
  value?: unknown
}

type CallInfoLike = {
  callArgs?: { args: CallArgLike[] }
}

type MemberAccessInfo = {
  res?: any
}

type IdentifierInfo = {
  res?: any
}

type BinaryOpInfo = {
  newNode?: any
}

type AssignmentInfo = {
  lvalue?: any
  rvalue?: any
}

type CallBeforeInfo = {
  fclos?: any
  callInfo?: CallInfoLike
}

type CallAfterInfo = {
  fclos?: any
  callInfo?: CallInfoLike
  ret?: any
}

type FileSqlImports = {
  aliasToPkg: Map<string, string>
  hasDatabaseSql: boolean
  hasSqlx: boolean
  hasGorm: boolean
  hasHttp: boolean
  hasGin: boolean
  sqlAliases: Set<string>
  sqlxAliases: Set<string>
  gormAliases: Set<string>
  httpAliases: Set<string>
  ginAliases: Set<string>
  stringsAliases: Set<string>
  bytesAliases: Set<string>
  fmtAliases: Set<string>
}

type FuncSqlContext = {
  sourcefile: string
  startLine: number
  endLine: number
  receiverStructType?: string
  varSqlKind: Map<string, SqlLibraryKind>
  /** 变量名 -> 所属结构体类型简名（如 UserRepo / CacheClient） */
  varStructType: Map<string, string>
  httpReqVars: Set<string>
  ginCtxVars: Set<string>
  builderVars: Set<string>
  astDynamicVars: Map<string, DynamicSqlKind>
}

/**
 * 规范化源码路径格式
 * @param filePath 原始文件路径
 * @returns {string} 正斜杠规范路径
 */
function normalizeSourcefile(filePath: string | undefined): string {
  if (!filePath) return ''
  return path.normalize(filePath).replace(/\\/g, '/')
}

/**
 * 判断当前是否为 Go 分析模式
 * @param analyzer GoAnalyzer 实例
 * @returns {boolean} 是否为 Go 语言
 */
function isGoLanguage(analyzer?: any): boolean {
  const lang = Config.language || analyzer?.options?.language
  if (!lang) return true
  return lang === 'golang' || lang === 'go'
}

/**
 * 从符号 qid 提取标准包函数名
 * @param qid 符号限定名
 * @returns {string | undefined} 规范包函数名
 */
function getCanonicalQidFunc(qid: string | undefined): string | undefined {
  if (typeof qid !== 'string' || qid.length === 0) return undefined
  const marker = '<global>.packageManager.'
  const idx = qid.indexOf(marker)
  if (idx === -1) return undefined
  const rest = qid.slice(idx + marker.length)
  if (rest.startsWith('__single_module__')) return undefined
  const parenIdx = rest.indexOf('(')
  return parenIdx >= 0 ? rest.slice(0, parenIdx) : rest
}

/**
 * 提取调用表达式的 callee 对象名与方法名
 * @param node CallExpression AST 节点
 * @returns {{ objName?: string; propName?: string }} callee 拆分信息
 */
function getCalleeParts(node: AstNodeLike | undefined): { objName?: string; propName?: string } {
  const callee = node?.callee
  if (!callee) return {}
  if (callee.type === AST_IDENTIFIER) return { propName: callee.name }
  if (callee.type === AST_MEMBER_ACCESS) {
    return {
      objName: callee.object?.type === AST_IDENTIFIER ? callee.object.name : undefined,
      propName: callee.property?.type === AST_IDENTIFIER ? callee.property.name : undefined,
    }
  }
  return {}
}

/**
 * 提取带包前缀类型节点中的包别名与类型名
 * @param varType AST 类型节点
 * @returns {{ pkg?: string; name?: string }} 包与类型名
 */
function extractTypePkgAndName(varType: AstNodeLike | undefined): { pkg?: string; name?: string } {
  if (!varType) return {}
  if (varType.type === 'PointerType') return extractTypePkgAndName(varType.element)
  if (varType.type === AST_MEMBER_ACCESS) {
    return {
      pkg: varType.object?.type === AST_IDENTIFIER ? varType.object.name : undefined,
      name: varType.property?.type === AST_IDENTIFIER ? varType.property.name : undefined,
    }
  }
  if ((varType.type === 'ScopedType' || varType.type === 'NamedType') && varType.id?.type === AST_MEMBER_ACCESS) {
    return extractTypePkgAndName(varType.id)
  }
  return {}
}

/**
 * 从类型 AST 节点提取本地/自定义结构体类型简名（如 *CacheClient -> CacheClient）
 * @param varType AST 类型节点
 * @returns {string | undefined} 结构体类型简名
 */
function extractStructTypeName(varType: AstNodeLike | undefined): string | undefined {
  if (!varType) return undefined
  if (varType.type === 'PointerType') return extractStructTypeName(varType.element)
  if (varType.type === AST_IDENTIFIER && typeof varType.name === 'string') return varType.name
  if (varType.type === AST_MEMBER_ACCESS && varType.property?.type === AST_IDENTIFIER) {
    return varType.property.name
  }
  if (varType.type === 'ScopedType' || varType.type === 'NamedType') {
    return extractStructTypeName(varType.id)
  }
  return undefined
}

/**
 * 从 Sequence 表达式中查找临时结构体声明对应的结构体类型名
 * @param expressions Sequence 内部表达式列表
 * @returns {string | undefined} 结构体类型简名
 */
function extractStructTypeFromSequence(expressions: AstNodeLike[]): string | undefined {
  for (const expr of expressions) {
    if (expr?.type !== AST_VARIABLE_DECLARATION) continue
    const fromType = extractStructTypeName(expr.varType)
    if (fromType) return fromType
    if (expr.init?.type === 'NewExpression') {
      const fromNew = extractStructTypeName(expr.init.callee)
      if (fromNew) return fromNew
    }
  }
  return undefined
}

/**
 * 从初始化表达式（如 &CacheClient{} / CacheClient{} / new(CacheClient)）提取构造的结构体类型名
 * @param initExpr 初始化表达式 AST 节点
 * @returns {string | undefined} 结构体类型简名
 */
function extractStructTypeFromInitExpr(initExpr: AstNodeLike | undefined): string | undefined {
  if (!initExpr || typeof initExpr !== 'object') return undefined
  if (initExpr.type === 'NewExpression') return extractStructTypeName(initExpr.callee)
  if (initExpr.type === 'UnaryExpression' || initExpr.type === 'ReferenceExpression') {
    return extractStructTypeFromInitExpr(initExpr.argument || initExpr.object)
  }
  if (initExpr.type === 'Sequence' && Array.isArray(initExpr.expressions)) {
    return extractStructTypeFromSequence(initExpr.expressions)
  }
  if (
    initExpr.type === AST_CALL_EXPRESSION &&
    initExpr.callee?.type === AST_IDENTIFIER &&
    initExpr.callee.name === 'new'
  ) {
    return extractStructTypeName(initExpr.arguments?.[0])
  }
  return undefined
}

/**
 * 将运行时 rtype 字符串规范化为结构体类型简名
 * @param typeStr 格式化后的类型字符串
 * @returns {string | undefined} 结构体简名
 */
function normalizeRuntimeStructName(typeStr: string | undefined): string | undefined {
  if (!typeStr) return undefined
  const trimmed = typeStr.replace(/^\*+/, '').trim()
  if (!trimmed || trimmed === '{}' || trimmed === 'DynamicType') return undefined
  const dotIdx = trimmed.lastIndexOf('.')
  return dotIdx >= 0 ? trimmed.slice(dotIdx + 1) : trimmed
}

/**
 * 提取左值变量名列表（兼容单变量与多值元组）
 * @param lhs 左值 AST 节点
 * @returns {string[]} 变量名数组
 */
function extractLhsNames(lhs: AstNodeLike | undefined): string[] {
  if (!lhs) return []
  if (lhs.type === AST_IDENTIFIER && typeof lhs.name === 'string') return [lhs.name]
  if (lhs.type === 'TupleExpression' && Array.isArray(lhs.elements)) {
    return lhs.elements.map((el) => (el?.type === AST_IDENTIFIER && typeof el.name === 'string' ? el.name : '_'))
  }
  return []
}

/**
 * 提取方法调用的接收者运行时对象
 * @param fclos 被调函数闭包
 * @returns {any} 接收者对象
 */
function getReceiverObject(fclos: any): any {
  if (!fclos || typeof fclos !== 'object') return undefined
  if (fclos.object && typeof fclos.object === 'object') return fclos.object
  if (fclos._this && typeof fclos._this === 'object') return fclos._this
  if (typeof fclos.getThisObj === 'function') {
    const t = fclos.getThisObj()
    if (t && typeof t === 'object') return t
  }
  return undefined
}

/**
 * 递归遍历 AST 子节点并执行访问回调
 * @param node AST 节点
 * @param visitor 子节点回调
 */
function visitAstChildren(node: AstNodeLike, visitor: (child: AstNodeLike) => void): void {
  for (const [k, v] of Object.entries(node)) {
    if (k === 'loc' || k === '_meta' || k === 'parent' || !v || typeof v !== 'object') continue
    if (Array.isArray(v)) {
      for (const item of v) {
        if (item && typeof item === 'object') visitor(item as AstNodeLike)
      }
    } else if ('type' in (v as Record<string, unknown>)) {
      visitor(v as AstNodeLike)
    }
  }
}

/**
 * 收集运行时符号对象内部可能携带 GO_INPUT 污点的直接子引用列表
 * @param v 运行时符号值
 * @returns {unknown[]} 子引用列表
 */
function collectRuntimeSubValues(v: any): unknown[] {
  const children: unknown[] = []
  if (v.left) children.push(v.left)
  if (v.right) children.push(v.right)
  if (v.vtype === 'union' && Array.isArray(v.value)) children.push(...v.value)
  if (Array.isArray(v.misc_?.buffer)) children.push(...v.misc_.buffer)
  if (Array.isArray(v.misc_?.['pass-in'])) children.push(...v.misc_['pass-in'])
  if (v._field && typeof v._field === 'object') children.push(...Object.values(v._field))
  if (v.members instanceof Map) children.push(...v.members.values())
  return children
}

/**
 * 递归查找值或其嵌套字段/缓冲区中的 GO_INPUT 污点供体
 * @param value 运行时符号值
 * @param visited 已访问对象集合
 * @param depth 当前递归深度
 * @returns {any} 携带 GO_INPUT 污点的符号值
 */
function findGoInputDonor(value: unknown, visited: Set<object> = new Set(), depth = 0): any {
  if (!value || typeof value !== 'object' || visited.has(value) || depth > 10) return undefined
  visited.add(value)
  const v = value as any

  if (v.taint) {
    const trace = v.taint.getTrace?.(TAINT_TAG_NAME)
    if ((Array.isArray(trace) && trace.length > 0) || v.taint.containsTag?.(TAINT_TAG_NAME)) {
      return v
    }
  }
  for (const child of collectRuntimeSubValues(v)) {
    const donor = findGoInputDonor(child, visited, depth + 1)
    if (donor) return donor
  }
  return undefined
}

/**
 * 将 GO_INPUT 污点轨迹从供体符号合并传播至目标符号
 * @param target 目标符号对象
 * @param donor 污点供体符号对象
 */
function propagateGoInputTrace(target: any, donor: any): void {
  if (!target?.taint || !donor?.taint) return
  target.taint.markSource?.()
  if (typeof target.taint.mergeTracesDedup === 'function') {
    target.taint.mergeTracesDedup(donor.taint)
    return
  }
  if (typeof target.taint.mergeTracesFrom === 'function') {
    target.taint.mergeTracesFrom(donor.taint)
    return
  }
  const trace = donor.taint.getTrace?.(TAINT_TAG_NAME)
  if (Array.isArray(trace) && trace.length > 0 && typeof target.taint.materializeTagTrace === 'function') {
    target.taint.materializeTagTrace(TAINT_TAG_NAME, trace)
  } else {
    target.taint.addTag?.(TAINT_TAG_NAME)
  }
}

/**
 * 根据运行时类型名判定所属 SQL 库类型（显式排除 *sql.Stmt 等预编译语句）
 * @param typeStr 类型字符串
 * @returns {SqlLibraryKind | undefined} SQL 库类型
 */
function classifySqlLibraryFromType(typeStr: string | undefined): SqlLibraryKind | undefined {
  if (!typeStr) return undefined
  const norm = typeStr.replace(/^\*+/, '').trim()
  if (STMT_TYPE_NAMES.has(norm)) return undefined
  if (norm === 'sql.DB' || norm === 'sql.Tx' || norm === 'sql.Conn' || /^database\/sql\.(DB|Tx|Conn)$/.test(norm)) {
    return LIB_DATABASE_SQL
  }
  if (norm === 'sqlx.DB' || norm === 'sqlx.Tx' || norm === 'sqlx.Conn' || /sqlx\.(DB|Tx|Conn)$/.test(norm)) {
    return 'sqlx'
  }
  if (norm === 'gorm.DB' || /gorm\.DB$/.test(norm)) {
    return 'gorm'
  }
  return undefined
}

/**
 * 根据符号 qid 判定所属 SQL 库类型
 * @param qid 符号限定名
 * @returns {SqlLibraryKind | undefined} SQL 库类型
 */
function classifySqlLibraryFromQid(qid: string | undefined): SqlLibraryKind | undefined {
  if (typeof qid !== 'string' || qid.length === 0 || qid.includes('Stmt.')) return undefined
  if (qid.includes('database/sql.')) return LIB_DATABASE_SQL
  if (qid.includes('jmoiron/sqlx.') || qid.includes('/sqlx.')) return 'sqlx'
  if (qid.includes('gorm.io/gorm.') || qid.includes('jinzhu/gorm.')) return 'gorm'
  return undefined
}

/**
 * 查询指定 SQL 库与方法对应的 SQL 查询模板参数槽位索引
 * @param lib SQL 库类型
 * @param methodName 方法名
 * @returns {number | undefined} 查询字符串参数索引
 */
function getQueryArgIndexForSqlMethod(lib: SqlLibraryKind, methodName: string): number | undefined {
  if (lib === LIB_DATABASE_SQL) return DATABASE_SQL_QUERY_ARG_INDEX[methodName]
  if (lib === 'sqlx') return SQLX_QUERY_ARG_INDEX[methodName]
  if (lib === 'gorm') return GORM_QUERY_ARG_INDEX[methodName]
  return undefined
}

/**
 * 判断调用接收者是否为 strings.Builder 或 bytes.Buffer
 * @param receiver 接收者符号对象
 * @param fclos 被调函数闭包
 * @param ctx 函数上下文
 * @param node 调用 AST 节点
 * @returns {boolean} 是否为字符串构建器接收者
 */
function isStringBuilderOrBufferReceiver(
  receiver: any,
  fclos: any,
  ctx: FuncSqlContext | undefined,
  node: AstNodeLike
): boolean {
  const rtype = AstUtil.prettyPrint(receiver?.rtype?.definiteType || receiver?.rtype) || ''
  if (/^\*?(strings\.Builder|bytes\.Buffer)$/.test(rtype.trim())) return true
  let qid = ''
  if (typeof fclos?.qid === 'string') qid = fclos.qid
  else if (typeof receiver?.qid === 'string') qid = receiver.qid
  if (qid.includes(DYN_BUILDER) || qid.includes(TYPE_BYTES_BUFFER)) return true
  const { objName } = getCalleeParts(node)
  return Boolean(objName && ctx?.builderVars.has(objName))
}

/**
 * 判断导入路径是否属于 sqlx 库
 * @param pkg Go 导入路径
 * @returns {boolean} 是否为 sqlx 导入
 */
function isSqlxPkg(pkg: string | undefined): boolean {
  return Boolean(pkg && (pkg === PKG_SQLX || pkg.endsWith('/sqlx')))
}

/**
 * 判断导入路径是否属于 gorm 库
 * @param pkg Go 导入路径
 * @returns {boolean} 是否为 gorm 导入
 */
function isGormPkg(pkg: string | undefined): boolean {
  return pkg === PKG_GORM_V2 || pkg === PKG_GORM_V1
}

/**
 * Go 参数化感知 SQL 字符串拼接注入 Checker (CWE-89)
 *
 * 核心能力（无法由静态 RuleConfig 替代）：
 * 1. 动态 SQL 字符串构造追踪：精准追踪污点值经 + / += 拼接、fmt.Sprintf、strings.Join、
 *    strings.Builder.WriteString / bytes.Buffer.WriteString / fmt.Fprintf(&sb, ...) 构造的查询字符串，
 *    并对 gorm.Order / Group / Having 不可参数化子句直接检出污点注入；
 * 2. 多数据库库精确查询参数位映射及结构体维度字段隔离：按 (sourcefile, structTypeName, fieldName)
 *    精确区分同文件内不同结构体的同名字段（如 UserRepo.db *sql.DB vs CacheClient.db *MyCache）；
 * 3. 参数化查询零误报 & 性能护栏：对常量模板 + 绑定参数及 *sql.Stmt 保持 0 误报，
 *    且对不含任何 SQL 库导入的项目跳过全量调用图构建。
 */
class GoSqlConcatTaintChecker extends TaintChecker {
  private readonly fileImports = new Map<string, FileSqlImports>()

  private readonly fileFuncs = new Map<string, FuncSqlContext[]>()

  /** sourcefile -> structTypeName -> fieldName -> SqlLibraryKind */
  private readonly fileStructSqlFields = new Map<string, Map<string, Map<string, SqlLibraryKind>>>()

  private readonly dynamicSqlByUuid = new Map<string, DynamicSqlKind>()

  private readonly dynamicSqlByObj = new WeakMap<object, DynamicSqlKind>()

  private readonly taintedBuilderByUuid = new Map<string, any>()

  private readonly taintedBuilderByObj = new WeakMap<object, any>()

  /**
   * 构造 Go SQL 拼接注入 checker
   * @param resultManager 结果管理器
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.entryPoints = []
  }

  /**
   * 创建空的单文件 SQL 导入索引
   * @returns {FileSqlImports} 空导入索引
   */
  private createEmptyImports(): FileSqlImports {
    return {
      aliasToPkg: new Map<string, string>(),
      hasDatabaseSql: false,
      hasSqlx: false,
      hasGorm: false,
      hasHttp: false,
      hasGin: false,
      sqlAliases: new Set<string>(),
      sqlxAliases: new Set<string>(),
      gormAliases: new Set<string>(),
      httpAliases: new Set<string>(),
      ginAliases: new Set<string>(),
      stringsAliases: new Set<string>(),
      bytesAliases: new Set<string>(),
      fmtAliases: new Set<string>(),
    }
  }

  /**
   * 分类登记导入包别名到 SQL / HTTP / Gin / 字符串工具集合
   * @param pkgPath 规范包导入路径
   * @param alias 包别名
   * @param imports 导入索引对象
   */
  private classifyImportedPackage(pkgPath: string, alias: string, imports: FileSqlImports): void {
    if (pkgPath === PKG_DATABASE_SQL) {
      imports.hasDatabaseSql = true
      imports.sqlAliases.add(alias)
    } else if (isSqlxPkg(pkgPath)) {
      imports.hasSqlx = true
      imports.sqlxAliases.add(alias)
    } else if (isGormPkg(pkgPath)) {
      imports.hasGorm = true
      imports.gormAliases.add(alias)
    } else if (pkgPath === 'net/http') {
      imports.hasHttp = true
      imports.httpAliases.add(alias)
    } else if (pkgPath === 'github.com/gin-gonic/gin') {
      imports.hasGin = true
      imports.ginAliases.add(alias)
    } else if (pkgPath === PKG_STRINGS) {
      imports.stringsAliases.add(alias)
    } else if (pkgPath === 'bytes') {
      imports.bytesAliases.add(alias)
    } else if (pkgPath === PKG_FMT) {
      imports.fmtAliases.add(alias)
    }
  }

  /**
   * 登记单条 Go import 声明到文件 SQL/Web/字符串导入表
   * @param stmt 顶层语句节点
   * @param imports 导入索引对象
   */
  private registerImportStatement(stmt: AstNodeLike | undefined, imports: FileSqlImports): void {
    if (stmt?.type !== AST_VARIABLE_DECLARATION || stmt.init?.type !== 'ImportExpression') return
    const fromVal = stmt.init.from?.value
    if (typeof fromVal !== 'string') return
    const unquoted = fromVal.replace(/^["']|["']$/g, '')
    const alias =
      stmt.id?.type === AST_IDENTIFIER && typeof stmt.id.name === 'string' && stmt.id.name !== '_'
        ? stmt.id.name
        : unquoted.split('/').pop() || unquoted
    imports.aliasToPkg.set(alias, unquoted)
    this.classifyImportedPackage(unquoted, alias, imports)
  }

  /**
   * 索引单个 CompileUnit 的导入表、按结构体名隔离的 SQL 字段表与函数上下文
   * @param cu CompileUnit AST 节点
   */
  private indexCompileUnit(cu: AstNodeLike | undefined): void {
    if (!cu || cu.type !== 'CompileUnit') return
    const sourcefile = normalizeSourcefile(cu.loc?.sourcefile)
    if (!sourcefile || this.fileImports.has(sourcefile)) return

    const imports = this.createEmptyImports()
    const structFields = new Map<string, Map<string, SqlLibraryKind>>()
    const topNodes = Array.isArray(cu.body) ? cu.body : []
    for (const stmt of topNodes) {
      this.registerImportStatement(stmt, imports)
    }

    this.fileImports.set(sourcefile, imports)
    this.collectStructFields(cu, imports, structFields)
    this.fileStructSqlFields.set(sourcefile, structFields)

    const funcs: FuncSqlContext[] = []
    this.collectFunctions(cu, sourcefile, imports, funcs)
    this.fileFuncs.set(sourcefile, funcs)
  }

  /**
   * 判定类型 AST 节点是否对应 database/sql、sqlx 或 gorm 的 DB/Tx/Conn 类型
   * @param varType AST 类型节点
   * @param imports 当前文件导入表
   * @returns {SqlLibraryKind | undefined} SQL 库类型
   */
  private classifyTypeNode(varType: AstNodeLike | undefined, imports: FileSqlImports): SqlLibraryKind | undefined {
    const { pkg, name } = extractTypePkgAndName(varType)
    if (!pkg || !name) return undefined
    if (imports.sqlAliases.has(pkg) && SQL_DB_TYPE_NAMES.has(name)) return LIB_DATABASE_SQL
    if (imports.sqlxAliases.has(pkg) && SQL_DB_TYPE_NAMES.has(name)) return 'sqlx'
    if (imports.gormAliases.has(pkg) && name === 'DB') return 'gorm'
    return undefined
  }

  /**
   * 按结构体名收集结构体中声明的 SQL 客户端字段（structTypeName -> fieldName -> SqlLibraryKind）
   * @param node 当前 AST 节点
   * @param imports 文件导入表
   * @param out 结构体字段映射输出
   */
  private collectStructFields(
    node: AstNodeLike | undefined,
    imports: FileSqlImports,
    out: Map<string, Map<string, SqlLibraryKind>>
  ): void {
    if (!node || typeof node !== 'object') return
    if (
      node.type === AST_CLASS_DEFINITION &&
      node.id?.type === AST_IDENTIFIER &&
      node.id.name &&
      Array.isArray(node.body)
    ) {
      const structName = node.id.name
      const fieldMap = out.get(structName) || new Map<string, SqlLibraryKind>()
      for (const member of node.body) {
        if (member?.type === AST_VARIABLE_DECLARATION && member.id?.type === AST_IDENTIFIER && member.id.name) {
          const lib = this.classifyTypeNode(member.varType, imports)
          if (lib) fieldMap.set(member.id.name, lib)
        }
      }
      if (fieldMap.size > 0) out.set(structName, fieldMap)
    }
    visitAstChildren(node, (child) => this.collectStructFields(child, imports, out))
  }

  /**
   * 递归收集所有函数与方法定义并构建上下文
   * @param node 当前 AST 节点
   * @param sourcefile 规范文件路径
   * @param imports 文件导入表
   * @param out 函数上下文输出数组
   */
  private collectFunctions(
    node: AstNodeLike | undefined,
    sourcefile: string,
    imports: FileSqlImports,
    out: FuncSqlContext[]
  ): void {
    if (!node || typeof node !== 'object') return
    if (node.type === AST_FUNCTION_DEFINITION) {
      out.push(this.analyzeFunctionAst(node, sourcefile, imports))
    }
    visitAstChildren(node, (child) => this.collectFunctions(child, sourcefile, imports, out))
  }

  /**
   * 判断包别名与类型名是否对应 strings.Builder 或 bytes.Buffer
   * @param pkg 包别名
   * @param name 类型名
   * @param imports 文件导入表
   * @returns {boolean} 是否为字符串构建器类型
   */
  private isBuilderTypeName(pkg: string, name: string, imports: FileSqlImports): boolean {
    return (
      (imports.stringsAliases.has(pkg) && name === 'Builder') || (imports.bytesAliases.has(pkg) && name === 'Buffer')
    )
  }

  /**
   * 登记单个函数形参的 SQL 库类型、结构体类型、HTTP/Gin 及 Builder 类型
   * @param param 形参 AST 节点
   * @param imports 文件导入表
   * @param ctx 函数上下文
   */
  private registerFuncParam(param: AstNodeLike | undefined, imports: FileSqlImports, ctx: FuncSqlContext): void {
    const pName = param?.id?.type === AST_IDENTIFIER ? param.id.name : undefined
    if (!pName) return
    const sqlLib = this.classifyTypeNode(param?.varType, imports)
    if (sqlLib) ctx.varSqlKind.set(pName, sqlLib)

    const structName = extractStructTypeName(param?.varType)
    if (structName && !sqlLib) ctx.varStructType.set(pName, structName)

    const { pkg, name } = extractTypePkgAndName(param?.varType)
    if (!pkg || !name) return
    if (imports.httpAliases.has(pkg) && name === 'Request') ctx.httpReqVars.add(pName)
    if (imports.ginAliases.has(pkg) && name === 'Context') ctx.ginCtxVars.add(pName)
    if (this.isBuilderTypeName(pkg, name, imports)) ctx.builderVars.add(pName)
  }

  /**
   * 静态分析单个函数或结构体方法的变量类型与动态 SQL 构造模式
   * @param fn FunctionDefinition AST 节点
   * @param sourcefile 规范文件路径
   * @param imports 文件导入表
   * @returns {FuncSqlContext} 函数 SQL 上下文
   */
  private analyzeFunctionAst(fn: AstNodeLike, sourcefile: string, imports: FileSqlImports): FuncSqlContext {
    const receiveCls = typeof fn._meta?.ReceiveCls === 'string' && fn._meta.ReceiveCls ? fn._meta.ReceiveCls : undefined
    const ctx: FuncSqlContext = {
      sourcefile,
      startLine: fn.loc?.start?.line ?? 0,
      endLine: fn.loc?.end?.line ?? Number.MAX_SAFE_INTEGER,
      receiverStructType: receiveCls,
      varSqlKind: new Map<string, SqlLibraryKind>(),
      varStructType: new Map<string, string>(),
      httpReqVars: new Set<string>(),
      ginCtxVars: new Set<string>(),
      builderVars: new Set<string>(),
      astDynamicVars: new Map<string, DynamicSqlKind>(),
    }

    for (const param of fn.parameters ?? []) {
      this.registerFuncParam(param, imports, ctx)
    }
    this.walkFuncAst(fn.body as AstNodeLike, imports, ctx)
    return ctx
  }

  /**
   * 登记变量显式类型声明（Builder / SQL 库 / 本地结构体类型）
   * @param primary 变量名
   * @param varType AST 类型节点
   * @param imports 文件导入表
   * @param ctx 函数上下文
   */
  private recordExplicitVarType(
    primary: string,
    varType: AstNodeLike | undefined,
    imports: FileSqlImports,
    ctx: FuncSqlContext
  ): void {
    if (!varType) return
    const { pkg, name } = extractTypePkgAndName(varType)
    if (pkg && name) {
      if (
        (imports.stringsAliases.has(pkg) && name === 'Builder') ||
        (imports.bytesAliases.has(pkg) && name === 'Buffer')
      ) {
        ctx.builderVars.add(primary)
      }
      const sqlLib = this.classifyTypeNode(varType, imports)
      if (sqlLib) {
        ctx.varSqlKind.set(primary, sqlLib)
        return
      }
    }
    const structName = extractStructTypeName(varType)
    if (structName && structName !== 'DynamicType') {
      ctx.varStructType.set(primary, structName)
    }
  }

  /**
   * 遍历函数体内声明与赋值语句，追踪变量类型、结构体类型与动态 SQL 构造
   * @param node 当前 AST 节点
   * @param imports 文件导入表
   * @param ctx 函数上下文
   */
  private walkFuncAst(node: AstNodeLike | undefined, imports: FileSqlImports, ctx: FuncSqlContext): void {
    if (!node || typeof node !== 'object') return

    if (node.type === AST_VARIABLE_DECLARATION) {
      const primary = extractLhsNames(node.id)[0]
      if (primary && primary !== '_') {
        this.recordExplicitVarType(primary, node.varType, imports, ctx)
        this.recordAstBinding(primary, node.init, imports, ctx)
      }
    } else if (
      node.type === 'AssignmentExpression' &&
      (node.operator === '=' || node.operator === ':=' || node.operator === '+=')
    ) {
      const primary = extractLhsNames(node.left)[0]
      if (primary && primary !== '_') {
        if (node.operator === '+=') ctx.astDynamicVars.set(primary, 'StringConcat')
        else this.recordAstBinding(primary, node.right, imports, ctx)
      }
    }

    visitAstChildren(node, (child) => this.walkFuncAst(child, imports, ctx))
  }

  /**
   * 判定包级或链式 SQL 打开/事务调用对应的 SQL 库类型
   * @param objName callee 对象名
   * @param propName callee 方法名
   * @param pkg 解析后的包路径
   * @param ctx 函数上下文
   * @returns {SqlLibraryKind | undefined} 匹配的 SQL 库类型
   */
  private resolveSqlKindFromCall(
    objName: string,
    propName: string,
    pkg: string | undefined,
    ctx: FuncSqlContext
  ): SqlLibraryKind | undefined {
    if (pkg === PKG_DATABASE_SQL && SQL_OPEN_METHODS.has(propName)) return LIB_DATABASE_SQL
    if (isSqlxPkg(pkg) && SQLX_OPEN_METHODS.has(propName)) return 'sqlx'
    if (isGormPkg(pkg) && propName === 'Open') return 'gorm'
    const parentLib = ctx.varSqlKind.get(objName)
    if (!parentLib) return undefined
    if (parentLib === LIB_DATABASE_SQL && SQL_TX_METHODS.has(propName)) return LIB_DATABASE_SQL
    if (parentLib === 'sqlx' && SQLX_TX_METHODS.has(propName)) return 'sqlx'
    if (parentLib === 'gorm' && GORM_CHAIN_METHODS.has(propName)) return 'gorm'
    return undefined
  }

  /**
   * 处理 CallExpression 右值对应的 SQL 客户端绑定与动态字符串构造标记
   * @param lhsName 左值变量名
   * @param rhs CallExpression 右值节点
   * @param imports 文件导入表
   * @param ctx 函数上下文
   */
  private recordCallAstBinding(lhsName: string, rhs: AstNodeLike, imports: FileSqlImports, ctx: FuncSqlContext): void {
    const { objName, propName } = getCalleeParts(rhs)
    if (!objName || !propName) return
    const pkg = imports.aliasToPkg.get(objName)
    const sqlKind = this.resolveSqlKindFromCall(objName, propName, pkg, ctx)
    if (sqlKind) {
      ctx.varSqlKind.set(lhsName, sqlKind)
      return
    }
    if (pkg === PKG_FMT && propName === 'Sprintf') {
      ctx.astDynamicVars.set(lhsName, DYN_SPRINTF)
    } else if (pkg === PKG_STRINGS && propName === 'Join') {
      ctx.astDynamicVars.set(lhsName, DYN_JOIN)
    } else if (ctx.builderVars.has(objName) && propName === 'String') {
      ctx.astDynamicVars.set(lhsName, DYN_BUILDER)
    }
  }

  /**
   * 根据右值表达式更新左值变量的 SQL 类型、结构体类型与动态 SQL 构造类别
   * @param lhsName 左值变量名
   * @param rhs 右值 AST 节点
   * @param imports 文件导入表
   * @param ctx 函数上下文
   */
  private recordAstBinding(
    lhsName: string,
    rhs: AstNodeLike | undefined,
    imports: FileSqlImports,
    ctx: FuncSqlContext
  ): void {
    if (!rhs) return
    if (rhs.type === 'ThisExpression' && ctx.receiverStructType) {
      ctx.varStructType.set(lhsName, ctx.receiverStructType)
      return
    }
    if (rhs.type === AST_IDENTIFIER && rhs.name) {
      const sqlLib = ctx.varSqlKind.get(rhs.name)
      if (sqlLib) ctx.varSqlKind.set(lhsName, sqlLib)
      const structType = ctx.varStructType.get(rhs.name)
      if (structType) ctx.varStructType.set(lhsName, structType)
      const dyn = ctx.astDynamicVars.get(rhs.name)
      if (dyn) ctx.astDynamicVars.set(lhsName, dyn)
      return
    }
    if (rhs.type === 'BinaryExpression' && rhs.operator === '+') {
      ctx.astDynamicVars.set(lhsName, 'StringConcat')
      return
    }
    const initStruct = extractStructTypeFromInitExpr(rhs)
    if (initStruct) {
      ctx.varStructType.set(lhsName, initStruct)
      return
    }
    if (rhs.type === AST_CALL_EXPRESSION) {
      this.recordCallAstBinding(lhsName, rhs, imports, ctx)
    }
  }

  /**
   * 获取指定文件与行号的最内层函数 SQL 上下文
   * @param sourcefile 文件路径
   * @param line 行号
   * @returns {FuncSqlContext | undefined} 函数上下文
   */
  private getEnclosingFuncContext(
    sourcefile: string | undefined,
    line: number | undefined
  ): FuncSqlContext | undefined {
    if (!sourcefile || !line) return undefined
    const funcs = this.fileFuncs.get(normalizeSourcefile(sourcefile))
    if (!funcs || funcs.length === 0) return undefined
    let best: FuncSqlContext | undefined
    for (const fn of funcs) {
      if (
        line >= fn.startLine &&
        line <= fn.endLine &&
        (!best || fn.endLine - fn.startLine <= best.endLine - best.startLine)
      ) {
        best = fn
      }
    }
    return best
  }

  /**
   * 索引 fileManager 中所有 Go CompileUnit
   * @param analyzer GoAnalyzer 实例
   */
  private indexAllCompileUnits(analyzer: any): void {
    const fileManager = analyzer?.fileManager
    if (!fileManager || typeof fileManager !== 'object') return
    for (const entry of Object.values(fileManager)) {
      const astNode = (entry as { astNode?: AstNodeLike } | undefined)?.astNode
      if (astNode?.type === 'CompileUnit') {
        this.indexCompileUnit(astNode)
      }
    }
  }

  /**
   * 检查单个文件是否导入了 database/sql、sqlx 或 gorm
   * @param sourcefile 文件路径
   * @returns {boolean} 是否导入 SQL 库
   */
  private hasSqlImportsInFile(sourcefile: string): boolean {
    const imp = this.fileImports.get(normalizeSourcefile(sourcefile))
    return Boolean(imp && (imp.hasDatabaseSql || imp.hasSqlx || imp.hasGorm))
  }

  /**
   * 检查当前扫描项目是否存在任意导入 SQL 库的文件
   * @returns {boolean} 项目是否使用 SQL 库
   */
  private hasAnySqlImports(): boolean {
    for (const imp of this.fileImports.values()) {
      if (imp.hasDatabaseSql || imp.hasSqlx || imp.hasGorm) return true
    }
    return false
  }

  /**
   * 合并 net/http 与 gin 默认污点源配置，保证独立模式下 HTTP/Gin 输入自动标源
   * @param srcObj 默认污点源配置对象
   */
  private mergeDefaultSources(srcObj: any): void {
    if (!srcObj) return
    const buckets = ['TaintSource', 'FuncCallArgTaintSource', 'FuncCallReturnValueTaintSource'] as const
    for (const bucket of buckets) {
      const items = srcObj[bucket]
      if (lodash.isEmpty(items)) continue
      this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
      const existing = this.checkerRuleConfigContent.sources[bucket]
      let target: any[] = []
      if (Array.isArray(existing)) target = existing
      else if (existing) target = [existing]
      target.push(...items)
      this.checkerRuleConfigContent.sources[bucket] = target
    }
  }

  /**
   * 构造入口点去重集合与追加器
   * @param analyzer GoAnalyzer 实例
   * @returns {{ existingFdefs: Set<unknown>; pushUnique: (ep: any, list: any[]) => void }} 去重工具
   */
  private createEntryPointCollector(analyzer: any): {
    existingFdefs: Set<unknown>
    pushUnique: (ep: any, list: any[]) => void
  } {
    const existingFdefs = new Set<unknown>()
    for (const list of [analyzer.mainEntryPoints, analyzer.entryPoints]) {
      if (!Array.isArray(list)) continue
      for (const ep of list) {
        const fdef = ep?.entryPointSymVal?.ast?.fdef || ep?.entryPointSymVal?.ast?.node
        if (fdef) existingFdefs.add(fdef)
      }
    }
    const pushUnique = (ep: any, targetList: any[]): void => {
      const fdef = ep?.entryPointSymVal?.ast?.fdef || ep?.entryPointSymVal?.ast?.node
      if (fdef && existingFdefs.has(fdef)) return
      if (fdef) existingFdefs.add(fdef)
      targetList.push(ep)
    }
    return { existingFdefs, pushUnique }
  }

  /**
   * 基于调用图追加含 SQL 库导入文件的根入口
   * @param analyzer GoAnalyzer 实例
   * @param pushUnique 去重追加器
   */
  private collectCallGraphSqlEntryPoints(analyzer: any, pushUnique: (ep: any, list: any[]) => void): void {
    if (!analyzer.ainfo?.callgraph) {
      if (analyzer.typeResolver?.findClassHierarchy && !analyzer.classHierarchyMap) {
        analyzer.classHierarchyMap = analyzer.typeResolver.findClassHierarchy(analyzer, null)
      }
      if (Config.cgAlgo === 'CHA' && analyzer.typeResolver) {
        FullCallGraphFileEntryPoint.makeFullCallGraphByType(analyzer, analyzer.typeResolver)
      } else {
        FullCallGraphFileEntryPoint.makeFullCallGraph(analyzer)
      }
    }
    const cgEntryPoints = FullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph(
      analyzer.ainfo?.callgraph,
      analyzer
    )
    for (const ep of cgEntryPoints || []) {
      const epFile = ep?.filePath || ep?.entryPointSymVal?.ast?.node?.loc?.sourcefile
      if (epFile && this.hasSqlImportsInFile(epFile)) {
        pushUnique(ep, analyzer.entryPoints)
      }
    }
  }

  /**
   * 无 main/调用图入口时兜底采集导入 SQL 库的库包函数
   * @param analyzer GoAnalyzer 实例
   * @param topScope 顶层作用域
   * @param pushUnique 去重追加器
   */
  private collectFallbackSqlEntryPoints(
    analyzer: any,
    topScope: any,
    pushUnique: (ep: any, list: any[]) => void
  ): void {
    const sqlFuncs = AstUtil.satisfy(
      topScope.context.packages,
      (n: any) =>
        n?.vtype === 'fclos' &&
        n?.ast?.node?.type === AST_FUNCTION_DEFINITION &&
        this.hasSqlImportsInFile(n?.ast?.node?.loc?.sourcefile || ''),
      (_n: any, prop: any) => prop === '_field',
      null,
      true
    )
    let list: any[] = []
    if (Array.isArray(sqlFuncs)) list = sqlFuncs
    else if (sqlFuncs) list = [sqlFuncs]
    for (const fnVal of lodash.uniqBy(list, (v: any) => v?.ast?.fdef || v?.ast?.node)) {
      if (fnVal) pushUnique(completeEntryPoint(fnVal), analyzer.entryPoints)
    }
  }

  /**
   * 准备 SQL 分析入口；若项目未导入任何 SQL 库则直接返回，避免无谓构建全量调用图
   * @param analyzer GoAnalyzer 实例
   * @param topScope 顶层作用域
   */
  private prepareEntryPoints(analyzer: any, topScope: any): void {
    if (Config.entryPointMode === 'ONLY_CUSTOM' || !this.hasAnySqlImports()) return

    this.mergeDefaultSources(GoHttpEntryPoint.getGoHttpEntryPointAndSource())
    this.mergeDefaultSources(GinEntryPoint.getGinEntryPointAndSource())

    const { existingFdefs, pushUnique } = this.createEntryPointCollector(analyzer)
    let mainEntryPoints = GoEntryPoint.getMainEntryPoints(topScope.context.packages)
    if (!lodash.isEmpty(mainEntryPoints)) {
      mainEntryPoints = Array.isArray(mainEntryPoints)
        ? lodash.uniqBy(mainEntryPoints, (value: any) => value.ast?.fdef)
        : [mainEntryPoints]
      for (const main of mainEntryPoints) {
        if (main) pushUnique(completeEntryPoint(main), analyzer.mainEntryPoints)
      }
    }

    this.collectCallGraphSqlEntryPoints(analyzer, pushUnique)
    if (existingFdefs.size === 0) {
      this.collectFallbackSqlEntryPoints(analyzer, topScope, pushUnique)
    }
  }

  /**
   * 记录动态 SQL 字符串构造方式到运行时符号表
   * @param val 运行时符号值
   * @param kind 动态构造类型
   */
  private markDynamicSqlValue(val: any, kind: DynamicSqlKind): void {
    if (!val || typeof val !== 'object') return
    if (typeof val.uuid === 'string' && val.uuid.length > 0) {
      this.dynamicSqlByUuid.set(val.uuid, kind)
    }
    this.dynamicSqlByObj.set(val, kind)
  }

  /**
   * 基于调用表达式 AST 判断是否为 fmt.Sprintf / strings.Join / sb.String 动态构造
   * @param callAst CallExpression 节点
   * @param ctx 函数上下文
   * @returns {DynamicSqlKind | undefined} 动态构造类别
   */
  private getDynamicSqlKindFromCallAst(
    callAst: AstNodeLike,
    ctx: FuncSqlContext | undefined
  ): DynamicSqlKind | undefined {
    const { objName, propName } = getCalleeParts(callAst)
    if (!objName || !propName) return undefined
    const imports = ctx ? this.fileImports.get(ctx.sourcefile) : undefined
    const pkg = imports?.aliasToPkg.get(objName) ?? objName
    if (pkg === PKG_FMT && propName === 'Sprintf') return DYN_SPRINTF
    if (pkg === PKG_STRINGS && propName === 'Join') return DYN_JOIN
    if (propName === 'String' && ctx?.builderVars.has(objName)) return DYN_BUILDER
    return undefined
  }

  /**
   * 基于直接 AST 实参节点判断其是否由动态 SQL 构造方式生成
   * @param astArg 实参 AST 节点
   * @param ctx 函数上下文
   * @returns {DynamicSqlKind | undefined} 动态 SQL 构造类别
   */
  private getDynamicSqlKindFromAst(
    astArg: AstNodeLike | undefined,
    ctx: FuncSqlContext | undefined
  ): DynamicSqlKind | undefined {
    if (!astArg || astArg.type === 'Literal') return undefined
    if (astArg.type === 'BinaryExpression' && astArg.operator === '+') return DYN_CONCAT
    if (astArg.type === AST_CALL_EXPRESSION) return this.getDynamicSqlKindFromCallAst(astArg, ctx)
    if (astArg.type === AST_IDENTIFIER && astArg.name) return ctx?.astDynamicVars.get(astArg.name)
    return undefined
  }

  /**
   * 基于运行时 qid 与符号标记直接判断单节点是否为动态 SQL 构造产物
   * @param val 运行时符号值
   * @returns {DynamicSqlKind | undefined} 动态 SQL 构造类别
   */
  private getDirectRuntimeDynamicKind(val: any): DynamicSqlKind | undefined {
    if (typeof val.uuid === 'string' && this.dynamicSqlByUuid.has(val.uuid)) {
      return this.dynamicSqlByUuid.get(val.uuid)
    }
    const objKind = this.dynamicSqlByObj.get(val)
    if (objKind) return objKind
    if (val.operator === '+') return DYN_CONCAT

    const qid = typeof val.qid === 'string' ? val.qid : ''
    if (qid.includes('fmt.Sprintf(')) return DYN_SPRINTF
    if (qid.includes('strings.Join(')) return DYN_JOIN
    if ((qid.includes(DYN_BUILDER) || qid.includes(TYPE_BYTES_BUFFER)) && qid.includes('.String()')) {
      return DYN_BUILDER
    }
    if (qid.includes('<operatorExp_+_')) return DYN_CONCAT
    return undefined
  }

  /**
   * 综合 AST、运行时对象与嵌套子表达式解析动态 SQL 构造方式
   * @param val 运行时符号值
   * @param astArg 实参 AST 节点
   * @param ctx 函数上下文
   * @param visited 已访问对象集合
   * @param depth 当前递归深度
   * @returns {DynamicSqlKind | undefined} 动态 SQL 构造类别
   */
  private getDynamicSqlKind(
    val: any,
    astArg: AstNodeLike | undefined,
    ctx: FuncSqlContext | undefined,
    visited: Set<object> = new Set(),
    depth = 0
  ): DynamicSqlKind | undefined {
    if (depth === 0) {
      const fromAst = this.getDynamicSqlKindFromAst(astArg, ctx)
      if (fromAst) return fromAst
    }
    if (!val || typeof val !== 'object' || visited.has(val) || depth > 8) return undefined
    visited.add(val)

    const direct = this.getDirectRuntimeDynamicKind(val)
    if (direct) return direct

    const nested: unknown[] = []
    if (val.vtype === 'union' && Array.isArray(val.value)) nested.push(...val.value)
    if (val.left) nested.push(val.left)
    if (val.right) nested.push(val.right)
    if (Array.isArray(val.misc_?.buffer)) nested.push(...val.misc_.buffer)

    for (const item of nested) {
      const kind = this.getDynamicSqlKind(item, undefined, undefined, visited, depth + 1)
      if (kind) return kind
    }
    return undefined
  }

  /**
   * 解析成员访问字段接收者（如 u.db / cc.db）所属宿主结构体的真实类型名，防止同文件同名字段碰撞
   * @param ownerNode 宿主对象 AST 节点（如 u / cc）
   * @param receiver 运行时字段接收者对象
   * @param ctx 函数上下文
   * @returns {string | undefined} 宿主结构体简名
   */
  private resolveOwnerStructTypeName(
    ownerNode: AstNodeLike | undefined,
    receiver: any,
    ctx: FuncSqlContext | undefined
  ): string | undefined {
    if (ownerNode?.type === AST_IDENTIFIER && ownerNode.name && ctx?.varStructType.has(ownerNode.name)) {
      return ctx.varStructType.get(ownerNode.name)
    }
    if (ownerNode?.type === 'ThisExpression' && ctx?.receiverStructType) {
      return ctx.receiverStructType
    }
    const parentObj = receiver?.parent
    const parentType = AstUtil.prettyPrint(parentObj?.rtype?.definiteType || parentObj?.rtype)
    return normalizeRuntimeStructName(parentType)
  }

  /**
   * 按结构体字段三维映射 (sourcefile, structTypeName, fieldName) 解析结构体字段对应的 SQL 库类型
   * @param node 调用表达式 AST 节点
   * @param calleeObj 字段访问 AST 节点（如 u.db）
   * @param receiver 运行时字段接收者对象
   * @param ctx 函数上下文
   * @returns {SqlLibraryKind | undefined} 匹配的 SQL 库类型
   */
  private resolveStructFieldSqlLibrary(
    node: AstNodeLike,
    calleeObj: AstNodeLike,
    receiver: any,
    ctx: FuncSqlContext | undefined
  ): SqlLibraryKind | undefined {
    const fieldName = calleeObj.property?.type === AST_IDENTIFIER ? calleeObj.property.name : undefined
    if (!fieldName) return undefined

    const structName = this.resolveOwnerStructTypeName(calleeObj.object, receiver, ctx)
    if (!structName) return undefined

    const sourcefile = normalizeSourcefile(node.loc?.sourcefile)
    return this.fileStructSqlFields.get(sourcefile)?.get(structName)?.get(fieldName)
  }

  /**
   * 判定 SQL 调用点接收者所属的 SQL 库（database/sql、sqlx 或 gorm）
   * @param node CallExpression AST 节点
   * @param fclos 被调函数闭包
   * @param ctx 函数上下文
   * @returns {SqlLibraryKind | undefined} SQL 库类型
   */
  private resolveSqlReceiverLibrary(
    node: AstNodeLike,
    fclos: any,
    ctx: FuncSqlContext | undefined
  ): SqlLibraryKind | undefined {
    const receiver = getReceiverObject(fclos)
    const rtype = AstUtil.prettyPrint(receiver?.rtype?.definiteType || receiver?.rtype)
    const fromType = classifySqlLibraryFromType(rtype)
    if (fromType) return fromType

    const fromQid = classifySqlLibraryFromQid(fclos?.qid) || classifySqlLibraryFromQid(receiver?.qid)
    if (fromQid) return fromQid

    if (node.callee?.type !== AST_MEMBER_ACCESS) return undefined
    const calleeObj = node.callee.object
    if (calleeObj?.type === AST_IDENTIFIER && calleeObj.name && ctx?.varSqlKind.has(calleeObj.name)) {
      return ctx.varSqlKind.get(calleeObj.name)
    }
    if (calleeObj?.type === AST_MEMBER_ACCESS) {
      return this.resolveStructFieldSqlLibrary(node, calleeObj, receiver, ctx)
    }
    if (calleeObj?.type === AST_CALL_EXPRESSION && calleeObj.callee?.type === AST_MEMBER_ACCESS) {
      const innerProp = calleeObj.callee.property?.name
      if (
        innerProp &&
        GORM_CHAIN_METHODS.has(innerProp) &&
        this.resolveSqlReceiverLibrary(calleeObj, undefined, ctx) === 'gorm'
      ) {
        return 'gorm'
      }
    }
    return undefined
  }

  /**
   * 解析调用表达式对应的标准包函数规范名
   * @param node CallExpression AST 节点
   * @param fclos 被调函数闭包
   * @returns {string | undefined} 规范包函数名
   */
  private resolveCanonicalCall(node: AstNodeLike, fclos: any): string | undefined {
    const canonical = getCanonicalQidFunc(fclos?.qid)
    if (canonical) return canonical
    const { objName, propName } = getCalleeParts(node)
    if (!objName || !propName) return undefined
    const imports = this.fileImports.get(normalizeSourcefile(node.loc?.sourcefile))
    const pkg = imports?.aliasToPkg.get(objName)
    return pkg ? `${pkg}.${propName}` : undefined
  }

  /**
   * 登记已写入污点的 strings.Builder / bytes.Buffer 实例及其供体
   * @param builderVal 构建器运行时对象
   * @param donor GO_INPUT 污点供体
   */
  private recordTaintedBuilder(builderVal: any, donor: any): void {
    if (!builderVal || typeof builderVal !== 'object' || !donor) return
    if (typeof builderVal.uuid === 'string' && builderVal.uuid.length > 0) {
      this.taintedBuilderByUuid.set(builderVal.uuid, donor)
    }
    this.taintedBuilderByObj.set(builderVal, donor)
    propagateGoInputTrace(builderVal, donor)
  }

  /**
   * 读取构建器对象上记录的污点供体
   * @param builderVal 构建器运行时对象
   * @returns {any} 污点供体
   */
  private getTaintedBuilderDonor(builderVal: any): any {
    if (!builderVal || typeof builderVal !== 'object') return undefined
    if (typeof builderVal.uuid === 'string' && this.taintedBuilderByUuid.has(builderVal.uuid)) {
      return this.taintedBuilderByUuid.get(builderVal.uuid)
    }
    return this.taintedBuilderByObj.get(builderVal)
  }

  /**
   * 判断 obj 是否对应 r.Header 或 r.URL.Query() 形式的 HTTP 请求字段链
   * @param obj Get 方法调用接收者 AST 节点
   * @param ctx 函数上下文
   * @returns {boolean} 是否为 http.Request Header/Query 链
   */
  private isHttpHeaderOrQueryObj(obj: AstNodeLike | undefined, ctx: FuncSqlContext): boolean {
    if (
      obj?.type === AST_MEMBER_ACCESS &&
      obj.property?.name === 'Header' &&
      obj.object?.type === AST_IDENTIFIER &&
      Boolean(obj.object.name && ctx.httpReqVars.has(obj.object.name))
    ) {
      return true
    }
    const queryCallee = obj?.type === AST_CALL_EXPRESSION ? obj.callee : undefined
    const urlObj =
      queryCallee?.type === AST_MEMBER_ACCESS && queryCallee.property?.name === 'Query' ? queryCallee.object : undefined
    return Boolean(
      urlObj?.type === AST_MEMBER_ACCESS &&
      urlObj.property?.name === 'URL' &&
      urlObj.object?.type === AST_IDENTIFIER &&
      urlObj.object.name &&
      ctx.httpReqVars.has(urlObj.object.name)
    )
  }

  /**
   * 判断调用是否为 net/http 或 gin 请求输入提取方法
   * @param node CallExpression AST 节点
   * @param ctx 函数上下文
   * @returns {boolean} 是否为 HTTP/Gin 输入提取调用
   */
  private isStaticHttpOrGinRequestCall(node: AstNodeLike, ctx: FuncSqlContext | undefined): boolean {
    if (!ctx || node.callee?.type !== AST_MEMBER_ACCESS) return false
    const propName = node.callee.property?.name
    if (!propName) return false

    const obj = node.callee.object
    if (obj?.type === AST_IDENTIFIER && obj.name) {
      if (ctx.httpReqVars.has(obj.name) && HTTP_REQ_GETTERS.has(propName)) return true
      if (ctx.ginCtxVars.has(obj.name) && GIN_CTX_GETTERS.has(propName)) return true
    }
    return propName === 'Get' && this.isHttpHeaderOrQueryObj(obj, ctx)
  }

  /**
   * 追踪 strings.Builder / bytes.Buffer 写入与 fmt.Fprintf(&sb, ...) 写入操作
   * @param node CallExpression AST 节点
   * @param fclos 被调函数闭包
   * @param args 调用实参列表
   * @param propName 方法名
   * @param canonical 规范包函数名
   * @param ctx 函数上下文
   * @returns {boolean} 是否已作为构建器写入处理完毕
   */
  private tryTrackBuilderWriteCall(
    node: AstNodeLike,
    fclos: any,
    args: CallArgLike[],
    propName: string | undefined,
    canonical: string | undefined,
    ctx: FuncSqlContext | undefined
  ): boolean {
    if (propName && BUILDER_WRITE_METHODS.has(propName)) {
      const receiver = getReceiverObject(fclos)
      if (receiver && isStringBuilderOrBufferReceiver(receiver, fclos, ctx, node)) {
        const donor = findGoInputDonor(args.find((a) => a.index === 0)?.value)
        if (donor) this.recordTaintedBuilder(receiver, donor)
        return true
      }
    }
    if (canonical === 'fmt.Fprintf' && args.length >= 2) {
      const writerVal = args.find((a) => a.index === 0)?.value
      for (const a of args) {
        if (a.index === 0) continue
        const donor = findGoInputDonor(a.value)
        if (donor && writerVal) {
          this.recordTaintedBuilder(writerVal, donor)
          break
        }
      }
      return true
    }
    return false
  }

  /**
   * 判定污点 SQL 实参对应的注入构造来源（GORM Order/Group/Having 允许直接污点检出）
   * @param sqlLib SQL 库类型
   * @param methodName SQL 方法名
   * @param queryVal 查询参数运行时值
   * @param astQueryArg 查询参数 AST 节点
   * @param ctx 函数上下文
   * @returns {DynamicSqlKind | undefined} 动态构造或直接子句注入类别
   */
  private resolveInjectableSqlKind(
    sqlLib: SqlLibraryKind,
    methodName: string,
    queryVal: unknown,
    astQueryArg: AstNodeLike | undefined,
    ctx: FuncSqlContext | undefined
  ): DynamicSqlKind | undefined {
    const dynKind = this.getDynamicSqlKind(queryVal, astQueryArg, ctx)
    if (dynKind) return dynKind
    if (sqlLib === 'gorm' && GORM_DIRECT_TAINT_METHODS.has(methodName)) {
      return 'DirectClauseInput'
    }
    return undefined
  }

  /**
   * 上报单条 Go SQL 注入发现（CWE-89）
   * @param node Sink 调用 AST 节点
   * @param fclos Sink 函数闭包
   * @param sqlLib SQL 库类型
   * @param methodName 方法名
   * @param dynKind 动态构造方式
   * @param ndResults 污点匹配结果数组
   * @param state 符号执行状态
   */
  private emitSqlInjectionFindings(
    node: AstNodeLike,
    fclos: any,
    sqlLib: SqlLibraryKind,
    methodName: string,
    dynKind: DynamicSqlKind,
    ndResults: any[],
    state: any
  ): void {
    const sinkFsig = `${sqlLib}.${methodName}`
    const ruleName = `${sinkFsig}\nSINK Attribute: CWE-89,SQL-Injection,${dynKind}`
    for (const item of ndResults) {
      const { nd, matchedSanitizerTags } = item
      const finding = this.buildTaintFinding(
        this.getCheckerId(),
        `Dynamic SQL query constructed via ${dynKind} with tainted input flows into ${sinkFsig} (CWE-89)`,
        node,
        nd,
        fclos,
        TAINT_TAG_NAME,
        ruleName,
        matchedSanitizerTags,
        state?.callstack,
        state?.callsites
      )
      if (!finding || !TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }

  /**
   * 在 CompileUnit 解析阶段建立文件导入、结构体字段及函数上下文索引
   * @param analyzer GoAnalyzer 实例
   * @param _scope 作用域
   * @param node CompileUnit AST 节点
   */
  triggerAtCompileUnit(analyzer: any, _scope: any, node: AstNodeLike): void {
    if (!isGoLanguage(analyzer)) return
    this.indexCompileUnit(node)
  }

  /**
   * 分析开始时补全索引、按需准备 SQL 入口并注册 GO_INPUT 标签
   * @param analyzer GoAnalyzer 实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (!isGoLanguage(analyzer)) return
    this.indexAllCompileUnits(analyzer)
    this.prepareEntryPoints(analyzer, analyzer.topScope)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME, this.checkerRuleConfigContent)
  }

  /**
   * 成员访问点标源（支持配置源与 os.Args）
   * @param analyzer GoAnalyzer 实例
   * @param scope 当前作用域
   * @param node MemberAccess AST 节点
   * @param _state 执行状态
   * @param info 成员访问结果
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: AstNodeLike, _state: any, info: MemberAccessInfo): void {
    if (!isGoLanguage(analyzer) || !info?.res) return
    const taintSource = this.checkerRuleConfigContent.sources?.TaintSource
    IntroduceTaint.introduceTaintAtMemberAccess(info.res, node, scope, taintSource)
    if (Config.entryPointMode !== 'ONLY_CUSTOM' && AstUtil.prettyPrintAST(node) === 'os.Args') {
      IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_NAME })
    }
  }

  /**
   * 标识符访问点标源
   * @param analyzer GoAnalyzer 实例
   * @param scope 当前作用域
   * @param node Identifier AST 节点
   * @param _state 执行状态
   * @param info 标识符结果
   */
  triggerAtIdentifier(analyzer: any, scope: any, node: any, _state: any, info: IdentifierInfo): void {
    if (!isGoLanguage(analyzer)) return
    IntroduceTaint.introduceTaintAtIdentifierDirect(analyzer, scope, node, info?.res, this.sourceScope.value)
  }

  /**
   * 二元拼接表达式追踪：对含 GO_INPUT 污点的 + 表达式登记 StringConcat 构造标记
   * @param analyzer GoAnalyzer 实例
   * @param _scope 当前作用域
   * @param node BinaryExpression AST 节点
   * @param _state 执行状态
   * @param info 二元运算结果
   */
  triggerAtBinaryOperation(analyzer: any, _scope: any, node: AstNodeLike, _state: any, info: BinaryOpInfo): void {
    if (!isGoLanguage(analyzer) || node?.operator !== '+' || !info?.newNode) return
    if (findGoInputDonor(info.newNode.left) || findGoInputDonor(info.newNode.right)) {
      this.markDynamicSqlValue(info.newNode, DYN_CONCAT)
    }
  }

  /**
   * 赋值传播动态 SQL 构造标记
   * @param analyzer GoAnalyzer 实例
   * @param _scope 当前作用域
   * @param node AssignmentExpression AST 节点
   * @param _state 执行状态
   * @param info 赋值信息
   */
  triggerAtAssignment(analyzer: any, _scope: any, node: AstNodeLike, _state: any, info: AssignmentInfo): void {
    if (!isGoLanguage(analyzer) || !info?.rvalue) return
    const ctx = this.getEnclosingFuncContext(node?.loc?.sourcefile, node?.loc?.start?.line)
    const dynKind = this.getDynamicSqlKind(info.rvalue, node?.right, ctx)
    if (!dynKind) return
    this.markDynamicSqlValue(info.rvalue, dynKind)
    if (info.lvalue) this.markDynamicSqlValue(info.lvalue, dynKind)
  }

  /**
   * 函数调用前：追踪构建器写入并在 SQL 执行 Sink 检查非参数化污点查询模板
   * @param analyzer GoAnalyzer 实例
   * @param scope 当前作用域
   * @param node CallExpression AST 节点
   * @param state 符号执行状态
   * @param info 调用信息
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: AstNodeLike, state: any, info: CallBeforeInfo): void {
    if (!isGoLanguage(analyzer) || !info?.fclos || !info.callInfo) return
    const { fclos, callInfo } = info
    const ctx = this.getEnclosingFuncContext(node.loc?.sourcefile, node.loc?.start?.line)
    const { propName } = getCalleeParts(node)
    const canonical = this.resolveCanonicalCall(node, fclos)
    const args = callInfo.callArgs?.args ?? []

    if (this.tryTrackBuilderWriteCall(node, fclos, args, propName, canonical, ctx) || !propName) return

    const sqlLib = this.resolveSqlReceiverLibrary(node, fclos, ctx)
    if (!sqlLib) return
    const queryArgIdx = getQueryArgIndexForSqlMethod(sqlLib, propName)
    if (queryArgIdx === undefined) return

    const queryArgEntry = args.find((a) => a.index === queryArgIdx)
    const astQueryArg = node.arguments?.[queryArgIdx]
    if (!queryArgEntry?.value || astQueryArg?.type === 'Literal') return
    if ((queryArgEntry.value as { vtype?: string }).vtype === 'primitive') return

    const ndResults = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      [queryArgEntry.value],
      scope,
      TAINT_TAG_NAME,
      true,
      []
    )
    if (!Array.isArray(ndResults) || ndResults.length === 0) return

    const dynKind = this.resolveInjectableSqlKind(sqlLib, propName, queryArgEntry.value, astQueryArg, ctx)
    if (dynKind) {
      this.emitSqlInjectionFindings(node, fclos, sqlLib, propName, dynKind, ndResults, state)
    }
  }

  /**
   * 在函数调用后对链式 net/http 与 gin 请求读取返回值补标 GO_INPUT 污点源
   * @param node CallExpression AST 节点
   * @param fclos 被调函数闭包
   * @param ret 返回值符号对象
   * @param ctx 函数上下文
   */
  private compensateHttpRequestReturnSource(
    node: AstNodeLike,
    fclos: any,
    ret: any,
    ctx: FuncSqlContext | undefined
  ): void {
    if (Config.entryPointMode === 'ONLY_CUSTOM' || ret.taint?.hasTraces?.()) return
    const { propName } = getCalleeParts(node)
    const isChainedHttpReq =
      node?.callee?.type === AST_MEMBER_ACCESS &&
      node?.callee?.object?.type === AST_CALL_EXPRESSION &&
      AstUtil.prettyPrint(fclos?.rtype?.definiteType) === '*http.Request' &&
      (propName === 'Get' || propName === 'FormValue' || propName === 'PostFormValue')

    if (isChainedHttpReq || this.isStaticHttpOrGinRequestCall(node, ctx)) {
      IntroduceTaint.markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME })
    }
  }

  /**
   * 对 fmt.Sprintf / strings.Join 的返回值传播 GO_INPUT 污点并登记动态构造类别
   * @param canonical 规范包函数名
   * @param args 调用实参列表
   * @param ret 返回值符号对象
   * @returns {boolean} 是否已处理
   */
  private tryPropagateFormatOrJoinCall(canonical: string | undefined, args: CallArgLike[], ret: any): boolean {
    if (canonical !== DYN_SPRINTF && canonical !== DYN_JOIN) return false
    for (const a of args) {
      const donor = findGoInputDonor(a.value)
      if (donor) {
        propagateGoInputTrace(ret, donor)
        this.markDynamicSqlValue(ret, canonical)
        break
      }
    }
    return true
  }

  /**
   * 函数调用后：执行返回值标源并传播 fmt.Sprintf / strings.Join / strings.Builder.String 污点与构造标记
   * @param analyzer GoAnalyzer 实例
   * @param _scope 当前作用域
   * @param node CallExpression AST 节点
   * @param _state 执行状态
   * @param info 调用及返回值信息
   */
  triggerAtFunctionCallAfter(analyzer: any, _scope: any, node: AstNodeLike, _state: any, info: CallAfterInfo): void {
    if (!isGoLanguage(analyzer) || !info?.ret || typeof info.ret !== 'object') return
    const { fclos, callInfo, ret } = info

    const funcCallReturnValueTaintSource = this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource
    IntroduceTaint.introduceTaintAtFuncCallReturnValue(fclos, node, ret, funcCallReturnValueTaintSource)

    const ctx = this.getEnclosingFuncContext(node.loc?.sourcefile, node.loc?.start?.line)
    this.compensateHttpRequestReturnSource(node, fclos, ret, ctx)

    const canonical = this.resolveCanonicalCall(node, fclos)
    const args = callInfo?.callArgs?.args ?? []
    if (this.tryPropagateFormatOrJoinCall(canonical, args, ret)) return

    if (getCalleeParts(node).propName === 'String') {
      const receiver = getReceiverObject(fclos)
      if (receiver && isStringBuilderOrBufferReceiver(receiver, fclos, ctx, node)) {
        const donor = this.getTaintedBuilderDonor(receiver) || findGoInputDonor(receiver)
        if (donor) {
          propagateGoInputTrace(ret, donor)
          this.markDynamicSqlValue(ret, DYN_BUILDER)
        }
      }
    }
  }
}

module.exports = GoSqlConcatTaintChecker
