const lodash = require('lodash')
const path = require('path')
const GoEntryPoint = require('../../../engine/analyzer/golang/common/entrypoint-collector/go-default-entrypoint')
const completeEntryPoint = require('../common-kit/entry-points-util')
const Config = require('../../../config')
const AstUtil = require('../../../util/ast-util')
const IntroduceTaint = require('../common-kit/source-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const FullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
const TaintChecker = require('../taint-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

type CallArgLike = {
  index: number
  value?: unknown
}

type BoundParamLike = {
  index: number
  name?: string
  value?: unknown
  provided?: boolean
  argIndexes?: number[]
}

type CallInfoLike = {
  callArgs?: { args: CallArgLike[] }
  boundCall?: { params: BoundParamLike[] }
  callsiteNode?: AstNodeLike
}

type ResolvedCall = {
  pkg?: string
  func?: string
}

type MemberAccessInfo = {
  res?: any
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

const CHECKER_ID = 'taint_flow_go_zipslip'
const TAINT_TAG_NAME = 'GO_ZIPSLIP_INPUT'

const PKG_ARCHIVE_ZIP = 'archive/zip'
const PKG_ARCHIVE_TAR = 'archive/tar'
const PKG_FILEPATH = 'path/filepath'
const PKG_PATH = 'path'
const PKG_STRINGS = 'strings'

const AST_IDENTIFIER = 'Identifier'
const AST_MEMBER_ACCESS = 'MemberAccess'
const AST_CALL_EXPRESSION = 'CallExpression'
const AST_NOOP = 'Noop'

const ZIP_READER_TYPES = new Set(['Reader', 'ReadCloser'])
const ZIP_FILE_TYPES = new Set(['File'])
const TAR_READER_TYPES = new Set(['Reader'])
const TAR_HEADER_TYPES = new Set(['Header'])

const ZIP_OPEN_FUNCS = new Set(['OpenReader', 'NewReader'])
const TAR_OPEN_FUNCS = new Set(['NewReader'])
const NORMALIZE_PATH_FUNCS = new Set(['Join', 'Clean', 'Abs'])
const CLEAN_ALIAS_FUNCS = new Set(['Clean', 'Abs', 'FromSlash', 'ToSlash'])
const SLASH_CONVERT_FUNCS = new Set(['FromSlash', 'ToSlash'])
const STRING_DERIVE_FUNCS = new Set(['TrimPrefix', 'Replace', 'ReplaceAll'])
const EXIT_STMT_TYPES = new Set(['ReturnStatement', 'ContinueStatement', 'BreakStatement', 'ThrowStatement'])

const PATH_PROPAGATION_FUNCS = new Set([
  'path/filepath.Join',
  'path.Join',
  'path/filepath.Clean',
  'path.Clean',
  'path/filepath.Abs',
  'path/filepath.FromSlash',
  'path/filepath.ToSlash',
  'fmt.Sprintf',
  'strings.TrimPrefix',
  'strings.TrimSuffix',
  'strings.TrimSpace',
  'strings.Replace',
  'strings.ReplaceAll',
])

const ZIPSLIP_SINKS: Record<string, number[]> = {
  'os.OpenFile': [0],
  'os.Create': [0],
  'os.MkdirAll': [0],
  'os.Mkdir': [0],
  'os.WriteFile': [0],
  'io/ioutil.WriteFile': [0],
  'os.Symlink': [0, 1],
  'os.Link': [0, 1],
}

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
  computed?: boolean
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
  body?: AstNodeLike | AstNodeLike[]
  test?: AstNodeLike
  consequent?: AstNodeLike
  alternative?: AstNodeLike
  key?: AstNodeLike
  valueNode?: AstNodeLike
  from?: AstNodeLike
  cases?: AstNodeLike[]
  expression?: AstNodeLike
  loc?: AstLoc
  _meta?: { nodehash?: string }
  [key: string]: unknown
}

type FileImportInfo = {
  zipAliases: Set<string>
  tarAliases: Set<string>
  stringsAliases: Set<string>
  filepathAliases: Set<string>
  pathAliases: Set<string>
  osAliases: Set<string>
  ioutilAliases: Set<string>
  fmtAliases: Set<string>
  aliasToPkg: Map<string, string>
}

type BoundaryGuard = {
  kind: 'after' | 'inside'
  guardedNames: Set<string>
  startLine: number
  endLine: number
  sourcefile: string
}

type FuncArchiveContext = {
  sourcefile: string
  startLine: number
  endLine: number
  zipReaderVars: Set<string>
  zipFileSliceVars: Set<string>
  zipFileVars: Set<string>
  tarReaderVars: Set<string>
  tarHeaderVars: Set<string>
  /** 变量值是否经过 filepath.Join / path.Join / filepath.Clean / path.Clean / filepath.Abs 规范化 */
  normalizedPathVars: Set<string>
  /** relVar -> set of target expression names passed to filepath.Rel(base, target) */
  relToTargets: Map<string, Set<string>>
  /** alias/cleaned var -> set of equivalent normalized variable names and vice versa */
  equivNames: Map<string, Set<string>>
  /** derived var -> set of upstream source expression names (e.g. target -> f.Name) */
  derivedFrom: Map<string, Set<string>>
  guards: BoundaryGuard[]
}

/**
 * 规范化源码路径格式
 * @param filePath 原始文件路径
 * @returns {string} 统一正斜杠的规范路径
 */
function normalizeSourcefile(filePath: string | undefined): string {
  if (!filePath) return ''
  return path.normalize(filePath).replace(/\\/g, '/')
}

/**
 * 判断当前分析语言是否为 Go
 * @returns {boolean} 是否为 Go 语言配置
 */
function isGoLanguage(): boolean {
  const lang = Config.language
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
 * 提取调用表达式的 callee 对象名与属性名
 * @param node AST 调用节点
 * @returns {{ objName?: string; propName?: string }} callee 拆分信息
 */
function getCalleeParts(node: AstNodeLike | undefined): { objName?: string; propName?: string } {
  const callee = node?.callee
  if (!callee) return {}
  if (callee.type === AST_IDENTIFIER) {
    return { propName: callee.name }
  }
  if (callee.type === AST_MEMBER_ACCESS) {
    const objName = callee.object?.type === AST_IDENTIFIER ? callee.object.name : undefined
    const propName = callee.property?.type === AST_IDENTIFIER ? callee.property.name : undefined
    return { objName, propName }
  }
  return {}
}

/**
 * 统一展开语句体为语句列表
 * @param node 语句体 AST 节点或数组
 * @returns {AstNodeLike[]} 语句列表
 */
function getBodyStatements(node: AstNodeLike | AstNodeLike[] | undefined): AstNodeLike[] {
  if (!node) return []
  if (Array.isArray(node)) return node
  if (Array.isArray(node.body)) return node.body
  if (node.body && typeof node.body === 'object') {
    return getBodyStatements(node.body as AstNodeLike)
  }
  return [node]
}

/**
 * 向 Map<string, Set<string>> 添加元素
 * @param map 目标映射
 * @param key 键名
 * @param value 元素值
 */
function addToMapSet(map: Map<string, Set<string>>, key: string, value: string): void {
  if (!key || !value) return
  let set = map.get(key)
  if (!set) {
    set = new Set<string>()
    map.set(key, set)
  }
  set.add(value)
}

/**
 * 记录两个表达式名之间的双向等价关系
 * @param map 等价关系映射
 * @param a 名称 A
 * @param b 名称 B
 */
function addEquiv(map: Map<string, Set<string>>, a: string, b: string): void {
  if (!a || !b || a === b) return
  addToMapSet(map, a, b)
  addToMapSet(map, b, a)
}

/**
 * 将 AST 表达式规范化为可读键名
 * @param node AST 节点
 * @returns {string} 表达式键名
 */
function exprKey(node: AstNodeLike | undefined): string {
  if (!node) return ''
  if (node.type === AST_IDENTIFIER && typeof node.name === 'string') return node.name
  try {
    return AstUtil.prettyPrintAST(node)?.trim() || ''
  } catch {
    return ''
  }
}

/**
 * 构造调用点唯一键，用于跨函数参数守卫槽位匹配
 * @param loc AST 位置信息
 * @param nodeHash 节点哈希
 * @returns {string} 调用点键
 */
function makeCallsiteKey(loc: AstLoc | undefined, nodeHash: string | undefined): string {
  const file = normalizeSourcefile(loc?.sourcefile)
  const line = loc?.start?.line ?? 0
  const col = loc?.start?.column ?? 0
  return `${file}:${line}:${col}:${nodeHash || ''}`
}

/**
 * 构造归档源节点位置键，用于精确区分 Tar-Slip 与 Zip-Slip 来源
 * @param node AST 节点
 * @returns {string} 源节点位置键
 */
function makeSourceNodeKey(node: AstNodeLike | undefined): string {
  if (!node) return ''
  const file = normalizeSourcefile(node.loc?.sourcefile)
  const line = node.loc?.start?.line ?? 0
  const col = node.loc?.start?.column ?? 0
  return `${file}:${line}:${col}:${exprKey(node)}`
}

/**
 * 提取表达式对应的候选变量名集合（展开 Clean/Abs/FromSlash/ToSlash 外层包装）
 * @param node AST 表达式节点
 * @returns {Set<string>} 候选名称集合
 */
function extractExprNames(node: AstNodeLike | undefined): Set<string> {
  const names = new Set<string>()
  if (!node) return names
  const full = exprKey(node)
  if (full) names.add(full)
  if (node.type === AST_CALL_EXPRESSION) {
    const { propName } = getCalleeParts(node)
    if (propName && CLEAN_ALIAS_FUNCS.has(propName) && node.arguments?.[0]) {
      for (const n of extractExprNames(node.arguments[0])) {
        names.add(n)
      }
    }
  }
  return names
}

/**
 * 判断表达式是否为以 ".." 开头的父目录字面量
 * @param node AST 节点
 * @returns {boolean} 是否为父目录字面量
 */
function isDotDotLiteralExpr(node: AstNodeLike | undefined): boolean {
  if (!node) return false
  if (node.type === 'Literal' && typeof node.value === 'string') {
    const unquoted = node.value.replace(/^["'`]|["'`]$/g, '')
    return unquoted === '..' || unquoted.startsWith('..')
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    return isDotDotLiteralExpr(node.left)
  }
  const printed = exprKey(node).replace(/^["'`]|["'`]$/g, '')
  return printed === '..' || printed.startsWith('..')
}

/**
 * 提取变量声明类型中的包别名、类型名与切片标记
 * @param varType AST 类型节点
 * @returns {{ pkg?: string; name?: string; isSlice: boolean }} 类型结构信息
 */
function extractTypePkgAndName(varType: AstNodeLike | undefined): {
  pkg?: string
  name?: string
  isSlice: boolean
} {
  if (!varType) return { isSlice: false }
  if (varType.type === 'PointerType') {
    return extractTypePkgAndName(varType.element)
  }
  if (varType.type === 'ArrayType') {
    const inner = extractTypePkgAndName(varType.element)
    return { ...inner, isSlice: true }
  }
  if (varType.type === AST_MEMBER_ACCESS) {
    return {
      pkg: varType.object?.type === AST_IDENTIFIER ? varType.object.name : undefined,
      name: varType.property?.type === AST_IDENTIFIER ? varType.property.name : undefined,
      isSlice: false,
    }
  }
  if ((varType.type === 'ScopedType' || varType.type === 'NamedType') && varType.id?.type === AST_MEMBER_ACCESS) {
    return extractTypePkgAndName(varType.id)
  }
  return { isSlice: false }
}

/**
 * 解析调用表达式对应的 Go 导入包路径与函数名
 * @param node AST 调用节点
 * @param imports 当前文件导入表
 * @returns {{ pkg?: string; func?: string }} 解析后的包与函数名
 */
function resolveImportPathForCall(
  node: AstNodeLike | undefined,
  imports: FileImportInfo
): { pkg?: string; func?: string } {
  const { objName, propName } = getCalleeParts(node)
  if (!propName) return {}
  if (objName) {
    const pkg = imports.aliasToPkg.get(objName)
    if (pkg) return { pkg, func: propName }
  }
  return { pkg: objName, func: propName }
}

/**
 * 判断调用语句是否为必定终止当前控制流的函数（panic / os.Exit / log.Fatal*）
 * @param stmt AST 调用节点
 * @returns {boolean} 是否必定终止
 */
function isExitCallExpr(stmt: AstNodeLike): boolean {
  const { objName, propName } = getCalleeParts(stmt)
  if (propName === 'panic') return true
  if (objName === 'os' && propName === 'Exit') return true
  return Boolean(objName === 'log' && propName?.startsWith('Fatal'))
}

/**
 * 判断 IfStatement 是否具有完整的双分支早退结构
 * @param stmt IfStatement 节点
 * @returns {boolean} 是否同时存在 consequent 与有效 alternative
 */
function hasBothIfBranches(stmt: AstNodeLike): boolean {
  return Boolean(
    stmt.type === 'IfStatement' && stmt.consequent && stmt.alternative && stmt.alternative.type !== AST_NOOP
  )
}

/**
 * 判断代码块是否必然发生早退（return / continue / break / panic / os.Exit）
 * @param node AST 语句块
 * @returns {boolean} 是否必然早退
 */
function blockAlwaysExits(node: AstNodeLike | undefined): boolean {
  if (!node || node.type === AST_NOOP) return false
  for (const stmt of getBodyStatements(node)) {
    if (!stmt) continue
    if ((stmt.type && EXIT_STMT_TYPES.has(stmt.type)) || (stmt.type === AST_CALL_EXPRESSION && isExitCallExpr(stmt))) {
      return true
    }
    if (stmt.type === 'ExpressionStatement' && blockAlwaysExits(stmt.expression)) return true
    if (hasBothIfBranches(stmt) && blockAlwaysExits(stmt.consequent) && blockAlwaysExits(stmt.alternative)) {
      return true
    }
  }
  return false
}

/**
 * 判断类型名是否属于目标归档类型
 * @param typeStr 格式化类型字符串
 * @param kind 归档类型类别
 * @returns {boolean} 是否匹配目标归档类型
 */
function isArchiveTypeName(
  typeStr: string | undefined,
  kind: 'zipFile' | 'zipReader' | 'tarHeader' | 'tarReader'
): boolean {
  if (!typeStr) return false
  const normalized = typeStr.replace(/^\*+/, '').trim()
  if (kind === 'zipFile') {
    return normalized === 'zip.File' || normalized === 'archive/zip.File'
  }
  if (kind === 'zipReader') {
    return (
      normalized === 'zip.Reader' ||
      normalized === 'archive/zip.Reader' ||
      normalized === 'zip.ReadCloser' ||
      normalized === 'archive/zip.ReadCloser'
    )
  }
  if (kind === 'tarHeader') {
    return normalized === 'tar.Header' || normalized === 'archive/tar.Header'
  }
  return normalized === 'tar.Reader' || normalized === 'archive/tar.Reader'
}

/**
 * 判断函数解析包是否为 path/filepath 或 path
 * @param pkg 包路径
 * @returns {boolean} 是否为路径标准库包
 */
function isPathPkg(pkg: string | undefined): boolean {
  return pkg === PKG_FILEPATH || pkg === PKG_PATH
}

/**
 * Go Archive Zip-Slip / Tar-Slip 污点追踪 checker
 *
 * 核心能力（无法由静态 RuleConfig 替代）：
 * 1. 自动识别 archive/zip (*zip.File.Name) 与 archive/tar (*tar.Header.Name / .Linkname)
 *    归档条目提取源（覆盖 range 遍历 r.File、tr.Next() 与带类型形参），无需依赖 HTTP handler；
 * 2. 跨库函数（filepath.Join / path.Join / 字符串拼接 / 跨函数 helper）追踪到文件/符号链接写入 Sink；
 * 3. 路径边界校验净化感知：严格按 && / || 布尔语义结合规范化目标路径约束与形参槽位追踪，
 *    识别 strings.HasPrefix、filepath.Rel、filepath.IsLocal 守卫，消除误报并杜绝绕过漏报。
 */
class GoZipSlipTaintChecker extends TaintChecker {
  private readonly fileImports = new Map<string, FileImportInfo>()

  private readonly fileFuncs = new Map<string, FuncArchiveContext[]>()

  private readonly zipReaderCarriers = new WeakSet<object>()

  private readonly zipFileCarriers = new WeakSet<object>()

  private readonly tarReaderCarriers = new WeakSet<object>()

  private readonly tarHeaderCarriers = new WeakSet<object>()

  private readonly tarSourceNodes = new WeakSet<object>()

  private readonly tarSourceNodeKeys = new Set<string>()

  private readonly callsiteGuardedParams = new Map<string, Set<string>>()

  private readonly runtimeValidatedValues = new WeakMap<object, Set<string>>()

  /**
   * 构造 Go Zip-Slip / Tar-Slip checker
   * @param resultManager 结果管理器
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.entryPoints = []
  }

  /**
   * 创建空的单文件导入索引结构
   * @returns {FileImportInfo} 空导入表
   */
  private createEmptyImports(): FileImportInfo {
    return {
      zipAliases: new Set<string>(),
      tarAliases: new Set<string>(),
      stringsAliases: new Set<string>(),
      filepathAliases: new Set<string>(),
      pathAliases: new Set<string>(),
      osAliases: new Set<string>(),
      ioutilAliases: new Set<string>(),
      fmtAliases: new Set<string>(),
      aliasToPkg: new Map<string, string>(),
    }
  }

  /**
   * 将单条 Go import 声明登记到文件导入索引
   * @param stmt 顶层语句节点
   * @param imports 导入索引表
   */
  private registerImportAlias(stmt: AstNodeLike | undefined, imports: FileImportInfo): void {
    if (stmt?.type !== 'VariableDeclaration' || stmt.init?.type !== 'ImportExpression') return
    const fromVal = stmt.init.from?.value
    if (typeof fromVal !== 'string') return
    const alias =
      stmt.id?.type === AST_IDENTIFIER && typeof stmt.id.name === 'string' && stmt.id.name !== '_'
        ? stmt.id.name
        : fromVal.split('/').pop() || fromVal
    imports.aliasToPkg.set(alias, fromVal)
    const targetSets: Record<string, Set<string>> = {
      [PKG_ARCHIVE_ZIP]: imports.zipAliases,
      [PKG_ARCHIVE_TAR]: imports.tarAliases,
      [PKG_STRINGS]: imports.stringsAliases,
      [PKG_FILEPATH]: imports.filepathAliases,
      [PKG_PATH]: imports.pathAliases,
      os: imports.osAliases,
      'io/ioutil': imports.ioutilAliases,
      fmt: imports.fmtAliases,
    }
    targetSets[fromVal]?.add(alias)
  }

  /**
   * 索引单个 Go CompileUnit 的导入表与函数归档上下文
   * @param cu CompileUnit AST 节点
   */
  private indexCompileUnit(cu: AstNodeLike | undefined): void {
    if (!cu || cu.type !== 'CompileUnit') return
    const sourcefile = normalizeSourcefile(cu.loc?.sourcefile)
    if (!sourcefile || this.fileImports.has(sourcefile)) return

    const imports = this.createEmptyImports()
    const topNodes = Array.isArray(cu.body) ? cu.body : []
    for (const stmt of topNodes) {
      this.registerImportAlias(stmt, imports)
    }

    this.fileImports.set(sourcefile, imports)

    const funcs: FuncArchiveContext[] = []
    this.collectFunctionsInAst(cu, sourcefile, imports, funcs)
    this.fileFuncs.set(sourcefile, funcs)
  }

  /**
   * 递归收集 AST 中的所有 FunctionDefinition 并建立上下文
   * @param node 当前 AST 节点
   * @param sourcefile 规范文件路径
   * @param imports 导入索引
   * @param out 函数上下文输出数组
   */
  private collectFunctionsInAst(
    node: AstNodeLike | undefined,
    sourcefile: string,
    imports: FileImportInfo,
    out: FuncArchiveContext[]
  ): void {
    if (!node || typeof node !== 'object') return
    if (node.type === 'FunctionDefinition') {
      out.push(this.analyzeFunctionAst(node, sourcefile, imports))
    }
    for (const [k, v] of Object.entries(node)) {
      if (k === 'loc' || k === '_meta' || k === 'parent' || !v || typeof v !== 'object') continue
      if (Array.isArray(v)) {
        for (const item of v) {
          this.collectFunctionsInAst(item as AstNodeLike, sourcefile, imports, out)
        }
      } else if ('type' in (v as Record<string, unknown>)) {
        this.collectFunctionsInAst(v as AstNodeLike, sourcefile, imports, out)
      }
    }
  }

  /**
   * 登记函数形参中的 archive/zip 与 archive/tar 类型变量
   * @param param 形参 AST 节点
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   */
  private registerArchiveParam(param: AstNodeLike | undefined, imports: FileImportInfo, ctx: FuncArchiveContext): void {
    const paramName = param?.id?.type === AST_IDENTIFIER ? param.id.name : undefined
    if (!paramName) return
    const typeInfo = extractTypePkgAndName(param?.varType)
    if (!typeInfo.pkg || !typeInfo.name) return

    if (imports.zipAliases.has(typeInfo.pkg)) {
      if (ZIP_READER_TYPES.has(typeInfo.name) && !typeInfo.isSlice) {
        ctx.zipReaderVars.add(paramName)
      } else if (ZIP_FILE_TYPES.has(typeInfo.name)) {
        if (typeInfo.isSlice) ctx.zipFileSliceVars.add(paramName)
        else ctx.zipFileVars.add(paramName)
      }
      return
    }
    if (imports.tarAliases.has(typeInfo.pkg) && !typeInfo.isSlice) {
      if (TAR_READER_TYPES.has(typeInfo.name)) ctx.tarReaderVars.add(paramName)
      else if (TAR_HEADER_TYPES.has(typeInfo.name)) ctx.tarHeaderVars.add(paramName)
    }
  }

  /**
   * 静态分析单个函数体内的归档变量、路径派生关系与边界守卫
   * @param fn FunctionDefinition AST 节点
   * @param sourcefile 规范文件路径
   * @param imports 文件导入索引
   * @returns {FuncArchiveContext} 函数归档上下文
   */
  private analyzeFunctionAst(fn: AstNodeLike, sourcefile: string, imports: FileImportInfo): FuncArchiveContext {
    const ctx: FuncArchiveContext = {
      sourcefile,
      startLine: fn.loc?.start?.line ?? 0,
      endLine: fn.loc?.end?.line ?? Number.MAX_SAFE_INTEGER,
      zipReaderVars: new Set<string>(),
      zipFileSliceVars: new Set<string>(),
      zipFileVars: new Set<string>(),
      tarReaderVars: new Set<string>(),
      tarHeaderVars: new Set<string>(),
      normalizedPathVars: new Set<string>(),
      relToTargets: new Map<string, Set<string>>(),
      equivNames: new Map<string, Set<string>>(),
      derivedFrom: new Map<string, Set<string>>(),
      guards: [],
    }

    for (const param of fn.parameters ?? []) {
      this.registerArchiveParam(param, imports, ctx)
    }

    const bodyStmts = getBodyStatements(fn.body)
    const bodyEndLine = (!Array.isArray(fn.body) ? fn.body?.loc?.end?.line : undefined) ?? ctx.endLine
    this.walkStatementList(bodyStmts, bodyEndLine, sourcefile, imports, ctx)
    return ctx
  }

  /**
   * 处理标识符右值绑定，继承归档类型、规范化标记与等价关系
   * @param primary 左值主变量名
   * @param rhs 右值标识符名
   * @param ctx 函数归档上下文
   */
  private recordIdentifierBinding(primary: string, rhs: string, ctx: FuncArchiveContext): void {
    const sets = [
      ctx.zipReaderVars,
      ctx.zipFileSliceVars,
      ctx.zipFileVars,
      ctx.tarReaderVars,
      ctx.tarHeaderVars,
      ctx.normalizedPathVars,
    ]
    for (const varSet of sets) {
      if (varSet.has(rhs)) varSet.add(primary)
    }
    addEquiv(ctx.equivNames, primary, rhs)
  }

  /**
   * 判断索引/成员表达式对象是否对应 zip.File 切片
   * @param obj 表达式对象节点
   * @param ctx 函数归档上下文
   * @returns {boolean} 是否指向 zip.File 切片
   */
  private isZipFileSliceObject(obj: AstNodeLike | undefined, ctx: FuncArchiveContext): boolean {
    if (!obj) return false
    if (obj.type === AST_IDENTIFIER && obj.name) {
      return ctx.zipFileSliceVars.has(obj.name)
    }
    return Boolean(
      obj.type === AST_MEMBER_ACCESS &&
      obj.property?.name === 'File' &&
      obj.object?.name &&
      ctx.zipReaderVars.has(obj.object.name)
    )
  }

  /**
   * 处理 MemberAccess / IndexExpression 右值绑定
   * @param primary 左值主变量名
   * @param initExpr 右值表达式
   * @param ctx 函数归档上下文
   */
  private recordMemberOrIndexBinding(primary: string, initExpr: AstNodeLike, ctx: FuncArchiveContext): void {
    if (initExpr.type === 'IndexExpression' || (initExpr.type === AST_MEMBER_ACCESS && initExpr.computed)) {
      if (this.isZipFileSliceObject(initExpr.object, ctx)) {
        ctx.zipFileVars.add(primary)
      }
      return
    }
    const objName = initExpr.object?.type === AST_IDENTIFIER ? initExpr.object.name : undefined
    const propName = initExpr.property?.type === AST_IDENTIFIER ? initExpr.property.name : undefined
    if (objName && propName === 'File' && ctx.zipReaderVars.has(objName)) {
      ctx.zipFileSliceVars.add(primary)
    }
    const key = exprKey(initExpr)
    if (key) {
      addToMapSet(ctx.derivedFrom, primary, key)
    }
  }

  /**
   * 处理 filepath.Clean / Abs / FromSlash / ToSlash 派生绑定
   * @param primary 左值主变量名
   * @param funcName 标准库函数名
   * @param arg0 首个实参节点
   * @param ctx 函数归档上下文
   */
  private recordCleanAliasCall(primary: string, funcName: string, arg0: AstNodeLike, ctx: FuncArchiveContext): void {
    const arg0Normalized = this.isExprNormalizedPath(arg0, ctx)
    if (NORMALIZE_PATH_FUNCS.has(funcName) || (SLASH_CONVERT_FUNCS.has(funcName) && arg0Normalized)) {
      ctx.normalizedPathVars.add(primary)
    }
    for (const orig of extractExprNames(arg0)) {
      addToMapSet(ctx.derivedFrom, primary, orig)
      if (ctx.normalizedPathVars.has(orig)) {
        addEquiv(ctx.equivNames, primary, orig)
      }
    }
    this.collectReferencedExprs(arg0).forEach((ref) => addToMapSet(ctx.derivedFrom, primary, ref))
  }

  /**
   * 判断调用是否为 fmt.Sprintf 或 strings.* 派生函数
   * @param resolved 解析后的包与函数名
   * @returns {boolean} 是否为字符串派生调用
   */
  private isStringDeriveCall(resolved: ResolvedCall): boolean {
    if (resolved.pkg === 'fmt' && resolved.func === 'Sprintf') return true
    return resolved.pkg === PKG_STRINGS && Boolean(resolved.func && STRING_DERIVE_FUNCS.has(resolved.func))
  }

  /**
   * 处理路径构造与字符串派生函数调用绑定
   * @param primary 左值主变量名
   * @param initExpr 调用表达式
   * @param resolved 解析后的包与函数名
   * @param ctx 函数归档上下文
   */
  private recordPathDerivationCall(
    primary: string,
    initExpr: AstNodeLike,
    resolved: ResolvedCall,
    ctx: FuncArchiveContext
  ): void {
    const args = initExpr.arguments ?? []
    const inPathPkg = isPathPkg(resolved.pkg)
    if (inPathPkg && resolved.func === 'Rel' && args.length >= 2) {
      extractExprNames(args[1]).forEach((tName) => addToMapSet(ctx.relToTargets, primary, tName))
      return
    }
    if (inPathPkg && resolved.func && CLEAN_ALIAS_FUNCS.has(resolved.func) && args[0]) {
      this.recordCleanAliasCall(primary, resolved.func, args[0], ctx)
      return
    }
    const isJoin = inPathPkg && resolved.func === 'Join'
    if (isJoin) ctx.normalizedPathVars.add(primary)
    if (isJoin || this.isStringDeriveCall(resolved)) {
      args.forEach((arg) =>
        this.collectReferencedExprs(arg).forEach((ref) => addToMapSet(ctx.derivedFrom, primary, ref))
      )
    }
  }

  /**
   * 处理调用表达式右值绑定
   * @param primary 左值主变量名
   * @param initExpr 调用表达式
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   */
  private recordCallBinding(
    primary: string,
    initExpr: AstNodeLike,
    imports: FileImportInfo,
    ctx: FuncArchiveContext
  ): void {
    const resolved = resolveImportPathForCall(initExpr, imports)
    const { objName, propName } = getCalleeParts(initExpr)
    if (resolved.pkg === PKG_ARCHIVE_ZIP && resolved.func && ZIP_OPEN_FUNCS.has(resolved.func)) {
      ctx.zipReaderVars.add(primary)
      return
    }
    if (resolved.pkg === PKG_ARCHIVE_TAR && resolved.func && TAR_OPEN_FUNCS.has(resolved.func)) {
      ctx.tarReaderVars.add(primary)
      return
    }
    if (objName && propName === 'Next' && ctx.tarReaderVars.has(objName)) {
      ctx.tarHeaderVars.add(primary)
      return
    }
    this.recordPathDerivationCall(primary, initExpr, resolved, ctx)
  }

  /**
   * 记录变量声明或赋值语句产生的归档/路径绑定
   * @param lhsNames 左值变量名数组
   * @param initExpr 右值表达式
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   */
  private recordBindingFromInit(
    lhsNames: string[],
    initExpr: AstNodeLike | undefined,
    imports: FileImportInfo,
    ctx: FuncArchiveContext
  ): void {
    if (!initExpr || lhsNames.length === 0) return
    const primary = lhsNames[0]
    if (!primary || primary === '_') return

    if (initExpr.type === AST_IDENTIFIER && typeof initExpr.name === 'string') {
      this.recordIdentifierBinding(primary, initExpr.name, ctx)
      return
    }
    if (initExpr.type === AST_MEMBER_ACCESS || initExpr.type === 'IndexExpression') {
      this.recordMemberOrIndexBinding(primary, initExpr, ctx)
      return
    }
    if (initExpr.type === 'BinaryExpression') {
      this.collectReferencedExprs(initExpr).forEach((ref) => addToMapSet(ctx.derivedFrom, primary, ref))
      return
    }
    if (initExpr.type === AST_CALL_EXPRESSION) {
      this.recordCallBinding(primary, initExpr, imports, ctx)
    }
  }

  /**
   * 判断表达式是否属于经过 filepath.Join / Clean / Abs 规范化的路径表达式
   * @param expr AST 表达式
   * @param ctx 函数归档上下文
   * @param imports 可选导入索引（用于校验内联调用）
   * @returns {boolean} 是否为规范化路径表达式
   */
  private isExprNormalizedPath(
    expr: AstNodeLike | undefined,
    ctx: FuncArchiveContext,
    imports?: FileImportInfo
  ): boolean {
    if (!expr) return false
    if (expr.type === AST_IDENTIFIER && typeof expr.name === 'string') {
      return ctx.normalizedPathVars.has(expr.name)
    }
    if (expr.type !== AST_CALL_EXPRESSION) return false
    const resolved = imports ? resolveImportPathForCall(expr, imports) : undefined
    const parts = getCalleeParts(expr)
    const pkg = resolved?.pkg ?? parts.objName
    const func = resolved?.func ?? parts.propName
    const pathLib = isPathPkg(pkg) || pkg === 'filepath'
    if (pathLib && func && NORMALIZE_PATH_FUNCS.has(func)) return true
    if (pathLib && func && SLASH_CONVERT_FUNCS.has(func)) {
      return this.isExprNormalizedPath(expr.arguments?.[0], ctx, imports)
    }
    return false
  }

  /**
   * 递归收集表达式中引用的标识符与成员访问名
   * @param node AST 节点
   * @returns {Set<string>} 引用的表达式名集合
   */
  private collectReferencedExprs(node: AstNodeLike | undefined): Set<string> {
    const refs = new Set<string>()
    if (!node) return refs
    if (node.type === AST_IDENTIFIER && node.name) {
      refs.add(node.name)
      return refs
    }
    if (node.type === AST_MEMBER_ACCESS) {
      const k = exprKey(node)
      if (k) refs.add(k)
      return refs
    }
    this.collectChildRefs(node, refs)
    return refs
  }

  /**
   * 遍历节点子节点并追加引用名称
   * @param node AST 节点
   * @param refs 输出引用集合
   */
  private collectChildRefs(node: AstNodeLike, refs: Set<string>): void {
    for (const [k, v] of Object.entries(node)) {
      if (k === 'loc' || k === '_meta' || k === 'parent' || k === 'callee' || !v || typeof v !== 'object') {
        continue
      }
      const items = Array.isArray(v) ? v : [v]
      for (const item of items) {
        if (item && typeof item === 'object' && 'type' in (item as Record<string, unknown>)) {
          this.collectReferencedExprs(item as AstNodeLike).forEach((r) => refs.add(r))
        }
      }
    }
  }

  /**
   * 提取左值变量名列表（兼容单变量与多值元组）
   * @param lhs 左值 AST 节点
   * @returns {string[]} 变量名数组
   */
  private extractLhsNames(lhs: AstNodeLike | undefined): string[] {
    if (!lhs) return []
    if (lhs.type === AST_IDENTIFIER && typeof lhs.name === 'string') return [lhs.name]
    if (lhs.type === 'TupleExpression' && Array.isArray(lhs.elements)) {
      return lhs.elements.map((el) => (el?.type === AST_IDENTIFIER && typeof el.name === 'string' ? el.name : '_'))
    }
    return []
  }

  /**
   * 处理 RangeStatement 中的 zip.File 迭代变量与循环体
   * @param stmt RangeStatement 节点
   * @param blockEndLine 外层块结束行
   * @param sourcefile 规范文件路径
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   */
  private walkRangeStatement(
    stmt: AstNodeLike,
    blockEndLine: number,
    sourcefile: string,
    imports: FileImportInfo,
    ctx: FuncArchiveContext
  ): void {
    const valNode = stmt.value && typeof stmt.value === 'object' ? (stmt.value as AstNodeLike) : undefined
    const valName = valNode?.type === AST_IDENTIFIER && typeof valNode.name === 'string' ? valNode.name : undefined
    if (valName && valName !== '_' && this.isZipFileCollectionExpr(stmt.right, imports, ctx)) {
      ctx.zipFileVars.add(valName)
    }
    this.walkStatementList(getBodyStatements(stmt.body), stmt.loc?.end?.line ?? blockEndLine, sourcefile, imports, ctx)
  }

  /**
   * 处理 IfStatement 的初始化语句、边界守卫分析与双分支遍历
   * @param stmt IfStatement 节点
   * @param blockEndLine 外层块结束行
   * @param sourcefile 规范文件路径
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   */
  private walkIfStatement(
    stmt: AstNodeLike,
    blockEndLine: number,
    sourcefile: string,
    imports: FileImportInfo,
    ctx: FuncArchiveContext
  ): void {
    const stmtEnd = stmt.loc?.end?.line ?? blockEndLine
    if (stmt.init) {
      this.walkStatementList([stmt.init], stmtEnd, sourcefile, imports, ctx)
    }
    this.analyzeIfBoundaryGuard(stmt, blockEndLine, sourcefile, imports, ctx)
    this.walkStatementList(
      getBodyStatements(stmt.consequent),
      stmt.consequent?.loc?.end?.line ?? stmtEnd,
      sourcefile,
      imports,
      ctx
    )
    if (stmt.alternative && stmt.alternative.type !== AST_NOOP) {
      this.walkStatementList(
        getBodyStatements(stmt.alternative),
        stmt.alternative.loc?.end?.line ?? stmtEnd,
        sourcefile,
        imports,
        ctx
      )
    }
  }

  /**
   * 遍历循环、块语句与 switch 分支
   * @param stmt 控制流 AST 语句节点
   * @param blockEndLine 当前块结束行号
   * @param sourcefile 规范文件路径
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   */
  private walkControlFlowStatement(
    stmt: AstNodeLike,
    blockEndLine: number,
    sourcefile: string,
    imports: FileImportInfo,
    ctx: FuncArchiveContext
  ): void {
    if (stmt.type === 'ForStatement' || stmt.type === 'WhileStatement') {
      const loopEnd = stmt.loc?.end?.line ?? blockEndLine
      if (stmt.init) this.walkStatementList([stmt.init], loopEnd, sourcefile, imports, ctx)
      this.walkStatementList(getBodyStatements(stmt.body), loopEnd, sourcefile, imports, ctx)
      return
    }
    if (stmt.type === 'ScopedStatement') {
      this.walkStatementList(getBodyStatements(stmt), stmt.loc?.end?.line ?? blockEndLine, sourcefile, imports, ctx)
      return
    }
    if (stmt.type === 'SwitchStatement' && Array.isArray(stmt.cases)) {
      for (const c of stmt.cases) {
        this.walkStatementList(getBodyStatements(c.body), c.loc?.end?.line ?? blockEndLine, sourcefile, imports, ctx)
      }
    }
  }

  /**
   * 遍历单条语句并分发到对应处理逻辑
   * @param stmt AST 语句节点
   * @param blockEndLine 当前块结束行号
   * @param sourcefile 规范文件路径
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   */
  private walkStatement(
    stmt: AstNodeLike,
    blockEndLine: number,
    sourcefile: string,
    imports: FileImportInfo,
    ctx: FuncArchiveContext
  ): void {
    if (stmt.type === 'VariableDeclaration') {
      this.recordBindingFromInit(this.extractLhsNames(stmt.id), stmt.init, imports, ctx)
      return
    }
    if (stmt.type === 'AssignmentExpression' && (stmt.operator === '=' || stmt.operator === ':=')) {
      this.recordBindingFromInit(this.extractLhsNames(stmt.left), stmt.right, imports, ctx)
      return
    }
    if (stmt.type === 'RangeStatement') {
      this.walkRangeStatement(stmt, blockEndLine, sourcefile, imports, ctx)
      return
    }
    if (stmt.type === 'IfStatement') {
      this.walkIfStatement(stmt, blockEndLine, sourcefile, imports, ctx)
      return
    }
    this.walkControlFlowStatement(stmt, blockEndLine, sourcefile, imports, ctx)
  }

  /**
   * 顺序遍历语句列表
   * @param stmts 语句列表
   * @param blockEndLine 当前块结束行号
   * @param sourcefile 规范文件路径
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   */
  private walkStatementList(
    stmts: AstNodeLike[],
    blockEndLine: number,
    sourcefile: string,
    imports: FileImportInfo,
    ctx: FuncArchiveContext
  ): void {
    for (const stmt of stmts) {
      if (stmt && typeof stmt === 'object') {
        this.walkStatement(stmt, blockEndLine, sourcefile, imports, ctx)
      }
    }
  }

  /**
   * 判断对象节点是否为 zip.Reader 实例（含 r / r.Reader / zip.OpenReader(...)）
   * @param obj 成员访问左侧对象节点
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   * @returns {boolean} 是否为 zip.Reader 表达式
   */
  private isZipReaderExpr(obj: AstNodeLike | undefined, imports: FileImportInfo, ctx: FuncArchiveContext): boolean {
    if (!obj) return false
    if (obj.type === AST_IDENTIFIER && obj.name) return ctx.zipReaderVars.has(obj.name)
    if (obj.type === AST_MEMBER_ACCESS && obj.property?.name === 'Reader' && obj.object?.name) {
      return ctx.zipReaderVars.has(obj.object.name)
    }
    if (obj.type === AST_CALL_EXPRESSION) {
      const resolved = resolveImportPathForCall(obj, imports)
      return resolved.pkg === PKG_ARCHIVE_ZIP && Boolean(resolved.func && ZIP_OPEN_FUNCS.has(resolved.func))
    }
    return false
  }

  /**
   * 判断 range 右值是否为 zip.File 集合（r.File / r.Reader.File / zipFileSlice）
   * @param expr range 目标表达式
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   * @returns {boolean} 是否为 zip.File 集合
   */
  private isZipFileCollectionExpr(
    expr: AstNodeLike | undefined,
    imports: FileImportInfo,
    ctx: FuncArchiveContext
  ): boolean {
    if (!expr) return false
    if (expr.type === AST_IDENTIFIER && expr.name) {
      return ctx.zipFileSliceVars.has(expr.name)
    }
    if (expr.type !== AST_MEMBER_ACCESS || expr.property?.name !== 'File') return false
    return this.isZipReaderExpr(expr.object, imports, ctx)
  }

  /**
   * 记录单条边界守卫区间
   * @param ctx 函数归档上下文
   * @param kind 守卫类型
   * @param guardedNames 受保护变量名集合
   * @param startLine 起始行号
   * @param endLine 结束行号
   * @param sourcefile 规范文件路径
   */
  private pushGuardIfValid(
    ctx: FuncArchiveContext,
    kind: 'after' | 'inside',
    guardedNames: Set<string>,
    startLine: number,
    endLine: number,
    sourcefile: string
  ): void {
    if (guardedNames.size === 0 || startLine <= 0 || endLine < startLine) return
    ctx.guards.push({ kind, guardedNames, startLine, endLine, sourcefile })
  }

  /**
   * 分析 IfStatement 中的路径边界校验守卫（早退守卫与正向分支守卫）
   * @param ifStmt IfStatement AST 节点
   * @param blockEndLine 外层块结束行号
   * @param sourcefile 规范文件路径
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   */
  private analyzeIfBoundaryGuard(
    ifStmt: AstNodeLike,
    blockEndLine: number,
    sourcefile: string,
    imports: FileImportInfo,
    ctx: FuncArchiveContext
  ): void {
    const { test } = ifStmt
    if (!test) return

    if (blockAlwaysExits(ifStmt.consequent)) {
      const earlyExitNames = new Set<string>()
      this.extractMustHoldSafeNames(test, false, imports, ctx, earlyExitNames)
      const guardEndLine = ifStmt.loc?.end?.line ?? ifStmt.consequent?.loc?.end?.line ?? 0
      this.pushGuardIfValid(ctx, 'after', earlyExitNames, guardEndLine, blockEndLine, sourcefile)
    }

    if (ifStmt.consequent && ifStmt.consequent.type !== AST_NOOP) {
      const positiveBranchNames = new Set<string>()
      this.extractMustHoldSafeNames(test, true, imports, ctx, positiveBranchNames)
      const consStart = ifStmt.consequent.loc?.start?.line ?? ifStmt.loc?.start?.line ?? 0
      const consEnd = ifStmt.consequent.loc?.end?.line ?? ifStmt.loc?.end?.line ?? 0
      this.pushGuardIfValid(ctx, 'inside', positiveBranchNames, consStart, consEnd, sourcefile)
    }
  }

  /**
   * 从 rel == ".." / rel != ".." 比较表达式提取必然成立的边界守卫目标名
   * @param cond 比较表达式
   * @param expectTrue 期望条件真假值
   * @param ctx 函数归档上下文
   * @param out 输出受保护目标名集合
   */
  private extractRelComparisonGuards(
    cond: AstNodeLike,
    expectTrue: boolean,
    ctx: FuncArchiveContext,
    out: Set<string>
  ): void {
    const safeWhenTrue = cond.operator === '!='
    if (expectTrue !== safeWhenTrue) return
    const pairs: Array<[AstNodeLike | undefined, AstNodeLike | undefined]> = [
      [cond.left, cond.right],
      [cond.right, cond.left],
    ]
    for (const [relNode, litNode] of pairs) {
      const relKey = exprKey(relNode)
      if (!relKey || !ctx.relToTargets.has(relKey) || !isDotDotLiteralExpr(litNode)) continue
      ctx.relToTargets.get(relKey)?.forEach((t) => out.add(t))
    }
  }

  /**
   * 从 strings.HasPrefix 调用提取必然成立的边界守卫目标名
   * @param cond 调用表达式
   * @param expectTrue 期望调用真假值
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   * @param out 输出受保护目标名集合
   */
  private extractHasPrefixGuards(
    cond: AstNodeLike,
    expectTrue: boolean,
    imports: FileImportInfo,
    ctx: FuncArchiveContext,
    out: Set<string>
  ): void {
    if ((cond.arguments?.length ?? 0) < 2) return
    const arg0 = cond.arguments?.[0]
    const arg1 = cond.arguments?.[1]
    const arg0Names = extractExprNames(arg0)

    const relTargets = new Set<string>()
    for (const n of arg0Names) {
      ctx.relToTargets.get(n)?.forEach((t) => relTargets.add(t))
    }
    if (relTargets.size > 0 && isDotDotLiteralExpr(arg1)) {
      // strings.HasPrefix(rel, "..") 为 true 表示越界；仅当期望其为 false 时路径受保护
      if (!expectTrue) {
        relTargets.forEach((t) => out.add(t))
      }
      return
    }

    // 普通白名单前缀校验：仅当期望 HasPrefix(...) 为 true 且 arg0 是规范化目标路径时才有效
    if (!expectTrue || isDotDotLiteralExpr(arg1)) return
    if (!this.isExprNormalizedPath(arg0, ctx, imports)) return

    const fullKey = exprKey(arg0)
    if (fullKey) out.add(fullKey)
    if (arg0?.type === AST_CALL_EXPRESSION && arg0.arguments?.[0]) {
      for (const inner of extractExprNames(arg0.arguments[0])) {
        if (ctx.normalizedPathVars.has(inner)) out.add(inner)
      }
    }
  }

  /**
   * 从调用条件表达式（HasPrefix / IsLocal）提取必然成立的边界守卫目标名
   * @param cond 调用表达式节点
   * @param expectTrue 期望条件真假值
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   * @param out 输出受保护目标名集合
   */
  private extractCallGuardNames(
    cond: AstNodeLike,
    expectTrue: boolean,
    imports: FileImportInfo,
    ctx: FuncArchiveContext,
    out: Set<string>
  ): void {
    const resolved = resolveImportPathForCall(cond, imports)
    if (resolved.pkg === PKG_STRINGS && resolved.func === 'HasPrefix') {
      this.extractHasPrefixGuards(cond, expectTrue, imports, ctx, out)
      return
    }
    if (expectTrue && isPathPkg(resolved.pkg) && resolved.func === 'IsLocal' && cond.arguments?.[0]) {
      for (const n of extractExprNames(cond.arguments[0])) {
        out.add(n)
        ctx.relToTargets.get(n)?.forEach((t) => out.add(t))
      }
    }
  }

  /**
   * 递归提取当条件满足 `(cond === expectTrue)` 时必然成立的路径边界守卫变量
   * @param cond 条件表达式 AST 节点
   * @param expectTrue 期望条件为真或假
   * @param imports 文件导入索引
   * @param ctx 函数归档上下文
   * @param out 输出受保护目标名集合
   */
  private extractMustHoldSafeNames(
    cond: AstNodeLike | undefined,
    expectTrue: boolean,
    imports: FileImportInfo,
    ctx: FuncArchiveContext,
    out: Set<string>
  ): void {
    if (!cond) return
    if (cond.type === 'UnaryExpression' && cond.operator === '!') {
      this.extractMustHoldSafeNames(cond.argument, !expectTrue, imports, ctx, out)
      return
    }
    if (cond.type === 'BinaryExpression') {
      if ((cond.operator === '&&' && expectTrue) || (cond.operator === '||' && !expectTrue)) {
        this.extractMustHoldSafeNames(cond.left, expectTrue, imports, ctx, out)
        this.extractMustHoldSafeNames(cond.right, expectTrue, imports, ctx, out)
      } else if (cond.operator === '==' || cond.operator === '!=') {
        this.extractRelComparisonGuards(cond, expectTrue, ctx, out)
      }
      return
    }
    if (cond.type === AST_CALL_EXPRESSION) {
      this.extractCallGuardNames(cond, expectTrue, imports, ctx, out)
    }
  }

  /**
   * 获取指定文件与行号的最内层函数归档上下文
   * @param sourcefile 文件路径
   * @param line 行号
   * @returns {FuncArchiveContext | undefined} 匹配的函数上下文
   */
  private getEnclosingFuncContext(
    sourcefile: string | undefined,
    line: number | undefined
  ): FuncArchiveContext | undefined {
    if (!sourcefile || !line) return undefined
    const funcs = this.fileFuncs.get(normalizeSourcefile(sourcefile))
    if (!funcs || funcs.length === 0) return undefined
    let best: FuncArchiveContext | undefined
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
   * 仅按等价关系图展开变量名集合（不向上游归档条目名扩散）
   * @param initialNames 初始名称集合
   * @param ctx 函数归档上下文
   * @returns {Set<string>} 等价闭包集合
   */
  private expandEquivNames(initialNames: Set<string>, ctx: FuncArchiveContext): Set<string> {
    const visited = new Set<string>(initialNames)
    const queue = Array.from(initialNames)
    while (queue.length > 0) {
      const cur = queue.shift()!
      ctx.equivNames.get(cur)?.forEach((e) => {
        if (!visited.has(e)) {
          visited.add(e)
          queue.push(e)
        }
      })
    }
    return visited
  }

  /**
   * 按等价关系与上游派生关系展开候选变量名集合
   * @param initialNames 初始名称集合
   * @param ctx 函数归档上下文
   * @returns {Set<string>} 展开后的候选名称集合
   */
  private expandCandidateNames(initialNames: Set<string>, ctx: FuncArchiveContext): Set<string> {
    const visited = new Set<string>(initialNames)
    const queue = Array.from(initialNames)
    while (queue.length > 0) {
      const cur = queue.shift()!
      const neighbors = [ctx.equivNames.get(cur), ctx.derivedFrom.get(cur)]
      for (const set of neighbors) {
        set?.forEach((next) => {
          if (!visited.has(next)) {
            visited.add(next)
            queue.push(next)
          }
        })
      }
    }
    return visited
  }

  /**
   * 检查候选表达式在给定文件与行号处是否受当前函数内路径边界守卫保护
   * @param sourcefile 文件路径
   * @param line 行号
   * @param candidateNames 候选名称集合
   * @returns {boolean} 是否受局部边界守卫保护
   */
  private isGuardedAtLocation(
    sourcefile: string | undefined,
    line: number | undefined,
    candidateNames: Set<string>
  ): boolean {
    if (!sourcefile || !line || candidateNames.size === 0) return false
    const ctx = this.getEnclosingFuncContext(sourcefile, line)
    if (!ctx || ctx.guards.length === 0) return false

    const expandedNames = this.expandCandidateNames(candidateNames, ctx)
    for (const guard of ctx.guards) {
      const coversLine =
        guard.kind === 'after'
          ? line > guard.startLine && line <= guard.endLine
          : line >= guard.startLine && line <= guard.endLine
      if (!coversLine) continue

      const expandedGuardNames = this.expandEquivNames(guard.guardedNames, ctx)
      for (const name of expandedNames) {
        if (expandedGuardNames.has(name)) return true
      }
    }
    return false
  }

  /**
   * 检查当前函数内实参是否经直接调用方实参槽位传递了已受保护的变量
   * @param node 当前 AST 节点
   * @param candidateNames 当前表达式候选名称
   * @param argValue 运行时符号值
   * @param state 符号执行状态
   * @returns {boolean} 是否由直接调用方对应实参槽位保护
   */
  private isGuardedByCallerParamSlot(
    node: AstNodeLike,
    candidateNames: Set<string>,
    argValue: unknown,
    state: any
  ): boolean {
    const callsites = state?.callsites
    if (!Array.isArray(callsites) || callsites.length === 0) return false

    const topCs = callsites[callsites.length - 1]
    const topCsKey = makeCallsiteKey(topCs?.loc, topCs?.nodeHash)
    const guardedParams = this.callsiteGuardedParams.get(topCsKey)
    if (guardedParams && guardedParams.size > 0) {
      const ctx = this.getEnclosingFuncContext(node.loc?.sourcefile, node.loc?.start?.line)
      const expanded = ctx ? this.expandCandidateNames(candidateNames, ctx) : candidateNames
      for (const name of expanded) {
        if (guardedParams.has(name)) return true
      }
    }

    if (argValue && typeof argValue === 'object') {
      const validatedCallsites = this.runtimeValidatedValues.get(argValue as object)
      if (validatedCallsites && validatedCallsites.size > 0) {
        return callsites.some((cs: any) => validatedCallsites.has(makeCallsiteKey(cs?.loc, cs?.nodeHash)))
      }
    }
    return false
  }

  /**
   * 检查 Sink 实参或跨函数传递实参是否已经过路径边界守卫校验
   * @param node 调用表达式节点
   * @param argNode 实参 AST 节点
   * @param argValue 实参运行时符号值
   * @param state 符号执行状态
   * @returns {boolean} 是否已受路径边界保护
   */
  private isSinkArgBoundaryValidated(
    node: AstNodeLike,
    argNode: AstNodeLike | undefined,
    argValue: unknown,
    state: any
  ): boolean {
    const candidateNames = extractExprNames(argNode)
    const sid = (argValue as { sid?: string } | undefined)?.sid
    if (typeof sid === 'string' && sid.length > 0 && !sid.startsWith('<')) {
      candidateNames.add(sid)
    }
    if (this.isGuardedAtLocation(node.loc?.sourcefile, node.loc?.start?.line, candidateNames)) {
      return true
    }
    return this.isGuardedByCallerParamSlot(node, candidateNames, argValue, state)
  }

  /**
   * 构造规范化的实参到形参映射列表
   * @param params 函数形参定义列表
   * @param callInfo 调用实参信息
   * @returns {Array<{ paramName: string; argIdx: number; value: unknown }>} 实参形参绑定项
   */
  private extractParamBindings(
    params: AstNodeLike[],
    callInfo: CallInfoLike
  ): Array<{ paramName: string; argIdx: number; value: unknown }> {
    const boundParams = callInfo.boundCall?.params ?? []
    const items: Array<{ paramName: string; argIdx: number; value: unknown }> = []
    if (boundParams.length > 0) {
      for (const bp of boundParams) {
        const paramName = bp?.provided ? bp.name || params[bp.index]?.id?.name : undefined
        if (paramName) {
          items.push({ paramName, argIdx: bp.argIndexes?.[0] ?? bp.index, value: bp.value })
        }
      }
      return items
    }
    for (const arg of callInfo.callArgs?.args ?? []) {
      const paramName = params[arg.index]?.id?.name
      if (paramName) items.push({ paramName, argIdx: arg.index, value: arg.value })
    }
    return items
  }

  /**
   * 在进入用户函数调用前，按真实形参槽位记录每个受守卫保护的实参
   * @param node 调用表达式节点
   * @param fclos 被调函数闭包
   * @param callInfo 调用实参绑定信息
   * @param state 调用方执行状态
   */
  private recordValidatedCallArgs(node: AstNodeLike, fclos: any, callInfo: CallInfoLike, state: any): void {
    const fdef = fclos?.ast?.fdef as AstNodeLike | undefined
    const params = Array.isArray(fdef?.parameters) ? fdef.parameters : []
    if (params.length === 0) return

    const csNode = (callInfo.callsiteNode || node) as AstNodeLike
    const csKey = makeCallsiteKey(csNode?.loc, csNode?._meta?.nodehash)
    const guardedParams = new Set<string>()
    for (const item of this.extractParamBindings(params, callInfo)) {
      if (this.isSinkArgBoundaryValidated(csNode, csNode.arguments?.[item.argIdx], item.value, state)) {
        guardedParams.add(item.paramName)
        this.markRuntimeValidatedValue(item.value, csKey)
      }
    }
    this.callsiteGuardedParams.set(csKey, guardedParams)
  }

  /**
   * 登记运行时已校验符号值及其所属调用点键
   * @param value 运行时符号值
   * @param csKey 调用点键
   */
  private markRuntimeValidatedValue(value: unknown, csKey: string): void {
    if (!value || typeof value !== 'object') return
    let csSet = this.runtimeValidatedValues.get(value as object)
    if (!csSet) {
      csSet = new Set<string>()
      this.runtimeValidatedValues.set(value as object, csSet)
    }
    csSet.add(csKey)
  }

  /**
   * 通过静态 AST 归档变量集检查成员访问对象是否为目标归档条目变量
   * @param node MemberAccess AST 节点
   * @param kind 归档类型（zip / tar）
   * @returns {boolean} 是否命中当前函数上下文的归档变量集
   */
  private matchesStaticArchiveVar(node: AstNodeLike, kind: 'zip' | 'tar'): boolean {
    const sourcefile = normalizeSourcefile(node.loc?.sourcefile)
    const imports = this.fileImports.get(sourcefile)
    if (!imports) return false
    const hasAlias = kind === 'zip' ? imports.zipAliases.size > 0 : imports.tarAliases.size > 0
    if (!hasAlias || node.object?.type !== AST_IDENTIFIER || !node.object.name) return false
    const ctx = this.getEnclosingFuncContext(sourcefile, node.loc?.start?.line)
    if (!ctx) return false
    return kind === 'zip' ? ctx.zipFileVars.has(node.object.name) : ctx.tarHeaderVars.has(node.object.name)
  }

  /**
   * 判定成员访问 .Name 是否来源于 archive/zip (*zip.File)
   * @param node MemberAccess AST 节点
   * @param scope 接收者符号对象
   * @param res 属性访问结果
   * @returns {boolean} 是否具备 zip.File 证据
   */
  private hasArchiveZipEvidenceForNameAccess(node: AstNodeLike, scope: any, res: any): boolean {
    const scopeQid = typeof scope?.qid === 'string' ? scope.qid : ''
    const resQid = typeof res?.qid === 'string' ? res.qid : ''
    if (
      /archive\/zip\.(OpenReader|NewReader)\(.*\)\.File\b/.test(scopeQid) ||
      /archive\/zip\.(OpenReader|NewReader)\(.*\)\.File\.Name$/.test(resQid) ||
      /archive\/zip\.File\.Name$/.test(resQid)
    ) {
      return true
    }
    const scopeType = AstUtil.prettyPrint(scope?.rtype?.definiteType || scope?.rtype)
    if (isArchiveTypeName(scopeType, 'zipFile')) return true
    if (scope && typeof scope === 'object' && this.zipFileCarriers.has(scope)) return true
    return this.matchesStaticArchiveVar(node, 'zip')
  }

  /**
   * 判定成员访问 .Name / .Linkname 是否来源于 archive/tar (*tar.Header)
   * @param node MemberAccess AST 节点
   * @param scope 接收者符号对象
   * @param res 属性访问结果
   * @returns {boolean} 是否具备 tar.Header 证据
   */
  private hasArchiveTarEvidenceForHeaderAccess(node: AstNodeLike, scope: any, res: any): boolean {
    const scopeQid = typeof scope?.qid === 'string' ? scope.qid : ''
    const resQid = typeof res?.qid === 'string' ? res.qid : ''
    if (
      /archive\/tar\.NewReader\(.*\)\.Next\(\)/.test(scopeQid) ||
      /archive\/tar\.NewReader\(.*\)\.Next\(\)\.(Name|Linkname)$/.test(resQid) ||
      /archive\/tar\.Header\.(Name|Linkname)$/.test(resQid)
    ) {
      return true
    }
    const scopeType = AstUtil.prettyPrint(scope?.rtype?.definiteType || scope?.rtype)
    if (isArchiveTypeName(scopeType, 'tarHeader')) return true
    if (scope && typeof scope === 'object' && this.tarHeaderCarriers.has(scope)) return true
    return this.matchesStaticArchiveVar(node, 'tar')
  }

  /**
   * 解析调用点对应的 Zip-Slip Sink 签名
   * @param node 调用表达式节点
   * @param fclos 被调函数闭包
   * @returns {string | undefined} 命中的 Sink 规范名
   */
  private resolveSinkFsig(node: AstNodeLike, fclos: any): string | undefined {
    const canonical = getCanonicalQidFunc(fclos?.qid)
    if (canonical && ZIPSLIP_SINKS[canonical]) return canonical
    const imports = this.fileImports.get(normalizeSourcefile(node.loc?.sourcefile))
    if (!imports) return undefined
    const resolved = resolveImportPathForCall(node, imports)
    if (resolved.pkg && resolved.func) {
      const candidate = `${resolved.pkg}.${resolved.func}`
      if (ZIPSLIP_SINKS[candidate]) return candidate
    }
    return undefined
  }

  /**
   * 解析调用点对应的规范包函数名
   * @param node 调用表达式节点
   * @param fclos 被调函数闭包
   * @returns {string | undefined} 规范包函数名
   */
  private resolveCanonicalCall(node: AstNodeLike, fclos: any): string | undefined {
    const canonical = getCanonicalQidFunc(fclos?.qid)
    if (canonical) return canonical
    const imports = this.fileImports.get(normalizeSourcefile(node.loc?.sourcefile))
    if (!imports) return undefined
    const resolved = resolveImportPathForCall(node, imports)
    return resolved.pkg && resolved.func ? `${resolved.pkg}.${resolved.func}` : undefined
  }

  /**
   * 检查单个文件是否导入了 archive/zip 或 archive/tar
   * @param sourcefile 文件路径
   * @returns {boolean} 是否导入归档标准库
   */
  private hasArchiveImportsInFile(sourcefile: string): boolean {
    const imports = this.fileImports.get(normalizeSourcefile(sourcefile))
    return Boolean(imports && (imports.zipAliases.size > 0 || imports.tarAliases.size > 0))
  }

  /**
   * 检查当前扫描项目是否存在任意导入 archive/zip 或 archive/tar 的文件
   * @returns {boolean} 项目是否包含归档导入
   */
  private hasAnyArchiveImports(): boolean {
    for (const imports of this.fileImports.values()) {
      if (imports.zipAliases.size > 0 || imports.tarAliases.size > 0) {
        return true
      }
    }
    return false
  }

  /**
   * 遍历 fileManager 索引所有已解析的 Go CompileUnit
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
   * 收集已有入口函数集合并构造去重写入器
   * @param analyzer GoAnalyzer 实例
   * @returns {{ existingFdefs: Set<unknown>; pushUnique: (ep: any, targetList: any[]) => void }} 入口去重工具
   */
  private createEntryPointCollector(analyzer: any): {
    existingFdefs: Set<unknown>
    pushUnique: (ep: any, targetList: any[]) => void
  } {
    const existingFdefs = new Set<unknown>()
    const collectExisting = (list: any[] | undefined): void => {
      if (!Array.isArray(list)) return
      for (const ep of list) {
        const fdef = ep?.entryPointSymVal?.ast?.fdef || ep?.entryPointSymVal?.ast?.node
        if (fdef) existingFdefs.add(fdef)
      }
    }
    collectExisting(analyzer.mainEntryPoints)
    collectExisting(analyzer.entryPoints)

    const pushUnique = (ep: any, targetList: any[]): void => {
      const fdef = ep?.entryPointSymVal?.ast?.fdef || ep?.entryPointSymVal?.ast?.node
      if (fdef && existingFdefs.has(fdef)) return
      if (fdef) existingFdefs.add(fdef)
      targetList.push(ep)
    }
    return { existingFdefs, pushUnique }
  }

  /**
   * 补充 main 入口（不覆盖已有 mainEntryPoints）
   * @param analyzer GoAnalyzer 实例
   * @param topScope 顶层作用域
   * @param pushUnique 去重追加函数
   */
  private collectMainEntryPoints(analyzer: any, topScope: any, pushUnique: (ep: any, targetList: any[]) => void): void {
    let mainEntryPoints = GoEntryPoint.getMainEntryPoints(topScope.context.packages)
    if (lodash.isEmpty(mainEntryPoints)) return
    mainEntryPoints = Array.isArray(mainEntryPoints)
      ? lodash.uniqBy(mainEntryPoints, (value: any) => value.ast?.fdef)
      : [mainEntryPoints]
    for (const main of mainEntryPoints) {
      if (main) pushUnique(completeEntryPoint(main), analyzer.mainEntryPoints)
    }
  }

  /**
   * 基于调用图收集导入归档库的文件根入口
   * @param analyzer GoAnalyzer 实例
   * @param pushUnique 去重追加函数
   */
  private collectCallGraphArchiveEntryPoints(analyzer: any, pushUnique: (ep: any, targetList: any[]) => void): void {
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
    if (!Array.isArray(cgEntryPoints)) return
    for (const ep of cgEntryPoints) {
      const epFile = ep?.filePath || ep?.entryPointSymVal?.ast?.node?.loc?.sourcefile
      if (epFile && this.hasArchiveImportsInFile(epFile)) {
        pushUnique(ep, analyzer.entryPoints)
      }
    }
  }

  /**
   * 兜底收集无 main 入口的库包归档函数
   * @param analyzer GoAnalyzer 实例
   * @param topScope 顶层作用域
   * @param pushUnique 去重追加函数
   */
  private collectFallbackArchiveEntryPoints(
    analyzer: any,
    topScope: any,
    pushUnique: (ep: any, targetList: any[]) => void
  ): void {
    const archiveFuncs = AstUtil.satisfy(
      topScope.context.packages,
      (n: any) =>
        n?.vtype === 'fclos' &&
        n?.ast?.node?.type === 'FunctionDefinition' &&
        this.hasArchiveImportsInFile(n?.ast?.node?.loc?.sourcefile || ''),
      (_n: any, prop: any) => prop === '_field',
      null,
      true
    )
    let list: any[] = []
    if (Array.isArray(archiveFuncs)) list = archiveFuncs
    else if (archiveFuncs) list = [archiveFuncs]
    for (const fnVal of lodash.uniqBy(list, (v: any) => v?.ast?.fdef || v?.ast?.node)) {
      if (fnVal) pushUnique(completeEntryPoint(fnVal), analyzer.entryPoints)
    }
  }

  /**
   * 准备归档分析入口；若项目无任何 archive/zip 或 archive/tar 导入则直接跳过
   * @param analyzer GoAnalyzer 实例
   * @param topScope 顶层作用域
   */
  private prepareEntryPoints(analyzer: any, topScope: any): void {
    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    if (!this.hasAnyArchiveImports()) return

    const { existingFdefs, pushUnique } = this.createEntryPointCollector(analyzer)
    this.collectMainEntryPoints(analyzer, topScope, pushUnique)
    this.collectCallGraphArchiveEntryPoints(analyzer, pushUnique)
    if (existingFdefs.size === 0) {
      this.collectFallbackArchiveEntryPoints(analyzer, topScope, pushUnique)
    }
  }

  /**
   * 判断污点 trace 是否来源于 archive/tar（仅按 trace 源节点与字段判定，禁止按文件名猜测）
   * @param trace 污点传播轨迹
   * @returns {boolean} 是否为 Tar-Slip 轨迹
   */
  private isTarSlipTrace(trace: unknown): boolean {
    if (!Array.isArray(trace)) return false
    return trace.some((t: any) => {
      if (t?.node && typeof t.node === 'object') {
        if (this.tarSourceNodes.has(t.node)) return true
        const nodeKey = makeSourceNodeKey(t.node as AstNodeLike)
        if (nodeKey && this.tarSourceNodeKeys.has(nodeKey)) return true
      }
      const name = String(t?.affectedNodeName || '')
      return name.endsWith('.Linkname') || name === 'Linkname'
    })
  }

  /**
   * 将归档源节点标记为污点源（Tar 来源同步登记用于准确归类 Tar-Slip）
   * @param res 符号值结果
   * @param node AST 节点
   * @param isTar 是否来自 archive/tar
   */
  private markArchiveSource(res: any, node: AstNodeLike, isTar: boolean): void {
    IntroduceTaint.markTaintSource(res, { path: node, kind: TAINT_TAG_NAME })
    if (isTar) {
      this.tarSourceNodes.add(node)
      const nodeKey = makeSourceNodeKey(node)
      if (nodeKey) this.tarSourceNodeKeys.add(nodeKey)
    }
  }

  /**
   * 上报单条 Zip-Slip / Tar-Slip 漏洞发现
   * @param node Sink 调用 AST 节点
   * @param fclos Sink 函数闭包
   * @param sinkFsig Sink 规范签名
   * @param item 污点匹配项
   * @param state 符号执行状态
   */
  private reportZipSlipFinding(node: AstNodeLike, fclos: any, sinkFsig: string, item: any, state: any): void {
    const { nd, matchedSanitizerTags } = item
    const trace = nd?.taint?.getTrace?.(TAINT_TAG_NAME)
    const vulnKind = this.isTarSlipTrace(trace) ? 'Tar-Slip' : 'Zip-Slip'
    const ruleName = `${sinkFsig}\nSINK Attribute: CWE-22,${vulnKind}`

    const taintFlowFinding = this.buildTaintFinding(
      this.getCheckerId(),
      this.desc,
      node,
      nd,
      fclos,
      TAINT_TAG_NAME,
      ruleName,
      matchedSanitizerTags,
      state?.callstack,
      state?.callsites
    )
    if (!taintFlowFinding) return
    if (!TaintOutputStrategy.isNewFinding(this.resultManager, taintFlowFinding)) return
    this.resultManager.newFinding(taintFlowFinding, TaintOutputStrategy.outputStrategyId)
  }

  /**
   * 将归档污点跨 Go 标准库路径/字符串处理函数合并传播至返回值
   * @param callInfo 调用实参信息
   * @param ret 函数返回值符号对象
   */
  private propagateTaintToReturn(callInfo: CallInfoLike | undefined, ret: any): void {
    const args = callInfo?.callArgs?.args ?? []
    for (const arg of args) {
      const val = arg.value as any
      const trace = val?.taint?.getTrace?.(TAINT_TAG_NAME)
      if (!Array.isArray(trace) || trace.length === 0 || !ret.taint) continue
      ret.taint.markSource?.()
      if (typeof ret.taint.mergeTracesDedup === 'function') {
        ret.taint.mergeTracesDedup(val.taint)
      } else if (typeof ret.taint.materializeTagTrace === 'function') {
        ret.taint.materializeTagTrace(TAINT_TAG_NAME, trace)
      } else {
        ret.taint.addTag?.(TAINT_TAG_NAME)
      }
    }
  }

  /**
   * 在每个 CompileUnit 解析时建立导入表与函数上下文索引
   * @param _analyzer GoAnalyzer 实例
   * @param _scope 作用域
   * @param node CompileUnit AST 节点
   */
  triggerAtCompileUnit(_analyzer: any, _scope: any, node: AstNodeLike): void {
    if (!isGoLanguage()) return
    this.indexCompileUnit(node)
  }

  /**
   * 分析开始时补全索引、准备归档入口并注册自定义污点标签
   * @param analyzer GoAnalyzer 实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (!isGoLanguage()) return
    this.indexAllCompileUnits(analyzer)
    this.prepareEntryPoints(analyzer, analyzer.topScope)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME, this.checkerRuleConfigContent)
  }

  /**
   * 在访问 zip.Reader.File 属性时登记 zip.File 载体
   * @param scope 接收者符号对象
   * @param res 属性结果对象
   */
  private trackZipFileFieldAccess(scope: any, res: any): void {
    const scopeQid = typeof scope?.qid === 'string' ? scope.qid : ''
    const scopeType = AstUtil.prettyPrint(scope?.rtype?.definiteType || scope?.rtype)
    const isZipReader =
      /archive\/zip\.(OpenReader|NewReader)\(/.test(scopeQid) ||
      isArchiveTypeName(scopeType, 'zipReader') ||
      (scope && typeof scope === 'object' && this.zipReaderCarriers.has(scope))
    if (isZipReader && typeof res === 'object') {
      this.zipFileCarriers.add(res)
    }
  }

  /**
   * 在成员访问点追踪 zip.File 载体并对归档条目 Name / Linkname 标源
   * @param _analyzer GoAnalyzer 实例
   * @param scope 接收者对象
   * @param node MemberAccess AST 节点
   * @param _state 执行状态
   * @param info 成员访问结果信息
   */
  triggerAtMemberAccess(_analyzer: any, scope: any, node: AstNodeLike, _state: any, info: MemberAccessInfo): void {
    if (!isGoLanguage() || !info?.res) return
    if (node?.type !== AST_MEMBER_ACCESS || node.property?.type !== AST_IDENTIFIER) return

    const propName = node.property.name
    if (propName === 'File') {
      this.trackZipFileFieldAccess(scope, info.res)
      return
    }
    if (propName === 'Name') {
      if (this.hasArchiveZipEvidenceForNameAccess(node, scope, info.res)) {
        this.markArchiveSource(info.res, node, false)
      } else if (this.hasArchiveTarEvidenceForHeaderAccess(node, scope, info.res)) {
        this.markArchiveSource(info.res, node, true)
      }
      return
    }
    if (propName === 'Linkname' && this.hasArchiveTarEvidenceForHeaderAccess(node, scope, info.res)) {
      this.markArchiveSource(info.res, node, true)
    }
  }

  /**
   * 函数调用前：记录跨函数受保护形参槽位，并在文件写入 Sink 检查未校验归档路径
   * @param _analyzer GoAnalyzer 实例
   * @param scope 当前作用域
   * @param node CallExpression AST 节点
   * @param state 符号执行状态
   * @param info 调用信息
   */
  triggerAtFunctionCallBefore(_analyzer: any, scope: any, node: AstNodeLike, state: any, info: CallBeforeInfo): void {
    if (!isGoLanguage()) return
    const { fclos, callInfo } = info || {}
    if (!fclos || !callInfo) return

    if (fclos?.ast?.fdef) {
      this.recordValidatedCallArgs(node, fclos, callInfo, state)
    }

    const sinkFsig = this.resolveSinkFsig(node, fclos)
    if (!sinkFsig) return

    const argIndices = ZIPSLIP_SINKS[sinkFsig]
    const args = callInfo.callArgs?.args ?? []
    for (const argIdx of argIndices) {
      const argEntry = args.find((a) => a.index === argIdx)
      if (!argEntry?.value) continue
      const ndResults = SanitizerChecker.findTagAndMatchedSanitizer(
        node,
        fclos,
        [argEntry.value],
        scope,
        TAINT_TAG_NAME,
        true,
        []
      )
      if (!Array.isArray(ndResults) || ndResults.length === 0) continue
      if (this.isSinkArgBoundaryValidated(node, node.arguments?.[argIdx], argEntry.value, state)) {
        continue
      }
      for (const item of ndResults) {
        this.reportZipSlipFinding(node, fclos, sinkFsig, item, state)
      }
    }
  }

  /**
   * 在调用 tar.Reader.Next() 后登记返回的 tar.Header 载体
   * @param fclos 被调函数闭包
   * @param ret 返回值符号对象
   */
  private trackTarNextReturn(fclos: any, ret: object): void {
    const obj = fclos?.object
    const objQid = typeof obj?.qid === 'string' ? obj.qid : ''
    const objType = AstUtil.prettyPrint(obj?.rtype?.definiteType || obj?.rtype)
    const isTarReader =
      /archive\/tar\.NewReader\(/.test(objQid) ||
      isArchiveTypeName(objType, 'tarReader') ||
      (obj && typeof obj === 'object' && this.tarReaderCarriers.has(obj))
    if (isTarReader) this.tarHeaderCarriers.add(ret)
  }

  /**
   * 函数调用后：追踪归档 Reader / Header 载体并保持路径标准库调用的污点传播
   * @param _analyzer GoAnalyzer 实例
   * @param _scope 当前作用域
   * @param node CallExpression AST 节点
   * @param _state 执行状态
   * @param info 调用及返回值信息
   */
  triggerAtFunctionCallAfter(_analyzer: any, _scope: any, node: AstNodeLike, _state: any, info: CallAfterInfo): void {
    if (!isGoLanguage()) return
    const { fclos, callInfo, ret } = info || {}
    if (!ret || typeof ret !== 'object') return

    const canonical = this.resolveCanonicalCall(node, fclos)
    if (canonical === 'archive/zip.OpenReader' || canonical === 'archive/zip.NewReader') {
      this.zipReaderCarriers.add(ret)
      return
    }
    if (canonical === 'archive/tar.NewReader') {
      this.tarReaderCarriers.add(ret)
      return
    }
    if (getCalleeParts(node).propName === 'Next') {
      this.trackTarNextReturn(fclos, ret)
    }
    if (canonical && PATH_PROPAGATION_FUNCS.has(canonical)) {
      this.propagateTaintToReturn(callInfo, ret)
    }
  }
}

module.exports = GoZipSlipTaintChecker
