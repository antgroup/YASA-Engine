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
const PATH_TRAVERSAL_ATTR = 'PythonPathTraversal'
const SAFE_BASENAME_TAG = 'PYTHON_PATH_SAFE_BASENAME'

const FS_IMPORT_PREFIXES = [
  'os',
  'io',
  'pathlib',
  'shutil',
  'flask',
  'fastapi',
  'starlette',
  'werkzeug',
  'django',
  'posixpath',
  'ntpath',
]

const SINGLE_PATH_SINKS = new Set([
  'io.open',
  'os.remove',
  'os.unlink',
  'os.rmdir',
  'os.chmod',
  'os.chown',
  'shutil.rmtree',
  'flask.send_file',
  'fastapi.responses.FileResponse',
  'starlette.responses.FileResponse',
])

const DUAL_PATH_SINKS = new Set(['shutil.copy', 'shutil.copy2', 'shutil.move', 'shutil.copytree'])
const PATHLIB_METHOD_SINKS = new Set([
  'open',
  'read_text',
  'read_bytes',
  'write_text',
  'write_bytes',
  'unlink',
  'rmdir',
])
const SAFE_NAME_FUNCS = new Set([
  'os.path.basename',
  'posixpath.basename',
  'ntpath.basename',
  'werkzeug.utils.secure_filename',
  'werkzeug.security.safe_join',
  'django.utils._os.safe_join',
])
const SAFE_SCALAR_ENCODERS = new Set(['int', 'float', 'bool', 'UUID', 'basename', 'secure_filename'])
const STRONG_GUARD_CALLS = new Set(['commonpath', 'is_relative_to', 'relative_to', 'safe_join'])
const SEP_LITERALS = new Set(['/', '\\'])

type UnknownRecord = Record<string, unknown>

interface MatchedPathSink {
  sinkSig: string
  targetArgs: unknown[]
  targetAsts: unknown[]
}

const fileFsImportRegistry = new Map<string, Map<string, string>>()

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
 * 提取字符串字面量
 * @param node AST 节点
 * @returns {string | undefined} 字符串值或 undefined
 */
function extractLiteralString(node: unknown): string | undefined {
  const rec = asRecord(node)
  return rec?.type === 'Literal' && typeof rec.value === 'string' ? rec.value : undefined
}

/**
 * 判断模块路径是否属于文件系统/Web 文件服务相关模块
 * @param modPath 模块路径
 * @returns {boolean} 是否命中
 */
function isFsModule(modPath: string): boolean {
  return FS_IMPORT_PREFIXES.some((p) => modPath === p || modPath.startsWith(`${p}.`))
}

/**
 * 解析单条导入语句
 * @param stmt AST 语句
 * @returns {[string, string] | undefined} [本地别名, 规范路径]
 */
function parseFsImport(stmt: unknown): [string, string] | undefined {
  const rec = asRecord(stmt)
  if (rec?.type !== 'VariableDeclaration') return undefined
  const init = asRecord(rec.init)
  if (init?.type !== 'ImportExpression') return undefined
  const local = getStringField(rec.id, 'name')
  if (!local) return undefined

  const fromVal = extractLiteralString(init.from)
  const impRec = asRecord(init.imported)
  const impName = getStringField(impRec, 'name') ?? extractLiteralString(impRec)
  if (!fromVal && impName && isFsModule(impName)) return [local, impName]
  if (fromVal && isFsModule(fromVal)) return [local, impName ? `${fromVal}.${impName}` : fromVal]
  return undefined
}

/**
 * 索引项目中所有文件的文件系统模块导入表
 * @param fileManager 分析器文件管理器
 * @param maindir 项目根目录
 */
function indexFsImports(fileManager: Record<string, any>, maindir: string): void {
  fileFsImportRegistry.clear()
  for (const filename in fileManager) {
    if (!Object.prototype.hasOwnProperty.call(fileManager, filename)) continue
    const body = fileManager[filename]?.astNode?.body
    if (!Array.isArray(body)) continue
    const imports = new Map<string, string>()
    for (const stmt of body) {
      const parsed = parseFsImport(stmt)
      if (parsed) imports.set(parsed[0], parsed[1])
    }
    if (imports.size === 0) continue
    fileFsImportRegistry.set(normalizePath(filename), imports)
    const rel = extractRelativePath(filename, maindir)
    if (rel) fileFsImportRegistry.set(normalizePath(rel), imports)
  }
}

/**
 * 查找文件对应的导入映射表
 * @param filePath 源文件路径
 * @returns {Map<string, string> | undefined} 导入表
 */
function getFileFsImports(filePath: string | undefined): Map<string, string> | undefined {
  if (!filePath) return undefined
  const norm = normalizePath(filePath)
  const direct = fileFsImportRegistry.get(norm)
  if (direct) return direct
  for (const [k, v] of fileFsImportRegistry.entries()) {
    if (norm.endsWith(`/${k}`) || k.endsWith(`/${norm}`)) return v
  }
  return undefined
}

/**
 * 使用最长点分前缀解析 callee 规范符号路径
 * @param filePath 源文件路径
 * @param callee callee AST 节点
 * @returns {string | undefined} 规范路径
 */
function resolveFsCanonicalPath(filePath: string | undefined, callee: unknown): string | undefined {
  const imports = getFileFsImports(filePath)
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
 * 提取单个实参符号值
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
 * 提取实参 AST 节点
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
 * 检查单个符号值是否携带 PYTHON_INPUT 污点标签
 * @param val 符号值
 * @returns {boolean} 是否含输入污点
 */
function hasInputTaintTag(val: unknown): boolean {
  const taint = asRecord(asRecord(val)?.taint)
  if (typeof taint?.containsTag === 'function') {
    return Boolean((taint.containsTag as (tag: string) => boolean)(TAINT_TAG_NAME))
  }
  if (typeof taint?.isTaintedRec === 'boolean') return taint.isTaintedRec
  return false
}

/**
 * 递归检查符号值的所有污点分支是否均已由 basename / secure_filename / safe_join 净化
 * @param val 符号值
 * @param depth 递归深度保护
 * @returns {boolean} 是否全部污点分支安全
 */
function isSafeBasenameValue(val: unknown, depth = 0): boolean {
  if (depth > 8) return false
  const rec = asRecord(val)
  if (!rec) return false
  if (rec.__yasaPathSafeBasename === true) return true
  const taint = asRecord(rec.taint)
  if (typeof taint?.containsTag === 'function' && (taint.containsTag as (t: string) => boolean)(SAFE_BASENAME_TAG)) {
    return true
  }
  if (rec.type === 'BinaryExpression') {
    const taintedChildren = [rec.left, rec.right].filter((child) => hasInputTaintTag(child))
    return taintedChildren.length > 0 && taintedChildren.every((child) => isSafeBasenameValue(child, depth + 1))
  }
  return false
}

/**
 * 判断 AST 节点是否为安全的单段文件名表达式（字面量、int/UUID、basename、secure_filename）
 * @param expr AST 节点
 * @returns {boolean} 是否安全单段名
 */
function isSafeSegmentAst(expr: unknown): boolean {
  const rec = asRecord(expr)
  if (!rec) return false
  if (rec.type === 'Literal') return true
  if (rec.type === 'CallExpression') {
    const tail = (getQualifiedName(rec.callee) || '').split('.').pop() || ''
    if (SAFE_SCALAR_ENCODERS.has(tail)) return true
    if (tail === 'str' && Array.isArray(rec.arguments) && rec.arguments.length === 1) {
      return isSafeSegmentAst(rec.arguments[0])
    }
  }
  return false
}

/**
 * 判断 CallExpression 是否为安全路径构造函数（basename/secure_filename/safe_join/纯安全段 join）
 * @param rec CallExpression AST 节点
 * @returns {boolean} 是否安全
 */
function isSafePathCallAst(rec: UnknownRecord): boolean {
  const tail = (getQualifiedName(rec.callee) || '').split('.').pop() || ''
  if (SAFE_SCALAR_ENCODERS.has(tail) || tail === 'safe_join') return true
  if (tail === 'join' && Array.isArray(rec.arguments) && rec.arguments.length >= 2) {
    return rec.arguments.slice(1).every((arg) => isSafeSegmentAst(arg))
  }
  return false
}

/**
 * 判断路径 AST 表达式是否显式由纯字面量或安全文件名段拼接构成
 * @param pathAst 路径 AST 节点
 * @returns {boolean} 是否为静态安全路径表达式
 */
function isDirectlySafePathAst(pathAst: unknown): boolean {
  const rec = asRecord(pathAst)
  if (!rec) return false
  if (rec.type === 'Literal') return true
  if (rec.type === 'CallExpression') return isSafePathCallAst(rec)
  if (rec.type === 'BinaryExpression' && rec.operator === '+') {
    return isDirectlySafePathAst(rec.left) && isDirectlySafePathAst(rec.right)
  }
  return (
    rec.type === 'TemplateLiteral' &&
    Array.isArray(rec.expressions) &&
    rec.expressions.every((e) => isSafeSegmentAst(e))
  )
}

/**
 * 沿作用域链查找包含当前调用的函数定义节点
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
 * 判断表达式是否显式在末尾追加路径分隔符（os.sep 或 "/" / "\\"）
 * @param expr AST 节点
 * @returns {boolean} 是否含尾部分隔符
 */
function hasTrailingSeparatorExpr(expr: unknown): boolean {
  const rec = asRecord(expr)
  if (!rec) return false
  const lit = extractLiteralString(rec)
  if (lit && (lit.endsWith('/') || lit.endsWith('\\'))) return true
  if (rec.type === 'BinaryExpression' && rec.operator === '+') {
    const rightQname = getQualifiedName(rec.right) || ''
    const rightLit = extractLiteralString(rec.right) || ''
    return rightQname === 'os.sep' || rightQname.endsWith('.sep') || SEP_LITERALS.has(rightLit)
  }
  return false
}

/**
 * 判断 startswith(arg) 是否使用了带尾部分隔符的安全根目录前缀（排除缺失分隔符的同级目录绕过）
 * @param callRec startswith CallExpression 节点
 * @param sepVars 已记录的带尾部分隔符变量名集合
 * @returns {boolean} 是否为带尾部分隔符的安全前缀校验
 */
function isSeparatorSafeStartswith(callRec: UnknownRecord, sepVars: Set<string>): boolean {
  const args = Array.isArray(callRec.arguments) ? callRec.arguments : []
  const first = args[0]
  if (!first) return false
  if (hasTrailingSeparatorExpr(first)) return true
  const firstRec = asRecord(first)
  if (firstRec?.type === 'Identifier') {
    const name = getStringField(firstRec, 'name') || ''
    return sepVars.has(name)
  }
  return false
}

/**
 * 收集赋值或变量声明中带尾部分隔符的根目录变量名（如 safe_root = os.path.abspath(base) + os.sep）
 * @param rec AST 节点记录
 * @param sepVars 变量名集合
 */
function recordSeparatorVar(rec: UnknownRecord, sepVars: Set<string>): void {
  if (rec.type === 'AssignmentExpression' && rec.operator === '=' && hasTrailingSeparatorExpr(rec.right)) {
    const name = getStringField(rec.left, 'name')
    if (name) sepVars.add(name)
    return
  }
  if (rec.type === 'VariableDeclaration' && hasTrailingSeparatorExpr(rec.init)) {
    const name = getStringField(rec.id, 'name')
    if (name) sepVars.add(name)
  }
}

/**
 * 检查所在函数在文件操作调用前是否存在严格的路径边界校验（commonpath / is_relative_to / 带分隔符 startswith）
 * 注意：故意不放行缺少 os.sep 尾部分隔符的 startswith(os.path.abspath(base)) 弱校验（CWE-22 同级前缀绕过）
 * @param scope 当前作用域
 * @param callLine 当前调用行号
 * @returns {boolean} 是否存在严格路径边界防护
 */
interface ContainmentScanState {
  sepVars: Set<string>
  startswithCalls: UnknownRecord[]
  hasIfCheck: boolean
  hasStrongGuardCall: boolean
}

/**
 * 记录单个 AST 节点上的路径边界校验信号
 * @param rec AST 节点记录
 * @param scanState 扫描累积状态
 */
function recordContainmentNode(rec: UnknownRecord, scanState: ContainmentScanState): void {
  recordSeparatorVar(rec, scanState.sepVars)
  if (rec.type === 'IfStatement') scanState.hasIfCheck = true
  if (rec.type !== 'CallExpression') return
  const tail = (getQualifiedName(rec.callee) || '').split('.').pop() || ''
  if (STRONG_GUARD_CALLS.has(tail)) scanState.hasStrongGuardCall = true
  if (tail === 'startswith') scanState.startswithCalls.push(rec)
}

/**
 *
 * @param scope
 * @param callLine
 */
/**
 * 检查所在函数在文件操作调用前是否存在严格路径边界校验（排除缺少 os.sep 的弱 startswith 前缀绕过）
 * @param scope 当前作用域
 * @param callLine 调用行号
 * @returns {boolean} 是否存在严格路径边界防护
 */
function hasStrictContainmentGuard(scope: unknown, callLine: number): boolean {
  const fnNode = findEnclosingFunctionNode(scope)
  if (!fnNode) return false

  const scanState: ContainmentScanState = {
    sepVars: new Set<string>(),
    startswithCalls: [],
    hasIfCheck: false,
    hasStrongGuardCall: false,
  }
  const stack: unknown[] = [fnNode.body]
  for (let steps = 0; stack.length > 0 && steps < 450; steps++) {
    const item = stack.pop()
    if (Array.isArray(item)) {
      stack.push(...item)
      continue
    }
    const rec = asRecord(item)
    if (!rec || isAtOrAfterCallLine(rec, callLine)) continue
    recordContainmentNode(rec, scanState)
    if (scanState.hasStrongGuardCall) return true
    pushAstChildren(rec, stack)
  }
  return scanState.hasIfCheck && scanState.startswithCalls.some((c) => isSeparatorSafeStartswith(c, scanState.sepVars))
}

/**
 * 解析调用接收者是否标记为 pathlib.Path 实例
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @returns {unknown} Path 实例符号值或 undefined
 */
function resolvePathlibReceiver(fclos: unknown, callInfo: any): unknown {
  const fclosRec = asRecord(fclos)
  const candidates = [callInfo?.callArgs?.receiver, fclosRec?._this, fclosRec?.object, fclosRec?.parent]
  for (const c of candidates) {
    const rec = asRecord(c)
    if (rec?.__yasaPathObject === true) return c
  }
  return undefined
}

/**
 * 匹配文件读写、删除与文件下载响应类路径遍历汇点
 * @param node CallExpression 节点
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @returns {MatchedPathSink | null} 命中的汇点或 null
 */
/**
 * 匹配裸内置 open(file, ...) 调用（排除非 io 模块遮蔽）
 * @param filePath 文件路径
 * @param calleeRec callee AST 节点
 * @param astArgs AST 实参列表
 * @param callInfo 调用参数信息
 * @returns {MatchedPathSink | null} 命中结果或 null
 */
function matchBuiltinOpenSink(
  filePath: string | undefined,
  calleeRec: UnknownRecord | undefined,
  astArgs: unknown[],
  callInfo: any
): MatchedPathSink | null {
  if (calleeRec?.type !== 'Identifier' || getStringField(calleeRec, 'name') !== 'open') return null
  const mapped = getFileFsImports(filePath)?.get('open')
  if (mapped && mapped !== 'io.open') return null
  const target = pickSingleArg(callInfo, 0, ['file'])
  const ast = pickAstArg(astArgs, 0, ['file'])
  return target ? { sinkSig: 'open', targetArgs: [target], targetAsts: [ast] } : null
}

/**
 * 匹配规范导入的 os/shutil/io/Flask/FastAPI 文件路径汇点
 * @param canonical 规范符号路径
 * @param astArgs AST 实参列表
 * @param callInfo 调用参数信息
 * @returns {MatchedPathSink | null} 命中结果或 null
 */
function matchCanonicalPathSink(canonical: string, astArgs: unknown[], callInfo: any): MatchedPathSink | null {
  if (SINGLE_PATH_SINKS.has(canonical)) {
    const target = pickSingleArg(callInfo, 0, ['file', 'path', 'path_or_file'])
    const ast = pickAstArg(astArgs, 0, ['file', 'path', 'path_or_file'])
    return target ? { sinkSig: canonical, targetArgs: [target], targetAsts: [ast] } : null
  }
  if (DUAL_PATH_SINKS.has(canonical)) {
    const targetArgs = [pickSingleArg(callInfo, 0, ['src']), pickSingleArg(callInfo, 1, ['dst'])].filter(
      (x) => x !== undefined
    )
    const targetAsts = [pickAstArg(astArgs, 0, ['src']), pickAstArg(astArgs, 1, ['dst'])].filter((x) => x !== undefined)
    return targetArgs.length > 0 ? { sinkSig: canonical, targetArgs, targetAsts } : null
  }
  if (canonical === 'flask.send_from_directory') {
    const dirArg = pickSingleArg(callInfo, 0, ['directory'])
    const dirAst = pickAstArg(astArgs, 0, ['directory'])
    return dirArg ? { sinkSig: canonical, targetArgs: [dirArg], targetAsts: [dirAst] } : null
  }
  return null
}

/**
 *
 * @param node
 * @param fclos
 * @param callInfo
 */
/**
 * 匹配文件读写、删除与文件下载响应类路径遍历汇点
 * @param node CallExpression 节点
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @returns {MatchedPathSink | null} 命中的汇点或 null
 */
function matchPathSink(node: any, fclos: unknown, callInfo: any): MatchedPathSink | null {
  const filePath = getSourceFile(node)
  const astArgs: unknown[] = Array.isArray(node?.arguments) ? node.arguments : []
  const calleeRec = asRecord(node?.callee)

  const builtinMatch = matchBuiltinOpenSink(filePath, calleeRec, astArgs, callInfo)
  if (builtinMatch) return builtinMatch

  const canonical = resolveFsCanonicalPath(filePath, node?.callee)
  if (canonical) {
    const modMatch = matchCanonicalPathSink(canonical, astArgs, callInfo)
    if (modMatch) return modMatch
  }

  if (calleeRec?.type === 'MemberAccess') {
    const method = getStringField(calleeRec.property, 'name') || ''
    const pathRecv = PATHLIB_METHOD_SINKS.has(method) ? resolvePathlibReceiver(fclos, callInfo) : undefined
    if (pathRecv) return { sinkSig: `pathlib.Path.${method}`, targetArgs: [pathRecv], targetAsts: [] }
  }
  return null
}

/**
 * 判断 os.path.join 调用是否将污点值限定为已净化的单段 basename
 * @param callInfo 调用参数信息
 * @returns {boolean} 所有后续拼接段是否均已净化或无污点
 */
function isSafePathJoinCall(callInfo: any): boolean {
  const args = callInfo?.callArgs?.args
  if (!Array.isArray(args) || args.length < 2) return false
  const tailArgs = args.slice(1).map((a: any) => a?.value)
  const taintedTail = tailArgs.filter((v: unknown) => hasInputTaintTag(v))
  return taintedTail.length > 0 && taintedTail.every((v: unknown) => isSafeBasenameValue(v))
}

/**
 * Python 边界校验与前缀绕过感知的文件路径遍历检查器（CWE-22 / CWE-73）
 */
class PythonPathTraversalTaintChecker extends PythonTaintAbstractChecker {
  /**
   * 构造检查器实例
   * @param resultManager 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_path_traversal')
    this.entryPoints = []
  }

  /**
   * 分析开始前索引文件系统导入表、绑定 PYTHON_INPUT 标签，并在独立模式下准备入口点
   * @param analyzer Python 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    const fileManager = analyzer?.topScope?.context?.files
    if (fileManager) indexFsImports(fileManager, Config.maindir)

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
   * 函数调用前触发：按参数位、安全边界校验与弱前缀绕过感知逻辑检测路径遍历
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { fclos, callInfo } = info
    const matchedSink = matchPathSink(node, fclos, callInfo)
    if (!matchedSink) return

    if (matchedSink.targetAsts.length > 0 && matchedSink.targetAsts.every((a) => isDirectlySafePathAst(a))) return
    const callLine = (asRecord(asRecord(node?.loc)?.start)?.line as number | undefined) ?? 0
    if (hasStrictContainmentGuard(scope, callLine)) return

    const matched = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      matchedSink.targetArgs,
      null,
      TAINT_TAG_NAME,
      true,
      []
    )
    if (!matched) return

    const ruleName = `${matchedSink.sinkSig}\nSINK Attribute: ${PATH_TRAVERSAL_ATTR}`
    for (const item of matched) {
      if (isSafeBasenameValue(item.nd)) continue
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
   * 函数调用后触发：标记 pathlib.Path 实例与 basename/secure_filename/安全 join 返回值
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { ret, callInfo } = info
    if (!ret) return
    const canonical = resolveFsCanonicalPath(getSourceFile(node), node?.callee)
    if (!canonical) return

    if (canonical === 'pathlib.Path' || canonical === 'pathlib.PosixPath' || canonical === 'pathlib.WindowsPath') {
      ;(ret as UnknownRecord).__yasaPathObject = true
      return
    }
    if (SAFE_NAME_FUNCS.has(canonical)) {
      ;(ret as UnknownRecord).__yasaPathSafeBasename = true
      ret.taint?.addTag?.(SAFE_BASENAME_TAG)
      return
    }
    if (
      (canonical === 'os.path.join' || canonical === 'posixpath.join' || canonical === 'ntpath.join') &&
      isSafePathJoinCall(callInfo)
    ) {
      ;(ret as UnknownRecord).__yasaPathSafeBasename = true
      ret.taint?.addTag?.(SAFE_BASENAME_TAG)
    }
  }
}

module.exports = PythonPathTraversalTaintChecker
