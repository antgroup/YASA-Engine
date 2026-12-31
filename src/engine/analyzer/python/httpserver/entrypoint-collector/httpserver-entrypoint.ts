const path = require('path')
const { extractRelativePath } = require('../../../../../util/file-util')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')

// Python http.server / socketserver 框架的 HTTP handler 基类名
export const HTTP_HANDLER_BASE_NAMES = [
  'BaseHTTPRequestHandler',
  'SimpleHTTPRequestHandler',
  'CGIHTTPRequestHandler',
  'StreamRequestHandler',
  'BaseRequestHandler',
]

// Python http.server 框架的 HTTP server 基类名（用于检测 server 类的 __init__ 入口）
export const HTTP_SERVER_BASE_NAMES = [
  'HTTPServer',
  'BaseHTTPServer',
  'ThreadingHTTPServer',
  'TCPServer',
  'UDPServer',
  'ThreadingTCPServer',
  'ThreadingUDPServer',
  'ForkingTCPServer',
  'ForkingUDPServer',
]

// 提供 HTTP handler / server 基类的标准库模块名（含 Python 2 兼容模块名）
export const HTTP_HANDLER_MODULES = new Set([
  'http.server',
  'socketserver',
  'BaseHTTPServer',
  'SimpleHTTPServer',
  'CGIHTTPServer',
  'SocketServer',
])

// do_METHOD 模式及 handle 方法
export const HTTP_HANDLER_METHODS = [
  'do_GET',
  'do_POST',
  'do_PUT',
  'do_DELETE',
  'do_PATCH',
  'do_HEAD',
  'do_OPTIONS',
  'do_CONNECT',
  'do_TRACE',
  'handle',
]

const MAX_INHERITANCE_DEPTH = 10
const MAX_AST_WALK_DEPTH = 64
const MAX_MEMBER_DEPTH = 16
const BASE_KIND_HTTP_HANDLER = 'http-handler' as const
const BASE_KIND_HTTP_SERVER = 'http-server' as const
const BASE_KIND_CLASS = 'class' as const
const BASE_KIND_MODULE_CLASS = 'module-class' as const
const BASE_KIND_EXTERNAL_NON_HTTP = 'external-non-http' as const
const EXTERNAL_NON_HTTP_TARGET: BaseTarget = { kind: BASE_KIND_EXTERNAL_NON_HTTP }
const HTTP_HANDLER_TARGET: BaseTarget = { kind: BASE_KIND_HTTP_HANDLER }
const HTTP_SERVER_TARGET: BaseTarget = { kind: BASE_KIND_HTTP_SERVER }

interface ASTObject {
  body?: any[]
  [key: string]: any
}

interface FilenameAstMap {
  [filename: string]: ASTObject
}

type BaseTarget =
  | { kind: typeof BASE_KIND_HTTP_HANDLER }
  | { kind: typeof BASE_KIND_HTTP_SERVER }
  | { kind: typeof BASE_KIND_CLASS; classKey: string }
  | { kind: typeof BASE_KIND_MODULE_CLASS; targetFile: string; className: string }
  | { kind: typeof BASE_KIND_EXTERNAL_NON_HTTP }

interface ClassNode {
  classKey: string
  locKey: string | null
  file: string
  normFile: string
  className: string
  node: any
  isTopLevel: boolean
  resolvedBases: BaseTarget[]
}

interface ScopeBindings {
  httpModuleAliases: Set<string>
  handlerBaseAliases: Map<string, string>
  serverBaseAliases: Map<string, string>
  localModuleAliases: Map<string, string>
  localClassAliases: Map<
    string,
    { kind: typeof BASE_KIND_CLASS; classKey: string } | { kind: typeof BASE_KIND_MODULE_CLASS; targetFile: string; className: string }
  >
  shadowedNonHttp: Set<string>
  explicitlyBound: Set<string>
}

interface LocalModuleIndex {
  byDottedName: Map<string, string>
  byBasename: Map<string, string>
}

export interface HttpHandlerIdentityContext {
  verifiedClassLocKeys: Set<string>
  nonHttpClassLocKeys: Set<string>
}

export interface VerifiedHttpHandlerInfo {
  entryMethods: any[]
  helperMethods: any[]
  verifiedEntryMethodKeys: Set<string>
  identityContext: HttpHandlerIdentityContext
}

/**
 * 规范化文件路径（统一斜杠并在 Windows 下小写）
 * @param filePath 原始路径
 * @returns {string} 规范化路径
 */
export function normalizeHttpServerFilePath(filePath: string): string {
  const normalized = path.normalize(filePath).replace(/\\/g, '/')
  return process.platform === 'win32' ? normalized.toLowerCase() : normalized
}

/**
 * 为 ClassDefinition 构造定义位置身份键
 * @param filePath 文件路径
 * @param classNode ClassDefinition AST 节点
 * @returns {string | null} 位置身份键或 null
 */
function buildClassLocKey(filePath: string | undefined, classNode: any): string | null {
  const name = classNode?.id?.name
  const start = classNode?.loc?.start
  if (!filePath || !name || typeof start?.line !== 'number' || typeof start?.column !== 'number') {
    return null
  }
  return `${normalizeHttpServerFilePath(filePath)}:${start.line}:${start.column}:${name}`
}

/**
 * 创建空的作用域导入绑定表
 * @returns {ScopeBindings} 空的 ScopeBindings
 */
function createEmptyBindings(): ScopeBindings {
  return {
    httpModuleAliases: new Set(),
    handlerBaseAliases: new Map(),
    serverBaseAliases: new Map(),
    localModuleAliases: new Map(),
    localClassAliases: new Map(),
    shadowedNonHttp: new Set(),
    explicitlyBound: new Set(),
  }
}

/**
 * 克隆作用域绑定表以隔离嵌套作用域
 * @param bindings 原绑定表
 * @returns {ScopeBindings} 克隆绑定表
 */
function cloneBindings(bindings: ScopeBindings): ScopeBindings {
  return {
    httpModuleAliases: new Set(bindings.httpModuleAliases),
    handlerBaseAliases: new Map(bindings.handlerBaseAliases),
    serverBaseAliases: new Map(bindings.serverBaseAliases),
    localModuleAliases: new Map(bindings.localModuleAliases),
    localClassAliases: new Map(bindings.localClassAliases),
    shadowedNonHttp: new Set(bindings.shadowedNonHttp),
    explicitlyBound: new Set(bindings.explicitlyBound),
  }
}

/**
 * 清除某标识符此前的所有导入或别名绑定（含以该标识符为根的限定模块别名）
 * @param name 标识符名称
 * @param bindings 目标绑定表
 */
function clearBinding(name: string, bindings: ScopeBindings): void {
  bindings.httpModuleAliases.delete(name)
  const prefix = `${name}.`
  for (const alias of Array.from(bindings.httpModuleAliases)) {
    if (alias.startsWith(prefix)) bindings.httpModuleAliases.delete(alias)
  }
  for (const alias of Array.from(bindings.localModuleAliases.keys())) {
    if (alias.startsWith(prefix)) bindings.localModuleAliases.delete(alias)
  }
  bindings.handlerBaseAliases.delete(name)
  bindings.serverBaseAliases.delete(name)
  bindings.localModuleAliases.delete(name)
  bindings.localClassAliases.delete(name)
  bindings.shadowedNonHttp.delete(name)
  bindings.explicitlyBound.add(name)
}

/**
 * 注册单个文件的模块名索引项
 * @param norm 规范化文件路径
 * @param byDottedName 点分模块名映射
 * @param baseCounts basename 计数
 * @param baseToFile basename 到文件映射
 */
function registerModulePathEntries(
  norm: string,
  byDottedName: Map<string, string>,
  baseCounts: Map<string, number>,
  baseToFile: Map<string, string>
): void {
  const dirParts = norm.split('/')
  const filePart = dirParts.pop() || ''
  const stem = filePart.endsWith('.py') ? filePart.slice(0, -3) : filePart
  const moduleKey = stem === '__init__' ? dirParts.at(-1) || '' : stem
  if (moduleKey) {
    baseCounts.set(moduleKey, (baseCounts.get(moduleKey) || 0) + 1)
    baseToFile.set(moduleKey, norm)
  }
  const suffixParts = stem === '__init__' ? dirParts : [...dirParts, stem]
  for (let start = 0; start < suffixParts.length; start++) {
    const dotted = suffixParts.slice(start).join('.')
    if (dotted && !byDottedName.has(dotted)) byDottedName.set(dotted, norm)
  }
}

/**
 * 构建项目内 Python 模块名到规范化文件路径的映射表
 * @param filenameAstObj 文件名到 AST 的映射
 * @returns {LocalModuleIndex} 模块索引
 */
function buildLocalModuleIndex(filenameAstObj: FilenameAstMap): LocalModuleIndex {
  const byDottedName = new Map<string, string>()
  const baseCounts = new Map<string, number>()
  const baseToFile = new Map<string, string>()
  for (const rawFile of Object.keys(filenameAstObj)) {
    registerModulePathEntries(normalizeHttpServerFilePath(rawFile), byDottedName, baseCounts, baseToFile)
  }
  const byBasename = new Map<string, string>()
  for (const [name, count] of baseCounts.entries()) {
    if (count === 1) byBasename.set(name, baseToFile.get(name)!)
  }
  return { byDottedName, byBasename }
}

/**
 * 根据导入模块名解析项目内目标文件
 * @param moduleName 导入模块名
 * @param currentNormFile 当前文件规范路径
 * @param index 本地模块索引
 * @returns {string | null} 目标文件规范路径或 null
 */
function resolveLocalModuleFile(moduleName: string, currentNormFile: string, index: LocalModuleIndex): string | null {
  if (!moduleName) return null
  if (moduleName.startsWith('.')) {
    const trimmed = moduleName.replace(/^\.+/, '')
    if (!trimmed) return null
    return index.byDottedName.get(trimmed) || index.byBasename.get(trimmed) || null
  }
  const currentDir = path.posix.dirname(currentNormFile)
  const relCandidate = `${currentDir}/${moduleName.replace(/\./g, '/')}.py`
  for (const target of index.byDottedName.values()) {
    if (target === relCandidate) return target
  }
  return index.byDottedName.get(moduleName) || index.byBasename.get(moduleName) || null
}

/**
 * 记录 from <mod> import <name> 形式的导入绑定
 * @param fromMod 来源模块名
 * @param importedVal 导入符号名
 * @param localName 局部绑定名
 * @param currentNormFile 当前文件规范路径
 * @param bindings 目标绑定表
 * @param localModuleIndex 本地模块索引
 */
function recordFromImportBinding(
  fromMod: string,
  importedVal: string,
  localName: string,
  currentNormFile: string,
  bindings: ScopeBindings,
  localModuleIndex: LocalModuleIndex
): void {
  const localFile = resolveLocalModuleFile(fromMod, currentNormFile, localModuleIndex)
  if (localFile) {
    bindings.localClassAliases.set(localName, { kind: BASE_KIND_MODULE_CLASS, targetFile: localFile, className: importedVal })
    return
  }
  if (fromMod === 'http' && importedVal === 'server') {
    bindings.httpModuleAliases.add(localName)
    return
  }
  if (HTTP_HANDLER_MODULES.has(fromMod)) {
    if (HTTP_HANDLER_BASE_NAMES.includes(importedVal)) {
      bindings.handlerBaseAliases.set(localName, importedVal)
    } else if (HTTP_SERVER_BASE_NAMES.includes(importedVal)) {
      bindings.serverBaseAliases.set(localName, importedVal)
    } else {
      bindings.shadowedNonHttp.add(localName)
    }
    return
  }
  bindings.shadowedNonHttp.add(localName)
}

/**
 * 更新单个语句带来的导入或重绑定变化
 * @param stmt AST 语句节点
 * @param currentNormFile 当前文件规范路径
 * @param bindings 目标绑定表
 * @param localModuleIndex 本地模块索引
 */
function updateBindingsFromStatement(
  stmt: any,
  currentNormFile: string,
  bindings: ScopeBindings,
  localModuleIndex: LocalModuleIndex
): void {
  if (stmt?.type === 'AssignmentExpression' && stmt.left?.type === 'Identifier' && stmt.left.name) {
    clearBinding(stmt.left.name, bindings)
    return
  }
  const init = stmt?.init
  const localName = stmt?.id?.name
  if (stmt?.type !== 'VariableDeclaration' || !localName) return
  clearBinding(localName, bindings)
  if (init?.type !== 'ImportExpression') return
  const fromMod = init.from?.type === 'Literal' ? init.from.value : null
  const importedVal = init.imported?.name || init.imported?.value
  if (typeof importedVal !== 'string') return
  if (fromMod === null) {
    const localFile = resolveLocalModuleFile(importedVal, currentNormFile, localModuleIndex)
    if (localFile) {
      bindings.localModuleAliases.set(localName, localFile)
      return
    }
    if (HTTP_HANDLER_MODULES.has(importedVal)) bindings.httpModuleAliases.add(localName)
    return
  }
  recordFromImportBinding(fromMod, importedVal, localName, currentNormFile, bindings, localModuleIndex)
}

/**
 * 将非动态的 Identifier / MemberAccess 链展平为点分名称（带环保护与深度上限）
 * @param node AST 节点
 * @param active 当前活动节点集合
 * @param depth 当前递归深度
 * @returns {string | null} 点分名称，无法静态展平时返回 null
 */
function flattenMemberAccess(node: any, active: Set<any> = new Set(), depth = 0): string | null {
  if (!node || typeof node !== 'object' || depth >= MAX_MEMBER_DEPTH || active.has(node)) return null
  if (node.type === 'Identifier' && typeof node.name === 'string') return node.name
  if (node.type !== 'MemberAccess' || node.computed || node.property?.type !== 'Identifier' || !node.property.name) {
    return null
  }
  active.add(node)
  try {
    const prefix = flattenMemberAccess(node.object, active, depth + 1)
    return prefix ? `${prefix}.${node.property.name}` : null
  } finally {
    active.delete(node)
  }
}

/**
 * 解析限定名形式的父类节点（如 http.server.BaseHTTPRequestHandler 或 bh.BaseApiHandler）
 * @param superNode 父类 AST 节点
 * @param bindings 定义时刻绑定表
 * @returns {BaseTarget} 解析后的父类目标
 */
function resolveQualifiedBaseTarget(superNode: any, bindings?: ScopeBindings): BaseTarget {
  const dotted = flattenMemberAccess(superNode)
  if (!dotted) return EXTERNAL_NON_HTTP_TARGET
  const lastDot = dotted.lastIndexOf('.')
  if (lastDot <= 0) return EXTERNAL_NON_HTTP_TARGET
  const qualifier = dotted.slice(0, lastDot)
  const prop = dotted.slice(lastDot + 1)

  const isVerifiedHttpQualifier = bindings
    ? bindings.httpModuleAliases.has(qualifier)
    : HTTP_HANDLER_MODULES.has(qualifier)
  if (isVerifiedHttpQualifier) {
    if (HTTP_HANDLER_BASE_NAMES.includes(prop)) return HTTP_HANDLER_TARGET
    if (HTTP_SERVER_BASE_NAMES.includes(prop)) return HTTP_SERVER_TARGET
    return EXTERNAL_NON_HTTP_TARGET
  }
  const localTargetFile = bindings?.localModuleAliases.get(qualifier)
  if (localTargetFile) {
    return { kind: BASE_KIND_MODULE_CLASS, targetFile: localTargetFile, className: prop }
  }
  return EXTERNAL_NON_HTTP_TARGET
}

/**
 * 解析单个父类 AST 节点为带文件/模块身份的 BaseTarget
 * @param superNode 父类 AST 节点
 * @param bindings 定义时刻绑定表
 * @returns {BaseTarget} 父类目标
 */
function resolveBaseTarget(superNode: any, bindings?: ScopeBindings): BaseTarget {
  if (!superNode || typeof superNode !== 'object') return EXTERNAL_NON_HTTP_TARGET
  if (superNode.type !== 'Identifier' || typeof superNode.name !== 'string') {
    return resolveQualifiedBaseTarget(superNode, bindings)
  }
  const { name } = superNode
  if (bindings?.handlerBaseAliases.has(name)) return HTTP_HANDLER_TARGET
  if (bindings?.serverBaseAliases.has(name)) return HTTP_SERVER_TARGET
  const localRef = bindings?.localClassAliases.get(name)
  if (localRef) return localRef
  if (bindings?.shadowedNonHttp.has(name) || bindings?.explicitlyBound.has(name)) {
    return EXTERNAL_NON_HTTP_TARGET
  }
  if (HTTP_HANDLER_BASE_NAMES.includes(name)) return HTTP_HANDLER_TARGET
  if (HTTP_SERVER_BASE_NAMES.includes(name)) return HTTP_SERVER_TARGET
  return EXTERNAL_NON_HTTP_TARGET
}

/**
 * 登记单个 ClassDefinition 并在定义时刻冻结其父类绑定（含同文件重定义隔离）
 * @param node ClassDefinition AST 节点
 * @param file 原始文件名
 * @param normFile 规范化文件名
 * @param bindings 当前作用域绑定表
 * @param isTopLevelScope 是否为模块顶层
 * @param out 输出 ClassNode 列表
 */
function registerClassNode(
  node: any,
  file: string,
  normFile: string,
  bindings: ScopeBindings,
  isTopLevelScope: boolean,
  out: ClassNode[]
): void {
  const className: string | undefined = node.id?.name
  if (!className || !Array.isArray(node.supers)) return
  const locKey = buildClassLocKey(file, node)
  const classKey = locKey ? `${normFile}::${className}@${locKey}` : `${normFile}::${className}#${out.length}`
  const resolvedBases = node.supers.map((s: any) => resolveBaseTarget(s, bindings))
  out.push({ classKey, locKey, file, normFile, className, node, isTopLevel: isTopLevelScope, resolvedBases })
  clearBinding(className, bindings)
  bindings.localClassAliases.set(className, { kind: BASE_KIND_CLASS, classKey })
}

/**
 * 收集某文件内所有 ClassDefinition，并在定义时刻冻结各自的父类绑定
 * @param node AST 节点或数组
 * @param file 原始文件名
 * @param normFile 规范化文件名
 * @param bindings 当前作用域绑定表
 * @param localModuleIndex 本地模块索引
 * @param isTopLevelScope 是否为模块顶层
 * @param out 输出 ClassNode 列表
 * @param active 当前活动节点集合（环保护）
 * @param depth 当前递归深度
 */
function collectClassNodesInOrder(
  node: any,
  file: string,
  normFile: string,
  bindings: ScopeBindings,
  localModuleIndex: LocalModuleIndex,
  isTopLevelScope: boolean,
  out: ClassNode[],
  active: Set<any>,
  depth: number
): void {
  if (!node || typeof node !== 'object' || depth >= MAX_AST_WALK_DEPTH || active.has(node)) return
  active.add(node)
  try {
    if (Array.isArray(node)) {
      for (const item of node) {
        collectClassNodesInOrder(item, file, normFile, bindings, localModuleIndex, isTopLevelScope, out, active, depth + 1)
      }
      return
    }
    if (node.type === 'ClassDefinition') {
      registerClassNode(node, file, normFile, bindings, isTopLevelScope, out)
      if (node.body) {
        collectClassNodesInOrder(node.body, file, normFile, cloneBindings(bindings), localModuleIndex, false, out, active, depth + 1)
      }
      return
    }
    updateBindingsFromStatement(node, normFile, bindings, localModuleIndex)
    if (node.body) {
      const nextTop = isTopLevelScope && node.type === 'CompileUnit'
      const nextBindings = nextTop ? bindings : cloneBindings(bindings)
      collectClassNodesInOrder(node.body, file, normFile, nextBindings, localModuleIndex, nextTop, out, active, depth + 1)
    }
  } finally {
    active.delete(node)
  }
}

/**
 * 将模块内类引用解析为最终跨文件 ClassNode 键
 * @param classNodes 类节点列表
 * @param topKeyByFileAndName 顶层类查找索引
 */
function resolveModuleClassBases(
  classNodes: ClassNode[],
  topKeyByFileAndName: Map<string, Map<string, string>>
): void {
  for (const cls of classNodes) {
    cls.resolvedBases = cls.resolvedBases.map((base) => {
      if (base.kind !== BASE_KIND_MODULE_CLASS) return base
      const targetKey = topKeyByFileAndName.get(base.targetFile)?.get(base.className)
      return targetKey ? { kind: BASE_KIND_CLASS, classKey: targetKey } : EXTERNAL_NON_HTTP_TARGET
    })
  }
}

/**
 * 构建跨文件、按文件+类名隔离的完整 ClassNode 图
 * @param filenameAstObj 文件名到 AST 的映射
 * @returns {{ classNodes: ClassNode[]; byKey: Map<string, ClassNode> }} 类图数据
 */
function buildQualifiedClassGraph(filenameAstObj: FilenameAstMap): {
  classNodes: ClassNode[]
  byKey: Map<string, ClassNode>
} {
  const localModuleIndex = buildLocalModuleIndex(filenameAstObj)
  const classNodes: ClassNode[] = []
  for (const filename of Object.keys(filenameAstObj)) {
    const ast = filenameAstObj[filename]
    if (!ast) continue
    collectClassNodesInOrder(
      ast,
      filename,
      normalizeHttpServerFilePath(filename),
      createEmptyBindings(),
      localModuleIndex,
      true,
      classNodes,
      new Set(),
      0
    )
  }
  const byKey = new Map<string, ClassNode>()
  const topKeyByFileAndName = new Map<string, Map<string, string>>()
  for (const cls of classNodes) {
    byKey.set(cls.classKey, cls)
    if (!cls.isTopLevel) continue
    if (!topKeyByFileAndName.has(cls.normFile)) topKeyByFileAndName.set(cls.normFile, new Map())
    topKeyByFileAndName.get(cls.normFile)!.set(cls.className, cls.classKey)
  }
  resolveModuleClassBases(classNodes, topKeyByFileAndName)
  return { classNodes, byKey }
}

/**
 * 检查某个 ClassNode 是否继承自目标基类种类（路径级 visited 与 depth 分离）
 * @param classKey 目标类唯一键
 * @param byKey 类节点表
 * @param targetKind 目标基类类型
 * @param active 当前递归路径集合
 * @param depth 当前递归深度
 * @returns {boolean} 是否为目标基类子类
 */
function isClassKeySubclassOf(
  classKey: string,
  byKey: Map<string, ClassNode>,
  targetKind: typeof BASE_KIND_HTTP_HANDLER | typeof BASE_KIND_HTTP_SERVER,
  active: Set<string> = new Set(),
  depth = 0
): boolean {
  if (depth >= MAX_INHERITANCE_DEPTH || active.has(classKey)) return false
  const cls = byKey.get(classKey)
  if (!cls) return false
  active.add(classKey)
  try {
    for (const base of cls.resolvedBases) {
      if (base.kind === targetKind) return true
      if (base.kind === 'class' && isClassKeySubclassOf(base.classKey, byKey, targetKind, active, depth + 1)) {
        return true
      }
    }
    return false
  } finally {
    active.delete(classKey)
  }
}

/**
 * 检查类符号 qid 是否指向标准库 HTTP handler 基类（必须具备 node_module === true）
 * @param cls 类符号值
 * @returns {boolean} 是否匹配标准库 HTTP handler 基类 qid
 */
function isCanonicalHttpHandlerQid(cls: any): boolean {
  if (cls?.node_module !== true) return false
  const qid = typeof cls?.qid === 'string' ? cls.qid : ''
  if (!qid) return false
  for (const baseName of HTTP_HANDLER_BASE_NAMES) {
    for (const mod of HTTP_HANDLER_MODULES) {
      const exact = `${mod}.${baseName}`
      if (qid === exact || qid === `<global>.${exact}`) return true
    }
  }
  return false
}

/**
 * 递归检查 className 是否直接或间接继承自 HTTP handler 基类（路径级 visited 与 depth 分离）
 * @param className 类名
 * @param inheritanceMap 继承关系图
 * @param visited 当前路径已访问类名集合（环检测）
 * @param depth 当前递归深度
 * @returns {boolean} 是否为 HTTP handler 子类
 */
export function isHttpHandlerSubclass(
  className: string,
  inheritanceMap: Map<string, Set<string>>,
  visited?: Set<string>,
  depth = 0
): boolean {
  if (HTTP_HANDLER_BASE_NAMES.includes(className)) return true
  if (!visited) visited = new Set()
  if (depth >= MAX_INHERITANCE_DEPTH || visited.has(className)) return false
  visited.add(className)
  try {
    const parents = inheritanceMap.get(className)
    if (!parents) return false
    for (const parent of parents) {
      if (isHttpHandlerSubclass(parent, inheritanceMap, visited, depth + 1)) return true
    }
    return false
  } finally {
    visited.delete(className)
  }
}

/**
 * 检查运行时类符号 AST 是否直接声明了标准库限定父类或（无上下文时）裸 HTTP 基类名
 * @param cdef ClassDefinition AST 节点
 * @param hasContext 是否提供文件级静态身份上下文
 * @returns {boolean} 是否匹配直接 HTTP handler 父类
 */
function hasDirectRuntimeHandlerBase(cdef: any, hasContext: boolean): boolean {
  if (cdef?.type !== 'ClassDefinition' || !Array.isArray(cdef.supers)) return false
  for (const superNode of cdef.supers) {
    if (superNode?.type === 'MemberAccess') {
      const target = resolveQualifiedBaseTarget(superNode)
      if (target.kind === BASE_KIND_HTTP_HANDLER) return true
    } else if (!hasContext && superNode?.type === 'Identifier' && HTTP_HANDLER_BASE_NAMES.includes(superNode.name)) {
      return true
    }
  }
  return false
}

/**
 * 查询类定义在静态身份上下文中的裁决结果
 * @param cdef ClassDefinition AST 节点
 * @param identityContext 静态类身份上下文
 * @returns {boolean | null} true=已验证handler，false=非HTTP类，null=未知
 */
function lookupClassIdentity(
  cdef: any,
  identityContext?: HttpHandlerIdentityContext | null
): boolean | null {
  if (!identityContext || cdef?.type !== 'ClassDefinition') return null
  const locKey = buildClassLocKey(cdef.loc?.sourcefile, cdef)
  if (!locKey) return null
  if (identityContext.verifiedClassLocKeys.has(locKey)) return true
  if (identityContext.nonHttpClassLocKeys.has(locKey)) return false
  return null
}

/**
 * 判断运行时符号值在首层是否具备合法类形态
 * @param current 当前符号值
 * @param cdef 关联 AST 定义
 * @returns {boolean} 是否为合法类候选
 */
function isClassLikeSymbol(current: any, cdef: any): boolean {
  return cdef?.type === 'ClassDefinition' || current.vtype === 'class' || current.vtype === 'scope'
}

/**
 * 检查运行时的类符号值是否是真实 HTTP handler 子类（防假包/同名类绕过与环保护）
 * @param cls 类符号值
 * @param identityContext 可选的静态类身份上下文
 * @returns {boolean} 是否为真实 HTTP handler 子类
 */
export function isHttpHandlerClass(cls: any, identityContext?: HttpHandlerIdentityContext | null): boolean {
  const visited = new Set<any>()
  let current = cls
  let depth = 0
  while (current && typeof current === 'object' && !visited.has(current) && depth < MAX_INHERITANCE_DEPTH) {
    visited.add(current)
    depth++
    const cdef = current.ast?.cdef || current.ast?.node
    if (depth === 1 && !isClassLikeSymbol(current, cdef)) return false
    const verdict = lookupClassIdentity(cdef, identityContext)
    if (verdict !== null) return verdict
    if (isCanonicalHttpHandlerQid(current)) return true
    if (!current.super) return hasDirectRuntimeHandlerBase(cdef, Boolean(identityContext))
    current = current.super
  }
  return false
}

/**
 * 从 AST 文件级别检测包含 HTTP handler 类的文件（跨文件按文件+类名隔离）
 * @param filenameAstObj 文件名到 AST 的映射
 * @param dirs 可选根目录（保留签名兼容）
 * @returns {string[]} 包含 HTTP handler 类的文件列表
 */
export function findFilesWithHttpHandlers(filenameAstObj: FilenameAstMap, ...dirs: string[]): string[] {
  const { classNodes, byKey } = buildQualifiedClassGraph(filenameAstObj)
  const files = new Set<string>()
  for (const cls of classNodes) {
    if (isClassKeySubclassOf(cls.classKey, byKey, BASE_KIND_HTTP_HANDLER)) {
      files.add(cls.file)
    }
  }
  if (dirs.length === 0) return Array.from(files)
  return Array.from(files)
}

/**
 * 收集单个已验证 HTTP handler 类中的入口方法与辅助方法
 * @param cls 类节点
 * @param entryMethods 入口方法输出数组
 * @param helperMethods 辅助方法输出数组
 * @param verifiedEntryMethodKeys 入口方法键集合
 */
function collectMethodsFromVerifiedClass(
  cls: ClassNode,
  entryMethods: any[],
  helperMethods: any[],
  verifiedEntryMethodKeys: Set<string>
): void {
  const classBody = Array.isArray(cls.node?.body) ? cls.node.body : []
  for (const member of classBody) {
    if (member?.type !== 'FunctionDefinition' || !member.id?.name) continue
    if (!HTTP_HANDLER_METHODS.includes(member.id.name)) {
      helperMethods.push(member)
      continue
    }
    entryMethods.push(member)
    const startLine = member.loc?.start?.line
    if (typeof startLine === 'number') {
      verifiedEntryMethodKeys.add(`${cls.normFile}:${member.id.name}:${startLine}`)
    }
  }
}

/**
 * 从多个文件 AST 收集已验证 HTTP handler 类的入口方法、辅助方法与身份上下文
 * @param filenameAstObj 文件名到 AST 的映射
 * @returns {VerifiedHttpHandlerInfo} 验证后的 handler 方法与身份信息
 */
export function collectVerifiedHttpHandlerInfo(filenameAstObj: FilenameAstMap): VerifiedHttpHandlerInfo {
  const { classNodes, byKey } = buildQualifiedClassGraph(filenameAstObj)
  const entryMethods: any[] = []
  const helperMethods: any[] = []
  const verifiedEntryMethodKeys = new Set<string>()
  const verifiedClassLocKeys = new Set<string>()
  const nonHttpClassLocKeys = new Set<string>()

  for (const cls of classNodes) {
    const isHandler = isClassKeySubclassOf(cls.classKey, byKey, BASE_KIND_HTTP_HANDLER)
    if (cls.locKey) {
      if (isHandler) verifiedClassLocKeys.add(cls.locKey)
      else nonHttpClassLocKeys.add(cls.locKey)
    }
    if (isHandler) collectMethodsFromVerifiedClass(cls, entryMethods, helperMethods, verifiedEntryMethodKeys)
  }

  return {
    entryMethods,
    helperMethods,
    verifiedEntryMethodKeys,
    identityContext: { verifiedClassLocKeys, nonHttpClassLocKeys },
  }
}

/**
 * 兼容旧导出：返回已验证 HTTP handler 类的 do_* / handle 方法 AST 节点
 * @param filenameAstObj 文件名到 AST 的映射
 * @returns {any[]} 已验证的 HTTP handler 方法 AST 节点数组
 */
export function collectVerifiedHttpHandlerMethods(filenameAstObj: FilenameAstMap): any[] {
  return collectVerifiedHttpHandlerInfo(filenameAstObj).entryMethods
}

/**
 * 为单个顶层 ClassNode 收集其 HTTP server __init__ 与 HTTP handler 方法入口点
 * @param cls 类节点
 * @param byKey 类节点表
 * @param dir 根目录
 * @returns {any[]} 该类产出的 EntryPoint 数组
 */
function collectClassEntryPoints(cls: ClassNode, byKey: Map<string, ClassNode>, dir: string): any[] {
  const entryPoints: any[] = []
  const shortFileName = extractRelativePath(cls.file, dir)

  if (!HTTP_SERVER_BASE_NAMES.includes(cls.className) && isClassKeySubclassOf(cls.classKey, byKey, BASE_KIND_HTTP_SERVER)) {
    const serverInitEp = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    serverInitEp.filePath = shortFileName
    serverInitEp.functionName = '__init__'
    serverInitEp.attribute = 'HTTP'
    entryPoints.push(serverInitEp)
  }

  if (!isClassKeySubclassOf(cls.classKey, byKey, BASE_KIND_HTTP_HANDLER)) return entryPoints
  const classBody = Array.isArray(cls.node?.body) ? cls.node.body : []
  for (const member of classBody) {
    if (member?.type !== 'FunctionDefinition' || !member.id?.name) continue
    const methodName: string = member.id.name
    if (!HTTP_HANDLER_METHODS.includes(methodName)) continue

    const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    entryPoint.filePath = shortFileName
    entryPoint.functionName = methodName
    entryPoint.attribute = 'HTTP'
    entryPoint.funcReceiverType = cls.className
    entryPoint.funcLocStart = member.loc?.start?.line as number | undefined
    entryPoint.funcLocEnd = member.loc?.end?.line as number | undefined
    entryPoints.push(entryPoint)
  }
  return entryPoints
}

/**
 * 检测继承自 HTTPServer 与 BaseHTTPRequestHandler 的类并注册入口点
 * 支持跨文件多级继承、类隔离、限定名继承（http.server.*）与模块/类别名导入
 * @param filenameAstObj 文件名到 AST 的映射
 * @param dir 根目录
 * @returns {{ httpServerEntryPointArray: any[]; httpServerEntryPointSourceArray: any[] }} 入口点数组与 source 数组
 */
export function findHttpServerEntryPointAndSource(
  filenameAstObj: FilenameAstMap,
  dir: string
): { httpServerEntryPointArray: any[]; httpServerEntryPointSourceArray: any[] } {
  const httpServerEntryPointArray: any[] = []
  const httpServerEntryPointSourceArray: any[] = []
  const { classNodes, byKey } = buildQualifiedClassGraph(filenameAstObj)

  for (const cls of classNodes) {
    if (!cls.isTopLevel) continue
    httpServerEntryPointArray.push(...collectClassEntryPoints(cls, byKey, dir))
  }

  return { httpServerEntryPointArray, httpServerEntryPointSourceArray }
}
