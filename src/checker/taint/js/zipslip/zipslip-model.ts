/* eslint-disable @typescript-eslint/no-require-imports, import/no-commonjs */
const EntryPoint = require('../../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../../util/constant')
const Config = require('../../../../config')
const { extractRelativePath } = require('../../../../util/file-util')

const ARCHIVE_PACKAGES = new Set<string>([
  'adm-zip',
  'unzipper',
  'unzip',
  'yauzl',
  'node-stream-zip',
  'jszip',
  'tar',
  'tar-stream',
  'tar-fs',
  'decompress',
  'decompress-unzip',
  'decompress-tar',
  'decompress-tarbz2',
  'decompress-targz',
  'extract-zip',
])

const FS_PACKAGES = new Set<string>(['fs', 'node:fs', 'fs/promises', 'node:fs/promises', 'fs-extra'])
const PATH_PACKAGES = new Set<string>(['path', 'node:path'])
const ARCHIVE_ENTRY_PROPS = new Set<string>(['entryName', 'fileName', 'path', 'name', 'linkpath', 'linkname'])
const ARCHIVE_LINK_PROPS = new Set<string>(['linkpath', 'linkname'])
const ARCHIVE_FACTORY_METHODS = new Set<string>(['Parse', 'Extract', 'extract', 'open', 'fromBuffer', 'loadAsync', 'file', 'buffer'])
const ARCHIVE_REF_METHODS = new Set<string>(['getEntries', 'getEntry', 'extractAllTo', 'extractEntryTo', 'extract'])
const ARCHIVE_ENTRY_EVENTS = new Set<string>(['entry'])
const ARCHIVE_LOOP_METHODS = new Set<string>(['forEach', 'map', 'filter'])
const TAR_EXTRACT_METHODS = new Set<string>(['extract', 'x'])
const FS_LINK_METHODS = new Set<string>(['symlink', 'symlinkSync', 'link', 'linkSync'])
const GUARD_EXIT_TYPES = new Set<string>(['ReturnStatement', 'ThrowStatement', 'ContinueStatement', 'BreakStatement'])
const HTTP_SOURCE_KEY_RE = /^(req|request)\.(body|query|params|headers)(\.|$)|^ctx\.(request\.body|query|params)(\.|$)/

const FS_WRITE_METHODS = new Set<string>([
  'writeFile',
  'writeFileSync',
  'createWriteStream',
  'appendFile',
  'appendFileSync',
  'mkdir',
  'mkdirSync',
  'chmod',
  'chmodSync',
  'unlink',
  'unlinkSync',
  'open',
  'openSync',
  'copyFile',
  'copyFileSync',
  'rename',
  'renameSync',
  'outputFile',
  'outputFileSync',
  'ensureFile',
  'ensureFileSync',
  'ensureDir',
  'ensureDirSync',
])

export type ZipSlipRiskKind =
  | 'ArchiveZipSlipWrite'
  | 'ArchiveSymlinkEscape'
  | 'ArchiveUnsafeExtract'
  | 'ArchiveWeakPrefixGuard'

export interface FileZipSlipProvenance {
  filePath: string
  posixFile: string
  archiveNamespaces: Set<string>
  archiveSymbols: Map<string, string>
  fsNamespaces: Set<string>
  fsSymbols: Map<string, string>
  pathNamespaces: Set<string>
  pathSymbols: Map<string, string>
  archiveVars: Set<string>
  entryListVars: Set<string>
  entryItemVars: Set<string>
  strongGuardRanges: Array<[number, number]>
  weakPrefixGuardRanges: Array<[number, number]>
  weakDotDotGuardRanges: Array<[number, number]>
  archiveFunctionNames: Set<string>
  entryCallbackNodes: any[]
}

export interface ProjectZipSlipProvenance {
  files: Map<string, FileZipSlipProvenance>
  byPosix: Map<string, FileZipSlipProvenance>
}

export interface ZipSlipSinkInfo {
  method: string
  argIndex: number
  kind: 'write' | 'symlink' | 'tarExtract' | 'admExtract'
  pathArgIndices: number[]
}

export interface ZipSlipRiskResult {
  kind: ZipSlipRiskKind
  reason: string
  argIndex: number
  targetNode: any
  syntheticExpr?: any
}

/**
 * 将路径统一为 POSIX 分隔符
 * @param p - 原始路径
 * @returns {string} POSIX 风格路径
 */
function toPosixPath(p: string): string {
  return (p || '').replace(/\\/g, '/')
}

/**
 * 读取符号作用域中的成员值
 * @param scope - 作用域对象
 * @param key - 成员键名
 * @returns {any} 成员值或 undefined
 */
function getScopeMember(scope: any, key: string): any {
  if (!scope) return undefined
  if (typeof scope.getMemberValue === 'function') return scope.getMemberValue(key)
  return scope.value?.[key]
}

/**
 * 将简单 AST 表达式规范化为点分字符串键
 * @param node - AST 节点
 * @returns {string | null} 点分键或 null
 */
function formatExprKey(node: any): string | null {
  if (!node || typeof node !== 'object') return null
  if (node.type === 'Identifier' && typeof node.name === 'string') return node.name
  if (node.type === 'ThisExpression') return 'this'
  if (node.type !== 'MemberAccess') return null
  const objKey = formatExprKey(node.object)
  if (!objKey) return null
  if (node.computed && node.property?.type === 'Literal') return `${objKey}.${String(node.property.value)}`
  return typeof node.property?.name === 'string' ? `${objKey}.${node.property.name}` : null
}

/**
 * 提取静态对象键名
 * @param keyNode - ObjectProperty.key 节点
 * @returns {string | null} 键名或 null
 */
function getStaticKeyName(keyNode: any): string | null {
  if (!keyNode) return null
  if (keyNode.type === 'Identifier' && typeof keyNode.name === 'string') return keyNode.name
  if (keyNode.type === 'Literal' && (typeof keyNode.value === 'string' || typeof keyNode.value === 'number')) {
    return String(keyNode.value)
  }
  return null
}

/**
 * 提取 CommonJS 导入调用中的字面量包名
 * @param node - AST 节点
 * @returns {string | null} 包名或 null
 */
function getRequireSource(node: any): string | null {
  const firstArg = node?.arguments?.[0]
  const isReq = node?.type === 'CallExpression' && node.callee?.type === 'Identifier' && node.callee.name === 'require'
  return isReq && firstArg?.type === 'Literal' && typeof firstArg.value === 'string' ? firstArg.value : null
}

/**
 * 将识别到的包名绑定写入文件溯源表
 * @param prov - 文件溯源表
 * @param source - 模块名
 * @param localName - 本地变量名
 * @param importedName - 导出符号名
 */
function recordPackageBinding(
  prov: FileZipSlipProvenance,
  source: string,
  localName: string,
  importedName: string
): void {
  if (!source || !localName) return
  const addTarget = (nsSet: Set<string>, symMap: Map<string, string>): void => {
    if (importedName === '*' || importedName === 'default') nsSet.add(localName)
    else symMap.set(localName, importedName)
  }
  if (ARCHIVE_PACKAGES.has(source)) addTarget(prov.archiveNamespaces, prov.archiveSymbols)
  else if (FS_PACKAGES.has(source)) addTarget(prov.fsNamespaces, prov.fsSymbols)
  else if (PATH_PACKAGES.has(source)) addTarget(prov.pathNamespaces, prov.pathSymbols)
}

/**
 * 从 ImportExpression 或 CommonJS 调用初始化器记录包绑定
 * @param localName - 本地变量名
 * @param init - 初始化表达式节点
 * @param tmpImports - 临时导入表
 * @param prov - 文件溯源表
 * @returns {boolean} 是否已处理
 */
function recordDirectImportInit(
  localName: string,
  init: any,
  tmpImports: Map<string, string>,
  prov: FileZipSlipProvenance
): boolean {
  if (init.type === 'ImportExpression' && typeof init.from?.value === 'string') {
    const importedName = init.imported?.name || 'default'
    tmpImports.set(localName, init.from.value)
    if (!localName.startsWith('__tmp')) recordPackageBinding(prov, init.from.value, localName, importedName)
    else if (importedName === '*') tmpImports.set(`${localName}::kind`, '*')
    return true
  }
  const reqSource = getRequireSource(init)
  if (!reqSource) return false
  tmpImports.set(localName, reqSource)
  recordPackageBinding(prov, reqSource, localName, 'default')
  return true
}

/**
 * 处理 ESM 与 CommonJS 变量声明中的包导入绑定
 * @param decl - VariableDeclaration AST 节点
 * @param tmpImports - 临时导入表
 * @param prov - 文件溯源表
 */
function processImportVarDecl(decl: any, tmpImports: Map<string, string>, prov: FileZipSlipProvenance): void {
  const localName: string | undefined = decl?.id?.name
  const init = decl?.init
  if (!localName || !init || recordDirectImportInit(localName, init, tmpImports, prov)) return

  if (init.type === 'Identifier' && tmpImports.has(init.name)) {
    recordPackageBinding(prov, tmpImports.get(init.name)!, localName, tmpImports.get(`${init.name}::kind`) || 'default')
    return
  }
  if (init.type === 'MemberAccess' && init.object?.type === 'Identifier' && tmpImports.has(init.object.name)) {
    const importedName: string | undefined = init.property?.name
    if (importedName) recordPackageBinding(prov, tmpImports.get(init.object.name)!, localName, importedName)
  }
}

/**
 * 判断成员调用是否为归档库解析器工厂（如 unzipper.Parse / unzipper.Open.file）
 * @param callee - MemberAccess AST 节点
 * @param prov - 文件溯源表
 * @returns {boolean} 是否返回归档实例
 */
function isArchiveMemberFactory(callee: any, prov: FileZipSlipProvenance): boolean {
  const objName = callee.object?.type === 'Identifier' ? callee.object.name : ''
  const prop = callee.property?.name || ''
  if (prov.archiveNamespaces.has(objName) && ARCHIVE_FACTORY_METHODS.has(prop)) return true
  if (callee.object?.type === 'MemberAccess' && prov.archiveNamespaces.has(callee.object.object?.name || '')) {
    return callee.object.property?.name === 'Open'
  }
  return false
}

/**
 * 判断 AST 节点是否为归档实例构造或解析器创建表达式
 * @param node - AST 节点
 * @param prov - 文件溯源表
 * @returns {boolean} 是否返回归档实例
 */
function isArchiveInstanceExpr(node: any, prov: FileZipSlipProvenance): boolean {
  if (!node || typeof node !== 'object') return false
  if (node.type === 'NewExpression') {
    const name = node.callee?.type === 'Identifier' ? node.callee.name : node.callee?.property?.name
    return Boolean(name && (prov.archiveNamespaces.has(name) || prov.archiveSymbols.has(name)))
  }
  if (node.type !== 'CallExpression') return false
  const { callee } = node
  if (callee?.type === 'Identifier') return prov.archiveSymbols.has(callee.name) || prov.archiveNamespaces.has(callee.name)
  return callee?.type === 'MemberAccess' && isArchiveMemberFactory(callee, prov)
}

/**
 * 判断节点是否为返回条目列表的表达式（如 zip.getEntries() / zip.files）
 * @param node - AST 节点
 * @param prov - 文件溯源表
 * @returns {boolean} 是否返回条目列表
 */
function isEntryListExpr(node: any, prov: FileZipSlipProvenance): boolean {
  if (node?.type === 'CallExpression' && node.callee?.type === 'MemberAccess') {
    const prop = node.callee.property?.name
    return prop === 'getEntries' || (prop === 'entries' && prov.archiveVars.has(node.callee.object?.name || ''))
  }
  if (node?.type === 'MemberAccess' && node.property?.name === 'files') {
    return prov.archiveVars.has(node.object?.name || '') || isArchiveInstanceExpr(node.object, prov)
  }
  return false
}

/**
 * 登记单个回调函数的首参数为归档条目变量
 * @param cb - FunctionDefinition AST 节点
 * @param prov - 文件溯源表
 */
function registerEntryCallback(cb: any, prov: FileZipSlipProvenance): void {
  if (cb?.type !== 'FunctionDefinition') return
  const paramName = cb.parameters?.[0]?.id?.name
  if (paramName) prov.entryItemVars.add(paramName)
  prov.entryCallbackNodes.push(cb)
}

/**
 * 判断数组循环调用的接收者是否为归档条目列表
 * @param recv - 循环接收者 AST 节点
 * @param prov - 文件溯源表
 * @returns {boolean} 是否为条目列表循环
 */
function isEntryLoopReceiver(recv: any, prov: FileZipSlipProvenance): boolean {
  if (isEntryListExpr(recv, prov)) return true
  if (recv?.type === 'Identifier' && prov.entryListVars.has(recv.name)) return true
  return recv?.type === 'CallExpression' && recv.callee?.type === 'MemberAccess' && recv.callee.property?.name === 'keys'
}

/**
 * 从 `.on('entry', fn)` / `.forEach(fn)` / `zip.getEntry(...)` 提取条目变量
 * @param node - AST 节点
 * @param prov - 文件溯源表
 */
function recordEntryCallbackAndVars(node: any, prov: FileZipSlipProvenance): void {
  if (node?.type === 'VariableDeclaration' && node.id?.name) {
    if (node.init?.callee?.type === 'MemberAccess' && node.init.callee.property?.name === 'getEntry') {
      prov.entryItemVars.add(node.id.name)
    }
    return
  }
  if (node?.type !== 'CallExpression' || node.callee?.type !== 'MemberAccess') return
  const method = node.callee.property?.name || ''
  const args = Array.isArray(node.arguments) ? node.arguments : []
  if (method === 'on' && args[0]?.type === 'Literal' && ARCHIVE_ENTRY_EVENTS.has(String(args[0].value))) {
    registerEntryCallback(args[1], prov)
  } else if (ARCHIVE_LOOP_METHODS.has(method) && isEntryLoopReceiver(node.callee.object, prov)) {
    registerEntryCallback(args[0], prov)
  }
}

/**
 * 检查二元 `+` 右侧是否为路径分隔符（`/`、`\\` 或 `path.sep`）
 * @param right - BinaryExpression.right 节点
 * @returns {boolean} 是否以分隔符锚定
 */
function isTrailingSeparatorNode(right: any): boolean {
  if (right?.type === 'Literal') {
    const val = String(right.value)
    return val === '/' || val === '\\' || val.endsWith('/')
  }
  return right?.type === 'MemberAccess' && right.property?.name === 'sep'
}

/**
 * 分类 `startsWith(...)` 守卫为强边界（锚定分隔符）或弱前缀（可被兄弟目录绕过）
 * @param callNode - CallExpression AST 节点
 * @returns {'strong' | 'weak' | null} 强弱分类或 null
 */
function classifyStartsWithGuard(callNode: any): 'strong' | 'weak' | null {
  if (callNode?.type !== 'CallExpression' || callNode.callee?.property?.name !== 'startsWith') return null
  const firstArg = callNode.arguments?.[0]
  if (!firstArg) return null
  if (firstArg.type === 'Literal') {
    const val = String(firstArg.value)
    if (val.startsWith('..')) return null
    return val.endsWith('/') || val.endsWith('\\') ? 'strong' : 'weak'
  }
  if (firstArg.type === 'BinaryExpression' && firstArg.operator === '+') {
    return isTrailingSeparatorNode(firstArg.right) ? 'strong' : 'weak'
  }
  return 'weak'
}

/**
 * 判断 `startsWith('..')` 是否作用于 `path.relative` 结果变量
 * @param callNode - CallExpression AST 节点
 * @returns {boolean} 是否为 relative 越界校验
 */
function isRelativeDotDotCall(callNode: any): boolean {
  if (callNode?.type !== 'CallExpression' || callNode.callee?.property?.name !== 'startsWith') return false
  if (callNode.arguments?.[0]?.type !== 'Literal' || String(callNode.arguments[0].value) !== '..') return false
  const recvKey = formatExprKey(callNode.callee.object) || ''
  return recvKey.includes('rel') || callNode.callee.object?.callee?.property?.name === 'relative'
}

/**
 * 判断条件表达式是否包含 `path.relative(...)` 非越界强校验
 * @param cond - 条件 AST 节点
 * @returns {boolean} 是否包含 relative 边界校验
 */
function isRelativeBoundaryGuard(cond: any): boolean {
  if (!cond || typeof cond !== 'object') return false
  if (cond.type === 'CallExpression') return isRelativeDotDotCall(cond)
  if (cond.type === 'UnaryExpression' && cond.operator === '!') return isRelativeBoundaryGuard(cond.argument)
  if (cond.type === 'BinaryExpression' && (cond.operator === '&&' || cond.operator === '||')) {
    return isRelativeBoundaryGuard(cond.left) || isRelativeBoundaryGuard(cond.right)
  }
  return false
}

/**
 * 判断条件表达式是否包含朴素 `includes('..')` 或 `indexOf('..')` 校验
 * @param cond - 条件 AST 节点
 * @returns {boolean} 是否为文本 `..` 检查
 */
function isDotDotStringGuard(cond: any): boolean {
  if (!cond || typeof cond !== 'object') return false
  if (cond.type === 'CallExpression' && cond.callee?.type === 'MemberAccess') {
    const prop = cond.callee.property?.name
    const arg0 = cond.arguments?.[0]
    return (prop === 'includes' || prop === 'indexOf') && arg0?.type === 'Literal' && String(arg0.value).includes('..')
  }
  if (cond.type === 'BinaryExpression') return isDotDotStringGuard(cond.left) || isDotDotStringGuard(cond.right)
  return cond.type === 'UnaryExpression' && isDotDotStringGuard(cond.argument)
}

/**
 * 判断条件表达式是否包含 `isAbsolute(...)` 检查
 * @param cond - 条件 AST 节点
 * @returns {boolean} 是否校验绝对路径
 */
function hasAbsolutePathCheck(cond: any): boolean {
  if (!cond || typeof cond !== 'object') return false
  if (cond.type === 'CallExpression') {
    const name = cond.callee?.type === 'Identifier' ? cond.callee.name : cond.callee?.property?.name
    if (name === 'isAbsolute') return true
  }
  if (cond.type === 'BinaryExpression') return hasAbsolutePathCheck(cond.left) || hasAbsolutePathCheck(cond.right)
  return cond.type === 'UnaryExpression' && hasAbsolutePathCheck(cond.argument)
}

/**
 * 判断分支语句体是否必定提前退出
 * @param stmt - 分支 AST 节点
 * @returns {boolean} 是否提前退出
 */
function branchAlwaysExits(stmt: any): boolean {
  if (!stmt) return false
  if (GUARD_EXIT_TYPES.has(stmt.type)) return true
  return stmt.type === 'ScopedStatement' && Array.isArray(stmt.body) && stmt.body.some((c: any) => branchAlwaysExits(c))
}

/**
 * 提取条件节点中 `startsWith` 守卫强弱分类与极性
 * @param cond - 条件 AST 节点
 * @returns {{ strength: 'strong' | 'weak'; positive: boolean } | null} 提取结果或 null
 */
function extractStartsWithGuard(cond: any): { strength: 'strong' | 'weak'; positive: boolean } | null {
  if (!cond || typeof cond !== 'object') return null
  if (cond.type === 'UnaryExpression' && cond.operator === '!') {
    const inner = extractStartsWithGuard(cond.argument)
    return inner ? { strength: inner.strength, positive: !inner.positive } : null
  }
  if (cond.type === 'CallExpression') {
    const strength = classifyStartsWithGuard(cond)
    return strength ? { strength, positive: true } : null
  }
  if (cond.type === 'BinaryExpression' && (cond.operator === '&&' || cond.operator === '||')) {
    return extractStartsWithGuard(cond.left) || extractStartsWithGuard(cond.right)
  }
  return null
}

/**
 * 添加合法行区间到目标数组
 * @param target - 目标区间列表
 * @param start - 起始行
 * @param end - 结束行
 */
function pushValidRange(target: Array<[number, number]>, start: number, end: number): void {
  if (start > 0 && end >= start) target.push([start, end])
}

/**
 * 处理 `path.relative(...)` 边界校验分支区间登记
 * @param test - IfStatement.test 节点
 * @param consStart - consequent 起始行
 * @param consEnd - consequent 结束行
 * @param enclosingEnd - 所在块结束行
 * @param exits - consequent 是否提前退出
 * @param prov - 文件溯源表
 */
function recordRelativeGuardRange(
  test: any,
  consStart: number,
  consEnd: number,
  enclosingEnd: number,
  exits: boolean,
  prov: FileZipSlipProvenance
): void {
  const isNegated = test?.type === 'UnaryExpression' && test.operator === '!'
  const isUnsafeCheck = test?.type === 'CallExpression' || test?.operator === '||'
  if (isUnsafeCheck && !isNegated && exits) pushValidRange(prov.strongGuardRanges, consEnd + 1, enclosingEnd)
  else if (!isUnsafeCheck || isNegated) pushValidRange(prov.strongGuardRanges, consStart, consEnd)
}

/**
 * 登记一条 IfStatement 对应的强边界、弱前缀或弱 `..` 校验行区间
 * @param stmt - IfStatement AST 节点
 * @param enclosingEnd - 所在块结束行
 * @param prov - 文件溯源表
 */
function recordIfBoundaryGuard(stmt: any, enclosingEnd: number, prov: FileZipSlipProvenance): void {
  const consStart = stmt.consequent?.loc?.start?.line || stmt.loc?.start?.line || 0
  const consEnd = stmt.consequent?.loc?.end?.line || stmt.loc?.end?.line || consStart
  const exits = branchAlwaysExits(stmt.consequent)

  const sw = extractStartsWithGuard(stmt.test)
  if (sw) {
    const bucket = sw.strength === 'strong' ? prov.strongGuardRanges : prov.weakPrefixGuardRanges
    if (sw.positive) pushValidRange(bucket, consStart, consEnd)
    else if (exits) pushValidRange(bucket, consEnd + 1, enclosingEnd)
    return
  }
  if (isRelativeBoundaryGuard(stmt.test)) {
    recordRelativeGuardRange(stmt.test, consStart, consEnd, enclosingEnd, exits, prov)
    return
  }
  if (isDotDotStringGuard(stmt.test) && !hasAbsolutePathCheck(stmt.test) && exits) {
    pushValidRange(prov.weakDotDotGuardRanges, consEnd + 1, enclosingEnd)
  }
}

/**
 * 返回需要继续深入遍历的子节点列表（覆盖 RangeStatement / TryStatement 等）
 * @param node - AST 节点
 * @returns {any[]} 子节点列表
 */
function getWalkChildren(node: any): any[] {
  const map: Record<string, any[]> = {
    ScopedStatement: [node.body],
    ClassDefinition: [node.body],
    FunctionDefinition: [node.body],
    CatchClause: [node.body],
    WhileStatement: [node.body],
    ForStatement: [node.body],
    RangeStatement: [node.right, node.body],
    TryStatement: [node.body, node.handlers, node.finalizer],
    Sequence: [node.expressions],
    ExpressionStatement: [node.expression],
    AwaitExpression: [node.argument],
    ReturnStatement: [node.argument],
    AssignmentExpression: [node.right],
    VariableDeclaration: [node.init],
  }
  if (map[node.type]) return map[node.type]
  if (node.type === 'CallExpression') return [node.callee, ...(Array.isArray(node.arguments) ? node.arguments : [])]
  if (node.type === 'ObjectExpression') return (node.properties || []).map((p: any) => p?.value)
  return []
}

/**
 * 处理 VariableDeclaration 的归档实例、条目数组与 getEntry 绑定
 * @param node - VariableDeclaration AST 节点
 * @param tmpImports - 临时导入表
 * @param prov - 文件溯源表
 */
function handleVarDeclZipSlip(node: any, tmpImports: Map<string, string>, prov: FileZipSlipProvenance): void {
  processImportVarDecl(node, tmpImports, prov)
  const varName: string | undefined = node.id?.name
  if (!varName || !node.init) return
  if (isArchiveInstanceExpr(node.init, prov)) prov.archiveVars.add(varName)
  if (isEntryListExpr(node.init, prov)) prov.entryListVars.add(varName)
  recordEntryCallbackAndVars(node, prov)
}

/**
 * 判断函数体是否涉及归档库 API（含 for-of RangeStatement 遍历）
 * @param node - FunctionDefinition AST 节点
 * @returns {boolean} 是否关联归档操作
 */
function functionMentionsArchive(node: any): boolean {
  let found = false
  const scan = (n: any): void => {
    if (found || !n || typeof n !== 'object') return
    if (Array.isArray(n)) {
      n.forEach(scan)
      return
    }
    const propName = n.type === 'MemberAccess' ? n.property?.name || '' : ''
    if (propName && (ARCHIVE_ENTRY_PROPS.has(propName) || ARCHIVE_REF_METHODS.has(propName))) {
      found = true
      return
    }
    if (n.type === 'IfStatement') {
      scan(n.consequent)
      scan(n.alternative)
      return
    }
    for (const child of getWalkChildren(n)) scan(child)
  }
  scan(node.body)
  return found
}

/**
 * 从 RangeStatement（for-of）中提取被迭代的条目变量名
 * @param node - RangeStatement AST 节点
 * @param prov - 文件溯源表
 */
function recordRangeEntryVar(node: any, prov: FileZipSlipProvenance): void {
  const isEntryRange = isEntryListExpr(node.right, prov) || (node.right?.type === 'Identifier' && prov.entryListVars.has(node.right.name))
  if (!isEntryRange) return
  const tmpName = node.value?.id?.name
  const bodyStmts = node.body?.body
  if (!tmpName || !Array.isArray(bodyStmts)) return
  for (const stmt of bodyStmts) {
    if (stmt?.type === 'Sequence' && Array.isArray(stmt.expressions)) {
      const bind = stmt.expressions.find((e: any) => e?.type === 'VariableDeclaration' && e.init?.name === tmpName)
      if (bind?.id?.name) prov.entryItemVars.add(bind.id.name)
    }
  }
}

/**
 * 收集单个非 IfStatement 节点的归档元数据
 * @param node - AST 节点
 * @param tmpImports - 临时导入映射
 * @param prov - 文件溯源表
 */
function inspectNonIfProvenanceNode(node: any, tmpImports: Map<string, string>, prov: FileZipSlipProvenance): void {
  if (node.type === 'VariableDeclaration') handleVarDeclZipSlip(node, tmpImports, prov)
  else if (node.type === 'CallExpression') recordEntryCallbackAndVars(node, prov)
  else if (node.type === 'RangeStatement') recordRangeEntryVar(node, prov)
  else if (node.type === 'FunctionDefinition' && node.id?.name && functionMentionsArchive(node)) {
    prov.archiveFunctionNames.add(node.id.name)
  }
}

/**
 * 递归遍历文件 AST 采集归档溯源、回调与边界守卫区间
 * @param node - AST 节点或数组
 * @param enclosingEnd - 当前语句块结束行
 * @param tmpImports - 临时导入映射
 * @param prov - 文件溯源表
 */
function walkZipSlipProvenance(
  node: any,
  enclosingEnd: number,
  tmpImports: Map<string, string>,
  prov: FileZipSlipProvenance
): void {
  if (!node || typeof node !== 'object') return
  if (Array.isArray(node)) {
    for (const item of node) walkZipSlipProvenance(item, enclosingEnd, tmpImports, prov)
    return
  }
  const endLine = node.loc?.end?.line || enclosingEnd
  if (node.type === 'IfStatement') {
    recordIfBoundaryGuard(node, enclosingEnd, prov)
    walkZipSlipProvenance(node.consequent, node.consequent?.loc?.end?.line || endLine, tmpImports, prov)
    if (node.alternative) walkZipSlipProvenance(node.alternative, node.alternative.loc?.end?.line || endLine, tmpImports, prov)
    return
  }
  inspectNonIfProvenanceNode(node, tmpImports, prov)
  for (const child of getWalkChildren(node)) walkZipSlipProvenance(child, endLine, tmpImports, prov)
}

/**
 * 补充识别源码中 for-of 归档条目变量（兜底未匹配到临时绑定形态的场景）
 * @param sourceLines - 文件源码行数组
 * @param prov - 文件溯源表
 */
function extractForOfEntryVars(sourceLines: string[], prov: FileZipSlipProvenance): void {
  if (!Array.isArray(sourceLines) || prov.archiveNamespaces.size + prov.archiveSymbols.size === 0) return
  for (const line of sourceLines) {
    const match = line.match(/\bfor\s*\(\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s+of\b/)
    if (match && /getEntries|entries|zip\.files|Object\.values\s*\([^)]*files/.test(line)) {
      prov.entryItemVars.add(match[1])
    }
  }
}

/**
 * 收集单文件完整 Zip-Slip/Tar-Slip 溯源信息
 * @param compileUnit - CompileUnit AST 节点
 * @param filePath - 文件路径
 * @param sourceLines - 文件源码行数组
 * @returns {FileZipSlipProvenance} 单文件溯源信息
 */
function collectFileZipSlipProvenance(
  compileUnit: any,
  filePath: string,
  sourceLines: string[]
): FileZipSlipProvenance {
  const prov: FileZipSlipProvenance = {
    filePath,
    posixFile: toPosixPath(filePath),
    archiveNamespaces: new Set(),
    archiveSymbols: new Map(),
    fsNamespaces: new Set(),
    fsSymbols: new Map(),
    pathNamespaces: new Set(),
    pathSymbols: new Map(),
    archiveVars: new Set(),
    entryListVars: new Set(),
    entryItemVars: new Set(),
    strongGuardRanges: [],
    weakPrefixGuardRanges: [],
    weakDotDotGuardRanges: [],
    archiveFunctionNames: new Set(),
    entryCallbackNodes: [],
  }
  walkZipSlipProvenance(compileUnit?.body, 0, new Map<string, string>(), prov)
  extractForOfEntryVars(sourceLines, prov)
  return prov
}

/**
 * 从模块作用域表补充 CompileUnit AST 节点
 * @param modMembers - topScope.context.modules.members Map
 * @param fileAstMap - 目标映射表
 */
function appendModuleCompileUnits(modMembers: any, fileAstMap: Map<string, any>): void {
  if (!modMembers || typeof modMembers.entries !== 'function') return
  for (const [fp, modVal] of modMembers.entries()) {
    if (fileAstMap.has(fp)) continue
    const astNode = modVal?.ast?.node || modVal?.ast
    if (astNode?.type === 'CompileUnit') fileAstMap.set(fp, astNode)
  }
}

/**
 * 收集 analyzer 中所有已解析文件的 CompileUnit AST 映射
 * @param analyzer - JavaScriptAnalyzer 实例
 * @returns {Map<string, any>} 文件路径到 AST 节点映射
 */
function collectCompileUnitMap(analyzer: any): Map<string, any> {
  const fileAstMap = new Map<string, any>()
  const fileManager = analyzer?.fileManager || {}
  for (const fp of Object.keys(fileManager)) {
    const astNode = fileManager[fp]?.astNode || analyzer?.symbolTable?.get?.(fileManager[fp]?.uuid)?.ast?.node
    if (astNode?.type === 'CompileUnit') fileAstMap.set(fp, astNode)
  }
  appendModuleCompileUnits(analyzer?.topScope?.context?.modules?.members, fileAstMap)
  return fileAstMap
}

/**
 * 构建全项目归档解包溯源索引
 * @param analyzer - JavaScriptAnalyzer 实例
 * @returns {ProjectZipSlipProvenance} 项目级溯源索引
 */
function collectProjectZipSlipProvenance(analyzer: any): ProjectZipSlipProvenance {
  const project: ProjectZipSlipProvenance = { files: new Map(), byPosix: new Map() }
  for (const [fp, astNode] of collectCompileUnitMap(analyzer).entries()) {
    const sourceLines: string[] = analyzer?.sourceCodeCache?.get?.(fp) || []
    const prov = collectFileZipSlipProvenance(astNode, fp, sourceLines)
    project.files.set(fp, prov)
    project.byPosix.set(prov.posixFile, prov)
  }
  return project
}

/**
 * 判断 MemberAccess 是否访问了归档条目路径属性
 * @param node - MemberAccess AST 节点
 * @param fileProv - 文件溯源信息
 * @returns {'entryPath' | 'linkPath' | null} 命中源类型或 null
 */
function matchArchiveEntryMemberSource(
  node: any,
  fileProv: FileZipSlipProvenance | undefined
): 'entryPath' | 'linkPath' | null {
  if (!fileProv || fileProv.archiveNamespaces.size + fileProv.archiveSymbols.size === 0) return null
  const prop: string | undefined = node?.type === 'MemberAccess' ? node.property?.name : undefined
  if (!prop || !ARCHIVE_ENTRY_PROPS.has(prop)) return null
  const objName = node.object?.type === 'Identifier' ? node.object.name : ''
  const isEntryObj =
    fileProv.entryItemVars.has(objName) || ['entry', 'zipEntry', 'header', 'tarHeader'].includes(objName)
  if (!isEntryObj) return null
  return ARCHIVE_LINK_PROPS.has(prop) ? 'linkPath' : 'entryPath'
}

/**
 * 判断调用是否为 `path.basename(...)` 安全净化
 * @param node - CallExpression AST 节点
 * @param fileProv - 文件溯源信息
 * @returns {boolean} 是否为 basename 净化
 */
function isPathBasenameSanitizer(node: any, fileProv: FileZipSlipProvenance | undefined): boolean {
  if (node?.type !== 'CallExpression') return false
  if (node.callee?.type === 'Identifier') {
    return fileProv?.pathSymbols.get(node.callee.name) === 'basename' || node.callee.name === 'basename'
  }
  return node.callee?.type === 'MemberAccess' && node.callee.property?.name === 'basename'
}

/**
 * 判断调用是否为 `path.join(...)` 且所有追加段均已安全净化或为字面量（不含未净化污点段）
 * @param node - CallExpression AST 节点
 * @param argValues - 运行时参数值数组
 * @param fileProv - 文件溯源信息
 * @returns {boolean} 返回值是否安全
 */
function isSafePathJoinCall(node: any, argValues: any[], fileProv: FileZipSlipProvenance | undefined): boolean {
  if (node?.type !== 'CallExpression' || node.callee?.property?.name !== 'join') return false
  const recv = node.callee.object?.name || ''
  if (fileProv && recv && !fileProv.pathNamespaces.has(recv) && recv !== 'path') return false
  const args = Array.isArray(node.arguments) ? node.arguments : []
  if (args.length < 2) return false
  // 首段可以是 destDir（根目录）；后续每一段都必须是 Literal、basename 调用或带 zipSlipBasenameSafe 的非污点值
  let hasBasenameSegment = false
  for (let i = 1; i < args.length; i++) {
    const astArg = args[i]
    const valArg = argValues[i]
    if (valArg?.misc_?.zipSlipBasenameSafe || isPathBasenameSanitizer(astArg, fileProv)) {
      hasBasenameSegment = true
      continue
    }
    if (astArg?.type === 'Literal') continue
    return false
  }
  return hasBasenameSegment
}

/**
 * 判断调用接收者是否确认来自 fs / fs-extra / fs/promises
 * @param calleeObj - callee.object AST 节点
 * @param fileProv - 文件溯源信息
 * @returns {boolean} 是否属于 fs 生态
 */
function isConfirmedFsReceiver(calleeObj: any, fileProv: FileZipSlipProvenance | undefined): boolean {
  if (!fileProv || !calleeObj) return false
  if (calleeObj.type === 'Identifier') return fileProv.fsNamespaces.has(calleeObj.name)
  return calleeObj.type === 'MemberAccess' && calleeObj.property?.name === 'promises' && fileProv.fsNamespaces.has(calleeObj.object?.name || '')
}

/**
 * 识别 fs 文件写入或符号链接 Sink
 * @param callee - callee AST 节点
 * @param methodName - 方法名
 * @param fileProv - 文件溯源信息
 * @returns {ZipSlipSinkInfo | null} Sink 信息或 null
 */
function matchFsSink(callee: any, methodName: string, fileProv: FileZipSlipProvenance): ZipSlipSinkInfo | null {
  const isFsCall =
    (callee.type === 'Identifier' && fileProv.fsSymbols.has(methodName)) ||
    (callee.type === 'MemberAccess' && isConfirmedFsReceiver(callee.object, fileProv))
  if (!isFsCall) return null
  if (FS_LINK_METHODS.has(methodName)) return { method: methodName, argIndex: 0, kind: 'symlink', pathArgIndices: [0, 1] }
  if (FS_WRITE_METHODS.has(methodName)) return { method: methodName, argIndex: 0, kind: 'write', pathArgIndices: [0] }
  return null
}

/**
 * 识别 tar.extract / adm-zip extractEntryTo 等归档库自带提取 Sink
 * @param callee - MemberAccess AST 节点
 * @param methodName - 方法名
 * @param fileProv - 文件溯源信息
 * @returns {ZipSlipSinkInfo | null} Sink 描述或 null
 */
function matchArchiveMethodSink(
  callee: any,
  methodName: string,
  fileProv: FileZipSlipProvenance
): ZipSlipSinkInfo | null {
  if (callee?.type !== 'MemberAccess') return null
  const recvName = callee.object?.name || ''
  if (TAR_EXTRACT_METHODS.has(methodName) && fileProv.archiveNamespaces.has(recvName)) {
    return { method: methodName, argIndex: 0, kind: 'tarExtract', pathArgIndices: [0] }
  }
  if (methodName === 'extractEntryTo' && (fileProv.archiveVars.has(recvName) || isArchiveInstanceExpr(callee.object, fileProv))) {
    return { method: methodName, argIndex: 0, kind: 'admExtract', pathArgIndices: [0] }
  }
  return null
}

/**
 * 识别 CallExpression 是否为已确认溯源的 Zip-Slip / Tar-Slip Sink
 * @param node - CallExpression AST 节点
 * @param filePath - 文件路径
 * @param projectProv - 项目级溯源索引
 * @returns {ZipSlipSinkInfo | null} Sink 描述或 null
 */
function matchZipSlipSinkCall(
  node: any,
  filePath: string,
  projectProv: ProjectZipSlipProvenance
): ZipSlipSinkInfo | null {
  const fileProv = projectProv.files.get(filePath) || projectProv.byPosix.get(toPosixPath(filePath))
  const { callee } = node || {}
  const methodName: string = callee?.type === 'MemberAccess' ? callee.property?.name || '' : callee?.name || ''
  if (!fileProv || !methodName) return null
  return matchFsSink(callee, methodName, fileProv) || matchArchiveMethodSink(callee, methodName, fileProv)
}

/**
 * 检查 `tar.extract({ preservePaths: true })` 是否显式启用了危险路径保留
 * @param optArg - 选项对象 AST 节点
 * @returns {boolean} 是否为 preservePaths: true
 */
function hasTarPreservePathsTrue(optArg: any): boolean {
  if (optArg?.type !== 'ObjectExpression' || !Array.isArray(optArg.properties)) return false
  return optArg.properties.some(
    (p: any) => getStaticKeyName(p?.key) === 'preservePaths' && p?.value?.type === 'Literal' && p.value.value === true
  )
}

/**
 * 检查行号是否落在任一守卫区间内
 * @param line - 行号
 * @param ranges - 行区间列表
 * @returns {boolean} 是否命中
 */
function isLineInRanges(line: number, ranges: Array<[number, number]>): boolean {
  return line > 0 && ranges.some(([start, end]) => line >= start && line <= end)
}

/**
 * 判断运行时符号值是否携带任一受信任污点标签
 * @param argVal - 运行时符号值
 * @param acceptedTags - 标签集合
 * @returns {boolean} 是否受污染
 */
function hasAcceptedTaint(argVal: any, acceptedTags: Set<string>): boolean {
  if (!argVal?.taint) return false
  for (const tag of acceptedTags) {
    if (argVal.taint.containsTag?.(tag)) return true
  }
  return Boolean(argVal.taint.isTaintedRec)
}

/**
 * 综合运行时污点与 AST 表达式判断是否携带归档条目或外部路径污点
 * @param expr - AST 节点
 * @param argVal - 运行时符号值
 * @param fileProv - 文件溯源信息
 * @param acceptedTags - 标签集合
 * @returns {boolean} 是否受污染
 */
function isZipSlipArgUnsafe(
  expr: any,
  argVal: any,
  fileProv: FileZipSlipProvenance | undefined,
  acceptedTags: Set<string>
): boolean {
  if (argVal?.misc_?.zipSlipBasenameSafe || isPathBasenameSanitizer(expr, fileProv)) return false
  if (hasAcceptedTaint(argVal, acceptedTags)) return true
  if (!expr || expr.type === 'Literal') return false
  if (matchArchiveEntryMemberSource(expr, fileProv)) return true
  const key = formatExprKey(expr)
  if (key && HTTP_SOURCE_KEY_RE.test(key)) return true
  if (expr.type === 'CallExpression') {
    return (expr.arguments || []).some((sub: any) => isZipSlipArgUnsafe(sub, null, fileProv, acceptedTags))
  }
  if (expr.type === 'BinaryExpression') {
    return isZipSlipArgUnsafe(expr.left, null, fileProv, acceptedTags) || isZipSlipArgUnsafe(expr.right, null, fileProv, acceptedTags)
  }
  return false
}

/**
 * 根据 Sink 类型与守卫命中状态构建风险结果
 * @param sinkInfo - Sink 描述
 * @param argIndex - 参数下标
 * @param argNode - 参数 AST 节点
 * @param argVal - 参数运行时符号值
 * @param line - Sink 行号
 * @param fileProv - 文件溯源信息
 * @returns {ZipSlipRiskResult | null} 风险结果或 null
 */
function buildZipSlipRiskResult(
  sinkInfo: ZipSlipSinkInfo,
  argIndex: number,
  argNode: any,
  argVal: any,
  line: number,
  fileProv: FileZipSlipProvenance | undefined
): ZipSlipRiskResult | null {
  if (fileProv && isLineInRanges(line, fileProv.strongGuardRanges)) return null
  const syntheticExpr = argVal?.taint?.isTaintedRec ? undefined : argNode
  if (sinkInfo.kind === 'symlink') {
    return {
      kind: 'ArchiveSymlinkEscape',
      reason: `Archive entry or link target flows into ${sinkInfo.method}() without boundary validation`,
      argIndex,
      targetNode: argVal || argNode,
      syntheticExpr,
    }
  }
  if (fileProv && isLineInRanges(line, fileProv.weakPrefixGuardRanges)) {
    return {
      kind: 'ArchiveWeakPrefixGuard',
      reason: `${sinkInfo.method}() guarded only by startsWith(dest) without trailing path separator (sibling-dir bypass)`,
      argIndex,
      targetNode: argVal || argNode,
      syntheticExpr,
    }
  }
  return {
    kind: 'ArchiveZipSlipWrite',
    reason: `Archive entry path flows into ${sinkInfo.method}() without separator-anchored boundary check`,
    argIndex,
    targetNode: argVal || argNode,
    syntheticExpr,
  }
}

/**
 * 评估命中的 Zip-Slip / Tar-Slip Sink 是否存在真实越界风险与弱守卫特征
 * @param node - CallExpression AST 节点
 * @param argValues - 运行时参数值列表
 * @param sinkInfo - Sink 描述
 * @param filePath - 文件路径
 * @param projectProv - 项目级溯源索引
 * @param acceptedTags - 标签集合
 * @returns {ZipSlipRiskResult | null} 风险结果或 null
 */
function analyzeZipSlipCallRisk(
  node: any,
  argValues: any[],
  sinkInfo: ZipSlipSinkInfo,
  filePath: string,
  projectProv: ProjectZipSlipProvenance,
  acceptedTags: Set<string>
): ZipSlipRiskResult | null {
  const fileProv = projectProv.files.get(filePath) || projectProv.byPosix.get(toPosixPath(filePath))
  const astArgs = Array.isArray(node.arguments) ? node.arguments : []
  const line: number = node.loc?.start?.line || 0

  if (sinkInfo.kind === 'tarExtract') {
    if (!hasTarPreservePathsTrue(astArgs[0])) return null
    return {
      kind: 'ArchiveUnsafeExtract',
      reason: `${sinkInfo.method}() explicitly sets preservePaths: true, enabling Tar-Slip extraction`,
      argIndex: 0,
      targetNode: argValues[0] || astArgs[0],
      syntheticExpr: astArgs[0],
    }
  }
  for (const idx of sinkInfo.pathArgIndices) {
    if (!isZipSlipArgUnsafe(astArgs[idx], argValues[idx], fileProv, acceptedTags)) continue
    const result = buildZipSlipRiskResult(sinkInfo, idx, astArgs[idx], argValues[idx], line, fileProv)
    if (result) return result
  }
  return null
}

/**
 * 创建函数调用 EntryPoint
 * @param scopeVal - 函数所属作用域
 * @param fclos - 函数闭包符号
 * @param filePath - 文件路径
 * @param funcName - 函数名
 * @returns {any} EntryPoint 实例
 */
function makeZipSlipEntryPoint(scopeVal: any, fclos: any, filePath: string, funcName: string): any {
  const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
  ep.scopeVal = scopeVal
  ep.entryPointSymVal = fclos
  ep.filePath = toPosixPath(extractRelativePath(filePath, Config.maindir) || filePath)
  ep.functionName = funcName
  ep.attribute = 'ARCHIVE'
  ep.argValues = []
  return ep
}

/**
 * 将单个文件中识别出的归档入口函数或顶层脚本追加到结果集合
 * @param analyzer - JavaScriptAnalyzer 实例
 * @param filePath - 文件路径
 * @param prov - 文件溯源信息
 * @param addEp - 注册回调
 * @param entryPoints - 入口数组
 */
function appendFileArchiveEntryPoints(
  analyzer: any,
  filePath: string,
  prov: FileZipSlipProvenance,
  addEp: (scopeVal: any, fclos: any, fp: string, name: string) => void,
  entryPoints: any[]
): void {
  const hasArchive = prov.archiveNamespaces.size + prov.archiveSymbols.size > 0
  if (!hasArchive && prov.fsNamespaces.size + prov.fsSymbols.size === 0) return
  const modScope = analyzer?.topScope?.context?.modules?.members?.get?.(filePath)
  if (!modScope) return
  for (const fnName of prov.archiveFunctionNames) {
    const fclos = getScopeMember(modScope, fnName) || getScopeMember(modScope.parent, fnName)
    if (fclos?.vtype === 'fclos') addEp(fclos.parent || modScope, fclos, filePath, fnName)
  }
  const astNode = modScope.ast?.node || analyzer?.fileManager?.[filePath]?.astNode
  if (prov.archiveFunctionNames.size === 0 && hasArchive && astNode?.type === 'CompileUnit') {
    const ep = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
    ep.scopeVal = modScope
    ep.entryPointSymVal = modScope
    ep.filePath = toPosixPath(extractRelativePath(filePath, Config.maindir) || filePath)
    ep.attribute = 'ARCHIVE'
    entryPoints.push(ep)
  }
}

/**
 * 自动采集涉及归档解包或文件系统写入的入口函数
 * @param analyzer - JavaScriptAnalyzer 实例
 * @param projectProv - 项目级溯源索引
 * @returns {any[]} EntryPoint 列表
 */
function collectZipSlipEntryPoints(analyzer: any, projectProv: ProjectZipSlipProvenance): any[] {
  const entryPoints: any[] = []
  const seen = new Set<string>()
  const addEp = (scopeVal: any, fclos: any, filePath: string, name: string): void => {
    const key = `${toPosixPath(filePath)}::${name}`
    if (seen.has(key)) return
    seen.add(key)
    entryPoints.push(makeZipSlipEntryPoint(scopeVal, fclos, filePath, name))
  }
  for (const [filePath, prov] of projectProv.files.entries()) {
    appendFileArchiveEntryPoints(analyzer, filePath, prov, addEp, entryPoints)
  }
  return entryPoints
}

export {
  analyzeZipSlipCallRisk,
  collectProjectZipSlipProvenance,
  collectZipSlipEntryPoints,
  isPathBasenameSanitizer,
  isSafePathJoinCall,
  matchArchiveEntryMemberSource,
  matchZipSlipSinkCall,
  toPosixPath,
}
