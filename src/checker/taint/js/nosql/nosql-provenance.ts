/* eslint-disable @typescript-eslint/no-require-imports, import/no-commonjs */
import path from 'path'

const EntryPoint = require('../../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../../util/constant')
const Config = require('../../../../config')
const { extractRelativePath } = require('../../../../util/file-util')

const NOSQL_DRIVER_PACKAGES = new Set<string>([
  'mongodb',
  'mongoose',
  '@nestjs/mongoose',
  'monk',
  'nedb',
  'nedb-promises',
  '@seald-io/nedb',
  'tingodb',
  '@typegoose/typegoose',
  'typegoose',
])

const NOSQL_SANITIZER_PACKAGES = new Set<string>(['mongo-sanitize', 'express-mongo-sanitize'])
const REGEX_ESCAPE_PACKAGES = new Set<string>(['escape-string-regexp'])
const CODE_EXEC_OPERATORS = new Set<string>(['$where', '$function', '$accumulator'])
const REGEX_OPERATORS = new Set<string>(['$regex'])
const HTTP_ROUTE_VERBS = new Set<string>(['get', 'post', 'put', 'delete', 'patch', 'all', 'use'])
const COERCION_CALL_NAMES = new Set<string>(['String', 'Number', 'parseInt', 'parseFloat', 'Boolean', 'ObjectId'])
const MONGO_SANITIZER_METHOD_NAMES = new Set<string>(['sanitizeFilter'])
const REGEX_ESCAPE_NAMES = new Set<string>(['escapeRegExp', 'escapeRegex', 'escapeStringRegexp'])
const PRIMITIVE_TYPES = new Set<string>(['string', 'number', 'boolean'])
const MODEL_FACTORY_METHODS = new Set<string>(['model', 'getModelForClass'])
const COLLECTION_FACTORY_METHODS = new Set<string>(['collection', 'db'])
const TS_NOSQL_TYPE_RE = /\b(Model|Collection|Db|MongoClient|Mongoose)\b/
const HTTP_SOURCE_KEY_RE =
  /^(req|request)\.(body|query|params|headers|cookies)(\.|$)|^ctx\.(request\.body|query|params)(\.|$)/
const EQUALITY_OPS = new Set<string>(['===', '==', '!==', '!='])

const NOSQL_QUERY_METHODS = new Map<
  string,
  { argIndices: number[]; mode: 'query' | 'codeExec' | 'regex' | 'distinct' | 'id' }
>([
  ['find', { argIndices: [0], mode: 'query' }],
  ['findOne', { argIndices: [0], mode: 'query' }],
  ['findOneAndUpdate', { argIndices: [0, 1], mode: 'query' }],
  ['findOneAndDelete', { argIndices: [0], mode: 'query' }],
  ['findOneAndReplace', { argIndices: [0, 1], mode: 'query' }],
  ['findById', { argIndices: [0], mode: 'id' }],
  ['findByIdAndUpdate', { argIndices: [0, 1], mode: 'id' }],
  ['findByIdAndDelete', { argIndices: [0], mode: 'id' }],
  ['update', { argIndices: [0, 1], mode: 'query' }],
  ['updateOne', { argIndices: [0, 1], mode: 'query' }],
  ['updateMany', { argIndices: [0, 1], mode: 'query' }],
  ['replaceOne', { argIndices: [0, 1], mode: 'query' }],
  ['deleteOne', { argIndices: [0], mode: 'query' }],
  ['deleteMany', { argIndices: [0], mode: 'query' }],
  ['remove', { argIndices: [0], mode: 'query' }],
  ['count', { argIndices: [0], mode: 'query' }],
  ['countDocuments', { argIndices: [0], mode: 'query' }],
  ['aggregate', { argIndices: [0], mode: 'query' }],
  ['distinct', { argIndices: [0, 1], mode: 'distinct' }],
  ['bulkWrite', { argIndices: [0], mode: 'query' }],
  ['mapReduce', { argIndices: [0, 1, 2], mode: 'codeExec' }],
  ['where', { argIndices: [0], mode: 'query' }],
  ['equals', { argIndices: [0], mode: 'query' }],
  ['regex', { argIndices: [0], mode: 'regex' }],
  ['expr', { argIndices: [0], mode: 'query' }],
])

export type NosqlRiskKind = 'NoSQLWhereCodeInjection' | 'NoSQLOperatorInjection' | 'NoSQLRegexInjection'

export interface RelativeImportRef {
  source: string
  importedName: string
}

export interface FileNosqlProvenance {
  filePath: string
  posixFile: string
  driverNamespaces: Set<string>
  driverSymbols: Map<string, string>
  sanitizerFns: Set<string>
  regexEscapeFns: Set<string>
  modelVars: Set<string>
  exportedModels: Set<string>
  exportsDefaultModel: boolean
  relativeImports: Map<string, RelativeImportRef>
  typeGuards: Map<string, Array<[number, number]>>
  localObjectInits: Map<string, any>
}

export interface ProjectNosqlProvenance {
  files: Map<string, FileNosqlProvenance>
  byPosix: Map<string, FileNosqlProvenance>
  knownPosixFiles: Set<string>
}

export interface NosqlSinkInfo {
  method: string
  argIndices: number[]
  mode: 'query' | 'codeExec' | 'regex' | 'distinct' | 'id'
}

export interface NosqlRiskFinding {
  kind: NosqlRiskKind
  reason: string
  argIndex: number
  taintedNode: any
  syntheticSourceExpr?: any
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
 * 读取符号作用域中的成员值（兼容 Map 与 plain object）
 * @param scope - 符号对象
 * @param key - 成员键名
 * @returns {any} 成员值或 undefined
 */
function getScopeMember(scope: any, key: string): any {
  if (!scope) return undefined
  if (typeof scope.getMemberValue === 'function') return scope.getMemberValue(key)
  return scope.value?.[key]
}

/**
 * 解析相对导入路径到项目内真实存在的文件 POSIX 路径
 * @param fromFilePath - 当前文件路径
 * @param spec - 相对路径说明符
 * @param knownPosixFiles - 项目已知 POSIX 文件集合
 * @returns {string | null} 命中文件的 POSIX 路径或 null
 */
function resolveRelativeFilePath(fromFilePath: string, spec: string, knownPosixFiles: Set<string>): string | null {
  if (!spec || (!spec.startsWith('./') && !spec.startsWith('../'))) return null
  const fromDir = path.posix.dirname(toPosixPath(fromFilePath))
  const joined = path.posix.normalize(path.posix.join(fromDir, spec))
  const stripped = joined.replace(/\.(?:c|m)?js$/, '')
  const candidates = [
    joined,
    `${joined}.ts`,
    `${joined}.tsx`,
    `${joined}.js`,
    `${joined}.mjs`,
    `${joined}.cjs`,
    `${stripped}.ts`,
    `${stripped}.tsx`,
    `${joined}/index.ts`,
    `${joined}/index.js`,
  ]
  return candidates.find((c) => knownPosixFiles.has(c)) || null
}

/**
 * 将简单 AST 表达式规范化为点分字符串键
 * @param node - AST 节点
 * @returns {string | null} 规范化键或 null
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
 * 提取静态对象键名（动态计算键返回 null）
 * @param keyNode - ObjectProperty.key 节点
 * @returns {string | null} 键名或 null
 */
function getStaticObjectKeyName(keyNode: any): string | null {
  if (!keyNode) return null
  if (keyNode.type === 'Identifier' && typeof keyNode.name === 'string') return keyNode.name
  if (keyNode.type === 'Literal' && (typeof keyNode.value === 'string' || typeof keyNode.value === 'number')) {
    return String(keyNode.value)
  }
  return null
}

/**
 * 提取 CommonJS 动态导入调用中的字面量模块名
 * @param node - AST 节点
 * @returns {string | null} 模块名或 null
 */
function getRequireSource(node: any): string | null {
  const firstArg = node?.arguments?.[0]
  const isReq = node?.type === 'CallExpression' && node.callee?.type === 'Identifier' && node.callee.name === 'require'
  return isReq && firstArg?.type === 'Literal' && typeof firstArg.value === 'string' ? firstArg.value : null
}

/**
 * 记录驱动包或净化包符号绑定
 * @param prov - 文件溯源表
 * @param source - 模块名
 * @param localName - 本地变量名
 * @param importedName - 导出符号名
 * @returns {boolean} 是否命中内置包规则
 */
function recordKnownPackageBinding(
  prov: FileNosqlProvenance,
  source: string,
  localName: string,
  importedName: string
): boolean {
  if (NOSQL_DRIVER_PACKAGES.has(source)) {
    if (importedName === '*' || importedName === 'default') prov.driverNamespaces.add(localName)
    else prov.driverSymbols.set(localName, importedName)
    return true
  }
  if (NOSQL_SANITIZER_PACKAGES.has(source)) {
    if (importedName === 'default' || importedName === '*' || importedName === 'sanitize') prov.sanitizerFns.add(localName)
    return true
  }
  if (REGEX_ESCAPE_PACKAGES.has(source) || (source === 'lodash' && importedName === 'escapeRegExp')) {
    prov.regexEscapeFns.add(localName)
    return true
  }
  return false
}

/**
 * 根据包名分类记录单个导入符号到文件溯源表
 * @param prov - 文件溯源表
 * @param source - 模块名或相对路径
 * @param localName - 本地变量名
 * @param importedName - 导出符号名
 */
function recordImportBinding(
  prov: FileNosqlProvenance,
  source: string,
  localName: string,
  importedName: string
): void {
  if (!source || !localName || recordKnownPackageBinding(prov, source, localName, importedName)) return
  if (source.startsWith('./') || source.startsWith('../')) {
    prov.relativeImports.set(localName, { source, importedName })
  }
}

/**
 * 从 ImportExpression 或 CommonJS 调用初始化器记录绑定
 * @param localName - 本地变量名
 * @param init - 初始化表达式节点
 * @param tmpImports - 临时变量映射
 * @param prov - 文件溯源表
 * @returns {boolean} 是否已处理
 */
function recordDirectImportInit(
  localName: string,
  init: any,
  tmpImports: Map<string, string>,
  prov: FileNosqlProvenance
): boolean {
  if (init.type === 'ImportExpression' && typeof init.from?.value === 'string') {
    const importedName = init.imported?.name || 'default'
    tmpImports.set(localName, init.from.value)
    if (!localName.startsWith('__tmp')) recordImportBinding(prov, init.from.value, localName, importedName)
    else if (importedName === '*') tmpImports.set(`${localName}::kind`, '*')
    return true
  }
  const reqSource = getRequireSource(init)
  if (!reqSource) return false
  tmpImports.set(localName, reqSource)
  recordImportBinding(prov, reqSource, localName, 'default')
  return true
}

/**
 * 处理 ESM 与 CommonJS 变量声明中的导入绑定
 * @param decl - VariableDeclaration AST 节点
 * @param tmpImports - 临时变量表
 * @param prov - 文件溯源表
 */
function processImportVarDecl(decl: any, tmpImports: Map<string, string>, prov: FileNosqlProvenance): void {
  const localName: string | undefined = decl?.id?.name
  const init = decl?.init
  if (!localName || !init || recordDirectImportInit(localName, init, tmpImports, prov)) return

  if (init.type === 'Identifier' && tmpImports.has(init.name)) {
    const source = tmpImports.get(init.name)!
    recordImportBinding(prov, source, localName, tmpImports.get(`${init.name}::kind`) || 'default')
    return
  }
  if (init.type === 'MemberAccess' && init.object?.type === 'Identifier' && tmpImports.has(init.object.name)) {
    const importedName: string | undefined = init.property?.name
    if (importedName) recordImportBinding(prov, tmpImports.get(init.object.name)!, localName, importedName)
  }
}

/**
 * 从节点中解析对象解构模式（兼容 VariableDeclaration 与 AssignmentExpression）
 * @param node - AST 节点
 * @returns {any | null} ObjectPattern 节点或 null
 */
function extractObjectPattern(node: any): any | null {
  if (node?.type === 'ObjectPattern') return node
  if (node?.id?.type === 'ObjectPattern') return node.id
  return null
}

/**
 * 处理对象解构形态的 CommonJS 导入
 * @param node - AST 节点
 * @param prov - 文件溯源表
 */
function processDestructuredImport(node: any, prov: FileNosqlProvenance): void {
  const pattern = extractObjectPattern(node)
  const reqSource = pattern ? getRequireSource(node.init || node.right) : null
  if (!reqSource || !Array.isArray(pattern.properties)) return
  for (const prop of pattern.properties) {
    const importedName = getStaticObjectKeyName(prop?.key)
    const localName: string | undefined = prop?.value?.name || importedName || undefined
    if (importedName && localName) recordImportBinding(prov, reqSource, localName, importedName)
  }
}

/**
 * 判断 NewExpression 是否构造 MongoClient 或 NeDB Datastore
 * @param node - NewExpression AST 节点
 * @param prov - 文件溯源表
 * @returns {boolean} 是否为 NoSQL 客户端构造
 */
function isNosqlNewExpression(node: any, prov: FileNosqlProvenance): boolean {
  const calleeName = node.callee?.type === 'Identifier' ? node.callee.name : node.callee?.property?.name
  if (!calleeName) return false
  const sym = prov.driverSymbols.get(calleeName)
  return calleeName === 'MongoClient' || calleeName === 'Datastore' || sym === 'MongoClient' || sym === 'Datastore'
}

/**
 * 判断对象节点是否为已知 Mongoose 连接或命名空间
 * @param obj - callee.object AST 节点
 * @param prov - 文件溯源表
 * @param isFactory - 递归工厂判断函数
 * @returns {boolean} 是否匹配模型工厂宿主
 */
function isModelFactoryHost(
  obj: any,
  prov: FileNosqlProvenance,
  isFactory: (n: any, p: FileNosqlProvenance) => boolean
): boolean {
  const objName = obj?.type === 'Identifier' ? obj.name : ''
  const isKnownName =
    prov.driverNamespaces.has(objName) || prov.modelVars.has(objName) || objName === 'connection' || objName === 'conn'
  return Boolean(isKnownName || obj?.property?.name === 'connection' || isFactory(obj, prov))
}

/**
 * 判断成员调用表达式是否为 model/collection/db 工厂
 * @param callee - MemberAccess AST 节点
 * @param prov - 文件溯源表
 * @param isFactory - 递归判断回调
 * @returns {boolean} 是否返回模型或集合
 */
function isNosqlMemberFactory(
  callee: any,
  prov: FileNosqlProvenance,
  isFactory: (n: any, p: FileNosqlProvenance) => boolean
): boolean {
  const methodName: string | undefined = callee.property?.name
  if (!methodName) return false
  if (MODEL_FACTORY_METHODS.has(methodName)) return isModelFactoryHost(callee.object, prov, isFactory)
  if (COLLECTION_FACTORY_METHODS.has(methodName)) {
    const hasDriver = prov.driverNamespaces.size > 0 || prov.driverSymbols.size > 0
    const isModelId = callee.object?.type === 'Identifier' && prov.modelVars.has(callee.object.name)
    return Boolean(hasDriver || isModelId || isFactory(callee.object, prov))
  }
  return methodName === 'get' && callee.object?.type === 'Identifier' && prov.modelVars.has(callee.object.name)
}

/**
 * 判断表达式是否返回 Mongoose Model / MongoDB Collection / Db / NeDB Datastore
 * @param node - AST 节点
 * @param prov - 文件溯源表
 * @returns {boolean} 是否为 NoSQL 工厂表达式
 */
function isNosqlFactoryExpression(node: any, prov: FileNosqlProvenance): boolean {
  if (!node || typeof node !== 'object') return false
  if (node.type === 'NewExpression') return isNosqlNewExpression(node, prov)
  if (node.type !== 'CallExpression') return false
  const { callee } = node
  if (callee?.type === 'Identifier') {
    const sym = prov.driverSymbols.get(callee.name)
    return Boolean((sym && MODEL_FACTORY_METHODS.has(sym)) || (callee.name === 'monk' && prov.driverNamespaces.has('monk')))
  }
  return callee?.type === 'MemberAccess' && isNosqlMemberFactory(callee, prov, isNosqlFactoryExpression)
}

/**
 * 判断赋值是否为 module.exports = <expr>
 * @param node - AssignmentExpression AST 节点
 * @returns {boolean} 是否为默认导出
 */
function isModuleExportsAssignment(node: any): boolean {
  return (
    node?.left?.type === 'MemberAccess' &&
    node.left.object?.name === 'module' &&
    node.left.property?.name === 'exports'
  )
}

/**
 * 提取 exports.<name> 或 module.exports.<name> 的导出名
 * @param node - AssignmentExpression AST 节点
 * @returns {string | null} 导出名或 null
 */
function getNamedCommonJsExport(node: any): string | null {
  if (node?.left?.type !== 'MemberAccess') return null
  if (node.left.object?.name === 'exports' && node.left.property?.name) return node.left.property.name
  const isModExp =
    node.left.object?.type === 'MemberAccess' &&
    node.left.object.object?.name === 'module' &&
    node.left.object.property?.name === 'exports'
  return isModExp && node.left.property?.name ? node.left.property.name : null
}

/**
 * 处理单个变量声明节点的模型、集合与局部对象字面量跟踪
 * @param node - VariableDeclaration AST 节点
 * @param tmpImports - 临时导入映射
 * @param prov - 文件溯源表
 */
function handleVarDeclProvenance(node: any, tmpImports: Map<string, string>, prov: FileNosqlProvenance): void {
  processImportVarDecl(node, tmpImports, prov)
  processDestructuredImport(node, prov)
  const varName: string | undefined = node.id?.name
  const { init } = node
  if (!varName || !init) return

  if (init.type === 'ObjectExpression') prov.localObjectInits.set(varName, init)
  if (isNosqlFactoryExpression(init, prov) || (init.type === 'Identifier' && prov.modelVars.has(init.name))) {
    prov.modelVars.add(varName)
    return
  }
  if (init.type !== 'MemberAccess') return
  const objName = init.object?.name || ''
  if (init.object?.type === 'Identifier' && prov.driverNamespaces.has(objName) && init.property?.name === 'sanitizeFilter') {
    prov.sanitizerFns.add(varName)
  } else if (prov.modelVars.has(objName) && COLLECTION_FACTORY_METHODS.has(init.property?.name || '')) {
    prov.modelVars.add(varName)
  }
}

/**
 * 处理单个赋值表达式中的模型导出与实例字段绑定
 * @param node - AssignmentExpression AST 节点
 * @param prov - 文件溯源表
 */
function handleAssignmentProvenance(node: any, prov: FileNosqlProvenance): void {
  const rhsIsModel = Boolean(
    isNosqlFactoryExpression(node.right, prov) || (node.right?.type === 'Identifier' && prov.modelVars.has(node.right.name))
  )
  if (isModuleExportsAssignment(node)) {
    if (rhsIsModel) prov.exportsDefaultModel = true
    return
  }
  const expName = getNamedCommonJsExport(node)
  if (expName && rhsIsModel) {
    prov.exportedModels.add(expName)
    return
  }
  if (rhsIsModel && node.left?.type === 'Identifier') {
    prov.modelVars.add(node.left.name)
    return
  }
  if (rhsIsModel && node.left?.type === 'MemberAccess' && node.left.object?.type === 'ThisExpression' && node.left.property?.name) {
    prov.modelVars.add(`this.${node.left.property.name}`)
  }
}

/**
 * 从 TypeScript 源码识别 Model<T> / Collection<T> / Db / @InjectModel 字段
 * @param sourceLines - 文件源码行数组
 * @param prov - 文件溯源表
 */
function extractTsTypedModelFields(sourceLines: string[], prov: FileNosqlProvenance): void {
  if (!Array.isArray(sourceLines) || sourceLines.length === 0) return
  const hasDriver = prov.driverNamespaces.size + prov.driverSymbols.size > 0
  for (const line of sourceLines) {
    const injectMatch = line.match(/@InjectModel\s*\([^)]*\)\s*(?:private|protected|public|readonly|\s)*([A-Za-z_$][\w$]*)/)
    if (injectMatch) {
      prov.modelVars.add(injectMatch[1])
      prov.modelVars.add(`this.${injectMatch[1]}`)
      continue
    }
    const fieldTypeMatch = line.match(
      /(?:private|protected|public|readonly)\s+([A-Za-z_$][\w$]*)\s*\??\s*:\s*([A-Za-z_$][\w$]*)/
    )
    if (fieldTypeMatch && TS_NOSQL_TYPE_RE.test(fieldTypeMatch[2]) && hasDriver) {
      prov.modelVars.add(fieldTypeMatch[1])
      prov.modelVars.add(`this.${fieldTypeMatch[1]}`)
    }
  }
}

/**
 * 记录某个表达式的原生类型守卫有效行号区间
 * @param map - 守卫映射表
 * @param exprKey - 表达式规范键
 * @param startLine - 起始行
 * @param endLine - 结束行
 */
function addTypeGuardRange(
  map: Map<string, Array<[number, number]>>,
  exprKey: string,
  startLine: number,
  endLine: number
): void {
  if (!exprKey || startLine <= 0 || endLine < startLine) return
  const list = map.get(exprKey) || []
  list.push([startLine, endLine])
  map.set(exprKey, list)
}

/**
 * 检查 typeof <expr> 与原始类型字面量比较的一侧
 * @param typeofNode - 可能为 typeof 一元表达式的节点
 * @param litNode - 可能为类型字符串字面量的节点
 * @returns {string | null} 受守卫的表达式键或 null
 */
function matchTypeofLiteralSide(typeofNode: any, litNode: any): string | null {
  const isMatch =
    typeofNode?.type === 'UnaryExpression' &&
    typeofNode.operator === 'typeof' &&
    litNode?.type === 'Literal' &&
    PRIMITIVE_TYPES.has(String(litNode.value))
  return isMatch ? formatExprKey(typeofNode.argument) : null
}

/**
 * 提取 ObjectId.isValid(x) 或 _.isString(x) 调用形守卫
 * @param cond - CallExpression 条件节点
 * @returns {{ exprKey: string; positive: boolean }[]} 守卫项
 */
function extractCallTypeGuard(cond: any): Array<{ exprKey: string; positive: boolean }> {
  if (cond.callee?.type !== 'MemberAccess' || !cond.arguments?.[0]) return []
  const methodName = cond.callee.property?.name
  const objKey = formatExprKey(cond.callee.object) || ''
  const isSafeCall = (methodName === 'isValid' && objKey.includes('ObjectId')) || methodName === 'isString'
  const argKey = isSafeCall ? formatExprKey(cond.arguments[0]) : null
  return argKey ? [{ exprKey: argKey, positive: true }] : []
}

/**
 * 从条件表达式提取类型守卫目标
 * @param cond - 条件 AST 节点
 * @returns {{ exprKey: string; positive: boolean }[]} 提取结果
 */
function extractSingleGuard(cond: any): Array<{ exprKey: string; positive: boolean }> {
  if (!cond || typeof cond !== 'object') return []
  if (cond.type === 'UnaryExpression' && cond.operator === '!') {
    return extractSingleGuard(cond.argument).map((g) => ({ exprKey: g.exprKey, positive: !g.positive }))
  }
  if (cond.type === 'CallExpression') return extractCallTypeGuard(cond)
  if (cond.type !== 'BinaryExpression') return []

  if (cond.operator === '&&' || cond.operator === '||') {
    const merged = [...extractSingleGuard(cond.left), ...extractSingleGuard(cond.right)]
    return cond.operator === '&&' ? merged.filter((g) => g.positive) : merged.filter((g) => !g.positive)
  }
  if (!EQUALITY_OPS.has(cond.operator)) return []
  const key = matchTypeofLiteralSide(cond.left, cond.right) || matchTypeofLiteralSide(cond.right, cond.left)
  return key ? [{ exprKey: key, positive: cond.operator === '===' || cond.operator === '==' }] : []
}

/**
 * 判断语句块是否包含必定退出的 return/throw 分支
 * @param stmt - 分支 AST 节点
 * @returns {boolean} 是否早退出
 */
function alwaysExitsBlock(stmt: any): boolean {
  if (!stmt) return false
  if (stmt.type === 'ReturnStatement' || stmt.type === 'ThrowStatement') return true
  return stmt.type === 'ScopedStatement' && Array.isArray(stmt.body) && stmt.body.some((c: any) => alwaysExitsBlock(c))
}

/**
 * 记录单条 IfStatement 的正向分支守卫或早返回负向守卫
 * @param stmt - IfStatement AST 节点
 * @param enclosingEnd - 所在语句块结束行
 * @param guards - 守卫映射表
 * @param recurse - 递归遍历回调
 */
function handleIfStatementGuards(
  stmt: any,
  enclosingEnd: number,
  guards: Map<string, Array<[number, number]>>,
  recurse: (n: any, end: number, g: Map<string, Array<[number, number]>>) => void
): void {
  const consStart = stmt.consequent?.loc?.start?.line || stmt.loc?.start?.line || 0
  const consEnd = stmt.consequent?.loc?.end?.line || stmt.loc?.end?.line || consStart
  const exits = alwaysExitsBlock(stmt.consequent)
  for (const item of extractSingleGuard(stmt.test)) {
    if (item.positive) addTypeGuardRange(guards, item.exprKey, consStart, consEnd)
    else if (exits && enclosingEnd > consEnd) addTypeGuardRange(guards, item.exprKey, consEnd + 1, enclosingEnd)
  }
  recurse(stmt.consequent, consEnd, guards)
  if (stmt.alternative) recurse(stmt.alternative, stmt.alternative.loc?.end?.line || enclosingEnd, guards)
}

/**
 * 获取容器 AST 节点需要递归的子节点数组（守卫扫描专用）
 * @param node - AST 节点
 * @returns {any[]} 子节点列表
 */
function getGuardChildNodes(node: any): any[] {
  switch (node.type) {
    case 'ScopedStatement':
    case 'ClassDefinition':
    case 'FunctionDefinition':
    case 'TryStatement':
    case 'CatchClause':
      return [node.body, node.handlers, node.finalizer].filter(Boolean)
    case 'Sequence':
      return [node.expressions]
    case 'ExpressionStatement':
      return [node.expression]
    case 'ObjectExpression':
      return (node.properties || []).map((p: any) => p?.value).filter(Boolean)
    case 'CallExpression':
      return Array.isArray(node.arguments) ? node.arguments : []
    case 'AssignmentExpression':
      return [node.right]
    default:
      return []
  }
}

/**
 * 递归遍历 AST 节点收集类型守卫区间
 * @param node - AST 节点或数组
 * @param enclosingEnd - 当前块结束行
 * @param guards - 目标守卫表
 */
function walkGuardsNode(node: any, enclosingEnd: number, guards: Map<string, Array<[number, number]>>): void {
  if (!node || typeof node !== 'object') return
  if (Array.isArray(node)) {
    for (const stmt of node) {
      if (stmt?.type === 'IfStatement') handleIfStatementGuards(stmt, enclosingEnd, guards, walkGuardsNode)
      else walkGuardsNode(stmt, enclosingEnd, guards)
    }
    return
  }
  const endLine = node.loc?.end?.line || enclosingEnd
  for (const child of getGuardChildNodes(node)) {
    walkGuardsNode(child, endLine, guards)
  }
}

/**
 * 处理 ExportStatement 中的模型导出记录
 * @param node - ExportStatement AST 节点
 * @param tmpImports - 临时导入映射
 * @param prov - 文件溯源表
 * @param recurse - 递归遍历回调
 */
function handleExportProvenance(
  node: any,
  tmpImports: Map<string, string>,
  prov: FileNosqlProvenance,
  recurse: (n: any, t: Map<string, string>, p: FileNosqlProvenance) => void
): void {
  if (!node.argument) return
  recurse(node.argument, tmpImports, prov)
  const expId = node.argument.id?.name
  if (node.argument.type === 'VariableDeclaration' && expId && prov.modelVars.has(expId)) {
    prov.exportedModels.add(expId)
    return
  }
  const isDefault =
    isNosqlFactoryExpression(node.argument, prov) ||
    (node.argument.type === 'Identifier' && prov.modelVars.has(node.argument.name))
  if (isDefault) prov.exportsDefaultModel = true
}

/**
 * 提取容器节点在溯源遍历中需要继续深入的子节点列表
 * @param node - AST 节点
 * @returns {any[]} 子节点列表
 */
function getProvenanceChildNodes(node: any): any[] {
  switch (node.type) {
    case 'ScopedStatement':
    case 'ClassDefinition':
    case 'FunctionDefinition':
    case 'CatchClause':
    case 'WhileStatement':
    case 'ForStatement':
      return [node.body]
    case 'TryStatement':
      return [node.body, node.handlers, node.finalizer]
    case 'IfStatement':
      return [node.consequent, node.alternative]
    case 'Sequence':
      return [node.expressions]
    case 'ExpressionStatement':
      return [node.expression]
    case 'AwaitExpression':
      return [node.argument]
    case 'ObjectExpression':
      return (node.properties || []).map((p: any) => p?.value)
    case 'ReturnStatement':
      return [node.argument]
    default:
      return []
  }
}

/**
 * 递归收集单个节点中的 import、模型工厂、导出与局部对象初始化
 * @param node - AST 节点或数组
 * @param tmpImports - 临时导入映射
 * @param prov - 文件溯源表
 */
function visitProvenanceNode(node: any, tmpImports: Map<string, string>, prov: FileNosqlProvenance): void {
  if (!node || typeof node !== 'object') return
  if (Array.isArray(node)) {
    node.forEach((child) => visitProvenanceNode(child, tmpImports, prov))
    return
  }
  if (node.type === 'VariableDeclaration') {
    handleVarDeclProvenance(node, tmpImports, prov)
    visitProvenanceNode(node.init, tmpImports, prov)
    return
  }
  if (node.type === 'AssignmentExpression') {
    handleAssignmentProvenance(node, prov)
    visitProvenanceNode(node.right, tmpImports, prov)
    return
  }
  if (node.type === 'ExportStatement') {
    handleExportProvenance(node, tmpImports, prov, visitProvenanceNode)
    return
  }
  for (const child of getProvenanceChildNodes(node)) {
    visitProvenanceNode(child, tmpImports, prov)
  }
}

/**
 * 收集单文件完整 NoSQL 溯源信息
 * @param compileUnit - CompileUnit AST 节点
 * @param filePath - 文件路径
 * @param sourceLines - 文件源码行数组
 * @returns {FileNosqlProvenance} 单文件溯源信息
 */
function collectFileNosqlProvenance(compileUnit: any, filePath: string, sourceLines: string[]): FileNosqlProvenance {
  const prov: FileNosqlProvenance = {
    filePath,
    posixFile: toPosixPath(filePath),
    driverNamespaces: new Set(),
    driverSymbols: new Map(),
    sanitizerFns: new Set(),
    regexEscapeFns: new Set(),
    modelVars: new Set(),
    exportedModels: new Set(),
    exportsDefaultModel: false,
    relativeImports: new Map(),
    typeGuards: new Map(),
    localObjectInits: new Map(),
  }
  visitProvenanceNode(compileUnit?.body, new Map<string, string>(), prov)
  extractTsTypedModelFields(sourceLines, prov)
  walkGuardsNode(compileUnit?.body, 0, prov.typeGuards)
  return prov
}

/**
 * 从模块作用域表补充 CompileUnit AST 记录
 * @param modMembers - topScope.context.modules.members Map
 * @param fileAstMap - 目标映射表
 */
function appendModuleCompileUnits(modMembers: any, fileAstMap: Map<string, any>): void {
  if (!modMembers || typeof modMembers.entries !== 'function') return
  for (const [filePath, modVal] of modMembers.entries()) {
    if (fileAstMap.has(filePath)) continue
    const astNode = modVal?.ast?.node || modVal?.ast
    if (astNode?.type === 'CompileUnit') fileAstMap.set(filePath, astNode)
  }
}

/**
 * 收集 analyzer 中所有已解析文件的 CompileUnit AST 映射
 * @param analyzer - JavaScriptAnalyzer 实例
 * @returns {Map<string, any>} 文件路径到 AST 节点映射
 */
function collectFileAstMap(analyzer: any): Map<string, any> {
  const fileAstMap = new Map<string, any>()
  const fileManager = analyzer?.fileManager || {}
  for (const filePath of Object.keys(fileManager)) {
    const entry = fileManager[filePath]
    const astNode = entry?.astNode || analyzer?.symbolTable?.get?.(entry?.uuid)?.ast?.node
    if (astNode?.type === 'CompileUnit') fileAstMap.set(filePath, astNode)
  }
  appendModuleCompileUnits(analyzer?.topScope?.context?.modules?.members, fileAstMap)
  return fileAstMap
}

/**
 * 将单个未解析导入绑定记录到项目级映射
 * @param prov - 文件溯源信息
 * @param ref - 导入记录
 * @param project - 项目级溯源索引
 * @returns {boolean} 是否为跨文件模型导入
 */
function isCrossFileModelRef(prov: FileNosqlProvenance, ref: RelativeImportRef, project: ProjectNosqlProvenance): boolean {
  const targetPosix = resolveRelativeFilePath(prov.filePath, ref.source, project.knownPosixFiles)
  const target = targetPosix ? project.byPosix.get(targetPosix) : undefined
  if (!target) return false
  return Boolean(
    (ref.importedName === 'default' && target.exportsDefaultModel) ||
      target.exportedModels.has(ref.importedName) ||
      target.modelVars.has(ref.importedName)
  )
}

/**
 * 执行一轮跨文件 NoSQL 模型导出/导入传播
 * @param project - 项目级溯源索引
 * @returns {boolean} 本轮是否有新增绑定
 */
function propagateCrossFileModelsOnce(project: ProjectNosqlProvenance): boolean {
  let changed = false
  for (const prov of project.files.values()) {
    for (const [localName, ref] of prov.relativeImports.entries()) {
      if (prov.modelVars.has(localName) || !isCrossFileModelRef(prov, ref, project)) continue
      prov.modelVars.add(localName)
      changed = true
    }
  }
  return changed
}

/**
 * 在单个作用域上补齐未解析的跨文件导入符号（并同步覆盖 `module.exports` 的词法父作用域）
 * @param scope - 目标作用域对象
 * @param localName - 本地变量名
 * @param resolved - 解析后的目标符号
 */
function bindScopeMemberIfUnresolved(scope: any, localName: string, resolved: any): void {
  if (!scope) return
  const existing = getScopeMember(scope, localName)
  if (existing && existing.vtype !== 'symbol' && existing.vtype !== 'undefine') return
  if (typeof scope.setFieldValue === 'function') scope.setFieldValue(localName, resolved)
  else if (scope.value) scope.value[localName] = resolved
}

/**
 * 解析相对导入的目标模块导出成员
 * @param prov - 当前文件溯源信息
 * @param ref - 相对导入记录
 * @param knownPosixFiles - 项目已知文件集合
 * @param byPosixScope - POSIX 路径到模块作用域映射
 * @returns {any | null} 目标导出符号或 null
 */
function resolveRelativeExportSymbol(
  prov: FileNosqlProvenance,
  ref: RelativeImportRef,
  knownPosixFiles: Set<string>,
  byPosixScope: Map<string, any>
): any | null {
  const targetPosix = resolveRelativeFilePath(prov.filePath, ref.source, knownPosixFiles)
  const targetScope = targetPosix ? byPosixScope.get(targetPosix) : undefined
  if (!targetScope) return null
  const resolved = ref.importedName === 'default' ? targetScope : getScopeMember(targetScope, ref.importedName)
  return resolved && resolved.vtype !== 'undefine' ? resolved : null
}

/**
 * 为单个文件的未解析相对导入补齐跨文件符号引用（兼容 module.exports 及其词法父作用域）
 * @param prov - 文件溯源信息
 * @param knownPosixFiles - 已知 POSIX 文件集合
 * @param byPosixScope - POSIX 路径到模块作用域映射
 * @param byPosixFileScope - POSIX 路径到文件词法作用域映射
 */
function wireFileRelativeImports(
  prov: FileNosqlProvenance,
  knownPosixFiles: Set<string>,
  byPosixScope: Map<string, any>,
  byPosixFileScope: Map<string, any>
): void {
  const hostMod = byPosixScope.get(prov.posixFile)
  const hostFile = byPosixFileScope.get(prov.posixFile)
  const lexicalParent = hostMod?.parent
  if (!hostMod && !hostFile && !lexicalParent) return
  for (const [localName, ref] of prov.relativeImports.entries()) {
    const resolved = resolveRelativeExportSymbol(prov, ref, knownPosixFiles, byPosixScope)
    if (!resolved) continue
    bindScopeMemberIfUnresolved(hostMod, localName, resolved)
    bindScopeMemberIfUnresolved(lexicalParent, localName, resolved)
    bindScopeMemberIfUnresolved(hostFile, localName, resolved)
  }
}

/**
 * 在 Windows 上为未能通过原生相对路径解析的模块符号补充绑定（不侵入 js-analyzer.ts）
 * @param analyzer - JavaScriptAnalyzer 实例
 * @param project - 项目级溯源索引
 */
function wireUnresolvedRelativeImports(analyzer: any, project: ProjectNosqlProvenance): void {
  const modMembers = analyzer?.topScope?.context?.modules?.members
  if (!modMembers || typeof modMembers.entries !== 'function') return

  const byPosixScope = new Map<string, any>()
  for (const [fp, scope] of modMembers.entries()) {
    byPosixScope.set(toPosixPath(fp), scope)
  }
  const byPosixFileScope = new Map<string, any>()
  const fileManager = analyzer?.fileManager || {}
  for (const fp of Object.keys(fileManager)) {
    const fileScope = analyzer?.symbolTable?.get?.(fileManager[fp]?.uuid)
    if (fileScope) byPosixFileScope.set(toPosixPath(fp), fileScope)
  }

  for (const prov of project.files.values()) {
    wireFileRelativeImports(prov, project.knownPosixFiles, byPosixScope, byPosixFileScope)
  }
}

/**
 * 构建全项目 NoSQL 溯源索引并执行跨文件模型导入不动点传播
 * @param analyzer - JavaScriptAnalyzer 实例
 * @returns {ProjectNosqlProvenance} 项目级溯源索引
 */
function collectProjectNosqlProvenance(analyzer: any): ProjectNosqlProvenance {
  const project: ProjectNosqlProvenance = {
    files: new Map(),
    byPosix: new Map(),
    knownPosixFiles: new Set(),
  }
  for (const [filePath, astNode] of collectFileAstMap(analyzer).entries()) {
    const sourceLines: string[] = analyzer?.sourceCodeCache?.get?.(filePath) || []
    const prov = collectFileNosqlProvenance(astNode, filePath, sourceLines)
    project.files.set(filePath, prov)
    project.byPosix.set(prov.posixFile, prov)
    project.knownPosixFiles.add(prov.posixFile)
  }
  for (let pass = 0; pass < 3; pass++) {
    if (!propagateCrossFileModelsOnce(project)) break
  }
  wireUnresolvedRelativeImports(analyzer, project)
  return project
}

/**
 * 校验表达式在当前行是否处于原生类型守卫保护范围内
 * @param exprNode - AST 节点
 * @param fileProv - 文件溯源信息
 * @returns {boolean} 是否安全
 */
function isTypeGuardedExpr(exprNode: any, fileProv: FileNosqlProvenance | undefined): boolean {
  if (!exprNode || !fileProv) return false
  const key = formatExprKey(exprNode)
  const line: number = exprNode.loc?.start?.line || 0
  const ranges = key && line > 0 ? fileProv.typeGuards.get(key) : undefined
  return Boolean(ranges?.some(([start, end]) => line >= start && line <= end))
}

/**
 * 判断节点是否为原生类型强转调用（String/Number/parseInt/Boolean/toString/ObjectId）
 * @param node - AST 节点
 * @returns {boolean} 是否为原生强转
 */
function isPrimitiveCoercionCall(node: any): boolean {
  if (node?.type === 'CallExpression') {
    if (node.callee?.type === 'Identifier' && COERCION_CALL_NAMES.has(node.callee.name)) return true
    const prop = node.callee?.type === 'MemberAccess' ? node.callee.property?.name : ''
    return prop === 'toString' || prop === 'ObjectId'
  }
  if (node?.type === 'NewExpression') {
    const calleeName = node.callee?.type === 'Identifier' ? node.callee.name : node.callee?.property?.name
    return calleeName === 'ObjectId'
  }
  return false
}

/**
 * 判断节点是否为显式 MongoDB 对象净化函数调用（mongo-sanitize / sanitizeFilter）
 * @param node - AST 节点
 * @param fileProv - 文件溯源信息
 * @returns {boolean} 是否已净化
 */
function isExplicitMongoSanitizerCall(node: any, fileProv: FileNosqlProvenance | undefined): boolean {
  if (node?.type !== 'CallExpression') return false
  if (node.callee?.type === 'Identifier') {
    return Boolean(
      fileProv?.sanitizerFns.has(node.callee.name) ||
        (node.callee.name === 'sanitizeFilter' && fileProv?.driverSymbols.get('sanitizeFilter'))
    )
  }
  return node.callee?.type === 'MemberAccess' && MONGO_SANITIZER_METHOD_NAMES.has(node.callee.property?.name || '')
}

/**
 * 判断节点是否为正则元字符转义调用（escapeRegExp / escapeStringRegexp）
 * @param node - AST 节点
 * @param fileProv - 文件溯源信息
 * @returns {boolean} 是否已转义
 */
function isRegexEscapeCall(node: any, fileProv: FileNosqlProvenance | undefined): boolean {
  if (node?.type !== 'CallExpression') return false
  const name = node.callee?.type === 'Identifier' ? node.callee.name : node.callee?.property?.name
  return Boolean(name && (REGEX_ESCAPE_NAMES.has(name) || fileProv?.regexEscapeFns.has(name)))
}

/**
 * 判断运行时符号值是否携带任一受信任的 JS 污点标签
 * @param val - 符号值
 * @param acceptedTags - 标签集合
 * @returns {boolean} 是否受污染
 */
function isValueTainted(val: any, acceptedTags: Set<string>): boolean {
  if (!val?.taint) return false
  for (const tag of acceptedTags) {
    if (val.taint.containsTag?.(tag)) return true
  }
  return Boolean(val.taint.isTaintedRec)
}

/**
 * 检查运行时值是否携带按当前模式仍具风险的污点
 * @param val - 符号值
 * @param acceptedTags - 标签集合
 * @param allowPrimitiveCoerced - 是否允许原生类型强转视为安全（$where 为 false）
 * @param requireRegexEscaped - 是否要求正则转义
 * @returns {boolean} 是否仍有风险
 */
function isRuntimeValueUnsafe(
  val: any,
  acceptedTags: Set<string>,
  allowPrimitiveCoerced: boolean,
  requireRegexEscaped: boolean
): boolean {
  if (!val || !isValueTainted(val, acceptedTags)) return false
  if (requireRegexEscaped) return !val.misc_?.nosqlRegexEscaped
  return !(allowPrimitiveCoerced && (val.misc_?.nosqlPrimitiveSanitized || val.misc_?.nosqlSanitized))
}

/**
 * 按风险模式检查 AST 节点是否被安全净化或类型守卫保护
 * @param expr - AST 节点
 * @param fileProv - 文件溯源信息
 * @param mode - 评估模式
 * @returns {boolean} 是否被安全保护
 */
function isExprSanitizedForMode(
  expr: any,
  fileProv: FileNosqlProvenance | undefined,
  mode: 'operator' | 'codeExec' | 'regex'
): boolean {
  if (mode === 'operator') {
    return isExplicitMongoSanitizerCall(expr, fileProv) || isPrimitiveCoercionCall(expr) || isTypeGuardedExpr(expr, fileProv)
  }
  return mode === 'regex' && isRegexEscapeCall(expr, fileProv)
}

/**
 * 综合 AST 与运行时符号检查表达式是否可能携带未净化污点
 * @param expr - AST 节点
 * @param argVal - 运行时符号值（可选）
 * @param acceptedTags - 标签集合
 * @param fileProv - 文件溯源信息
 * @param mode - 检查模式（operator / codeExec / regex）
 * @returns {boolean} 是否存在风险
 */
function astExprMayCarryRawTaint(
  expr: any,
  argVal: any,
  acceptedTags: Set<string>,
  fileProv: FileNosqlProvenance | undefined,
  mode: 'operator' | 'codeExec' | 'regex'
): boolean {
  const allowCoerced = mode === 'operator'
  const requireEsc = mode === 'regex'
  if (!expr) return isRuntimeValueUnsafe(argVal, acceptedTags, allowCoerced, requireEsc)
  if (expr.type === 'Literal' || isExprSanitizedForMode(expr, fileProv, mode)) return false

  if (expr.type === 'CallExpression') {
    if (mode !== 'codeExec' && argVal && isRuntimeValueUnsafe(argVal, acceptedTags, allowCoerced, requireEsc)) return true
    return (expr.arguments || []).some((sub: any) => astExprMayCarryRawTaint(sub, null, acceptedTags, fileProv, mode))
  }
  if (expr.type === 'BinaryExpression') {
    return (
      Boolean(argVal && isRuntimeValueUnsafe(argVal, acceptedTags, allowCoerced, requireEsc)) ||
      astExprMayCarryRawTaint(expr.left, null, acceptedTags, fileProv, mode) ||
      astExprMayCarryRawTaint(expr.right, null, acceptedTags, fileProv, mode)
    )
  }
  if (argVal) return isRuntimeValueUnsafe(argVal, acceptedTags, allowCoerced, requireEsc)
  const key = formatExprKey(expr)
  return Boolean(key && HTTP_SOURCE_KEY_RE.test(key))
}

/**
 * 评估对象属性中特殊操作符（$where/$function/$accumulator/$regex）的注入风险
 * @param keyName - 静态属性键名
 * @param propValue - 属性值 AST 节点
 * @param propValSym - 对应的运行时符号值
 * @param acceptedTags - 标签集合
 * @param fileProv - 文件溯源信息
 * @param argIndex - 参数下标
 * @returns {NosqlRiskFinding | null} 命中风险或 null
 */
function checkSpecialOperatorProperty(
  keyName: string,
  propValue: any,
  propValSym: any,
  acceptedTags: Set<string>,
  fileProv: FileNosqlProvenance | undefined,
  argIndex: number
): NosqlRiskFinding | null {
  if (CODE_EXEC_OPERATORS.has(keyName)) {
    return astExprMayCarryRawTaint(propValue, propValSym, acceptedTags, fileProv, 'codeExec')
      ? {
          kind: 'NoSQLWhereCodeInjection',
          reason: `Untrusted input flows into MongoDB JavaScript execution operator ${keyName}`,
          argIndex,
          taintedNode: propValSym || propValue,
          syntheticSourceExpr: propValSym ? undefined : propValue,
        }
      : null
  }
  if (REGEX_OPERATORS.has(keyName)) {
    return astExprMayCarryRawTaint(propValue, propValSym, acceptedTags, fileProv, 'regex')
      ? {
          kind: 'NoSQLRegexInjection',
          reason: 'Untrusted unescaped input flows into MongoDB $regex operator',
          argIndex,
          taintedNode: propValSym || propValue,
          syntheticSourceExpr: propValSym ? undefined : propValue,
        }
      : null
  }
  return null
}

/**
 * 评估单个 ObjectProperty 的 NoSQL 注入风险（禁止把外层对象污点误摊派到无关兄弟字段）
 * @param prop - ObjectProperty AST 节点
 * @param argVal - 所属对象的运行时符号值
 * @param acceptedTags - 标签集合
 * @param fileProv - 文件溯源信息
 * @param argIndex - 参数下标
 * @param analyzeObj - 嵌套对象递归回调
 * @returns {NosqlRiskFinding | null} 风险发现或 null
 */
function analyzeObjectPropertyRisk(
  prop: any,
  argVal: any,
  acceptedTags: Set<string>,
  fileProv: FileNosqlProvenance | undefined,
  argIndex: number,
  analyzeObj: (
    obj: any,
    val: any,
    tags: Set<string>,
    prov: FileNosqlProvenance | undefined,
    idx: number
  ) => NosqlRiskFinding | null
): NosqlRiskFinding | null {
  const keyName = getStaticObjectKeyName(prop.key)
  if (keyName === null) {
    if (!astExprMayCarryRawTaint(prop.key, null, acceptedTags, fileProv, 'operator')) return null
    return {
      kind: 'NoSQLOperatorInjection',
      reason: 'Dynamic computed key from untrusted input in MongoDB/Mongoose query',
      argIndex,
      taintedNode: argVal || prop.key,
      syntheticSourceExpr: prop.key,
    }
  }

  // MongoDB $eq 仅做字面量等值匹配，可将任意对象视为字面值而不解释为查询操作符（CodeQL 同款安全模式）
  if (keyName === '$eq' && prop.value?.type !== 'ObjectExpression') {
    return null
  }
  // 严格读取当前字段的符号值，避免无关兄弟字段或外层对象的污点串扰
  const propValSym = getScopeMember(argVal, keyName) || null
  if (CODE_EXEC_OPERATORS.has(keyName) || REGEX_OPERATORS.has(keyName)) {
    return checkSpecialOperatorProperty(keyName, prop.value, propValSym, acceptedTags, fileProv, argIndex)
  }
  if (prop.value?.type === 'ObjectExpression') {
    return analyzeObj(prop.value, propValSym, acceptedTags, fileProv, argIndex)
  }
  if (!astExprMayCarryRawTaint(prop.value, propValSym, acceptedTags, fileProv, 'operator')) return null
  return {
    kind: 'NoSQLOperatorInjection',
    reason: `Untrusted non-coerced value flows into MongoDB/Mongoose query field "${keyName}"`,
    argIndex,
    taintedNode: propValSym || prop.value,
    syntheticSourceExpr: propValSym ? undefined : prop.value,
  }
}

/**
 * 递归分析 ObjectExpression AST 节点中的 NoSQL 注入风险
 * @param objNode - ObjectExpression AST 节点
 * @param argVal - 运行时对象符号值
 * @param acceptedTags - 标签集合
 * @param fileProv - 文件溯源信息
 * @param argIndex - 参数下标
 * @returns {NosqlRiskFinding | null} 最严重风险发现或 null
 */
function analyzeObjectExpressionRisk(
  objNode: any,
  argVal: any,
  acceptedTags: Set<string>,
  fileProv: FileNosqlProvenance | undefined,
  argIndex: number
): NosqlRiskFinding | null {
  const props = Array.isArray(objNode?.properties) ? objNode.properties : []
  let best: NosqlRiskFinding | null = null
  for (const prop of props) {
    let hit: NosqlRiskFinding | null = null
    if (prop?.type === 'SpreadElement') {
      if (astExprMayCarryRawTaint(prop.argument, argVal, acceptedTags, fileProv, 'operator')) {
        hit = {
          kind: 'NoSQLOperatorInjection',
          reason: 'Spread of untrusted object into MongoDB/Mongoose query allows operator injection',
          argIndex,
          taintedNode: argVal || prop.argument,
          syntheticSourceExpr: prop.argument,
        }
      }
    } else if (prop?.type === 'ObjectProperty') {
      hit = analyzeObjectPropertyRisk(prop, argVal, acceptedTags, fileProv, argIndex, analyzeObjectExpressionRisk)
    }
    if (hit?.kind === 'NoSQLWhereCodeInjection') return hit
    if (hit && !best) best = hit
  }
  return best
}

/**
 * 检查运行时对象符号值内部是否含受污染的 $where/$function/$accumulator/$regex 操作符
 * @param argVal - 运行时对象符号值
 * @param acceptedTags - 标签集合
 * @param argIndex - 参数下标
 * @returns {NosqlRiskFinding | null} 升级后的风险记录或 null
 */
function inspectRuntimeOperatorFields(argVal: any, acceptedTags: Set<string>, argIndex: number): NosqlRiskFinding | null {
  if (!argVal || typeof argVal !== 'object') return null
  for (const op of CODE_EXEC_OPERATORS) {
    const fieldVal = getScopeMember(argVal, op)
    if (fieldVal && isRuntimeValueUnsafe(fieldVal, acceptedTags, false, false)) {
      return {
        kind: 'NoSQLWhereCodeInjection',
        reason: `Untrusted input flows into MongoDB JavaScript execution operator ${op}`,
        argIndex,
        taintedNode: fieldVal,
      }
    }
  }
  for (const op of REGEX_OPERATORS) {
    const fieldVal = getScopeMember(argVal, op)
    if (fieldVal && isRuntimeValueUnsafe(fieldVal, acceptedTags, false, true)) {
      return {
        kind: 'NoSQLRegexInjection',
        reason: 'Untrusted unescaped input flows into MongoDB $regex operator',
        argIndex,
        taintedNode: fieldVal,
      }
    }
  }
  return null
}

/**
 * 判断调用接收者是否通过局部变量表或 `this.<field>` 匹配已确认的 NoSQL 模型
 * @param receiver - callee.object AST 节点
 * @param fileProv - 文件溯源信息
 * @returns {boolean} 是否匹配变量名
 */
function matchesKnownModelVar(receiver: any, fileProv: FileNosqlProvenance | undefined): boolean {
  if (!fileProv) return false
  const exprKey = formatExprKey(receiver)
  if (exprKey && fileProv.modelVars.has(exprKey)) return true
  if (receiver.type === 'Identifier' && fileProv.modelVars.has(receiver.name)) return true
  if (receiver.type === 'MemberAccess' && receiver.object?.type === 'ThisExpression' && receiver.property?.name) {
    return fileProv.modelVars.has(`this.${receiver.property.name}`) || fileProv.modelVars.has(receiver.property.name)
  }
  return false
}

/**
 * 判断调用接收者是否具备明确的 MongoDB/Mongoose/NeDB 溯源
 * @param receiver - callee.object AST 节点
 * @param fclos - 被调闭包符号
 * @param fileProv - 文件溯源信息
 * @param projectProv - 项目级溯源索引
 * @returns {boolean} 是否确认为 NoSQL 接收者
 */
function isConfirmedNosqlReceiver(
  receiver: any,
  fclos: any,
  fileProv: FileNosqlProvenance | undefined,
  projectProv: ProjectNosqlProvenance
): boolean {
  if (!receiver) return false
  if (fileProv && isNosqlFactoryExpression(receiver, fileProv)) return true
  if (receiver.type === 'CallExpression' && receiver.callee?.type === 'MemberAccess' && NOSQL_QUERY_METHODS.has(receiver.callee.property?.name || '')) {
    return isConfirmedNosqlReceiver(receiver.callee.object, null, fileProv, projectProv)
  }
  if (matchesKnownModelVar(receiver, fileProv)) return true
  const fclosFile: string | undefined = fclos?.object?.ast?.node?.loc?.sourcefile || fclos?.ast?.node?.loc?.sourcefile
  const targetProv = fclosFile ? projectProv.byPosix.get(toPosixPath(fclosFile)) : undefined
  return Boolean(targetProv && (targetProv.exportsDefaultModel || targetProv.exportedModels.size > 0))
}

/**
 * 识别 CallExpression 是否为已确认溯源的 NoSQL Sink 调用
 * @param node - CallExpression AST 节点
 * @param fclos - 被调闭包符号
 * @param filePath - 当前文件路径
 * @param projectProv - 项目级溯源索引
 * @returns {NosqlSinkInfo | null} Sink 描述或 null
 */
function matchNosqlSinkCall(
  node: any,
  fclos: any,
  filePath: string,
  projectProv: ProjectNosqlProvenance
): NosqlSinkInfo | null {
  if (node?.callee?.type !== 'MemberAccess') return null
  const methodName: string | undefined = node.callee.property?.name
  const spec = methodName ? NOSQL_QUERY_METHODS.get(methodName) : undefined
  if (!methodName || !spec) return null

  const fileProv = projectProv.files.get(filePath) || projectProv.byPosix.get(toPosixPath(filePath))
  return isConfirmedNosqlReceiver(node.callee.object, fclos, fileProv, projectProv)
    ? { method: methodName, argIndices: spec.argIndices, mode: spec.mode }
    : null
}

/**
 * 评估单个参数下标在给定 Sink 模式下的 NoSQL 注入风险
 * @param argNode - 参数 AST 节点
 * @param argVal - 参数运行时符号值
 * @param sinkInfo - Sink 描述
 * @param idx - 参数下标
 * @param fileProv - 文件溯源信息
 * @param acceptedTags - 标签集合
 * @returns {NosqlRiskFinding | null} 风险发现或 null
 */
function evaluateSingleSinkArg(
  argNode: any,
  argVal: any,
  sinkInfo: NosqlSinkInfo,
  idx: number,
  fileProv: FileNosqlProvenance | undefined,
  acceptedTags: Set<string>
): NosqlRiskFinding | null {
  if (!argNode && !argVal) return null
  if (sinkInfo.mode === 'codeExec') {
    return astExprMayCarryRawTaint(argNode, argVal, acceptedTags, fileProv, 'codeExec')
      ? {
          kind: 'NoSQLWhereCodeInjection',
          reason: `Untrusted input flows into ${sinkInfo.method}() JavaScript execution sink`,
          argIndex: idx,
          taintedNode: argVal || argNode,
        }
      : null
  }
  if (sinkInfo.mode === 'regex') {
    return astExprMayCarryRawTaint(argNode, argVal, acceptedTags, fileProv, 'regex')
      ? {
          kind: 'NoSQLRegexInjection',
          reason: `Untrusted unescaped input flows into ${sinkInfo.method}()`,
          argIndex: idx,
          taintedNode: argVal || argNode,
        }
      : null
  }
  if (argNode?.type === 'ObjectExpression') {
    return analyzeObjectExpressionRisk(argNode, argVal, acceptedTags, fileProv, idx)
  }
  const runtimeOpRisk = inspectRuntimeOperatorFields(argVal, acceptedTags, idx)
  if (runtimeOpRisk) return runtimeOpRisk
  return astExprMayCarryRawTaint(argNode, argVal, acceptedTags, fileProv, 'operator')
    ? {
        kind: 'NoSQLOperatorInjection',
        reason: `Untrusted input flows directly into ${sinkInfo.method}() argument ${idx}`,
        argIndex: idx,
        taintedNode: argVal || argNode,
      }
    : null
}

/**
 * 评估已匹配的 NoSQL Sink 调用是否存在真实注入风险
 * @param node - CallExpression AST 节点
 * @param argValues - 运行时参数值数组
 * @param sinkInfo - Sink 描述
 * @param filePath - 当前文件路径
 * @param projectProv - 项目级溯源索引
 * @param acceptedTags - 标签集合
 * @returns {NosqlRiskFinding | null} 最严重风险发现或 null
 */
function analyzeNosqlCallRisk(
  node: any,
  argValues: any[],
  sinkInfo: NosqlSinkInfo,
  filePath: string,
  projectProv: ProjectNosqlProvenance,
  acceptedTags: Set<string>
): NosqlRiskFinding | null {
  const fileProv = projectProv.files.get(filePath) || projectProv.byPosix.get(toPosixPath(filePath))
  const astArgs = Array.isArray(node.arguments) ? node.arguments : []
  let best: NosqlRiskFinding | null = null
  for (const idx of sinkInfo.argIndices) {
    const hit = evaluateSingleSinkArg(astArgs[idx], argValues[idx], sinkInfo, idx, fileProv, acceptedTags)
    if (hit?.kind === 'NoSQLWhereCodeInjection') return hit
    if (hit && !best) best = hit
  }
  return best
}

/**
 * 判断函数参数列表是否符合 Express/Fastify/Koa HTTP Handler 特征
 * @param fnNode - FunctionDefinition AST 节点
 * @returns {boolean} 是否为 HTTP Handler
 */
function hasHttpHandlerSignature(fnNode: any): boolean {
  const params = Array.isArray(fnNode?.parameters) ? fnNode.parameters : []
  if (params.length === 0) return false
  const p0 = params[0]?.id?.name
  const p1 = params[1]?.id?.name
  const isReqRes =
    (p0 === 'req' || p0 === 'request') && (!p1 || p1 === 'res' || p1 === 'reply' || p1 === 'response' || p1 === 'next')
  return isReqRes || (p0 === 'ctx' && (!p1 || p1 === 'next'))
}

/**
 * 在模块作用域或其父作用域查找函数闭包
 * @param scope - 模块或类作用域
 * @param funcName - 函数名
 * @returns {any | null} 函数闭包或 null
 */
function findFunctionClosure(scope: any, funcName: string): any | null {
  const direct = getScopeMember(scope, funcName)
  if (direct?.vtype === 'fclos') return direct
  const parentMatch = getScopeMember(scope?.parent, funcName)
  return parentMatch?.vtype === 'fclos' ? parentMatch : null
}

/**
 * 创建标准函数调用 EntryPoint
 * @param scopeVal - 函数所属作用域
 * @param fclos - 函数闭包
 * @param filePath - 文件路径
 * @param funcName - 函数名
 * @returns {any} EntryPoint 实例
 */
function makeNosqlEntryPoint(scopeVal: any, fclos: any, filePath: string, funcName: string): any {
  const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
  ep.scopeVal = scopeVal
  ep.entryPointSymVal = fclos
  ep.filePath = toPosixPath(extractRelativePath(filePath, Config.maindir) || filePath)
  ep.functionName = funcName
  ep.attribute = 'HTTP'
  ep.argValues = []
  return ep
}

/**
 * 从类成员或对象属性中提取方法名与 FunctionDefinition
 * @param item - ClassDefinition 成员或 ObjectProperty 节点
 * @returns {{ fnNode: any; methodName: string } | null} 提取结果或 null
 */
function extractHandlerMethodPair(item: any): { fnNode: any; methodName: string } | null {
  if (item?.type === 'FunctionDefinition' && item.id?.name) {
    return { fnNode: item, methodName: item.id.name }
  }
  if (item?.type === 'ObjectProperty' && item.value?.type === 'FunctionDefinition') {
    const methodName = getStaticObjectKeyName(item.key)
    if (methodName) return { fnNode: item.value, methodName }
  }
  return null
}

/**
 * 收集类或对象字面量中符合 HTTP Handler 签名的成员方法入口
 * @param ownerNode - ClassDefinition 或 ObjectExpression AST 节点
 * @param ownerScope - 对应的类或对象作用域
 * @param ownerName - 宿主名
 * @param filePath - 文件路径
 * @param addEp - 入口注册回调
 */
function collectObjectHandlerMethods(
  ownerNode: any,
  ownerScope: any,
  ownerName: string,
  filePath: string,
  addEp: (scopeVal: any, fclos: any, file: string, name: string) => void
): void {
  const items = ownerNode.type === 'ClassDefinition' ? ownerNode.body : ownerNode.properties
  if (!Array.isArray(items) || !ownerScope) return
  for (const item of items) {
    const pair = extractHandlerMethodPair(item)
    if (!pair || !hasHttpHandlerSignature(pair.fnNode)) continue
    const fclos = findFunctionClosure(ownerScope, pair.methodName)
    if (fclos) addEp(ownerScope, fclos, filePath, ownerName ? `${ownerName}.${pair.methodName}` : pair.methodName)
  }
}

/**
 * 注册具名函数或路由回调 Identifier 对应的 HTTP 入口
 * @param moduleScope - 模块作用域
 * @param name - 函数名
 * @param filePath - 文件路径
 * @param addEp - 入口注册回调
 */
function registerNamedHandler(
  moduleScope: any,
  name: string | undefined,
  filePath: string,
  addEp: (scopeVal: any, fclos: any, file: string, name: string) => void
): void {
  if (!name) return
  const fclos = findFunctionClosure(moduleScope, name)
  if (fclos) addEp(fclos.parent || moduleScope, fclos, filePath, name)
}

/**
 * 处理单个容器节点内的子入口扫描
 * @param node - AST 节点
 * @param moduleScope - 模块作用域
 * @param filePath - 文件路径
 * @param addEp - 入口注册回调
 * @param recurse - 递归回调
 */
function walkContainerForEntryPoints(
  node: any,
  moduleScope: any,
  filePath: string,
  addEp: (scopeVal: any, fclos: any, file: string, name: string) => void,
  recurse: (n: any, s: any, f: string, cb: (sv: any, fc: any, fp: string, nm: string) => void) => void
): void {
  if (node.type === 'ExportStatement') recurse(node.argument, moduleScope, filePath, addEp)
  else if (node.type === 'Sequence') recurse(node.expressions, moduleScope, filePath, addEp)
  else if (node.type === 'ExpressionStatement') recurse(node.expression, moduleScope, filePath, addEp)
  else if (node.type === 'AssignmentExpression') recurse(node.right, moduleScope, filePath, addEp)
}

/**
 * 判断函数或变量声明是否需作为 HTTP Handler 入口登记
 * @param node - AST 节点
 * @param moduleScope - 模块作用域
 * @param filePath - 文件路径
 * @param addEp - 入口注册回调
 * @returns {boolean} 是否已作为声明节点处理
 */
function tryRegisterDeclEntryPoint(
  node: any,
  moduleScope: any,
  filePath: string,
  addEp: (scopeVal: any, fclos: any, file: string, name: string) => void
): boolean {
  if (node.type === 'FunctionDefinition') {
    if (hasHttpHandlerSignature(node)) registerNamedHandler(moduleScope, node.id?.name, filePath, addEp)
    return true
  }
  if (node.type === 'VariableDeclaration' && node.init?.type === 'FunctionDefinition') {
    if (hasHttpHandlerSignature(node.init)) registerNamedHandler(moduleScope, node.id?.name, filePath, addEp)
    return true
  }
  if (node.type === 'ClassDefinition' && node.id?.name) {
    collectObjectHandlerMethods(node, getScopeMember(moduleScope, node.id.name), node.id.name, filePath, addEp)
    return true
  }
  return false
}

/**
 * 从对象或模块作用域采集成员方法或路由回调入口
 * @param node - AST 节点
 * @param moduleScope - 模块作用域
 * @param filePath - 文件路径
 * @param addEp - 入口注册回调
 * @returns {boolean} 是否已处理
 */
function tryRegisterRouteOrExportEntryPoint(
  node: any,
  moduleScope: any,
  filePath: string,
  addEp: (scopeVal: any, fclos: any, file: string, name: string) => void
): boolean {
  if (node.type === 'AssignmentExpression' && isModuleExportsAssignment(node) && node.right?.type === 'ObjectExpression') {
    collectObjectHandlerMethods(node.right, moduleScope, '', filePath, addEp)
    return true
  }
  if (node.type === 'AssignmentExpression' && node.right?.type === 'FunctionDefinition' && hasHttpHandlerSignature(node.right)) {
    const expName = getNamedCommonJsExport(node)
    if (expName) {
      registerNamedHandler(moduleScope, expName, filePath, addEp)
      return true
    }
  }
  if (node.type === 'CallExpression' && node.callee?.type === 'MemberAccess' && HTTP_ROUTE_VERBS.has(node.callee.property?.name || '')) {
    for (const arg of (node.arguments || []).slice(1)) {
      if (arg?.type === 'Identifier') registerNamedHandler(moduleScope, arg.name, filePath, addEp)
    }
    return true
  }
  return false
}

/**
 * 递归扫描文件 AST 中的 HTTP Handler 入口点
 * @param node - AST 节点或数组
 * @param moduleScope - 当前模块作用域
 * @param filePath - 文件路径
 * @param addEp - 入口注册回调
 */
function walkEntryPointNode(
  node: any,
  moduleScope: any,
  filePath: string,
  addEp: (scopeVal: any, fclos: any, file: string, name: string) => void
): void {
  if (!node || typeof node !== 'object') return
  if (Array.isArray(node)) {
    node.forEach((child) => walkEntryPointNode(child, moduleScope, filePath, addEp))
    return
  }
  if (tryRegisterDeclEntryPoint(node, moduleScope, filePath, addEp)) return
  if (tryRegisterRouteOrExportEntryPoint(node, moduleScope, filePath, addEp)) return
  walkContainerForEntryPoints(node, moduleScope, filePath, addEp, walkEntryPointNode)
}

/**
 * 自动采集项目中的 HTTP Handler 入口点（含导出对象控制器）
 * @param analyzer - JavaScriptAnalyzer 实例
 * @param projectProv - 项目级溯源索引
 * @returns {any[]} EntryPoint 列表
 */
function collectNosqlEntryPoints(analyzer: any, projectProv: ProjectNosqlProvenance): any[] {
  const entryPoints: any[] = []
  const seen = new Set<string>()
  const modMembers = analyzer?.topScope?.context?.modules?.members
  const fileManager = analyzer?.fileManager || {}

  const addEp = (scopeVal: any, fclos: any, filePath: string, name: string): void => {
    const key = `${toPosixPath(filePath)}::${name}::${fclos?.ast?.node?.loc?.start?.line ?? 0}`
    if (seen.has(key)) return
    seen.add(key)
    entryPoints.push(makeNosqlEntryPoint(scopeVal, fclos, filePath, name))
  }

  for (const filePath of projectProv.files.keys()) {
    const moduleScope = modMembers?.get?.(filePath)
    const astNode = fileManager[filePath]?.astNode || moduleScope?.ast?.node
    if (astNode && moduleScope) {
      walkEntryPointNode(astNode.body, moduleScope, filePath, addEp)
    }
  }
  return entryPoints
}

export {
  analyzeNosqlCallRisk,
  collectNosqlEntryPoints,
  collectProjectNosqlProvenance,
  isExplicitMongoSanitizerCall,
  isPrimitiveCoercionCall,
  isRegexEscapeCall,
  matchNosqlSinkCall,
  toPosixPath,
}
