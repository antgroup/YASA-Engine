const { extractRelativePath } = require('../../../../../util/file-util')
const { entryPointAndSourceAtSameTime } = require('../../../../../config')
const { findSourceOfFuncParam } = require('../../common/entrypoint-collector/python-entrypoint-source')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const {
  isRequestAttributeAccess,
  registerPreparedBodyRead,
  tornadoSourceAPIs,
} = require('../../../../../checker/taint/python/tornado-util')

interface ASTObject {
  body?: any[]
  [key: string]: any
}

interface FilenameAstMap {
  [filename: string]: ASTObject
}

interface ClassInfo {
  node: ASTObject
  className: string
  superNames: string[]
}

type UastNode = Record<string, unknown>

type MemberAccessNode = UastNode & {
  type: 'MemberAccess'
  object: UastNode
  property: UastNode & { name: string }
}

function isUastNode(value: unknown): value is UastNode {
  return typeof value === 'object' && value !== null
}

function hasType(node: unknown, type: string): node is UastNode & { type: string } {
  return isUastNode(node) && node.type === type
}

function isSelfAttributeAccess(node: unknown): node is MemberAccessNode {
  return (
    hasType(node, 'MemberAccess') &&
    hasType(node.object, 'Identifier') &&
    node.object.name === 'self' &&
    hasType(node.property, 'Identifier') &&
    typeof node.property.name === 'string'
  )
}

/**
 * Check whether an AST node calls a Tornado request source method on self.
 * @param node - Candidate UAST node.
 * @returns {boolean} True when node is a self.<sourceAPI>(...) call expression.
 */
function isTornadoSourceCall(node: UastNode): boolean {
  return (
    node.type === 'CallExpression' &&
    isSelfAttributeAccess(node.callee) &&
    tornadoSourceAPIs.has(node.callee.property.name)
  )
}

/**
 * Check whether an expression derives from a Tornado request attribute or source API call.
 * @param node - Expression AST node assigned in prepare().
 * @param visited - Set of already-visited AST nodes to guard against cycles.
 * @returns {boolean} True when the expression contains a request attribute or self source API call.
 */
function isRequestDerivedExpression(node: unknown, visited: Set<UastNode> = new Set()): boolean {
  if (!isUastNode(node) || visited.has(node)) return false
  visited.add(node)
  if (isRequestAttributeAccess(node) || isTornadoSourceCall(node)) return true
  if (node.type === 'CallExpression') {
    const args = Array.isArray(node.arguments) ? node.arguments : []
    return args.some((arg) => isRequestDerivedExpression(arg, visited)) || isRequestDerivedExpression(node.callee, visited)
  }
  if (node.type === 'MemberAccess') return isRequestDerivedExpression(node.object, visited)
  if (node.type === 'AwaitExpression' || node.type === 'UnaryExpression') return isRequestDerivedExpression(node.argument, visited)
  if (node.type === 'BinaryExpression') {
    return isRequestDerivedExpression(node.left, visited) || isRequestDerivedExpression(node.right, visited)
  }
  return false
}

function isNestedScopeNode(node: UastNode): boolean {
  return ['FunctionDefinition', 'Lambda', 'LambdaExpression', 'ClassDefinition'].includes(node.type as string)
}

function unwrapTopLevelExpressionStatement(node: unknown): unknown {
  if (!hasType(node, 'ExpressionStatement')) return node
  return node.expression
}

function isAstChildKey(key: string): boolean {
  return key !== 'parent' && key !== 'loc' && key !== '_meta'
}

/**
 * Return child statements when a node represents a block wrapper (ScopedStatement or Sequence).
 * @param node - Candidate AST node.
 * @returns {unknown[] | null} Statement array when node is a block wrapper, otherwise null.
 */
function getBlockStatements(node: unknown): unknown[] | null {
  if (hasType(node, 'ScopedStatement') && Array.isArray(node.body)) return node.body
  if (hasType(node, 'Sequence') && Array.isArray(node.expressions)) return node.expressions
  return null
}

/**
 * Return child statements for a method body (supporting raw arrays in synthetic ASTs).
 * @param body - Method body AST node or array.
 * @returns {unknown[] | null} Statement array when present, otherwise null.
 */
function getMethodStatements(body: unknown): unknown[] | null {
  if (Array.isArray(body)) return body
  return getBlockStatements(body)
}

/**
 * Collect reads of still-active prepared self attributes inside an expression subtree.
 * @param node - Expression AST node to walk.
 * @param activeAttrs - Prepared attributes not yet overwritten in the current path.
 * @param visit - Callback invoked for each matching self attribute read node.
 * @param visited - Cycle guard for AST traversal.
 */
function collectExpressionReads(
  node: unknown,
  activeAttrs: Set<string>,
  visit: (memberAccess: MemberAccessNode) => void,
  visited: Set<UastNode> = new Set(),
): void {
  if (!isUastNode(node) || visited.has(node) || isNestedScopeNode(node)) return
  visited.add(node)
  if (isSelfAttributeAccess(node) && activeAttrs.has(node.property.name)) visit(node)
  for (const [key, value] of Object.entries(node)) {
    if (!isAstChildKey(key) || (node.type === 'AssignmentExpression' && key === 'left')) continue
    if (Array.isArray(value)) {
      for (const item of value) collectExpressionReads(item, activeAttrs, visit, visited)
    } else {
      collectExpressionReads(value, activeAttrs, visit, visited)
    }
  }
}

/**
 * Update active prepared attributes after an unconditional assignment statement.
 * @param statement - AssignmentExpression node whose RHS has already been visited.
 * @param activeAttrs - Prepared attributes currently active in this sequential block.
 */
function applyTopLevelAssignment(statement: UastNode, activeAttrs: Set<string>): void {
  if (statement.type !== 'AssignmentExpression' || statement.operator !== '=') return
  if (hasType(statement.left, 'Identifier') && statement.left.name === 'self') {
    activeAttrs.clear()
    return
  }
  if (isSelfAttributeAccess(statement.left) && !isRequestDerivedExpression(statement.right)) {
    activeAttrs.delete(statement.left.property.name)
  }
}

/**
 * Walk an IfStatement, merging active prepared attributes across all reachable branches (may-union).
 * @param statement - IfStatement node (uast4py `alternative` or ESTree `alternate`).
 * @param activeAttrs - Mutable set of prepared attributes active before and updated after the branch.
 * @param visit - Callback invoked for each matching self attribute read node.
 * @param visited - Cycle guard across AST nodes.
 * @param walkBlock - Callback that recursively walks a branch statement list.
 */
function collectIfStatementReads(
  statement: UastNode,
  activeAttrs: Set<string>,
  visit: (memberAccess: MemberAccessNode) => void,
  visited: Set<UastNode>,
  walkBlock: (stmts: unknown[], attrs: Set<string>) => void,
): void {
  collectExpressionReads(statement.test, activeAttrs, visit, visited)
  const thenAttrs = new Set(activeAttrs)
  if (statement.consequent !== undefined && statement.consequent !== null) {
    const thenBlock = getBlockStatements(statement.consequent)
    walkBlock(thenBlock ?? [statement.consequent], thenAttrs)
  }
  const altNode = statement.alternative ?? statement.alternate
  let exitAttrs: Set<string>
  if (altNode === undefined || altNode === null) {
    // Without an else branch, the fallthrough path keeps pre-branch activeAttrs.
    exitAttrs = new Set([...activeAttrs, ...thenAttrs])
  } else {
    const elseAttrs = new Set(activeAttrs)
    const elseBlock = getBlockStatements(altNode)
    walkBlock(elseBlock ?? [altNode], elseAttrs)
    exitAttrs = new Set([...thenAttrs, ...elseAttrs])
  }
  for (const attr of [...activeAttrs]) {
    if (!exitAttrs.has(attr)) activeAttrs.delete(attr)
  }
}

/**
 * Walk a single statement's child blocks and expressions with branch-isolated invalidation.
 * @param statement - Non-assignment statement node.
 * @param activeAttrs - Prepared attributes active before entering child blocks.
 * @param visit - Callback invoked for each matching self attribute read node.
 * @param visited - Cycle guard across AST nodes.
 * @param walkBlock - Callback that recursively walks a nested statement list.
 */
function collectBranchChildren(
  statement: UastNode,
  activeAttrs: Set<string>,
  visit: (memberAccess: MemberAccessNode) => void,
  visited: Set<UastNode>,
  walkBlock: (stmts: unknown[], attrs: Set<string>) => void,
): void {
  if (hasType(statement, 'IfStatement')) {
    collectIfStatementReads(statement, activeAttrs, visit, visited, walkBlock)
    return
  }
  if (isSelfAttributeAccess(statement)) {
    collectExpressionReads(statement, activeAttrs, visit, visited)
    return
  }
  for (const [key, value] of Object.entries(statement)) {
    if (!isAstChildKey(key) || (!isUastNode(value) && !Array.isArray(value))) continue
    const block = getBlockStatements(value)
    if (block) {
      walkBlock(block, new Set(activeAttrs))
    } else {
      collectExpressionReads(value, activeAttrs, visit, visited)
    }
  }
}

/**
 * Walk a sequential statement list, honoring assignment order and isolating branch/nested scopes.
 * @param statements - Ordered statements in a method or block body.
 * @param activeAttrs - Mutable set of prepared attributes active for this sequential block.
 * @param visit - Callback invoked for each matching self attribute read node.
 * @param visited - Cycle guard across AST nodes.
 */
function collectStatementListReads(
  statements: unknown[],
  activeAttrs: Set<string>,
  visit: (memberAccess: MemberAccessNode) => void,
  visited: Set<UastNode> = new Set(),
): void {
  for (const rawStatement of statements) {
    const statement = unwrapTopLevelExpressionStatement(rawStatement)
    if (!isUastNode(statement) || visited.has(statement) || isNestedScopeNode(statement)) continue
    const nestedBlock = getBlockStatements(statement)
    if (nestedBlock) {
      visited.add(statement)
      collectStatementListReads(nestedBlock, new Set(activeAttrs), visit, visited)
      continue
    }
    if (statement.type === 'AssignmentExpression') {
      visited.add(statement)
      collectExpressionReads(statement.right, activeAttrs, visit, visited)
      applyTopLevelAssignment(statement, activeAttrs)
      continue
    }
    if (isSelfAttributeAccess(statement)) {
      collectExpressionReads(statement, activeAttrs, visit, visited)
      continue
    }
    visited.add(statement)
    collectBranchChildren(statement, activeAttrs, visit, visited, (stmts, attrs) => {
      collectStatementListReads(stmts, attrs, visit, visited)
    })
  }
}

function getTopLevelPrepareStatements(body: unknown): unknown[] {
  const block = getMethodStatements(body)
  return block ? block.map(unwrapTopLevelExpressionStatement) : []
}

function registerPreparedBodyAttributeReads(classNode: ASTObject): void {
  const classBody = Array.isArray(classNode.body) ? classNode.body : []
  const prepareMethod = classBody.find(
    (member: unknown) => hasType(member, 'FunctionDefinition') && hasType(member.id, 'Identifier') && member.id.name === 'prepare'
  )
  if (!prepareMethod) return

  const bodyAttributes = new Map<string, boolean>()
  for (const statement of getTopLevelPrepareStatements(prepareMethod.body)) {
    if (!hasType(statement, 'AssignmentExpression') || statement.operator !== '=') continue
    if (isSelfAttributeAccess(statement.left)) {
      bodyAttributes.set(statement.left.property.name, isRequestDerivedExpression(statement.right))
    }
  }
  const preparedAttributes = new Set(
    [...bodyAttributes].filter(([, isBodyDerived]) => isBodyDerived).map(([attribute]) => attribute)
  )
  if (preparedAttributes.size === 0) return

  for (const member of classBody) {
    if (!hasType(member, 'FunctionDefinition') || member === prepareMethod) continue
    const methodStatements = getMethodStatements(member.body)
    if (!methodStatements) continue
    collectStatementListReads(methodStatements, new Set(preparedAttributes), (node) => {
      registerPreparedBodyRead(node)
    })
  }
}

// Tornado RequestHandler 基类名（同时识别 Identifier 与 MemberAccess 末端 property name）
const TORNADO_HANDLER_BASE_NAMES = ['RequestHandler']

// Tornado handler 暴露的 HTTP 方法 + 生命周期 hook（覆盖 source 入口；不含 initialize/__init__ 避免污染构造路径）
const TORNADO_HTTP_METHODS = [
  'get',
  'post',
  'put',
  'delete',
  'patch',
  'head',
  'options',
  'prepare',
  'on_finish',
]

const MAX_INHERITANCE_DEPTH = 10

/**
 * 提取 supers 节点中的"父类标识符"
 * 兼容两种形态：
 *   - Identifier：父类直接引用（`class X(RequestHandler)`）
 *   - MemberAccess：父类带前缀（`class X(tornado.web.RequestHandler)`，取末端 property.name）
 */
function extractSuperName(superNode: any): string | null {
  if (!superNode || typeof superNode !== 'object') return null
  if (superNode.type === 'Identifier' && typeof superNode.name === 'string') {
    return superNode.name
  }
  if (superNode.type === 'MemberAccess' && typeof superNode.property?.name === 'string') {
    return superNode.property.name
  }
  return null
}

/**
 * 收集顶层 ClassDefinition（路由表 Application([...]) 引用的均为顶层类，bkimageanalyze 全部命中）
 */
function collectTopLevelClassDefinitions(ast: ASTObject): ClassInfo[] {
  const result: ClassInfo[] = []
  const body = Array.isArray(ast.body) ? ast.body : []
  for (const node of body) {
    if (node.type !== 'ClassDefinition' || !node.id?.name || !Array.isArray(node.supers)) continue
    const superNames: string[] = node.supers
      .map((s: any) => extractSuperName(s))
      .filter((n: string | null): n is string => n !== null)
    result.push({ node, className: node.id.name, superNames })
  }
  return result
}

/**
 * 跨文件构建顶层类继承图
 */
function buildInheritanceMap(filenameAstObj: FilenameAstMap): Map<string, Set<string>> {
  const inheritanceMap = new Map<string, Set<string>>()
  for (const filename in filenameAstObj) {
    const ast = filenameAstObj[filename]
    if (!ast) continue
    const topClasses = collectTopLevelClassDefinitions(ast)
    for (const { className, superNames } of topClasses) {
      if (!inheritanceMap.has(className)) {
        inheritanceMap.set(className, new Set())
      }
      const parents = inheritanceMap.get(className)!
      for (const s of superNames) {
        parents.add(s)
      }
    }
  }
  return inheritanceMap
}

/**
 * 递归判定 className 是否（直接/间接）继承自 Tornado RequestHandler
 */
function isTornadoHandlerSubclass(
  className: string,
  inheritanceMap: Map<string, Set<string>>,
  visited?: Set<string>
): boolean {
  if (TORNADO_HANDLER_BASE_NAMES.includes(className)) return true
  if (!visited) visited = new Set()
  if (visited.has(className) || visited.size >= MAX_INHERITANCE_DEPTH) return false
  visited.add(className)
  const parents = inheritanceMap.get(className)
  if (!parents) return false
  for (const parent of parents) {
    if (isTornadoHandlerSubclass(parent, inheritanceMap, visited)) return true
  }
  return false
}

/**
 * 把 handler 类内的 HTTP 方法 / 生命周期 hook 注册为 entrypoint
 */
function registerHandlerMethods(
  classNode: any,
  filename: string,
  shortFileName: string,
  entryPointArray: any[],
  entryPointSourceArray: any[]
): void {
  const classBody = Array.isArray(classNode.body) ? classNode.body : []
  for (const member of classBody) {
    if (member.type !== 'FunctionDefinition' || !member.id?.name || !member.parameters) continue
    const methodName: string = member.id.name
    if (!TORNADO_HTTP_METHODS.includes(methodName)) continue

    const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    entryPoint.filePath = shortFileName
    entryPoint.functionName = methodName
    entryPoint.attribute = 'HTTP'
    // 携带函数定义行号，用于精确匹配 overloaded 同名方法
    entryPoint.funcLocStart = member.loc?.start?.line as number | undefined
    entryPoint.funcLocEnd = member.loc?.end?.line as number | undefined
    // Tornado handler 方法被自定义装饰器包裹时，引擎 executeCallWithDecorators 执行 wrapper
    // 而非原始方法体，导致 self.request.body 等 source 从未触发。
    // 标记 skipDecorators 让入口点执行时直接跳过装饰器。
    if (member._meta?.decorators?.length > 0) {
      entryPoint.skipDecorators = true
    }
    entryPointArray.push(entryPoint)

    if (entryPointAndSourceAtSameTime) {
      const paramSourceArray = findSourceOfFuncParam(filename, methodName, member, null)
      if (paramSourceArray) {
        entryPointSourceArray.push(...paramSourceArray)
      }
    }
  }
}

/**
 * Tornado entrypoint 预收集器
 * 静态扫描所有继承自 tornado.web.RequestHandler 的类，把 HTTP 方法注册为入口；
 * source 由 tornado-taint-checker.ts 在符号执行阶段对 self.request.* 与 get_argument(...) 标记，本收集器不重复处理。
 *
 * @param filenameAstObj
 * @param dir
 */
function findTornadoEntryPointAndSource(
  filenameAstObj: FilenameAstMap,
  dir: string
): { tornadoEntryPointArray: any[]; tornadoEntryPointSourceArray: any[] } {
  const tornadoEntryPointArray: any[] = []
  const tornadoEntryPointSourceArray: any[] = []

  const inheritanceMap = buildInheritanceMap(filenameAstObj)

  for (const filename in filenameAstObj) {
    const ast = filenameAstObj[filename]
    if (!ast) continue
    const shortFileName = extractRelativePath(filename, dir)
    const topClasses = collectTopLevelClassDefinitions(ast)
    for (const { className, node } of topClasses) {
      // 跳过 RequestHandler 本身（仅出现在 tornado SDK 自身代码场景）
      if (TORNADO_HANDLER_BASE_NAMES.includes(className)) continue
      if (!isTornadoHandlerSubclass(className, inheritanceMap)) continue
      registerPreparedBodyAttributeReads(node)
      registerHandlerMethods(node, filename, shortFileName, tornadoEntryPointArray, tornadoEntryPointSourceArray)
    }
  }

  return { tornadoEntryPointArray, tornadoEntryPointSourceArray }
}

export = {
  findTornadoEntryPointAndSource,
  _testOnly: {
    registerPreparedBodyAttributeReads,
  },
}
