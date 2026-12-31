const { getLegacyArgValues } = require('../../../engine/analyzer/common/call-args')
const { getCurrentEntryPoint } = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')
const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const Config = require('../../../config')
const completeEntryPoint = require('../common-kit/entry-points-util')
const { markTaintSource } = require('../common-kit/source-util')
const {
  isHttpHandlerClass,
  collectVerifiedHttpHandlerInfo,
  normalizeHttpServerFilePath,
  HTTP_HANDLER_METHODS,
} = require('../../../engine/analyzer/python/httpserver/entrypoint-collector/httpserver-entrypoint')

const HTTP_REQUEST_ATTRS = new Set(['rfile', 'headers', 'path', 'command', 'request_version', 'raw_requestline'])
const RFILE_READ_METHODS = new Set(['read', 'readline', 'readlines'])
const NESTED_SCOPE_NODE_TYPES = new Set(['FunctionDefinition', 'LambdaExpression', 'Lambda', 'ClassDefinition'])
const BRANCH_NODE_TYPES = new Set([
  'IfStatement',
  'TryStatement',
  'WhileStatement',
  'ForStatement',
  'RangeStatement',
  'SwitchStatement',
  'WithStatement',
])
const TERMINATOR_NODE_TYPES = new Set(['ReturnStatement', 'ThrowStatement'])
const SKIP_AST_KEYS = new Set(['loc', '_meta', 'parent'])
const MAX_AST_DEPTH = 64
const MAY_THROW_NODE_TYPES = new Set([
  'ThrowStatement',
  'CallExpression',
  'NewExpression',
  'AwaitExpression',
  'YieldExpression',
])
const MAY_THROW_BINARY_OPS = new Set(['/', '//', '%'])

/**
 * 判断单个非数组 AST 节点是否自身属于可能抛出异常的语法构造
 * @param node AST 节点
 * @returns {boolean} 是否直接可能抛异常
 */
function isDirectMayThrowNode(node: any): boolean {
  if (MAY_THROW_NODE_TYPES.has(node.type)) return true
  if (node.type === 'MemberAccess' && node.computed === true) return true
  return node.type === 'BinaryExpression' && MAY_THROW_BINARY_OPS.has(node.operator)
}

/**
 * 判断单个 AST 节点或其子树是否可能抛出运行时异常（带环与深度保护）
 * 仅对字面量与简单赋值等确定性安全语句返回 false，避免为安全覆盖制造假异常快照
 * @param node AST 节点
 * @param active 当前活动节点集合
 * @param depth 当前递归深度
 * @returns {boolean} 是否可能抛出异常
 */
function nodeMayThrow(node: any, active: Set<any> = new Set(), depth = 0): boolean {
  if (!node || typeof node !== 'object' || depth >= MAX_AST_DEPTH || active.has(node)) return false
  active.add(node)
  try {
    if (Array.isArray(node)) return node.some((item) => nodeMayThrow(item, active, depth + 1))
    if (isDirectMayThrowNode(node)) return true
    if (node.type === 'AssignmentExpression') return nodeMayThrow(node.right, active, depth + 1)
    if (node.type === 'VariableDeclaration') return nodeMayThrow(node.init, active, depth + 1)
    if (NESTED_SCOPE_NODE_TYPES.has(node.type)) return false
    return Object.keys(node).some((key) => !SKIP_AST_KEYS.has(key) && nodeMayThrow(node[key], active, depth + 1))
  } finally {
    active.delete(node)
  }
}

type IndexTarget = 'entry' | 'helper'

interface MethodTaintState {
  selfRebound: boolean
  overwrittenSelfAttrs: Set<string>
  rfileAliases: Set<string>
}

interface HttpHandlerIdentityContext {
  verifiedClassLocKeys: Set<string>
  nonHttpClassLocKeys: Set<string>
}

/**
 * 判断值是否为正整数坐标
 * @param value 待检查值
 * @returns {boolean} 是否为正整数
 */
function isPositiveIntegerCoord(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value > 0
}

/**
 * 生成严格的 4 坐标 span key（sourcefile:startLine:startCol:endLine:endCol）
 * 任意字段缺失、非正整数或起止倒置时返回 null（fail-closed）
 * @param node AST 节点
 * @returns {string | null} 4 坐标 key 或 null
 */
function buildSpanKey(node: any): string | null {
  const sourcefile = node?.loc?.sourcefile
  const start = node?.loc?.start
  const end = node?.loc?.end
  if (typeof sourcefile !== 'string' || sourcefile.length === 0) return null
  if (
    !isPositiveIntegerCoord(start?.line) ||
    !isPositiveIntegerCoord(start?.column) ||
    !isPositiveIntegerCoord(end?.line) ||
    !isPositiveIntegerCoord(end?.column)
  ) {
    return null
  }
  if (end.line < start.line || (end.line === start.line && end.column < start.column)) {
    return null
  }
  return `${normalizeHttpServerFilePath(sourcefile)}:${start.line}:${start.column}:${end.line}:${end.column}`
}

/**
 * 复制单个方法体内的局部污点追踪状态
 * @param state 原状态
 * @returns {MethodTaintState} 克隆状态
 */
function cloneMethodState(state: MethodTaintState): MethodTaintState {
  return {
    selfRebound: state.selfRebound,
    overwrittenSelfAttrs: new Set(state.overwrittenSelfAttrs),
    rfileAliases: new Set(state.rfileAliases),
  }
}

/**
 * 将源状态写回目标状态对象
 * @param target 目标状态
 * @param next 新状态
 */
function assignMethodState(target: MethodTaintState, next: MethodTaintState): void {
  target.selfRebound = next.selfRebound
  target.overwrittenSelfAttrs = new Set(next.overwrittenSelfAttrs)
  target.rfileAliases = new Set(next.rfileAliases)
}

/**
 * 按路径敏感保守原则合并多条可达分支的状态
 * selfRebound: 全分支均重绑才失效
 * overwrittenSelfAttrs: 非重绑分支均安全覆盖才取交集
 * rfileAliases: 任意可达分支仍绑定请求流则取并集
 * @param states 可达分支结束状态列表
 * @returns {MethodTaintState} 合并后的状态
 */
function mergeBranchStates(states: MethodTaintState[]): MethodTaintState {
  if (states.length === 0) {
    return { selfRebound: false, overwrittenSelfAttrs: new Set(), rfileAliases: new Set() }
  }
  const allRebound = states.every((s) => s.selfRebound)
  const rfileAliases = new Set<string>()
  for (const s of states) {
    for (const alias of s.rfileAliases) rfileAliases.add(alias)
  }
  const liveStates = states.filter((s) => !s.selfRebound)
  const overwrittenSelfAttrs = new Set<string>()
  if (liveStates.length > 0) {
    for (const attr of liveStates[0].overwrittenSelfAttrs) {
      if (liveStates.every((s) => s.overwrittenSelfAttrs.has(attr))) {
        overwrittenSelfAttrs.add(attr)
      }
    }
  }
  return { selfRebound: allRebound, overwrittenSelfAttrs, rfileAliases }
}

/**
 * 判定语句或语句块是否无条件以 return / raise 终止（迭代实现，防循环引用与深嵌套栈溢出）
 * @param node AST 节点
 * @returns {boolean} 是否无条件终止
 */
function endsWithTerminator(node: any): boolean {
  const seen = new Set<any>()
  let current = node
  let steps = 0
  while (current && typeof current === 'object' && steps < MAX_AST_DEPTH && !seen.has(current)) {
    seen.add(current)
    steps++
    if (TERMINATOR_NODE_TYPES.has(current.type)) return true
    let stmts: any[] | null = null
    if (Array.isArray(current)) {
      stmts = current
    } else if (current.type === 'ScopedStatement' && Array.isArray(current.body)) {
      stmts = current.body
    }
    if (!stmts || stmts.length === 0) return false
    current = stmts[stmts.length - 1]
  }
  return false
}

/**
 * 判定节点是否为 self.rfile 属性访问
 * @param node AST 节点
 * @returns {boolean} 是否为 self.rfile
 */
function isSelfRfileAccess(node: any): boolean {
  return (
    node?.type === 'MemberAccess' &&
    node.object?.type === 'Identifier' &&
    node.object.name === 'self' &&
    node.property?.name === 'rfile'
  )
}

/**
 * 判定节点是否为 HTTP handler 请求属性访问（self.path / self.headers 等）
 * @param node AST 节点
 * @returns {boolean} 是否匹配 HTTP 请求属性
 */
function isSelfHttpAttrAccess(node: any): boolean {
  return (
    node?.type === 'MemberAccess' &&
    node.object?.type === 'Identifier' &&
    node.object.name === 'self' &&
    typeof node.property?.name === 'string' &&
    HTTP_REQUEST_ATTRS.has(node.property.name)
  )
}

/**
 * 判定表达式是否引用当前未被重绑/覆盖的 HTTP 请求属性或已证实的 rfile 别名（带环与深度保护）
 * @param node AST 节点
 * @param state 当前方法体追踪状态
 * @param active 当前活动节点集合
 * @param depth 当前递归深度
 * @returns {boolean} 是否仍衍生自受污染的 self 属性
 */
function isDerivedFromTaintedSelf(
  node: any,
  state: MethodTaintState,
  active: Set<any> = new Set(),
  depth = 0
): boolean {
  if (!node || typeof node !== 'object' || depth >= MAX_AST_DEPTH || active.has(node)) return false
  active.add(node)
  try {
    if (Array.isArray(node)) return node.some((item) => isDerivedFromTaintedSelf(item, state, active, depth + 1))
    if (NESTED_SCOPE_NODE_TYPES.has(node.type)) return false
    if (isSelfHttpAttrAccess(node)) {
      return !state.selfRebound && !state.overwrittenSelfAttrs.has(node.property.name)
    }
    if (node.type === 'Identifier' && node.name === 'rfile') {
      return state.rfileAliases.has('rfile')
    }
    for (const key of Object.keys(node)) {
      if (SKIP_AST_KEYS.has(key)) continue
      if (isDerivedFromTaintedSelf(node[key], state, active, depth + 1)) return true
    }
    return false
  } finally {
    active.delete(node)
  }
}

/**
 * 处理绑定目标对 self / rfile 的重绑影响（带环与深度保护）
 * @param target 绑定目标 AST 节点
 * @param state 当前方法体追踪状态
 * @param active 当前活动节点集合
 * @param depth 当前递归深度
 */
function applyBindingTargetMutation(
  target: any,
  state: MethodTaintState,
  active: Set<any> = new Set(),
  depth = 0
): void {
  if (!target || typeof target !== 'object' || depth >= MAX_AST_DEPTH || active.has(target)) return
  active.add(target)
  try {
    if (Array.isArray(target)) {
      for (const item of target) applyBindingTargetMutation(item, state, active, depth + 1)
      return
    }
    if (target.type === 'Identifier') {
      if (target.name === 'self') state.selfRebound = true
      if (target.name === 'rfile') state.rfileAliases.delete('rfile')
      return
    }
    if (target.type === 'TupleExpression' || target.type === 'Sequence' || target.type === 'ObjectExpression') {
      applyBindingTargetMutation(target.expressions || target.elements || target.properties, state, active, depth + 1)
    }
  } finally {
    active.delete(target)
  }
}

/**
 * 从 analyzer 的 fileManager 收集 filename -> AST 映射
 * @param analyzer 分析器实例
 * @returns {Record<string, any>} 文件 AST 映射
 */
function collectFilenameAstMap(analyzer: any): Record<string, any> {
  const filenameAstObj: Record<string, any> = {}
  const fileManager = analyzer?.topScope?.context?.files
  if (!fileManager || typeof fileManager !== 'object') return filenameAstObj
  for (const filename of Object.keys(fileManager)) {
    const fileEntry = fileManager[filename]
    if (fileEntry?.astNode) {
      filenameAstObj[filename] = fileEntry.astNode
    }
  }
  return filenameAstObj
}

/**
 * 判定当前活跃入口点是否为已验证 HTTP handler 入口
 * 位置信息完整时严格匹配 verifiedEntryMethodKeys，避免其他框架同名入口误激活 helper
 * @param verifiedEntryMethodKeys 已验证入口方法键集合
 * @returns {boolean} 是否为已验证 HTTP handler 入口
 */
function isActiveHttpEntrypoint(verifiedEntryMethodKeys: Set<string>): boolean {
  const ep = getCurrentEntryPoint()
  if (!ep || typeof ep.functionName !== 'string' || !HTTP_HANDLER_METHODS.includes(ep.functionName)) {
    return false
  }
  const sourcefile = ep.entryPointSymVal?.ast?.node?.loc?.sourcefile ?? ep.filePath
  const startLine = ep.entryPointSymVal?.ast?.node?.loc?.start?.line ?? ep.funcLocStart
  if (typeof sourcefile === 'string' && typeof startLine === 'number') {
    const normFile = normalizeHttpServerFilePath(sourcefile)
    return verifiedEntryMethodKeys.has(`${normFile}:${ep.functionName}:${startLine}`)
  }
  return ep.attribute === 'HTTP'
}

/**
 * Python http.server 框架 taint checker
 * 动态检测 HTTP handler 类并注册入口点，仅在已验证 handler 方法及活跃 HTTP 入口调用的 helper 内标记来源
 */
class HttpServerTaintChecker extends PythonTaintAbstractChecker {
  private registeredHandlerClasses: WeakSet<object> = new WeakSet<object>()

  private handlerMemberAccessSpans: Set<string> = new Set<string>()

  private handlerRfileCallSpans: Set<string> = new Set<string>()

  private helperMemberAccessSpans: Set<string> = new Set<string>()

  private helperRfileCallSpans: Set<string> = new Set<string>()

  private verifiedEntryMethodKeys: Set<string> = new Set<string>()

  private classIdentityContext: HttpHandlerIdentityContext | null = null

  /**
   * 构造 HttpServerTaintChecker 实例
   * @param resultManager 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_httpserver_input')
  }

  /**
   * 初始化：重置实例级跨运行状态，采集已验证 HTTP handler 方法的精确 span，添加 taint tag
   * @param analyzer 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    this.registeredHandlerClasses = new WeakSet<object>()
    this.handlerMemberAccessSpans = new Set<string>()
    this.handlerRfileCallSpans = new Set<string>()
    this.helperMemberAccessSpans = new Set<string>()
    this.helperRfileCallSpans = new Set<string>()
    this.verifiedEntryMethodKeys = new Set<string>()
    this.classIdentityContext = null
    this.addSourceTagForcheckerRuleConfigContent('PYTHON_INPUT', this.checkerRuleConfigContent)

    const filenameAstObj = collectFilenameAstMap(analyzer)
    if (Object.keys(filenameAstObj).length === 0) return
    const info = collectVerifiedHttpHandlerInfo(filenameAstObj)
    this.classIdentityContext = info.identityContext
    this.verifiedEntryMethodKeys = info.verifiedEntryMethodKeys
    for (const methodNode of info.entryMethods) {
      this.indexHandlerMethod(methodNode, 'entry')
    }
    for (const helperNode of info.helperMethods) {
      this.indexHandlerMethod(helperNode, 'helper')
    }
  }

  /**
   * 函数调用后触发：
   * 1. 检测返回值或参数是否是已验证 HTTP handler 类，若是则注册入口点
   * 2. 检测已验证 handler 上下文中的 rfile.read*() 调用，标记返回值为污点来源
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node 调用 AST 节点
   * @param state 当前状态
   * @param info 调用信息
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)

    const { ret, callInfo } = info
    const argvalues = getLegacyArgValues(callInfo)

    if (Config.entryPointMode === 'ONLY_CUSTOM') return

    this.markRfileReadAsSource(node, ret)

    if (ret && (ret.vtype === 'class' || ret.vtype === 'scope')) {
      this.tryRegisterHttpHandlerEntryPoints(analyzer, ret)
    }

    if (argvalues && Array.isArray(argvalues)) {
      for (const arg of argvalues) {
        if (arg && (arg.vtype === 'class' || arg.vtype === 'scope')) {
          this.tryRegisterHttpHandlerEntryPoints(analyzer, arg)
        }
      }
    }
  }

  /**
   * 属性访问触发：仅在已验证 HTTP handler 方法或活跃 HTTP 入口调用的 helper 精确 4 坐标 span 内标记来源
   * @param _analyzer 分析器实例
   * @param _scope 对象作用域
   * @param node MemberAccess AST 节点
   * @param _state 当前状态
   * @param info 访问结果信息
   */
  triggerAtMemberAccess(_analyzer: any, _scope: any, node: any, _state: any, info: any): void {
    if (!info?.res || !this.isHttpRequestBodyAccess(node)) return
    const spanKey = buildSpanKey(node)
    if (!spanKey) return
    const inEntry = this.handlerMemberAccessSpans.has(spanKey)
    const inActiveHelper =
      this.helperMemberAccessSpans.has(spanKey) && isActiveHttpEntrypoint(this.verifiedEntryMethodKeys)
    if (!inEntry && !inActiveHelper) return
    markTaintSource(info.res, { path: node, kind: 'PYTHON_INPUT' })
  }

  /**
   * 索引单个已验证 HTTP handler 方法或辅助方法 AST 中的安全污点读取点（4 坐标 span）
   * @param methodNode FunctionDefinition AST 节点
   * @param target 写入目标集合（entry 或 helper）
   */
  private indexHandlerMethod(methodNode: any, target: IndexTarget): void {
    const body = methodNode?.body?.body ?? methodNode?.body
    if (!body) return
    const state: MethodTaintState = {
      selfRebound: false,
      overwrittenSelfAttrs: new Set<string>(),
      rfileAliases: new Set<string>(),
    }
    this.walkMethodNode(body, state, target, new Set(), 0)
  }

  /**
   * 递归遍历方法体 AST 节点并记录有效的 self 属性访问与 rfile 读取调用（带环与深度保护）
   * @param node AST 节点或数组
   * @param state 当前局部追踪状态
   * @param target 写入目标集合
   * @param active 当前活动节点集合
   * @param depth 当前递归深度
   */
  private walkMethodNode(
    node: any,
    state: MethodTaintState,
    target: IndexTarget,
    active: Set<any>,
    depth: number
  ): void {
    if (!node || typeof node !== 'object' || depth >= MAX_AST_DEPTH || active.has(node)) return
    active.add(node)
    try {
      if (Array.isArray(node)) {
        for (const item of node) this.walkMethodNode(item, state, target, active, depth + 1)
        return
      }
      if (NESTED_SCOPE_NODE_TYPES.has(node.type)) return
      if (this.dispatchSpecialAstNode(node, state, target, active, depth + 1)) return

      for (const key of Object.keys(node)) {
        if (SKIP_AST_KEYS.has(key)) continue
        this.walkMethodNode(node[key], state, target, active, depth + 1)
      }
    } finally {
      active.delete(node)
    }
  }

  /**
   * 分发需特殊语义处理的 AST 节点
   * @param node AST 节点
   * @param state 当前局部追踪状态
   * @param target 写入目标集合
   * @param active 当前活动节点集合
   * @param depth 当前递归深度
   * @returns {boolean} 是否已消费该节点
   */
  private dispatchSpecialAstNode(
    node: any,
    state: MethodTaintState,
    target: IndexTarget,
    active: Set<any>,
    depth: number
  ): boolean {
    if (node.type === 'VariableDeclaration') {
      this.handleVariableDeclaration(node, state, target, active, depth)
      return true
    }
    if (node.type === 'AssignmentExpression') {
      this.handleAssignment(node, state, target, active, depth)
      return true
    }
    if (BRANCH_NODE_TYPES.has(node.type)) {
      this.handleBranchNode(node, state, target, active, depth)
      return true
    }
    if (node.type === 'MemberAccess') {
      this.recordMemberAccessIfTainted(node, state, target)
      this.walkMethodNode(node.object, state, target, active, depth)
      if (node.computed) this.walkMethodNode(node.property, state, target, active, depth)
      return true
    }
    if (node.type === 'CallExpression') {
      this.recordRfileCallIfTainted(node, state, target)
      this.walkMethodNode(node.callee, state, target, active, depth)
      this.walkMethodNode(node.arguments, state, target, active, depth)
      return true
    }
    return false
  }

  /**
   * 处理方法体内的 VariableDeclaration（忽略 uast4py 注入的 self=this 合成声明）
   * @param node VariableDeclaration AST 节点
   * @param state 当前局部追踪状态
   * @param target 写入目标集合
   * @param active 当前活动节点集合
   * @param depth 当前递归深度
   */
  private handleVariableDeclaration(
    node: any,
    state: MethodTaintState,
    target: IndexTarget,
    active: Set<any>,
    depth: number
  ): void {
    const varName = node.id?.name
    if (varName === 'self') {
      if (node.init?.type === 'ThisExpression') return
      this.walkMethodNode(node.init, state, target, active, depth)
      state.selfRebound = true
      return
    }
    this.walkMethodNode(node.init, state, target, active, depth)
    if (varName === 'rfile') this.updateRfileAlias(node.init, state)
  }

  /**
   * 处理方法体内的 AssignmentExpression（跟踪 self 重绑、rfile 别名与 self 属性覆盖）
   * @param node AssignmentExpression AST 节点
   * @param state 当前局部追踪状态
   * @param target 写入目标集合
   * @param active 当前活动节点集合
   * @param depth 当前递归深度
   */
  private handleAssignment(
    node: any,
    state: MethodTaintState,
    target: IndexTarget,
    active: Set<any>,
    depth: number
  ): void {
    this.walkMethodNode(node.right, state, target, active, depth)
    const { left } = node
    if (left?.type === 'Identifier' && left.name === 'self') {
      state.selfRebound = true
      return
    }
    if (left?.type === 'Identifier' && left.name === 'rfile') {
      this.updateRfileAlias(node.right, state)
      return
    }
    if (isSelfHttpAttrAccess(left)) {
      const attr = left.property.name
      if (isDerivedFromTaintedSelf(node.right, state)) state.overwrittenSelfAttrs.delete(attr)
      else state.overwrittenSelfAttrs.add(attr)
      return
    }
    this.walkMethodNode(left, state, target, active, depth)
  }

  /**
   * 处理控制流/异常分支节点，严格兼容 uast4py 的 alternative / RangeStatement / TryStatement
   * @param node 分支 AST 节点
   * @param state 当前局部追踪状态
   * @param target 写入目标集合
   * @param active 当前活动节点集合
   * @param depth 当前递归深度
   */
  private handleBranchNode(
    node: any,
    state: MethodTaintState,
    target: IndexTarget,
    active: Set<any>,
    depth: number
  ): void {
    if (node.type === 'IfStatement') {
      this.handleIfStatement(node, state, target, active, depth)
      return
    }
    if (node.type === 'TryStatement') {
      this.handleTryStatement(node, state, target, active, depth)
      return
    }
    if (node.type === 'WithStatement') {
      if (node.right) this.walkMethodNode(node.right, state, target, active, depth)
      applyBindingTargetMutation(node.left, state)
      applyBindingTargetMutation(node.variable, state)
      if (node.body) this.walkMethodNode(node.body, state, target, active, depth)
      return
    }
    this.handleLoopOrSwitch(node, state, target, active, depth)
  }

  /**
   * 处理 IfStatement（兼容 alternative 与 alternate，并按可达路径合并状态）
   * @param node IfStatement AST 节点
   * @param state 当前局部追踪状态
   * @param target 写入目标集合
   * @param active 当前活动节点集合
   * @param depth 当前递归深度
   */
  private handleIfStatement(
    node: any,
    state: MethodTaintState,
    target: IndexTarget,
    active: Set<any>,
    depth: number
  ): void {
    if (node.test) this.walkMethodNode(node.test, state, target, active, depth)
    const continuing: MethodTaintState[] = []

    const thenState = cloneMethodState(state)
    if (node.consequent) this.walkMethodNode(node.consequent, thenState, target, active, depth)
    if (!endsWithTerminator(node.consequent)) continuing.push(thenState)

    const elseNode = node.alternative ?? node.alternate
    const elseState = cloneMethodState(state)
    if (elseNode) {
      this.walkMethodNode(elseNode, elseState, target, active, depth)
      if (!endsWithTerminator(elseNode)) continuing.push(elseState)
    } else {
      continuing.push(elseState)
    }

    if (continuing.length > 0) assignMethodState(state, mergeBranchStates(continuing))
  }

  /**
   * 规范化提取 TryStatement 的 except handler 列表
   * @param node TryStatement AST 节点
   * @returns {any[]} handler 数组
   */
  private getTryHandlers(node: any): any[] {
    if (Array.isArray(node.handlers)) return node.handlers
    if (node.handler) return [node.handler]
    return []
  }

  /**
   * 展开语句块为顺序语句列表
   * @param body AST 语句或 ScopedStatement
   * @returns {any[]} 语句数组
   */
  private flattenBlockStatements(body: any): any[] {
    if (Array.isArray(body)) return body
    if (body?.type === 'ScopedStatement' && Array.isArray(body.body)) return body.body
    return body ? [body] : []
  }

  /**
   * 顺序遍历 try 语句体，仅在可能抛出异常或 return 退出点记录快照供 except/finally 汇合
   * @param body try 语句体
   * @param tryState 初始 try 状态（将被原地更新）
   * @param target 写入目标集合
   * @param active 当前活动节点集合
   * @param depth 当前递归深度
   * @returns {MethodTaintState[]} 可能发生异常/提前退出时的状态快照列表
   */
  private walkTryBodyWithSnapshots(
    body: any,
    tryState: MethodTaintState,
    target: IndexTarget,
    active: Set<any>,
    depth: number
  ): MethodTaintState[] {
    const snapshots: MethodTaintState[] = []
    for (const stmt of this.flattenBlockStatements(body)) {
      if (nodeMayThrow(stmt)) snapshots.push(cloneMethodState(tryState))
      this.walkMethodNode(stmt, tryState, target, active, depth)
      if (stmt?.type === 'ReturnStatement') snapshots.push(cloneMethodState(tryState))
    }
    return snapshots
  }

  /**
   * 处理 TryStatement：保留 try 中间状态供 except 使用，并对所有退出路径应用 finalizer
   * @param node TryStatement AST 节点
   * @param state 当前局部追踪状态
   * @param target 写入目标集合
   * @param active 当前活动节点集合
   * @param depth 当前递归深度
   */
  private handleTryStatement(
    node: any,
    state: MethodTaintState,
    target: IndexTarget,
    active: Set<any>,
    depth: number
  ): void {
    const continuing: MethodTaintState[] = []
    const tryState = cloneMethodState(state)
    const snapshots = this.walkTryBodyWithSnapshots(node.body, tryState, target, active, depth)
    const allExitStates: MethodTaintState[] = [cloneMethodState(tryState), ...snapshots]
    if (!endsWithTerminator(node.body)) continuing.push(tryState)

    const exceptEntry = mergeBranchStates(snapshots)
    for (const h of this.getTryHandlers(node)) {
      if (!h) continue
      const hState = cloneMethodState(exceptEntry)
      if (h.parameter) applyBindingTargetMutation(h.parameter, hState)
      if (h.body) this.walkMethodNode(h.body, hState, target, active, depth)
      allExitStates.push(cloneMethodState(hState))
      if (!endsWithTerminator(h.body)) continuing.push(hState)
    }

    const afterTry = continuing.length > 0 ? mergeBranchStates(continuing) : mergeBranchStates(allExitStates)
    if (node.finalizer) {
      const finState = mergeBranchStates(allExitStates)
      this.walkMethodNode(node.finalizer, finState, target, active, depth)
      if (continuing.length > 0) this.walkMethodNode(node.finalizer, afterTry, target, active, depth)
      else assignMethodState(afterTry, finState)
    }
    assignMethodState(state, afterTry)
  }

  /**
   * 处理循环（While/For/Range）与 SwitchStatement（零次迭代快照先于循环目标绑定）
   * @param node 分支 AST 节点
   * @param state 当前局部追踪状态
   * @param target 写入目标集合
   * @param active 当前活动节点集合
   * @param depth 当前递归深度
   */
  private handleLoopOrSwitch(
    node: any,
    state: MethodTaintState,
    target: IndexTarget,
    active: Set<any>,
    depth: number
  ): void {
    for (const key of ['test', 'init', 'iter', 'right', 'discriminant']) {
      if (node[key]) this.walkMethodNode(node[key], state, target, active, depth)
    }
    const zeroIterState = cloneMethodState(state)
    const continuing: MethodTaintState[] = [zeroIterState]
    if (node.body) {
      const bodyState = cloneMethodState(state)
      applyBindingTargetMutation(node.left, bodyState)
      applyBindingTargetMutation(node.variable, bodyState)
      applyBindingTargetMutation(node.key, bodyState)
      applyBindingTargetMutation(node.value, bodyState)
      this.walkMethodNode(node.body, bodyState, target, active, depth)
      continuing.push(bodyState)
    }
    if (Array.isArray(node.cases)) {
      for (const c of node.cases) {
        const caseState = cloneMethodState(state)
        this.walkMethodNode(c, caseState, target, active, depth)
        continuing.push(caseState)
      }
    }
    assignMethodState(state, mergeBranchStates(continuing))
  }

  /**
   * 根据右值更新 rfile 局部别名追踪
   * @param rhs 赋值右值 AST 节点
   * @param state 当前局部追踪状态
   */
  private updateRfileAlias(rhs: any, state: MethodTaintState): void {
    if (isSelfRfileAccess(rhs) && !state.selfRebound && !state.overwrittenSelfAttrs.has('rfile')) {
      state.rfileAliases.add('rfile')
    } else {
      state.rfileAliases.delete('rfile')
    }
  }

  /**
   * 若 MemberAccess 在当前状态下仍指向未覆盖的 HTTP 请求属性，则记录其 4 坐标 span
   * @param node MemberAccess AST 节点
   * @param state 当前局部追踪状态
   * @param target 写入目标集合
   */
  private recordMemberAccessIfTainted(node: any, state: MethodTaintState, target: IndexTarget): void {
    if (!this.isHttpRequestBodyAccess(node)) return
    if (state.selfRebound || state.overwrittenSelfAttrs.has(node.property.name)) return
    const spanKey = buildSpanKey(node)
    if (!spanKey) return
    if (target === 'entry') this.handlerMemberAccessSpans.add(spanKey)
    else this.helperMemberAccessSpans.add(spanKey)
  }

  /**
   * 若 CallExpression 为已证实的 rfile.read/readline/readlines 调用，则记录其 4 坐标 span
   * @param node CallExpression AST 节点
   * @param state 当前局部追踪状态
   * @param target 写入目标集合
   */
  private recordRfileCallIfTainted(node: any, state: MethodTaintState, target: IndexTarget): void {
    if (!this.isRfileReadCall(node)) return
    const obj = node.callee.object
    const validSelfRfile = isSelfRfileAccess(obj) && !state.selfRebound && !state.overwrittenSelfAttrs.has('rfile')
    const validAliasRfile = obj?.type === 'Identifier' && obj.name === 'rfile' && state.rfileAliases.has('rfile')
    if (!validSelfRfile && !validAliasRfile) return
    const spanKey = buildSpanKey(node)
    if (!spanKey) return
    if (target === 'entry') this.handlerRfileCallSpans.add(spanKey)
    else this.helperRfileCallSpans.add(spanKey)
  }

  /**
   * 判定 CallExpression 是否匹配 self.rfile.read*() 或 rfile.read*()
   * @param node CallExpression AST 节点
   * @returns {boolean} 是否匹配 rfile 读取调用形态
   */
  private isRfileReadCall(node: any): boolean {
    if (!node || node.type !== 'CallExpression') return false
    const { callee } = node
    if (callee?.type !== 'MemberAccess') return false
    const methodName = callee.property?.name
    if (typeof methodName !== 'string' || !RFILE_READ_METHODS.has(methodName)) return false
    const obj = callee.object
    return isSelfRfileAccess(obj) || (obj?.type === 'Identifier' && obj.name === 'rfile')
  }

  /**
   * 检测 rfile.read*() 调用并标记返回值为污点来源（仅限已验证 span）
   * @param node CallExpression AST 节点
   * @param ret 调用返回值符号
   */
  private markRfileReadAsSource(node: any, ret: any): void {
    if (!ret || !this.isRfileReadCall(node)) return
    const spanKey = buildSpanKey(node)
    if (!spanKey) return
    const inEntry = this.handlerRfileCallSpans.has(spanKey)
    const inActiveHelper =
      this.helperRfileCallSpans.has(spanKey) && isActiveHttpEntrypoint(this.verifiedEntryMethodKeys)
    if (!inEntry && !inActiveHelper) return
    markTaintSource(ret, { path: node, kind: 'PYTHON_INPUT' })
  }

  /**
   * 检测属性访问是否是 HTTP 请求相关属性（如 self.headers、self.path 等）
   * @param node MemberAccess AST 节点
   * @returns {boolean} 是否匹配 HTTP 请求属性形态
   */
  private isHttpRequestBodyAccess(node: any): boolean {
    return isSelfHttpAttrAccess(node)
  }

  /**
   * 尝试将已验证 HTTP handler 类的 do_* 方法注册为入口点并索引其安全 span
   * @param analyzer 分析器实例
   * @param cls 类符号值
   */
  private tryRegisterHttpHandlerEntryPoints(analyzer: any, cls: any): void {
    if (!isHttpHandlerClass(cls, this.classIdentityContext)) return
    if (this.registeredHandlerClasses.has(cls)) return
    this.registeredHandlerClasses.add(cls)

    const classValue = cls.value?.value || cls.value || {}
    for (const methodName of HTTP_HANDLER_METHODS) {
      const fclos = classValue[methodName]
      if (!fclos?.ast?.node) continue
      this.registerSingleHandlerMethod(analyzer, cls, fclos)
    }
  }

  /**
   * 注册单个 HTTP handler 方法入口点；先完成 ep 校验，成功后再索引 span
   * @param analyzer 分析器实例
   * @param cls 类符号值
   * @param fclos 方法符号值
   */
  private registerSingleHandlerMethod(analyzer: any, cls: any, fclos: any): void {
    const ep = completeEntryPoint(fclos)
    if (!ep) return

    ep.funcReceiverType = cls.ast?.node?.id?.name || cls.sid || 'Handler'
    const isDuplicate = analyzer.entryPoints.some(
      (existing: any) =>
        existing.functionName === ep.functionName &&
        existing.filePath === ep.filePath &&
        existing.funcReceiverType === ep.funcReceiverType
    )
    if (!isDuplicate) {
      analyzer.entryPoints.push(ep)
    }

    const methodNode = fclos.ast.fdef || fclos.ast.node
    const sourcefile = methodNode?.loc?.sourcefile || ep.filePath
    const startLine = methodNode?.loc?.start?.line
    if (typeof sourcefile === 'string' && typeof startLine === 'number') {
      this.verifiedEntryMethodKeys.add(`${normalizeHttpServerFilePath(sourcefile)}:${ep.functionName}:${startLine}`)
    }
    this.indexHandlerMethod(methodNode, 'entry')
  }
}

module.exports = HttpServerTaintChecker
