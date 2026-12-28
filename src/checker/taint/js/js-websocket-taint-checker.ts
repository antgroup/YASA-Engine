const path = require('path')
const JsTaintChecker = require('./js-taint-checker')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const Config = require('../../../config')
const Constant = require('../../../util/constant')
const IntroduceTaint = require('../common-kit/source-util')
const FullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')

const CHECKER_ID = 'taint_flow_js_websocket_input'
const TAINT_TAG_NAME = 'JS_INPUT'

const AST_IDENTIFIER = 'Identifier'
const AST_MEMBER_ACCESS = 'MemberAccess'
const AST_CALL_EXPRESSION = 'CallExpression'
const AST_COMPILE_UNIT = 'CompileUnit'

const JS_RULE_FALLBACK_CHECKER_IDS = new Set([
  'taint_flow_js_input',
  'taint_flow_express_input',
  'taint_flow_egg_input',
])

const WS_PKG_NAMES = new Set(['ws'])
const SOCKETIO_PKG_NAMES = new Set(['socket.io'])

const WS_CTOR_PROPS = new Set(['WebSocketServer', 'Server'])
const SOCKETIO_CTOR_PROPS = new Set(['Server'])

const EVENT_REGISTER_METHODS = new Set(['on', 'addListener', 'once'])
const WS_CONNECTION_EVENTS = new Set(['connection'])
const SOCKETIO_CONNECTION_EVENTS = new Set(['connection', 'connect'])
const WS_MESSAGE_EVENTS = new Set(['message'])
const SOCKETIO_LIFECYCLE_EVENTS = new Set(['disconnect', 'disconnecting', 'error', 'newListener', 'removeListener'])

const WS_REQ_TAINT_PROPS = new Set(['url', 'headers', 'rawHeaders'])
const SOCKETIO_HANDSHAKE_PROPS = new Set(['query', 'headers', 'auth', 'url', 'address'])
const SOCKETIO_REQUEST_PROPS = new Set(['url', 'headers', 'rawHeaders'])
const JS_LANGUAGES = new Set(['javascript', 'js', 'typescript', 'ts'])

type AstLoc = {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

type AstNodeLike = {
  type?: string
  name?: string
  value?: unknown
  id?: AstNodeLike
  init?: AstNodeLike
  left?: AstNodeLike
  right?: AstNodeLike
  object?: AstNodeLike
  property?: AstNodeLike
  callee?: AstNodeLike
  arguments?: AstNodeLike[]
  parameters?: AstNodeLike[]
  body?: AstNodeLike | AstNodeLike[]
  expressions?: AstNodeLike[]
  expression?: AstNodeLike
  from?: AstNodeLike
  specifiers?: AstNodeLike[]
  properties?: AstNodeLike[]
  key?: AstNodeLike
  loc?: AstLoc
  _meta?: { nodehash?: string }
  [key: string]: unknown
}

type CallArgLike = {
  index: number
  value?: unknown
}

type CallInfoLike = {
  callArgs?: { args: CallArgLike[] }
}

type IdentifierInfo = {
  res?: any
}

type AssignmentInfo = {
  lscope?: any
}

type CallBeforeInfo = {
  fclos?: any
  callInfo?: CallInfoLike
}

type WsKind = 'ws' | 'socketio'

type ConnectionCallbackInfo = {
  kind: WsKind
  key: string
  sourcefile: string
  startLine: number
  endLine: number
  socketParamName?: string
  reqParamName?: string
  fnNode: AstNodeLike
}

type MessageCallbackInfo = {
  kind: WsKind
  key: string
  sourcefile: string
  startLine: number
  endLine: number
  taintedParamIndices: Set<number>
  taintedParamNames: Set<string>
  fnNode: AstNodeLike
}

type FileWsContext = {
  sourcefile: string
  wsModuleVars: Set<string>
  wsServerCtors: Set<string>
  wsServerVars: Set<string>
  socketIoModuleVars: Set<string>
  socketIoServerCtors: Set<string>
  socketIoServerVars: Set<string>
  namedFunctions: Map<string, AstNodeLike>
  hasWebSocketUsage: boolean
}

type EntryPointDedupState = {
  fileSymVals: Set<unknown>
  fileAstNodes: Set<unknown>
  fileKeys: Set<string>
  funcFdefs: Set<unknown>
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
 * 构造去除 maindirPrefix 后的统一文件去重键（消除绝对/相对路径差异）
 * @param rawPath 文件路径
 * @returns {string} 规范化相对文件键
 */
function canonicalFileKey(rawPath: string | undefined): string {
  const norm = normalizeSourcefile(rawPath)
  if (!norm) return ''
  const rawPrefix = typeof Config.maindirPrefix === 'string' ? normalizeSourcefile(Config.maindirPrefix) : ''
  const prefix = rawPrefix.endsWith('/') ? rawPrefix.slice(0, -1) : rawPrefix
  if (prefix && norm.startsWith(`${prefix}/`)) {
    return norm.slice(prefix.length)
  }
  return norm.startsWith('/') ? norm : `/${norm}`
}

/**
 * 判断当前是否处于 JavaScript / TypeScript 分析环境
 * @param analyzer 分析器实例
 * @returns {boolean} 是否启用 JS/TS 分析
 */
function isJsAnalyzerActive(analyzer?: any): boolean {
  if (Config.analyzer === 'JavaScriptAnalyzer') return true
  if (typeof Config.language === 'string' && JS_LANGUAGES.has(Config.language)) return true
  const lang = analyzer?.options?.language
  return typeof lang === 'string' && JS_LANGUAGES.has(lang)
}

/**
 * 基于源码位置生成 AST 节点唯一键
 * @param node AST 节点
 * @returns {string | undefined} 节点位置键
 */
function makeNodeKey(node: AstNodeLike | undefined): string | undefined {
  if (!node?.loc?.start?.line) return undefined
  const file = normalizeSourcefile(node.loc.sourcefile)
  const { line } = node.loc.start
  const col = node.loc.start.column ?? 0
  return `${file}:${line}:${col}`
}

/**
 * 提取字符串字面量去除引号后的内容
 * @param node AST 节点
 * @returns {string | undefined} 字面量内容
 */
function getStringLiteralValue(node: AstNodeLike | undefined): string | undefined {
  if (node?.type === 'Literal' && typeof node.value === 'string') {
    return node.value.replace(/^["'`]|["'`]$/g, '')
  }
  return undefined
}

/**
 * 提取形参 AST 节点对应的参数变量名
 * @param param 形参节点
 * @returns {string | undefined} 参数名
 */
function getParamName(param: AstNodeLike | undefined): string | undefined {
  if (!param) return undefined
  if (param.type === AST_IDENTIFIER && typeof param.name === 'string') return param.name
  if (param.id?.type === AST_IDENTIFIER && typeof param.id.name === 'string') return param.id.name
  if (param.left?.type === AST_IDENTIFIER && typeof param.left.name === 'string') return param.left.name
  return undefined
}

/**
 * 判断 AST 节点是否为函数定义或箭头函数
 * @param node AST 节点
 * @returns {boolean} 是否为函数节点
 */
function isFunctionNode(node: AstNodeLike | undefined): boolean {
  return (
    node?.type === 'FunctionDefinition' ||
    node?.type === 'FunctionExpression' ||
    node?.type === 'ArrowFunctionExpression'
  )
}

/**
 * 提取 require('pkg') 或 ImportExpression('pkg') 的目标模块名
 * @param node AST 表达式节点
 * @returns {string | undefined} 模块名
 */
function getRequireTarget(node: AstNodeLike | undefined): string | undefined {
  if (!node) return undefined
  if (node.type === 'ImportExpression') {
    return getStringLiteralValue(node.from)
  }
  if (
    node.type === AST_CALL_EXPRESSION &&
    node.callee?.type === AST_IDENTIFIER &&
    node.callee.name === 'require' &&
    (node.arguments?.length ?? 0) >= 1
  ) {
    return getStringLiteralValue(node.arguments?.[0])
  }
  return undefined
}

/**
 * 递归遍历 AST 子节点并执行访问回调
 * @param node 当前 AST 节点
 * @param visitor 子节点访问函数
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
 * 检查标识符是否在函数体内作为函数被直接调用（用于识别 socket.io 末位 ack 回调）
 * @param node AST 节点
 * @param identName 标识符名
 * @returns {boolean} 是否存在直接调用
 */
function isIdentifierInvokedInAst(node: AstNodeLike | undefined, identName: string): boolean {
  if (!node || typeof node !== 'object') return false
  if (node.type === AST_CALL_EXPRESSION && node.callee?.type === AST_IDENTIFIER && node.callee.name === identName) {
    return true
  }
  let found = false
  visitAstChildren(node, (child) => {
    if (!found && isIdentifierInvokedInAst(child, identName)) found = true
  })
  return found
}

/**
 * 从 fileManager 条目解析对应的 CompileUnit 符号对象
 * @param analyzer JavaScriptAnalyzer 实例
 * @param fileEntry fileManager 条目
 * @returns {any} 文件符号对象
 */
function getFileSymbolFromManager(analyzer: any, fileEntry: unknown): any {
  const fileUuid = typeof fileEntry === 'string' ? fileEntry : (fileEntry as { uuid?: string } | undefined)?.uuid
  if (typeof fileUuid !== 'string') return undefined
  return analyzer?.symbolTable?.get(fileUuid)
}

/**
 * 解析作用域直接归属的函数闭包位置键（排除内层块作用域及内层嵌套函数遮蔽）
 * @param defScope 标识符定义作用域
 * @returns {string | undefined} 归属函数闭包位置键
 */
function getDirectOwnerFuncKey(defScope: any): string | undefined {
  const owner = defScope?.parent
  if (!owner || owner.vtype !== 'fclos') return undefined
  const fnAst = (owner.ast?.node || owner.ast?.fdef) as AstNodeLike | undefined
  return makeNodeKey(fnAst)
}

/**
 * 判断运行时符号值是否为形参初始占位符号（未被重赋值为其它调用或对象返回值）
 * @param val 运行时符号值
 * @returns {boolean} 是否为未初始化/未绑定形参符号
 */
function isInitialParamSymbol(val: any): boolean {
  if (!val || typeof val !== 'object') return false
  return val.uninit === true || val.vtype === 'uninitialized' || val.vtype === 'undefine'
}

/**
 * JS/TS WebSocket (`ws` & `socket.io`) 嵌套事件入口采集与污点源 checker
 *
 * 核心能力（无法由静态 RuleConfig 替代）：
 * 1. 精准校验包来源（CJS require / ESM 命名导入、默认导入与命名空间导入），
 *    追踪 WebSocketServer / ws.Server / socket.io Server 及命名空间实例，不误采普通 EventEmitter；
 * 2. 解析嵌套事件回调链：
 *    - ws: wss.on('connection', (ws, req) => { ws.on('message', (data) => ...) })
 *    - socket.io: io.on('connection', (socket) => { socket.on('event', (payload) => ...) })
 *    同时支持内联箭头函数、函数表达式、具名回调函数及跨辅助函数传递；
 * 3. 基于定义作用域闭包精确匹配与重赋值感知标源，消除内层同名参数遮蔽与重赋值误报，
 *    并统一规范化单文件入口去重，无缝对接全套 rule_config_js.json Sink。
 */
class JsWebsocketTaintChecker extends JsTaintChecker {
  private readonly fileContexts = new Map<string, FileWsContext>()

  private readonly connectionCallbacksByKey = new Map<string, ConnectionCallbackInfo>()

  private readonly messageCallbacksByKey = new Map<string, MessageCallbackInfo>()

  private readonly wsReqValues = new WeakSet<object>()

  private readonly socketIoClientValues = new WeakSet<object>()

  private readonly reassignedVarsByScope = new WeakMap<object, Set<string>>()

  private sinkRuleFallbackInitialized = false

  /**
   * 构造 JS/TS WebSocket 污点 checker
   * @param resultManager 结果管理器
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
  }

  /**
   * 独立加载时从 rule_config_js.json 回退复用标准 JS Sink 规则
   */
  private ensureJsSinkRuleFallback(): void {
    if (this.sinkRuleFallbackInitialized) return
    this.sinkRuleFallbackInitialized = true

    const existingSinks = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink
    if (Array.isArray(existingSinks) && existingSinks.length > 0) return

    const rules = BasicRuleHandler.getRules()
    if (!Array.isArray(rules)) return

    const fallbackSinks = rules
      .filter((rule: { checkerIds?: string[] | string }) => {
        const checkerIds = Array.isArray(rule.checkerIds) ? rule.checkerIds : [rule.checkerIds]
        return checkerIds.some((id) => typeof id === 'string' && JS_RULE_FALLBACK_CHECKER_IDS.has(id))
      })
      .flatMap((rule: { sinks?: { FuncCallTaintSink?: unknown[] } }) => rule.sinks?.FuncCallTaintSink ?? [])

    if (fallbackSinks.length === 0) return
    this.checkerRuleConfigContent.sinks = this.checkerRuleConfigContent.sinks || {}
    this.checkerRuleConfigContent.sinks.FuncCallTaintSink = fallbackSinks
  }

  /**
   * 将目标符号值标记为 JS_INPUT 污点源
   * @param target 符号值对象
   * @param pathNode 源码 AST 节点
   */
  private markWsSource(target: unknown, pathNode: AstNodeLike | undefined): void {
    if (!target || typeof target !== 'object') return
    IntroduceTaint.markTaintSource(target, { path: pathNode, kind: TAINT_TAG_NAME })
  }

  /**
   * 判断符号值是否已携带 JS_INPUT 污点轨迹
   * @param val 运行时符号值
   * @returns {boolean} 是否已标污点
   */
  private isAlreadyTaintedWithJsInput(val: any): boolean {
    const trace = val?.taint?.getTrace?.(TAINT_TAG_NAME)
    return Array.isArray(trace) && trace.length > 0
  }

  /**
   * 判断变量在指定定义作用域中是否已被重新赋值
   * @param defScope 变量定义作用域
   * @param varName 变量名
   * @returns {boolean} 是否已重赋值
   */
  private isVarReassignedInScope(defScope: unknown, varName: string): boolean {
    if (!defScope || typeof defScope !== 'object') return false
    return Boolean(this.reassignedVarsByScope.get(defScope as object)?.has(varName))
  }

  /**
   * 遍历 fileManager 索引所有 CompileUnit 的 WebSocket 导入与回调结构
   * @param analyzer JavaScriptAnalyzer 实例
   */
  private indexAllCompileUnits(analyzer: any): void {
    const fileManager = analyzer?.fileManager
    if (!fileManager || typeof fileManager !== 'object') return
    for (const fileEntry of Object.values(fileManager)) {
      const fileSym = getFileSymbolFromManager(analyzer, fileEntry)
      const cu = fileSym?.ast?.node as AstNodeLike | undefined
      if (cu?.type === AST_COMPILE_UNIT) {
        this.indexCompileUnit(cu)
      }
    }
  }

  /**
   * 索引单个 JS/TS CompileUnit 中的 WebSocket 声明与事件回调
   * @param cu CompileUnit AST 节点
   */
  private indexCompileUnit(cu: AstNodeLike): void {
    const sourcefile = normalizeSourcefile(cu.loc?.sourcefile)
    if (!sourcefile || this.fileContexts.has(sourcefile)) return

    const ctx: FileWsContext = {
      sourcefile,
      wsModuleVars: new Set<string>(),
      wsServerCtors: new Set<string>(),
      wsServerVars: new Set<string>(),
      socketIoModuleVars: new Set<string>(),
      socketIoServerCtors: new Set<string>(),
      socketIoServerVars: new Set<string>(),
      namedFunctions: new Map<string, AstNodeLike>(),
      hasWebSocketUsage: false,
    }

    this.collectDeclarations(cu, ctx)
    this.fileContexts.set(sourcefile, ctx)

    if (ctx.hasWebSocketUsage) {
      this.collectOuterRegistrations(cu, ctx)
    }
  }

  /**
   * 若表达式为函数节点，按标识符名称登记到 namedFunctions 表
   * @param targetNode 接收者 AST 节点
   * @param valueNode 右值 AST 节点
   * @param ctx 单文件 WebSocket 上下文
   */
  private recordNamedFunctionBinding(
    targetNode: AstNodeLike | undefined,
    valueNode: AstNodeLike | undefined,
    ctx: FileWsContext
  ): void {
    if (targetNode?.type === AST_IDENTIFIER && targetNode.name && isFunctionNode(valueNode)) {
      ctx.namedFunctions.set(targetNode.name, valueNode!)
    }
  }

  /**
   * Pass 1：收集具名函数、模块导入与服务端实例化变量
   * @param node 当前 AST 节点
   * @param ctx 单文件 WebSocket 上下文
   */
  private collectDeclarations(node: AstNodeLike | undefined, ctx: FileWsContext): void {
    if (!node || typeof node !== 'object') return

    if (isFunctionNode(node) && node.id?.type === AST_IDENTIFIER && typeof node.id.name === 'string') {
      ctx.namedFunctions.set(node.id.name, node)
    }
    if (node.type === 'VariableDeclaration') {
      this.analyzeVarBinding(node.id, node.init, ctx)
      this.recordNamedFunctionBinding(node.id, node.init, ctx)
    } else if (node.type === 'AssignmentExpression' && node.left && node.right) {
      this.analyzeVarBinding(node.left, node.right, ctx)
      this.recordNamedFunctionBinding(node.left, node.right, ctx)
    } else if (node.type === 'Sequence' && Array.isArray(node.expressions)) {
      node.expressions.forEach((expr) => this.collectDeclarations(expr, ctx))
      return
    }

    visitAstChildren(node, (child) => this.collectDeclarations(child, ctx))
  }

  /**
   * 解析模块成员属性访问绑定（含 ESM 默认导出 .default 与具名构造器）
   * @param lhsName 左值变量名
   * @param rhs MemberAccess 右值节点
   * @param ctx 单文件 WebSocket 上下文
   */
  private analyzeMemberVarBinding(lhsName: string, rhs: AstNodeLike, ctx: FileWsContext): void {
    const objName = rhs.object?.type === AST_IDENTIFIER ? rhs.object.name : undefined
    const propName = rhs.property?.type === AST_IDENTIFIER ? rhs.property.name : undefined
    if (!objName || !propName) return

    if (ctx.wsModuleVars.has(objName)) {
      if (propName === 'default') {
        ctx.wsModuleVars.add(lhsName)
        ctx.hasWebSocketUsage = true
      } else if (WS_CTOR_PROPS.has(propName)) {
        ctx.wsServerCtors.add(lhsName)
        ctx.hasWebSocketUsage = true
      }
      return
    }
    if (ctx.socketIoModuleVars.has(objName)) {
      if (propName === 'default') {
        ctx.socketIoModuleVars.add(lhsName)
        ctx.hasWebSocketUsage = true
      } else if (SOCKETIO_CTOR_PROPS.has(propName)) {
        ctx.socketIoServerCtors.add(lhsName)
        ctx.hasWebSocketUsage = true
      }
    }
  }

  /**
   * 传播标识符别名对应的 WebSocket 模块、构造器与服务实例集合
   * @param lhsName 左值变量名
   * @param rhsName 右值标识符名
   * @param ctx 单文件 WebSocket 上下文
   */
  private propagateIdentifierAlias(lhsName: string, rhsName: string, ctx: FileWsContext): void {
    const sets = [
      ctx.wsModuleVars,
      ctx.wsServerCtors,
      ctx.wsServerVars,
      ctx.socketIoModuleVars,
      ctx.socketIoServerCtors,
      ctx.socketIoServerVars,
    ]
    for (const set of sets) {
      if (set.has(rhsName)) set.add(lhsName)
    }
  }

  /**
   * 登记创建出的 ws / socket.io 服务实例变量名
   * @param lhsName 变量名
   * @param kind 服务类型
   * @param ctx 单文件 WebSocket 上下文
   */
  private recordServerVar(lhsName: string, kind: WsKind | undefined, ctx: FileWsContext): void {
    if (kind === 'ws') {
      ctx.wsServerVars.add(lhsName)
      ctx.hasWebSocketUsage = true
    } else if (kind === 'socketio') {
      ctx.socketIoServerVars.add(lhsName)
      ctx.hasWebSocketUsage = true
    }
  }

  /**
   * 分析单条变量声明或赋值绑定
   * @param lhs 左值 AST 节点
   * @param rhs 右值 AST 节点
   * @param ctx 单文件 WebSocket 上下文
   */
  private analyzeVarBinding(lhs: AstNodeLike | undefined, rhs: AstNodeLike | undefined, ctx: FileWsContext): void {
    if (!lhs || !rhs) return
    const lhsName = lhs.type === AST_IDENTIFIER && typeof lhs.name === 'string' ? lhs.name : undefined
    if (!lhsName) return

    const reqPkg = getRequireTarget(rhs)
    if (reqPkg) {
      if (WS_PKG_NAMES.has(reqPkg)) {
        ctx.wsModuleVars.add(lhsName)
        ctx.hasWebSocketUsage = true
      } else if (SOCKETIO_PKG_NAMES.has(reqPkg)) {
        ctx.socketIoModuleVars.add(lhsName)
        ctx.hasWebSocketUsage = true
      }
      return
    }
    if (rhs.type === AST_MEMBER_ACCESS) {
      this.analyzeMemberVarBinding(lhsName, rhs, ctx)
      return
    }
    if (rhs.type === 'NewExpression') {
      this.recordServerVar(lhsName, this.classifyServerConstructorExpr(rhs.callee, ctx), ctx)
      return
    }
    if (rhs.type === AST_CALL_EXPRESSION) {
      this.recordServerVar(lhsName, this.classifyServerCallExpr(rhs, ctx), ctx)
      return
    }
    if (rhs.type === AST_IDENTIFIER && rhs.name) {
      this.propagateIdentifierAlias(lhsName, rhs.name, ctx)
    }
  }

  /**
   * 判定成员形式构造器（如 WebSocket.Server / require('ws').Server）归属的库类型
   * @param callee MemberAccess callee 节点
   * @param ctx 单文件 WebSocket 上下文
   * @returns {WsKind | undefined} 库类型
   */
  private classifyMemberConstructor(callee: AstNodeLike, ctx: FileWsContext): WsKind | undefined {
    const propName = callee.property?.type === AST_IDENTIFIER ? callee.property.name : undefined
    if (!propName) return undefined
    const objName = callee.object?.type === AST_IDENTIFIER ? callee.object.name : undefined
    if (objName) {
      if (ctx.wsModuleVars.has(objName) && WS_CTOR_PROPS.has(propName)) return 'ws'
      if (ctx.socketIoModuleVars.has(objName) && SOCKETIO_CTOR_PROPS.has(propName)) return 'socketio'
    }
    const reqPkg = getRequireTarget(callee.object)
    if (reqPkg && WS_PKG_NAMES.has(reqPkg) && WS_CTOR_PROPS.has(propName)) return 'ws'
    if (reqPkg && SOCKETIO_PKG_NAMES.has(reqPkg) && SOCKETIO_CTOR_PROPS.has(propName)) return 'socketio'
    return undefined
  }

  /**
   * 判定 new 表达式的 callee 是否为 ws 或 socket.io 服务端构造器
   * @param callee 构造器表达式
   * @param ctx 单文件 WebSocket 上下文
   * @returns {WsKind | undefined} 库类型
   */
  private classifyServerConstructorExpr(callee: AstNodeLike | undefined, ctx: FileWsContext): WsKind | undefined {
    if (!callee) return undefined
    if (callee.type === AST_IDENTIFIER && callee.name) {
      if (ctx.wsServerCtors.has(callee.name)) return 'ws'
      if (ctx.socketIoServerCtors.has(callee.name) || ctx.socketIoModuleVars.has(callee.name)) return 'socketio'
    }
    if (callee.type === AST_MEMBER_ACCESS) {
      return this.classifyMemberConstructor(callee, ctx)
    }
    return undefined
  }

  /**
   * 判定调用表达式是否返回 socket.io 服务端或命名空间实例
   * @param callNode CallExpression 节点
   * @param ctx 单文件 WebSocket 上下文
   * @returns {WsKind | undefined} 库类型
   */
  private classifyServerCallExpr(callNode: AstNodeLike | undefined, ctx: FileWsContext): WsKind | undefined {
    if (!callNode || callNode.type !== AST_CALL_EXPRESSION || !callNode.callee) return undefined
    const { callee } = callNode

    const directReq = getRequireTarget(callee)
    if (directReq && SOCKETIO_PKG_NAMES.has(directReq)) return 'socketio'

    if (
      callee.type === AST_IDENTIFIER &&
      callee.name &&
      (ctx.socketIoModuleVars.has(callee.name) || ctx.socketIoServerCtors.has(callee.name))
    ) {
      return 'socketio'
    }
    if (
      callee.type === AST_MEMBER_ACCESS &&
      callee.property?.type === AST_IDENTIFIER &&
      callee.property.name === 'of' &&
      this.classifyServerExpr(callee.object, ctx) === 'socketio'
    ) {
      return 'socketio'
    }
    return undefined
  }

  /**
   * 判定任意表达式是否为 ws 或 socket.io 服务端对象
   * @param expr AST 表达式
   * @param ctx 单文件 WebSocket 上下文
   * @returns {WsKind | undefined} 库类型
   */
  private classifyServerExpr(expr: AstNodeLike | undefined, ctx: FileWsContext): WsKind | undefined {
    if (!expr) return undefined
    if (expr.type === AST_IDENTIFIER && expr.name) {
      if (ctx.wsServerVars.has(expr.name)) return 'ws'
      if (ctx.socketIoServerVars.has(expr.name)) return 'socketio'
      return undefined
    }
    if (expr.type === 'NewExpression') return this.classifyServerConstructorExpr(expr.callee, ctx)
    if (expr.type === AST_CALL_EXPRESSION) return this.classifyServerCallExpr(expr, ctx)
    if (
      expr.type === AST_MEMBER_ACCESS &&
      expr.property?.name === 'sockets' &&
      this.classifyServerExpr(expr.object, ctx) === 'socketio'
    ) {
      return 'socketio'
    }
    return undefined
  }

  /**
   * 将事件注册回调实参解析为函数 AST（兼容内联函数与具名函数引用）
   * @param argNode 回调实参节点
   * @param ctx 单文件 WebSocket 上下文
   * @returns {AstNodeLike | undefined} 函数 AST 节点
   */
  private resolveCallbackAst(argNode: AstNodeLike | undefined, ctx: FileWsContext): AstNodeLike | undefined {
    if (!argNode) return undefined
    if (isFunctionNode(argNode)) return argNode
    if (argNode.type === AST_IDENTIFIER && argNode.name) {
      return ctx.namedFunctions.get(argNode.name)
    }
    return undefined
  }

  /**
   * 检查单个调用表达式是否为外层 connection 事件注册
   * @param node CallExpression 节点
   * @param ctx 单文件 WebSocket 上下文
   */
  private inspectOuterConnectionCall(node: AstNodeLike, ctx: FileWsContext): void {
    if (node.callee?.type !== AST_MEMBER_ACCESS) return
    const methodName = node.callee.property?.type === AST_IDENTIFIER ? node.callee.property.name : undefined
    if (!methodName || !EVENT_REGISTER_METHODS.has(methodName) || (node.arguments?.length ?? 0) < 2) return

    const serverKind = this.classifyServerExpr(node.callee.object, ctx)
    const eventName = getStringLiteralValue(node.arguments?.[0])
    if (!serverKind || !eventName) return

    const isConnEvent =
      serverKind === 'ws' ? WS_CONNECTION_EVENTS.has(eventName) : SOCKETIO_CONNECTION_EVENTS.has(eventName)
    if (!isConnEvent) return

    const cbAst = this.resolveCallbackAst(node.arguments?.[1], ctx)
    if (cbAst) this.registerConnectionCallback(serverKind, cbAst, ctx)
  }

  /**
   * Pass 2：递归发现外层 wss.on('connection', ...) 与 io.on('connection', ...) 注册
   * @param node 当前 AST 节点
   * @param ctx 单文件 WebSocket 上下文
   */
  private collectOuterRegistrations(node: AstNodeLike | undefined, ctx: FileWsContext): void {
    if (!node || typeof node !== 'object') return
    if (node.type === AST_CALL_EXPRESSION) {
      this.inspectOuterConnectionCall(node, ctx)
    }
    visitAstChildren(node, (child) => this.collectOuterRegistrations(child, ctx))
  }

  /**
   * 登记 connection 回调函数并继续向其内部追踪消息/事件监听器
   * @param kind 库类型
   * @param fnNode 回调函数 AST 节点
   * @param ctx 单文件 WebSocket 上下文
   */
  private registerConnectionCallback(kind: WsKind, fnNode: AstNodeLike, ctx: FileWsContext): void {
    const key = makeNodeKey(fnNode)
    if (!key || this.connectionCallbacksByKey.has(key)) return

    const params = Array.isArray(fnNode.parameters) ? fnNode.parameters : []
    const socketParamName = getParamName(params[0])
    const reqParamName = kind === 'ws' ? getParamName(params[1]) : undefined

    const connInfo: ConnectionCallbackInfo = {
      kind,
      key,
      sourcefile: normalizeSourcefile(fnNode.loc?.sourcefile) || ctx.sourcefile,
      startLine: fnNode.loc?.start?.line ?? 0,
      endLine: fnNode.loc?.end?.line ?? Number.MAX_SAFE_INTEGER,
      socketParamName,
      reqParamName,
      fnNode,
    }

    this.connectionCallbacksByKey.set(key, connInfo)
    if (socketParamName) {
      const socketAliases = new Set<string>([socketParamName])
      this.collectInnerRegistrations(fnNode.body as AstNodeLike, kind, socketAliases, ctx, new Set<AstNodeLike>())
    }
  }

  /**
   * 追踪跨辅助函数传递 socket/ws 实例时的内层事件监听注册
   * @param node CallExpression 节点
   * @param kind 库类型
   * @param socketAliases 当前作用域 socket 别名集合
   * @param ctx 单文件 WebSocket 上下文
   * @param visitedFuncs 已访问函数集合（防环）
   */
  private followSocketHelperCall(
    node: AstNodeLike,
    kind: WsKind,
    socketAliases: Set<string>,
    ctx: FileWsContext,
    visitedFuncs: Set<AstNodeLike>
  ): void {
    const helperName = node.callee?.type === AST_IDENTIFIER ? node.callee.name : undefined
    const helperFn = helperName ? ctx.namedFunctions.get(helperName) : undefined
    if (!helperFn || visitedFuncs.has(helperFn)) return

    const callArgs = node.arguments ?? []
    const helperSocketAliases = new Set<string>()
    for (let i = 0; i < callArgs.length; i++) {
      const arg = callArgs[i]
      if (arg?.type === AST_IDENTIFIER && arg.name && socketAliases.has(arg.name)) {
        const pName = getParamName(helperFn.parameters?.[i])
        if (pName) helperSocketAliases.add(pName)
      }
    }
    if (helperSocketAliases.size > 0) {
      visitedFuncs.add(helperFn)
      this.collectInnerRegistrations(helperFn.body as AstNodeLike, kind, helperSocketAliases, ctx, visitedFuncs)
    }
  }

  /**
   * 判断内层事件名是否应作为消息/业务事件采集（排除 socket.io 生命周期事件）
   * @param kind 库类型
   * @param eventName 事件名
   * @returns {boolean} 是否纳入消息回调采集
   */
  private isTaintedInnerEvent(kind: WsKind, eventName: string | undefined): boolean {
    if (kind === 'ws') {
      return Boolean(eventName && WS_MESSAGE_EVENTS.has(eventName))
    }
    return !eventName || !SOCKETIO_LIFECYCLE_EVENTS.has(eventName)
  }

  /**
   * 尝试处理 socket.onAny(cb) 事件注册
   * @param kind 库类型
   * @param methodName 调用方法名
   * @param args 实参列表
   * @param ctx 单文件 WebSocket 上下文
   * @returns {boolean} 是否已作为 onAny 处理完毕
   */
  private tryRegisterOnAnyCallback(kind: WsKind, methodName: string, args: AstNodeLike[], ctx: FileWsContext): boolean {
    if (kind !== 'socketio' || methodName !== 'onAny' || args.length < 1) return false
    const cbAst = this.resolveCallbackAst(args[0], ctx)
    if (cbAst) this.registerMessageCallback(kind, cbAst, ctx, true)
    return true
  }

  /**
   * 解析 socket.on / ws.on / socket.onAny 内层事件回调注册
   * @param node CallExpression 节点
   * @param kind 库类型
   * @param socketAliases 当前作用域 socket 别名集合
   * @param ctx 单文件 WebSocket 上下文
   */
  private inspectInnerSocketEventCall(
    node: AstNodeLike,
    kind: WsKind,
    socketAliases: Set<string>,
    ctx: FileWsContext
  ): void {
    if (node.callee?.type !== AST_MEMBER_ACCESS) return
    const objName = node.callee.object?.type === AST_IDENTIFIER ? node.callee.object.name : undefined
    const methodName = node.callee.property?.type === AST_IDENTIFIER ? node.callee.property.name : undefined
    if (!objName || !methodName || !socketAliases.has(objName)) return

    const args = node.arguments ?? []
    if (this.tryRegisterOnAnyCallback(kind, methodName, args, ctx)) return
    if (!EVENT_REGISTER_METHODS.has(methodName) || args.length < 2) return

    const eventName = getStringLiteralValue(args[0])
    const cbAst = this.resolveCallbackAst(args[1], ctx)
    if (cbAst && this.isTaintedInnerEvent(kind, eventName)) {
      this.registerMessageCallback(kind, cbAst, ctx, false)
    }
  }

  /**
   * 在 connection 回调体内递归发现内层消息/事件注册
   * @param node 当前 AST 节点
   * @param kind 库类型
   * @param socketAliases 当前 socket 别名集合
   * @param ctx 单文件 WebSocket 上下文
   * @param visitedFuncs 已访问辅助函数集合
   */
  private collectInnerRegistrations(
    node: AstNodeLike | undefined,
    kind: WsKind,
    socketAliases: Set<string>,
    ctx: FileWsContext,
    visitedFuncs: Set<AstNodeLike>
  ): void {
    if (!node || typeof node !== 'object') return

    if (
      node.type === 'VariableDeclaration' &&
      node.id?.type === AST_IDENTIFIER &&
      node.id.name &&
      node.init?.type === AST_IDENTIFIER &&
      node.init.name &&
      socketAliases.has(node.init.name)
    ) {
      socketAliases.add(node.id.name)
    }

    if (node.type === AST_CALL_EXPRESSION) {
      this.followSocketHelperCall(node, kind, socketAliases, ctx, visitedFuncs)
      this.inspectInnerSocketEventCall(node, kind, socketAliases, ctx)
    }

    visitAstChildren(node, (child) => this.collectInnerRegistrations(child, kind, socketAliases, ctx, visitedFuncs))
  }

  /**
   * 收集消息回调中受攻击者控制的形参索引与形参名（跳过 ws isBinary 与 socket.io 末位 ack）
   * @param kind 库类型
   * @param fnNode 回调函数 AST 节点
   * @param isOnAny 是否为 socket.onAny
   * @returns {{ indices: Set<number>; names: Set<string> }} 污点形参集合
   */
  private collectTaintedCallbackParams(
    kind: WsKind,
    fnNode: AstNodeLike,
    isOnAny: boolean
  ): { indices: Set<number>; names: Set<string> } {
    const params = Array.isArray(fnNode.parameters) ? fnNode.parameters : []
    const indices = new Set<number>()
    const names = new Set<string>()
    if (kind === 'ws') {
      if (params.length >= 1) {
        indices.add(0)
        const p0 = getParamName(params[0])
        if (p0) names.add(p0)
      }
      return { indices, names }
    }
    for (let i = 0; i < params.length; i++) {
      const pName = getParamName(params[i])
      const isLast = i > 0 && i === params.length - 1
      if (!isOnAny && isLast && pName && isIdentifierInvokedInAst(fnNode.body as AstNodeLike, pName)) {
        continue
      }
      indices.add(i)
      if (pName) names.add(pName)
    }
    return { indices, names }
  }

  /**
   * 登记内层消息/事件回调及其可受攻击者控制的形参索引与名称
   * @param kind 库类型
   * @param fnNode 回调函数 AST 节点
   * @param ctx 单文件 WebSocket 上下文
   * @param isOnAny 是否为 socket.onAny 注册
   */
  private registerMessageCallback(kind: WsKind, fnNode: AstNodeLike, ctx: FileWsContext, isOnAny: boolean): void {
    const key = makeNodeKey(fnNode)
    if (!key || this.messageCallbacksByKey.has(key)) return

    const { indices, names } = this.collectTaintedCallbackParams(kind, fnNode, isOnAny)
    if (indices.size === 0) return

    this.messageCallbacksByKey.set(key, {
      kind,
      key,
      sourcefile: normalizeSourcefile(fnNode.loc?.sourcefile) || ctx.sourcefile,
      startLine: fnNode.loc?.start?.line ?? 0,
      endLine: fnNode.loc?.end?.line ?? Number.MAX_SAFE_INTEGER,
      taintedParamIndices: indices,
      taintedParamNames: names,
      fnNode,
    })
  }

  /**
   * 记录已有入口点的文件/函数去重指纹（同时覆盖 fileBegin 与调用图入口对应的源文件）
   * @param ep 入口点对象
   * @param dedup 去重状态集合
   */
  private recordEntryPointDedup(ep: any, dedup: EntryPointDedupState): void {
    const sym = ep?.entryPointSymVal
    const astNode = sym?.ast?.node
    const fdef = sym?.ast?.fdef || astNode
    const epKey = canonicalFileKey(ep?.filePath)
    const locKey = canonicalFileKey(fdef?.loc?.sourcefile || astNode?.loc?.sourcefile)
    if (epKey) dedup.fileKeys.add(epKey)
    if (locKey) dedup.fileKeys.add(locKey)

    const isFileLevel = ep?.type === Constant.ENGIN_START_FILE_BEGIN || astNode?.type === AST_COMPILE_UNIT
    if (isFileLevel) {
      if (sym) dedup.fileSymVals.add(sym)
      if (sym?.uuid) dedup.fileSymVals.add(sym.uuid)
      if (ep?.scopeVal) dedup.fileSymVals.add(ep.scopeVal)
      if (ep?.scopeVal?.uuid) dedup.fileSymVals.add(ep.scopeVal.uuid)
      if (astNode?.type === AST_COMPILE_UNIT) dedup.fileAstNodes.add(astNode)
    }
    if (fdef) dedup.funcFdefs.add(fdef)
  }

  /**
   * 判断文件是否已拥有对应的入口点（支持符号引用、UUID、CompileUnit AST 与去前缀规范路径比对）
   * @param fileSym 文件符号对象
   * @param cu CompileUnit AST 节点
   * @param rawPath 文件路径
   * @param dedup 去重状态集合
   * @returns {boolean} 是否已存在入口点
   */
  private hasFileEntryPoint(
    fileSym: any,
    cu: AstNodeLike | undefined,
    rawPath: string | undefined,
    dedup: EntryPointDedupState
  ): boolean {
    if (fileSym && (dedup.fileSymVals.has(fileSym) || (fileSym.uuid && dedup.fileSymVals.has(fileSym.uuid)))) {
      return true
    }
    if (cu && dedup.fileAstNodes.has(cu)) return true
    const key = canonicalFileKey(rawPath || cu?.loc?.sourcefile)
    return Boolean(key && dedup.fileKeys.has(key))
  }

  /**
   * 检查给定路径是否对应包含 WebSocket 使用的已索引文件
   * @param rawPath 文件路径
   * @returns {boolean} 是否属于 WebSocket 文件
   */
  private hasWsContextForPath(rawPath: string | undefined): boolean {
    const targetKey = canonicalFileKey(rawPath)
    if (!targetKey) return false
    for (const [fullPath, ctx] of this.fileContexts.entries()) {
      if (ctx.hasWebSocketUsage && canonicalFileKey(fullPath) === targetKey) {
        return true
      }
    }
    return false
  }

  /**
   * 检查当前项目是否存在任意使用 WebSocket 的文件
   * @returns {boolean} 是否存在 WebSocket 使用
   */
  private hasAnyWsFile(): boolean {
    for (const ctx of this.fileContexts.values()) {
      if (ctx.hasWebSocketUsage) return true
    }
    return false
  }

  /**
   * 补充调用图中尚未被覆盖的 WebSocket 根入口（按 fdef 与规范文件键去重）
   * @param analyzer JavaScriptAnalyzer 实例
   * @param dedup 去重状态集合
   */
  private addCallGraphWsEntryPoints(analyzer: any, dedup: EntryPointDedupState): void {
    if (!analyzer.ainfo?.callgraph) {
      FullCallGraphFileEntryPoint.makeFullCallGraph(analyzer)
    }
    const cgEntryPoints = FullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph(
      analyzer.ainfo?.callgraph,
      analyzer
    )
    for (const ep of cgEntryPoints || []) {
      const sym = ep?.entryPointSymVal
      const astNode = sym?.ast?.node as AstNodeLike | undefined
      const fdef = (sym?.ast?.fdef || astNode) as AstNodeLike | undefined
      const epFile = fdef?.loc?.sourcefile || astNode?.loc?.sourcefile || ep?.filePath
      if (!this.hasWsContextForPath(epFile)) continue

      const isFileEp = ep?.type === Constant.ENGIN_START_FILE_BEGIN || astNode?.type === AST_COMPILE_UNIT
      if (isFileEp && this.hasFileEntryPoint(sym, astNode, epFile, dedup)) continue
      if (!isFileEp && fdef && dedup.funcFdefs.has(fdef)) continue
      this.recordEntryPointDedup(ep, dedup)
      analyzer.entryPoints.push(ep)
    }
  }

  /**
   * 为尚未存在任何入口覆盖的 WebSocket 源文件兜底补充单条 fileBegin 入口
   * @param analyzer JavaScriptAnalyzer 实例
   * @param fileManager 文件管理器
   * @param dedup 去重状态集合
   */
  private addFallbackFileEntryPoints(
    analyzer: any,
    fileManager: Record<string, unknown>,
    dedup: EntryPointDedupState
  ): void {
    for (const fileEntry of Object.values(fileManager)) {
      const fileSym = getFileSymbolFromManager(analyzer, fileEntry)
      const cu = fileSym?.ast?.node as AstNodeLike | undefined
      if (cu?.type !== AST_COMPILE_UNIT || !this.hasWsContextForPath(cu.loc?.sourcefile)) continue
      if (this.hasFileEntryPoint(fileSym, cu, cu.loc?.sourcefile, dedup)) continue

      const newEp = {
        type: Constant.ENGIN_START_FILE_BEGIN,
        scopeVal: fileSym,
        functionName: undefined,
        filePath: cu.loc?.sourcefile,
        attribute: 'js-websocket',
        entryPointSymVal: fileSym,
      }
      this.recordEntryPointDedup(newEp, dedup)
      analyzer.entryPoints.push(newEp)
    }
  }

  /**
   * 仅在尚未存在去重入口时追加调用图入口，并在无入口覆盖时兜底补充文件起始入口
   * @param analyzer JavaScriptAnalyzer 实例
   */
  private ensureEntryPointsForWsFiles(analyzer: any): void {
    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    const fileManager = analyzer?.fileManager
    if (!fileManager || typeof fileManager !== 'object' || !this.hasAnyWsFile()) return

    const dedup: EntryPointDedupState = {
      fileSymVals: new Set<unknown>(),
      fileAstNodes: new Set<unknown>(),
      fileKeys: new Set<string>(),
      funcFdefs: new Set<unknown>(),
    }
    for (const ep of analyzer.entryPoints || []) {
      this.recordEntryPointDedup(ep, dedup)
    }

    this.addCallGraphWsEntryPoints(analyzer, dedup)
    this.addFallbackFileEntryPoints(analyzer, fileManager, dedup)
  }

  /**
   * 检查标识符是否对应指定类型的 connection 回调参数且未被重赋值
   * @param analyzer JavaScriptAnalyzer 实例
   * @param scope 当前作用域
   * @param ident 标识符节点
   * @param kind 库类型
   * @param paramField 参数角色字段（reqParamName 或 socketParamName）
   * @returns {boolean} 是否命中该连接回调形参
   */
  private matchesConnectionParam(
    analyzer: any,
    scope: any,
    ident: AstNodeLike | undefined,
    kind: WsKind,
    paramField: 'reqParamName' | 'socketParamName'
  ): boolean {
    if (ident?.type !== AST_IDENTIFIER || !ident.name) return false
    const defScope = analyzer?.getDefScope?.(scope, ident)
    if (this.isVarReassignedInScope(defScope, ident.name)) return false
    const ownerKey = getDirectOwnerFuncKey(defScope)
    const conn = ownerKey ? this.connectionCallbacksByKey.get(ownerKey) : undefined
    return Boolean(conn && conn.kind === kind && conn[paramField] === ident.name)
  }

  /**
   * 判断成员访问是否命中 ws 的 upgrade req.url / req.headers / req.rawHeaders
   * @param analyzer JavaScriptAnalyzer 实例
   * @param scope 当前作用域
   * @param node MemberAccess AST 节点
   * @param propName 属性名
   * @returns {boolean} 是否为 ws 握手请求污点源
   */
  private isWsReqMemberAccess(analyzer: any, scope: any, node: AstNodeLike, propName: string): boolean {
    if (!WS_REQ_TAINT_PROPS.has(propName)) return false
    if (scope && typeof scope === 'object' && this.wsReqValues.has(scope)) return true
    return this.matchesConnectionParam(analyzer, scope, node.object, 'ws', 'reqParamName')
  }

  /**
   * 判断成员访问是否命中 socket.io 的 socket.handshake.* 或 socket.request.*
   * @param analyzer JavaScriptAnalyzer 实例
   * @param scope 当前作用域
   * @param node MemberAccess AST 节点
   * @param propName 属性名
   * @returns {boolean} 是否为 socket.io 握手污点源
   */
  private isSocketIoHandshakeMemberAccess(analyzer: any, scope: any, node: AstNodeLike, propName: string): boolean {
    if (node.object?.type !== AST_MEMBER_ACCESS) return false
    const midProp = node.object.property?.type === AST_IDENTIFIER ? node.object.property.name : undefined
    const isTrackedProp =
      (midProp === 'handshake' && SOCKETIO_HANDSHAKE_PROPS.has(propName)) ||
      (midProp === 'request' && SOCKETIO_REQUEST_PROPS.has(propName))
    if (!isTrackedProp) return false

    if (scope?.parent && typeof scope.parent === 'object' && this.socketIoClientValues.has(scope.parent)) {
      return true
    }
    return this.matchesConnectionParam(analyzer, scope, node.object.object, 'socketio', 'socketParamName')
  }

  /**
   * 记录已验证 connection 回调的运行时 req / socket 参数对象
   * @param connInfo connection 回调元数据
   * @param args 调用实参列表
   */
  private recordConnectionRuntimeArgs(connInfo: ConnectionCallbackInfo, args: CallArgLike[]): void {
    const arg0 = args.find((a) => a.index === 0)?.value
    const arg1 = args.find((a) => a.index === 1)?.value
    if (connInfo.kind === 'ws' && arg1 && typeof arg1 === 'object') {
      this.wsReqValues.add(arg1 as object)
    } else if (connInfo.kind === 'socketio' && arg0 && typeof arg0 === 'object') {
      this.socketIoClientValues.add(arg0 as object)
    }
  }

  /**
   * 在进入已验证的 connection 或 message 回调时记录运行时参数或直接标源
   * @param node 调用表达式节点
   * @param fclos 被调函数闭包
   * @param callInfo 调用实参信息
   */
  private handleVerifiedCallbackInvocation(node: AstNodeLike, fclos: any, callInfo: CallInfoLike | undefined): void {
    const fclosKey = makeNodeKey((fclos.ast?.node || fclos.ast?.fdef) as AstNodeLike | undefined)
    if (!fclosKey) return

    const args = callInfo?.callArgs?.args ?? []
    const connInfo = this.connectionCallbacksByKey.get(fclosKey)
    if (connInfo) {
      this.recordConnectionRuntimeArgs(connInfo, args)
    }

    const msgInfo = this.messageCallbacksByKey.get(fclosKey)
    if (!msgInfo) return
    for (const arg of args) {
      if (msgInfo.taintedParamIndices.has(arg.index) && arg.value) {
        this.markWsSource(arg.value, msgInfo.fnNode.parameters?.[arg.index] || node)
      }
    }
  }

  /**
   * 分析开始时索引 WebSocket 文件、准备去重入口并初始化 Sink 规则回退
   * @param analyzer JavaScriptAnalyzer 实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (!isJsAnalyzerActive(analyzer)) return
    this.ensureJsSinkRuleFallback()
    this.indexAllCompileUnits(analyzer)
    this.ensureEntryPointsForWsFiles(analyzer)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME, this.checkerRuleConfigContent)
  }

  /**
   * 记录回调作用域内被重新赋值的变量，防止将覆写后的干净值重新标污点
   * @param analyzer JavaScriptAnalyzer 实例
   * @param scope 当前作用域
   * @param node AssignmentExpression AST 节点
   * @param _state 执行状态
   * @param info 赋值信息
   */
  triggerAtAssignment(analyzer: any, scope: any, node: AstNodeLike, _state: any, info: AssignmentInfo): void {
    if (!isJsAnalyzerActive(analyzer)) return
    const left = node?.left
    if (left?.type !== AST_IDENTIFIER || !left.name) return
    const targetScope = info?.lscope || analyzer?.getDefScope?.(scope, left)
    if (!targetScope || typeof targetScope !== 'object') return
    let reassigned = this.reassignedVarsByScope.get(targetScope as object)
    if (!reassigned) {
      reassigned = new Set<string>()
      this.reassignedVarsByScope.set(targetScope as object, reassigned)
    }
    reassigned.add(left.name)
  }

  /**
   * 仅当标识符精确归属已验证消息回调形参、未被重赋值且仍为形参初始 SymbolValue 时标源
   * @param analyzer JavaScriptAnalyzer 实例
   * @param scope 当前作用域
   * @param node Identifier AST 节点
   * @param _state 执行状态
   * @param info 标识符解析结果
   */
  triggerAtIdentifier(analyzer: any, scope: any, node: AstNodeLike, _state: any, info: IdentifierInfo): void {
    if (!isJsAnalyzerActive(analyzer) || Config.entryPointMode === 'ONLY_CUSTOM') return
    if (node?.type !== AST_IDENTIFIER || !node.name || !info?.res) return
    if (!isInitialParamSymbol(info.res) || this.isAlreadyTaintedWithJsInput(info.res)) return

    const defScope = analyzer?.getDefScope?.(scope, node)
    if (!defScope || this.isVarReassignedInScope(defScope, node.name)) return

    const ownerKey = getDirectOwnerFuncKey(defScope)
    const msgCb = ownerKey ? this.messageCallbacksByKey.get(ownerKey) : undefined
    if (msgCb && msgCb.taintedParamNames.has(node.name)) {
      this.markWsSource(info.res, node)
    }
  }

  /**
   * 在成员访问点标记 ws 握手请求字段与 socket.io handshake/request 污点源
   * @param analyzer JavaScriptAnalyzer 实例
   * @param scope 当前作用域
   * @param node MemberAccess AST 节点
   * @param _state 执行状态
   * @param info 成员访问结果
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: AstNodeLike, _state: any, info: IdentifierInfo): void {
    if (!isJsAnalyzerActive(analyzer) || Config.entryPointMode === 'ONLY_CUSTOM') return
    if (node?.type !== AST_MEMBER_ACCESS || !info?.res) return
    const propName = node.property?.type === AST_IDENTIFIER ? node.property.name : undefined
    if (!propName) return

    if (
      this.isWsReqMemberAccess(analyzer, scope, node, propName) ||
      this.isSocketIoHandshakeMemberAccess(analyzer, scope, node, propName)
    ) {
      this.markWsSource(info.res, node)
    }
  }

  /**
   * 函数调用前：处理已验证 WebSocket 回调入参标源并复用 JsTaintChecker Sink 匹配
   * @param analyzer JavaScriptAnalyzer 实例
   * @param scope 当前作用域
   * @param node CallExpression AST 节点
   * @param state 符号执行状态
   * @param info 调用信息
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: AstNodeLike, state: any, info: CallBeforeInfo): void {
    if (!isJsAnalyzerActive(analyzer)) return
    this.ensureJsSinkRuleFallback()
    const { fclos, callInfo } = info || {}
    if (!fclos) return

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      this.handleVerifiedCallbackInvocation(node, fclos, callInfo)
    }
    this.checkSinkAtFunctionCall(node, fclos, callInfo, state)
    this.checkByFieldMatch(node, fclos, callInfo, scope, state)
  }
}

module.exports = JsWebsocketTaintChecker
