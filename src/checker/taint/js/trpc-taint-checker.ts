/* eslint-disable import/no-commonjs, @typescript-eslint/no-unused-vars */
import * as fs from 'fs'
import * as path from 'path'
import type {
  BaseNode,
  CallExpression,
  CompileUnit,
  FunctionDefinition,
  Identifier,
  MemberAccess,
  Node,
} from '../../../types/uast'

const JsTaintChecker = require('./js-taint-checker')
const Config = require('../../../config')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const EntryPointConfig = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')
const Constant = require('../../../util/constant')
const CommonUtil = require('../../../util/common-util')
const IntroduceTaint = require('../common-kit/source-util')

const CHECKER_ID_TRPC_JS = 'taint_flow_trpc_js_input'
const TAINT_TAG_TRPC_JS = 'JS_INPUT'

const NODE_IDENTIFIER = 'Identifier'
const NODE_MEMBER_ACCESS = 'MemberAccess'
const NODE_CALL_EXPRESSION = 'CallExpression'
const NODE_OBJECT_EXPRESSION = 'ObjectExpression'
const NODE_FUNC_DEFINITION = 'FunctionDefinition'
const NODE_LITERAL = 'Literal'

const TRPC_SERVER_PKG = '@trpc/server'
const TRPC_INIT_IDENT = 'initTRPC'
const TRPC_TERMINAL_METHODS = new Set(['query', 'mutation', 'subscription'])
const TRPC_CHAIN_METHODS = new Set(['input', 'output', 'meta', 'use', 'concat', 'unstable_concat'])
const TRPC_DISTINCT_CHAIN_METHODS = new Set(['input', 'output', 'meta'])
const TRPC_ROUTER_HELPERS = new Set(['router', 'createTRPCRouter', 'mergeRouters'])
const TRPC_TAINTED_OPTS_KEYS = new Set(['input', 'rawInput'])
const AST_SKIP_KEYS = new Set(['parent', '_meta', 'loc'])

interface TrpcHandlerSpec {
  param0Name: string
  sourcefile: string
  funcStartLine: number
  funcEndLine: number
  attribute: string
}

interface PackageJsonDeps {
  dependencies?: Record<string, string>
  devDependencies?: Record<string, string>
  peerDependencies?: Record<string, string>
}

interface InitTrpcCursorNode {
  type?: string
  callee?: unknown
  object?: unknown
  property?: {
    name?: string
  }
  name?: string
}

interface FuncSymbolLike {
  vtype?: string
  parent?: unknown
  ast?: {
    node?: FunctionDefinition
    fdef?: FunctionDefinition
  }
}

interface ScopeSymbolLike {
  sid?: string
  parent?: unknown
  ast?: {
    node?: CompileUnit
  }
}

interface CompiledUnitEntry {
  filePath: string
  moduleScope: unknown
  execScope: unknown
  unit: CompileUnit
}

interface FuncLookupTables {
  funcsByLoc: Map<string, FuncSymbolLike>
  funcsByNode: Map<unknown, FuncSymbolLike>
  funcsByFileAndName: Map<string, FuncSymbolLike>
}

interface EvalResCarrier {
  res?: {
    taint?: {
      containsTag?: (tag: string) => boolean
    }
  }
}

interface AnalyzerContextLike {
  entryPoints?: unknown[]
  fileManager?: Record<string, unknown>
  symbolTable?: Map<string, unknown>
  initState?: (scope: unknown) => unknown
  processInstruction?: (scope: unknown, node: unknown, state: unknown) => FuncSymbolLike | undefined
  topScope?: {
    context?: {
      funcs?: Record<string, FuncSymbolLike>
      modules?: {
        members?: Map<string, unknown>
      }
    }
  }
}

/**
 * 判断模块导入路径是否属于 @trpc/server 服务端生态
 * @param moduleSpec - import 或 require 的模块字符串
 * @returns {boolean} 是否命中 @trpc/server 模块
 */
function isTrpcModuleSpecifier(moduleSpec: string | undefined): boolean {
  if (typeof moduleSpec !== 'string' || moduleSpec.length === 0) return false
  return moduleSpec === TRPC_SERVER_PKG || moduleSpec.startsWith(`${TRPC_SERVER_PKG}/`)
}

/**
 * 判断单个 AST 节点是否为 @trpc/server 的直接导入语句
 * @param record - 待检查的 AST 节点记录
 * @returns {boolean} 是否为 @trpc/server 导入节点
 */
function isDirectTrpcImportNode(record: Record<string, unknown>): boolean {
  if (record.type === 'ImportExpression') {
    const fromNode = record.from as { type?: string; value?: unknown } | undefined
    return (
      fromNode?.type === NODE_LITERAL && typeof fromNode.value === 'string' && isTrpcModuleSpecifier(fromNode.value)
    )
  }
  if (record.type !== NODE_CALL_EXPRESSION) return false
  const callee = record.callee as { type?: string; name?: string } | undefined
  const args = record.arguments as Array<{ type?: string; value?: unknown }> | undefined
  if (callee?.type !== NODE_IDENTIFIER || callee.name !== 'require' || !Array.isArray(args) || args.length === 0) {
    return false
  }
  return args[0]?.type === NODE_LITERAL && typeof args[0].value === 'string' && isTrpcModuleSpecifier(args[0].value)
}

/**
 * 将对象节点的非回边子属性压入遍历栈
 * @param record - 当前 AST 记录对象
 * @param stack - 待遍历节点栈
 */
function pushAstChildren(record: Record<string, unknown>, stack: unknown[]): void {
  for (const [key, val] of Object.entries(record)) {
    if (!AST_SKIP_KEYS.has(key) && val && typeof val === 'object') {
      stack.push(val)
    }
  }
}

/**
 * 迭代遍历 AST 子节点（跳过 parent 回边防止环）
 * @param root - 起始 AST 节点
 * @param visitor - 节点访问回调，返回 true 表示提前终止
 * @returns {boolean} 是否有节点使 visitor 返回 true
 */
function walkAstUntil(root: unknown, visitor: (record: Record<string, unknown>) => boolean): boolean {
  const stack: unknown[] = [root]
  const visited = new Set<unknown>()
  while (stack.length > 0) {
    const current = stack.pop()
    if (!current || typeof current !== 'object' || visited.has(current)) continue
    visited.add(current)
    if (Array.isArray(current)) {
      stack.push(...current)
      continue
    }
    const record = current as Record<string, unknown>
    if (visitor(record)) return true
    pushAstChildren(record, stack)
  }
  return false
}

/**
 * 检查单个编译单元是否包含 @trpc/server 导入证据
 * @param unit - 编译单元 AST 节点
 * @returns {boolean} 是否检测到 @trpc/server 导入
 */
function hasTrpcImportEvidence(unit: CompileUnit | undefined): boolean {
  if (!unit) return false
  return walkAstUntil(unit, isDirectTrpcImportNode)
}

/**
 * 检查单个 package.json 文件是否声明了 @trpc/server 相关依赖
 * @param pkgPath - package.json 路径
 * @returns {boolean} 是否包含 @trpc/server 依赖
 */
function checkSinglePackageJsonForTrpc(pkgPath: string): boolean {
  if (!fs.existsSync(pkgPath)) return false
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as PackageJsonDeps
    const allDepNames = [
      ...Object.keys(pkg.dependencies ?? {}),
      ...Object.keys(pkg.devDependencies ?? {}),
      ...Object.keys(pkg.peerDependencies ?? {}),
    ]
    return allDepNames.some((dep) => isTrpcModuleSpecifier(dep))
  } catch {
    return false
  }
}

/**
 * 向上最多回溯 5 层目录查找最近的包含 @trpc/server 依赖的 package.json
 * @param startDir - 起始扫描目录
 * @returns {boolean} 是否在最近的工程或工作区 package.json 中声明了 @trpc/server
 */
function hasTrpcPackageJsonEvidence(startDir: string | undefined): boolean {
  if (!startDir) return false
  let current = path.resolve(startDir)
  for (let depth = 0; depth < 6; depth += 1) {
    const candidate = path.join(current, 'package.json')
    if (checkSinglePackageJsonForTrpc(candidate)) return true
    const parent = path.dirname(current)
    if (parent === current) break
    current = parent
  }
  return false
}

/**
 * 单步推进 initTRPC 调用链游标
 * @param rec - 当前游标 AST 节点
 * @param sawCreate - 是否已观测到 .create 成员调用
 * @returns {{ done: boolean; matched: boolean; next?: unknown; sawCreate: boolean }} 单步归约状态
 */
function stepInitTrpcNode(
  rec: InitTrpcCursorNode,
  sawCreate: boolean
): { done: boolean; matched: boolean; next?: unknown; sawCreate: boolean } {
  if (rec.type === NODE_IDENTIFIER) {
    return { done: true, matched: sawCreate && rec.name === TRPC_INIT_IDENT, sawCreate }
  }
  if (rec.type === NODE_CALL_EXPRESSION) {
    return { done: false, matched: false, next: rec.callee, sawCreate }
  }
  if (rec.type === NODE_MEMBER_ACCESS) {
    const nextSawCreate = sawCreate || rec.property?.name === 'create'
    if (rec.property?.name === TRPC_INIT_IDENT) {
      return { done: true, matched: nextSawCreate, sawCreate: nextSawCreate }
    }
    return { done: false, matched: false, next: rec.object, sawCreate: nextSawCreate }
  }
  return { done: true, matched: false, sawCreate }
}

/**
 * 判断表达式是否为 initTRPC.create() 或 initTRPC.context<...>().meta<...>().create() 调用链
 * @param expr - 待检查的表达式节点
 * @returns {boolean} 是否为 tRPC 初始化构建器调用
 */
function isInitTrpcCreateCall(expr: Node | undefined): boolean {
  let cursor: unknown = expr
  let sawCreate = false
  for (let step = 0; step < 8; step += 1) {
    if (!cursor || typeof cursor !== 'object') return false
    const state = stepInitTrpcNode(cursor as InitTrpcCursorNode, sawCreate)
    if (state.done) return state.matched
    sawCreate = state.sawCreate
    cursor = state.next
  }
  return false
}

/**
 * 判断标识符名称是否符合 tRPC 过程构建器命名约定（如 procedure、publicProcedure、protectedProcedure）
 * @param identName - 标识符或属性名
 * @returns {boolean} 是否命中 tRPC 过程构建器命名特征
 */
function isProcedureBuilderName(identName: string | undefined): boolean {
  if (!identName) return false
  return identName === 'procedure' || identName.endsWith('Procedure')
}

/**
 * 判断基础节点是否对应已知的 tRPC 过程构建器起点
 * @param baseNode - 链式调用的根部 AST 节点
 * @param knownProcVars - 已识别的自定义过程构建器变量集合
 * @param sawDistinctChain - 链上是否已经出现过 .input/.output/.meta
 * @returns {boolean} 是否属于 tRPC 过程构建器
 */
function matchesProcedureBaseNode(
  baseNode: Record<string, unknown>,
  knownProcVars: Set<string>,
  sawDistinctChain: boolean
): boolean {
  if (baseNode.type === NODE_IDENTIFIER) {
    const name = baseNode.name as string | undefined
    return Boolean(name && (knownProcVars.has(name) || isProcedureBuilderName(name) || sawDistinctChain))
  }
  if (baseNode.type === NODE_MEMBER_ACCESS) {
    const prop = baseNode.property as { type?: string; name?: string } | undefined
    const propName = prop?.type === NODE_IDENTIFIER ? prop.name : undefined
    return Boolean(propName && (knownProcVars.has(propName) || isProcedureBuilderName(propName) || sawDistinctChain))
  }
  return false
}

/**
 * 判断 AST 节点是否为 tRPC procedure 构建链（支持 .input / .output / .meta / .use 多级链式调用）
 * @param node - 待检查的表达式节点
 * @param knownProcVars - 已识别的过程构建器变量名集合
 * @returns {boolean} 是否为合法的 tRPC procedure 构建器表达式
 */
function isTrpcProcedureBuilderNode(node: Node | undefined, knownProcVars: Set<string>): boolean {
  let cursor: unknown = node
  let sawDistinctChain = false
  for (let depth = 0; depth < 12; depth += 1) {
    const rec = cursor as Record<string, unknown> | undefined
    if (!rec) return false
    if (rec.type !== NODE_CALL_EXPRESSION) {
      return matchesProcedureBaseNode(rec, knownProcVars, sawDistinctChain)
    }
    const callee = rec.callee as
      | { type?: string; object?: unknown; property?: { type?: string; name?: string } }
      | undefined
    const methodName =
      callee?.type === NODE_MEMBER_ACCESS && callee.property?.type === NODE_IDENTIFIER
        ? callee.property.name
        : undefined
    if (!methodName || !TRPC_CHAIN_METHODS.has(methodName)) return false
    if (TRPC_DISTINCT_CHAIN_METHODS.has(methodName)) sawDistinctChain = true
    cursor = callee?.object
  }
  return false
}

/**
 * 判断调用表达式是否为 t.router(...)、router(...)、createTRPCRouter(...) 或 mergeRouters(...)
 * @param callNode - CallExpression 节点
 * @returns {boolean} 是否为 tRPC 路由定义或合并调用
 */
function isTrpcRouterCall(callNode: CallExpression): boolean {
  const { callee } = callNode
  if (!callee || (callNode.arguments?.length ?? 0) === 0) return false
  if (callee.type === NODE_IDENTIFIER) {
    return TRPC_ROUTER_HELPERS.has((callee as Identifier).name)
  }
  if (callee.type === NODE_MEMBER_ACCESS && callee.property?.type === NODE_IDENTIFIER) {
    return TRPC_ROUTER_HELPERS.has(callee.property.name)
  }
  return false
}

/**
 * 在单个编译单元中收集变量声明里的 initTRPC 实例与自定义 procedure 构建器名称
 * @param unit - 编译单元节点
 * @param trpcBuilderVars - tRPC 实例变量集合
 * @param knownProcVars - 过程构建器变量集合
 */
function collectUnitTrpcVars(unit: CompileUnit, trpcBuilderVars: Set<string>, knownProcVars: Set<string>): void {
  walkAstUntil(unit, (record) => {
    if (record.type !== 'VariableDeclaration') return false
    const idNode = record.id as { type?: string; name?: string } | undefined
    const initNode = record.init as Node | undefined
    if (idNode?.type !== NODE_IDENTIFIER || !idNode.name || !initNode) return false
    if (isInitTrpcCreateCall(initNode)) {
      trpcBuilderVars.add(idNode.name)
    } else if (isTrpcProcedureBuilderNode(initNode, knownProcVars)) {
      knownProcVars.add(idNode.name)
    }
    return false
  })
}

/**
 * 扫描编译单元集合，收集通过 initTRPC 与 procedure 派生出的自定义构建器变量名
 * @param units - 编译单元列表
 * @returns {{ trpcBuilderVars: Set<string>; knownProcVars: Set<string> }} 构建器与过程变量名集合
 */
function collectProjectTrpcBuilderVars(units: CompiledUnitEntry[]): {
  trpcBuilderVars: Set<string>
  knownProcVars: Set<string>
} {
  const trpcBuilderVars = new Set<string>(['t', 'trpc'])
  const knownProcVars = new Set<string>()
  for (let pass = 0; pass < 2; pass += 1) {
    for (const item of units) {
      collectUnitTrpcVars(item.unit, trpcBuilderVars, knownProcVars)
    }
  }
  return { trpcBuilderVars, knownProcVars }
}

/**
 * 从旧版 tRPC v9 风格 .query('name', { resolve(opts) {} }) 配置对象提取 resolve 处理器
 * @param configNode - 第二个对象参数节点
 * @returns {Node | undefined} 提取到的 resolve 回调节点
 */
function extractLegacyResolveProp(configNode: Node | undefined): Node | undefined {
  if (!configNode || configNode.type !== NODE_OBJECT_EXPRESSION) return undefined
  const props = (
    configNode as unknown as { properties?: Array<{ key?: { name?: string; value?: string }; value?: Node }> }
  ).properties
  if (!Array.isArray(props)) return undefined
  const hit = props.find((p) => (p?.key?.name ?? p?.key?.value) === 'resolve')
  return hit?.value
}

/**
 * 判断调用表达式是否为 t.middleware(fn) 或 middleware(fn) 中间件构造调用
 * @param callee - 调用目标节点
 * @param trpcBuilderVars - 已知的 tRPC 构建器变量集合
 * @returns {boolean} 是否命中 tRPC middleware 定义调用
 */
function isTrpcMiddlewareCreatorCallee(callee: Node | undefined, trpcBuilderVars: Set<string>): boolean {
  if (!callee) return false
  if (callee.type === NODE_IDENTIFIER) {
    return (callee as Identifier).name === 'middleware'
  }
  if (callee.type !== NODE_MEMBER_ACCESS || (callee as MemberAccess).property?.type !== NODE_IDENTIFIER) {
    return false
  }
  if (((callee as MemberAccess).property as Identifier).name !== 'middleware') return false
  const recv = (callee as MemberAccess).object
  if (recv?.type === NODE_IDENTIFIER) {
    return trpcBuilderVars.has((recv as Identifier).name) || (recv as Identifier).name.toLowerCase().includes('trpc')
  }
  return recv?.type === NODE_MEMBER_ACCESS
}

/**
 * 匹配 .query / .mutation / .subscription 终端调用并返回对应的 resolver 节点
 * @param receiver - 链式调用接收者节点
 * @param args - 调用实参列表
 * @param knownProcVars - 已知过程构建器变量集合
 * @returns {Node | undefined} 匹配到的 resolver 回调节点
 */
function matchTrpcTerminalHandler(
  receiver: Node | undefined,
  args: Node[],
  knownProcVars: Set<string>
): Node | undefined {
  if (args.length === 1 && isTrpcProcedureBuilderNode(receiver, knownProcVars)) {
    return args[0]
  }
  if (args.length === 2 && args[0]?.type === NODE_LITERAL) {
    return extractLegacyResolveProp(args[1])
  }
  return undefined
}

/**
 * 识别单个 CallExpression 是否为 tRPC 过程（query/mutation/subscription）或中间件（use/middleware）注册点
 * @param callNode - CallExpression 节点
 * @param knownProcVars - 已知过程构建器变量集合
 * @param trpcBuilderVars - 已知 tRPC 实例变量集合
 * @returns {{ handlerNode: Node; attribute: string } | undefined} 匹配到的处理器节点及入口属性
 */
function matchTrpcRegistrationCall(
  callNode: CallExpression,
  knownProcVars: Set<string>,
  trpcBuilderVars: Set<string>
): { handlerNode: Node; attribute: string } | undefined {
  const { callee } = callNode
  const args = callNode.arguments ?? []
  if (args.length === 0 || !callee) return undefined
  if (args.length === 1 && isTrpcMiddlewareCreatorCallee(callee, trpcBuilderVars)) {
    return { handlerNode: args[0], attribute: 'TrpcMiddleware' }
  }
  if (callee.type !== NODE_MEMBER_ACCESS || callee.property?.type !== NODE_IDENTIFIER) {
    return undefined
  }
  const methodName = callee.property.name
  if (TRPC_TERMINAL_METHODS.has(methodName)) {
    const resolverNode = matchTrpcTerminalHandler(callee.object, args, knownProcVars)
    return resolverNode ? { handlerNode: resolverNode, attribute: 'TrpcProcedure' } : undefined
  }
  if (methodName === 'use' && args.length === 1 && isTrpcProcedureBuilderNode(callee.object, knownProcVars)) {
    return { handlerNode: args[0], attribute: 'TrpcMiddleware' }
  }
  return undefined
}

/**
 * 提取函数定义首个形参的名称（含对象解构经 UAST 脱糖生成的临时形参名）
 * @param fdef - UAST FunctionDefinition 节点
 * @returns {string} 首个形参标识符名，无参时返回空字符串
 */
function extractFirstParamName(fdef: FunctionDefinition | undefined): string {
  const firstParam = fdef?.parameters?.[0] as
    | { id?: { type?: string; name?: string }; type?: string; name?: string }
    | undefined
  if (!firstParam) return ''
  if (firstParam.id?.type === NODE_IDENTIFIER && typeof firstParam.id.name === 'string') {
    return firstParam.id.name
  }
  if (firstParam.type === NODE_IDENTIFIER && typeof firstParam.name === 'string') {
    return firstParam.name
  }
  return ''
}

/**
 * 生成函数位置键用于关联 AST FunctionDefinition 与符号闭包 fclos
 * @param node - 带位置信息的 AST 节点
 * @returns {string | undefined} 规范化位置键
 */
function buildLocKey(node: BaseNode | undefined): string | undefined {
  const loc = node?.loc
  if (!loc?.sourcefile || !loc.start || !loc.end) return undefined
  return `${loc.sourcefile}:${loc.start.line}:${loc.start.column}:${loc.end.line}:${loc.end.column}`
}

/**
 * 判断当前节点是否位于指定处理器函数的位置区间内
 * @param node - 待检查节点
 * @param spec - tRPC 处理器元数据
 * @returns {boolean} 节点是否落在该处理器函数内部
 */
function isNodeWithinHandler(node: BaseNode | undefined, spec: TrpcHandlerSpec): boolean {
  const file = node?.loc?.sourcefile
  const line = node?.loc?.start?.line
  if (file && spec.sourcefile && file !== spec.sourcefile) return false
  if (typeof line === 'number' && line > 0 && spec.funcStartLine > 0 && spec.funcEndLine > 0) {
    return line >= spec.funcStartLine && line <= spec.funcEndLine
  }
  return true
}

/**
 * 提取 MemberAccess 的属性名称（兼容点属性与字符串字面量下标访问）
 * @param node - MemberAccess 节点
 * @returns {string | undefined} 属性名字符串
 */
function getMemberPropertyName(node: MemberAccess): string | undefined {
  if (node.property?.type === NODE_IDENTIFIER) {
    return (node.property as Identifier).name
  }
  const lit = node.property as { type?: string; value?: unknown } | undefined
  if (lit?.type === NODE_LITERAL && typeof lit.value === 'string') {
    return lit.value
  }
  return undefined
}

/**
 * Node.js / TypeScript tRPC (@trpc/server) 过程、中间件与路由污点分析检查器
 */
class TrpcTaintChecker extends JsTaintChecker {
  static isTrpcModuleSpecifier = isTrpcModuleSpecifier

  static hasTrpcImportEvidence = hasTrpcImportEvidence

  static hasTrpcPackageJsonEvidence = hasTrpcPackageJsonEvidence

  static isInitTrpcCreateCall = isInitTrpcCreateCall

  static isTrpcProcedureBuilderNode = isTrpcProcedureBuilderNode

  static isTrpcRouterCall = isTrpcRouterCall

  static matchTrpcRegistrationCall = matchTrpcRegistrationCall

  private readonly handlerSpecsByFclos = new Map<unknown, TrpcHandlerSpec>()

  private readonly activeSpecsByEntrypoint = new Map<unknown, TrpcHandlerSpec>()

  private readonly synthesizedByNode = new Map<unknown, FuncSymbolLike>()

  /**
   * 构造 tRPC JavaScript/TypeScript 污点检查器
   * @param resultManager - 分析结果管理器
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID_TRPC_JS)
  }

  /**
   * 分析启动钩子：自动采集 tRPC 过程与中间件入口点并注入分析器
   * @param analyzer - JavaScript 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: AnalyzerContextLike): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    this.prepareEntryPoints(analyzer, analyzer.topScope, analyzer.fileManager)
    analyzer.entryPoints?.push(...this.entryPoints)
  }

  /**
   * 扫描工程编译单元，在确认存在 @trpc/server 证据时提取全部 procedure 与 middleware 入口
   * @param analyzer - JavaScript 分析器实例
   * @param topScope - 顶层作用域
   * @param fileManager - 文件管理器映射
   */
  prepareEntryPoints(
    analyzer: AnalyzerContextLike,
    topScope: AnalyzerContextLike['topScope'],
    fileManager: Record<string, unknown> | undefined
  ): void {
    if (!fileManager || Config.entryPointMode === 'ONLY_CUSTOM') return
    this.handlerSpecsByFclos.clear()
    this.activeSpecsByEntrypoint.clear()
    this.synthesizedByNode.clear()

    const lookupTables = this.buildFuncLookupTables(topScope)
    const compileUnits = this.collectCompileUnits(analyzer, fileManager)
    const projectHasPkgEvidence = hasTrpcPackageJsonEvidence(Config.maindirPrefix || Config.maindir)
    const anyFileHasTrpcImport = compileUnits.some((item) => hasTrpcImportEvidence(item.unit))
    if (!projectHasPkgEvidence && !anyFileHasTrpcImport) return

    const { trpcBuilderVars, knownProcVars } = collectProjectTrpcBuilderVars(compileUnits)
    for (const unitEntry of compileUnits) {
      this.collectUnitTrpcHandlers(analyzer, unitEntry, lookupTables, knownProcVars, trpcBuilderVars)
    }
  }

  /**
   * 成员访问钩子：将 tRPC resolver 与 middleware 中的 opts.input / opts.rawInput（含解构与嵌套解构）标记为污点源
   * @param _analyzer - 分析器实例
   * @param _scope - 当前作用域
   * @param node - MemberAccess 节点
   * @param _state - 执行状态
   * @param info - 成员访问求值结果
   */
  triggerAtMemberAccess(
    _analyzer: unknown,
    _scope: unknown,
    node: MemberAccess,
    _state: unknown,
    info: EvalResCarrier
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer' || !info?.res) return
    const spec = this.getCurrentHandlerSpec()
    if (!spec || !spec.param0Name || !isNodeWithinHandler(node, spec)) return
    if (node.object?.type !== NODE_IDENTIFIER || (node.object as Identifier).name !== spec.param0Name) return
    const propName = getMemberPropertyName(node)
    if (!propName || !TRPC_TAINTED_OPTS_KEYS.has(propName)) return
    if (info.res.taint?.containsTag?.(TAINT_TAG_TRPC_JS)) return
    IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_TRPC_JS })
  }

  /**
   * 构建全局函数闭包的节点、位置及文件名+函数名三索引表
   * @param topScope - 顶层作用域
   * @returns {FuncLookupTables} 函数闭包查找索引表
   */
  private buildFuncLookupTables(topScope: AnalyzerContextLike['topScope']): FuncLookupTables {
    const funcsByLoc = new Map<string, FuncSymbolLike>()
    const funcsByNode = new Map<unknown, FuncSymbolLike>()
    const funcsByFileAndName = new Map<string, FuncSymbolLike>()
    const funcs = topScope?.context?.funcs ?? {}
    for (const fclos of Object.values(funcs)) {
      const fdef = fclos?.ast?.node ?? fclos?.ast?.fdef
      if (!fdef) continue
      funcsByNode.set(fdef, fclos)
      const key = buildLocKey(fdef)
      if (key && !funcsByLoc.has(key)) {
        funcsByLoc.set(key, fclos)
      }
      if (fdef.loc?.sourcefile && fdef.name) {
        funcsByFileAndName.set(`${fdef.loc.sourcefile}::${fdef.name}`, fclos)
      }
    }
    return { funcsByLoc, funcsByNode, funcsByFileAndName }
  }

  /**
   * 收集所有已解析文件的 CompileUnit、模块导出作用域及文件级执行作用域
   * @param analyzer - 分析器实例
   * @param fileManager - 文件管理器
   * @returns {CompiledUnitEntry[]} 编译单元条目列表
   */
  private collectCompileUnits(
    analyzer: AnalyzerContextLike,
    fileManager: Record<string, unknown>
  ): CompiledUnitEntry[] {
    const list: CompiledUnitEntry[] = []
    for (const [filePath, entry] of Object.entries(fileManager)) {
      const record = entry as { uuid?: string; astNode?: CompileUnit } | string | undefined
      const uuid = typeof record === 'string' ? record : record?.uuid
      const sym = uuid ? (analyzer.symbolTable?.get(uuid) as ScopeSymbolLike | undefined) : undefined
      const moduleExports = analyzer.topScope?.context?.modules?.members?.get(filePath)
      const unit = (typeof record === 'object' ? record?.astNode : undefined) ?? sym?.ast?.node
      if (unit?.type === 'CompileUnit') {
        const moduleScope = moduleExports ?? sym
        const execScope = sym?.sid === 'module.exports' && sym.parent ? sym.parent : moduleScope
        list.push({ filePath, moduleScope, execScope, unit })
      }
    }
    return list
  }

  /**
   * 遍历单个文件的 AST，提取全部 tRPC 过程与中间件处理器并注册 EntryPoint
   * @param analyzer - 分析器实例
   * @param unitEntry - 当前文件编译单元信息
   * @param lookupTables - 函数闭包查找表
   * @param knownProcVars - 已知过程构建器变量集合
   * @param trpcBuilderVars - 已知 tRPC 构建器实例集合
   */
  private collectUnitTrpcHandlers(
    analyzer: AnalyzerContextLike,
    unitEntry: CompiledUnitEntry,
    lookupTables: FuncLookupTables,
    knownProcVars: Set<string>,
    trpcBuilderVars: Set<string>
  ): void {
    walkAstUntil(unitEntry.unit, (record) => {
      if (record.type !== NODE_CALL_EXPRESSION) return false
      const matched = matchTrpcRegistrationCall(record as unknown as CallExpression, knownProcVars, trpcBuilderVars)
      if (!matched) return false
      this.registerTrpcHandler(analyzer, unitEntry, matched.handlerNode, matched.attribute, lookupTables)
      return false
    })
  }

  /**
   * 解析处理器对应的函数闭包 fclos（若嵌套于工厂函数或类属性内尚未求值则现场合成闭包）
   * @param analyzer - 分析器实例
   * @param unitEntry - 当前编译单元信息
   * @param handlerNode - 处理器 AST 节点
   * @param lookupTables - 闭包查找表
   * @returns {FuncSymbolLike | undefined} 匹配或合成的函数闭包
   */
  private resolveOrSynthesizeHandlerFclos(
    analyzer: AnalyzerContextLike,
    unitEntry: CompiledUnitEntry,
    handlerNode: Node,
    lookupTables: FuncLookupTables
  ): FuncSymbolLike | undefined {
    if (handlerNode.type === NODE_FUNC_DEFINITION) {
      const existing =
        lookupTables.funcsByNode.get(handlerNode) ??
        (buildLocKey(handlerNode) ? lookupTables.funcsByLoc.get(buildLocKey(handlerNode)!) : undefined) ??
        this.synthesizedByNode.get(handlerNode)
      if (existing) return existing
      const targetScope = unitEntry.execScope ?? unitEntry.moduleScope ?? analyzer.topScope
      if (
        targetScope &&
        typeof analyzer.processInstruction === 'function' &&
        typeof analyzer.initState === 'function'
      ) {
        const synthesized = analyzer.processInstruction(targetScope, handlerNode, analyzer.initState(targetScope))
        if (synthesized?.vtype === 'fclos') {
          this.synthesizedByNode.set(handlerNode, synthesized)
          return synthesized
        }
      }
      return undefined
    }
    if (handlerNode.type === NODE_IDENTIFIER) {
      const identName = (handlerNode as Identifier).name
      return this.lookupNamedFunctionInUnit(identName, unitEntry, lookupTables)
    }
    return undefined
  }

  /**
   * 按标识符名称在文件执行作用域、导出作用域或全局函数表中查找具名处理器闭包
   * @param identName - 函数标识符名称
   * @param unitEntry - 当前编译单元信息
   * @param lookupTables - 全局闭包查找表
   * @returns {FuncSymbolLike | undefined} 匹配到的函数闭包
   */
  private lookupNamedFunctionInUnit(
    identName: string,
    unitEntry: CompiledUnitEntry,
    lookupTables: FuncLookupTables
  ): FuncSymbolLike | undefined {
    for (const candidateScope of [unitEntry.execScope, unitEntry.moduleScope]) {
      if (!candidateScope) continue
      const resolved = CommonUtil.getFclosFromScope(candidateScope, identName) as FuncSymbolLike | undefined
      if (resolved?.vtype === 'fclos') return resolved
    }
    return lookupTables.funcsByFileAndName.get(`${unitEntry.filePath}::${identName}`)
  }

  /**
   * 将单个 tRPC 处理器闭包登记为 YASA 函数级 EntryPoint
   * @param analyzer - 分析器实例
   * @param unitEntry - 当前编译单元信息
   * @param handlerNode - 处理器 AST 节点
   * @param attribute - 入口属性标签
   * @param lookupTables - 闭包查找表
   */
  private registerTrpcHandler(
    analyzer: AnalyzerContextLike,
    unitEntry: CompiledUnitEntry,
    handlerNode: Node,
    attribute: string,
    lookupTables: FuncLookupTables
  ): void {
    const fclos = this.resolveOrSynthesizeHandlerFclos(analyzer, unitEntry, handlerNode, lookupTables)
    const fdef = fclos?.ast?.node ?? fclos?.ast?.fdef
    if (!fclos || !fdef || this.handlerSpecsByFclos.has(fclos)) return

    const param0Name = extractFirstParamName(fdef)
    const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    entryPoint.scopeVal = fclos.parent ?? unitEntry.execScope ?? unitEntry.moduleScope
    entryPoint.argValues = []
    entryPoint.filePath = unitEntry.filePath
    entryPoint.functionName = fdef.name || '<trpcResolver>'
    entryPoint.attribute = attribute
    entryPoint.entryPointSymVal = fclos

    const spec: TrpcHandlerSpec = {
      param0Name,
      sourcefile: fdef.loc?.sourcefile || unitEntry.filePath,
      funcStartLine: fdef.loc?.start?.line ?? 0,
      funcEndLine: fdef.loc?.end?.line ?? 0,
      attribute,
    }
    this.handlerSpecsByFclos.set(fclos, spec)
    this.activeSpecsByEntrypoint.set(entryPoint, spec)
    this.entryPoints.push(entryPoint)
  }

  /**
   * 获取当前正在符号执行中的 tRPC 处理器配置
   * @returns {TrpcHandlerSpec | undefined} 当前入口关联的 tRPC 处理器规格
   */
  private getCurrentHandlerSpec(): TrpcHandlerSpec | undefined {
    const currentEp = EntryPointConfig.getCurrentEntryPoint() as { entryPointSymVal?: unknown } | undefined
    if (!currentEp) return undefined
    return this.activeSpecsByEntrypoint.get(currentEp) ?? this.handlerSpecsByFclos.get(currentEp.entryPointSymVal)
  }
}

export = TrpcTaintChecker
