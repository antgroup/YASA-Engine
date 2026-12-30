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
} from '@ant-yasa/uast-spec'

const JsTaintChecker = require('./js-taint-checker')
const Config = require('../../../config')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const CommonUtil = require('../../../util/common-util')
const AstUtil = require('../../../util/ast-util')
const IntroduceTaint = require('../common-kit/source-util')
const EntryPointConfig = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')

const KOA_CHECKER_ID = 'taint_flow_koa_input'
const JS_TAINT_TAG = 'JS_INPUT'

const KOA_PKG_NAMES = new Set(['koa', '@koa/router', 'koa-router', 'koa-route', 'koa-bodyparser', '@koa/bodyparser'])

const KOA_ROUTER_VERBS = new Set(['get', 'post', 'put', 'delete', 'del', 'patch', 'head', 'options', 'all', 'use'])

const KOA_CTX_TAINTED_FIELDS = new Set([
  'query',
  'querystring',
  'params',
  'headers',
  'header',
  'url',
  'originalUrl',
  'href',
  'path',
  'host',
  'hostname',
  'search',
])

const KOA_REQUEST_TAINTED_FIELDS = new Set([
  'body',
  'rawBody',
  'query',
  'querystring',
  'files',
  'headers',
  'header',
  'url',
  'originalUrl',
  'href',
])

interface KoaMiddlewareBinding {
  ctxIdent: string
  destructuredKeys: Set<string>
  file: string
  beginLine: number
  finishLine: number
}

interface KoaSymbolClosure {
  vtype?: string
  parent?: unknown
  ast?: {
    node?: FunctionDefinition
    fdef?: FunctionDefinition
  }
}

interface KoaClosureRegistry {
  nodeTable: Map<unknown, KoaSymbolClosure>
  locTable: Map<string, KoaSymbolClosure>
}

interface KoaEvalHookInfo {
  res?: {
    taint?: {
      containsTag?: (tag: string) => boolean
    }
  }
  ret?: {
    taint?: {
      containsTag?: (tag: string) => boolean
    }
  }
}

interface KoaAnalyzerRef {
  entryPoints?: unknown[]
  fileManager?: Record<string, unknown>
  symbolTable?: Map<string, unknown>
  topScope?: {
    context?: {
      funcs?: Record<string, KoaSymbolClosure>
      modules?: {
        members?: Map<string, unknown>
      }
    }
  }
}

/**
 * 判断导入模块名是否属于 Koa 及官方路由生态
 * @param specifier - 模块路径字符串
 * @returns {boolean} 是否命中 Koa 生态模块
 */
function isKoaEcosystemSpecifier(specifier: string | undefined): boolean {
  if (typeof specifier !== 'string' || specifier.length === 0) return false
  if (KOA_PKG_NAMES.has(specifier)) return true
  return specifier.startsWith('@koa/') || specifier.startsWith('koa-')
}

/**
 * 在 AST 编译单元中检索 Koa 模块导入语句
 * @param compileUnit - 文件编译单元节点
 * @returns {boolean} 是否存在 Koa 相关 import 或 require
 */
function hasKoaAstImport(compileUnit: CompileUnit | undefined): boolean {
  if (!compileUnit) return false
  let matched = false
  AstUtil.visit(compileUnit, {
    ImportExpression(node: { from?: { type?: string; value?: unknown } }) {
      if (
        node?.from?.type === 'Literal' &&
        typeof node.from.value === 'string' &&
        isKoaEcosystemSpecifier(node.from.value)
      ) {
        matched = true
      }
    },
    CallExpression(node: {
      callee?: { type?: string; name?: string }
      arguments?: Array<{ type?: string; value?: unknown }>
    }) {
      if (
        node?.callee?.type === 'Identifier' &&
        node.callee.name === 'require' &&
        node.arguments?.[0]?.type === 'Literal' &&
        typeof node.arguments[0].value === 'string' &&
        isKoaEcosystemSpecifier(node.arguments[0].value)
      ) {
        matched = true
      }
    },
  })
  return matched
}

/**
 * 自起始目录向上最多回溯两层读取 package.json 检查 Koa 依赖
 * @param scanRoot - 扫描根目录或源码子目录
 * @returns {boolean} 是否在依赖项中声明了 Koa 生态包
 */
function hasKoaDependencyInPkg(scanRoot: string | undefined): boolean {
  if (!scanRoot) return false
  let cursor = path.resolve(scanRoot)
  for (let level = 0; level < 3; level += 1) {
    const candidate = path.join(cursor, 'package.json')
    if (fs.existsSync(candidate)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(candidate, 'utf8')) as Record<
          string,
          Record<string, string> | undefined
        >
        const depKeys = [
          ...Object.keys(parsed.dependencies ?? {}),
          ...Object.keys(parsed.devDependencies ?? {}),
          ...Object.keys(parsed.peerDependencies ?? {}),
        ]
        return depKeys.some((dep) => isKoaEcosystemSpecifier(dep))
      } catch {
        return false
      }
    }
    const parentDir = path.dirname(cursor)
    if (parentDir === cursor) break
    cursor = parentDir
  }
  return false
}

/**
 * 判断 AST 节点是否为可作为 Koa 中间件的函数或标识符引用
 * @param candidate - 参数 AST 节点
 * @returns {boolean} 是否为候选中间件处理器节点
 */
function isMiddlewareCandidateNode(candidate: unknown): boolean {
  const rec = candidate as { type?: string } | undefined
  return Boolean(rec && (rec.type === 'FunctionDefinition' || rec.type === 'Identifier'))
}

/**
 * 从 Koa app.use 或 router.<verb> 调用表达式提取中间件回调节点数组
 * @param expr - 函数调用 AST 节点
 * @returns {Node[]} 提取到的中间件函数节点列表
 */
function collectKoaMiddlewareArgs(expr: CallExpression): Node[] {
  const { callee } = expr
  const callArgs: Node[] = [...(expr.arguments ?? [])]
  if (callee?.type !== 'MemberAccess' || callee.property?.type !== 'Identifier' || callArgs.length === 0) {
    return []
  }
  const verb = callee.property.name
  if (!KOA_ROUTER_VERBS.has(verb)) return []
  const slice = verb === 'use' ? callArgs : callArgs.slice(1)
  if (verb !== 'use' && callArgs.length < 2) return []
  return slice.filter((arg) => isMiddlewareCandidateNode(arg))
}

/**
 * 从对象解构属性列表中提取属于 Koa 不可信输入的本地绑定名集合
 * @param props - 解构属性节点数组
 * @returns {Set<string>} 受污染的本地变量名集合
 */
function extractKoaDestructuredNames(
  props: Array<{ key?: { name?: string }; value?: { name?: string } }> | undefined
): Set<string> {
  const keys = new Set<string>()
  for (const item of props ?? []) {
    const srcKey = item?.key?.name
    const localName = item?.value?.name ?? srcKey
    if (srcKey && localName && (KOA_CTX_TAINTED_FIELDS.has(srcKey) || srcKey === 'request')) {
      keys.add(localName)
    }
  }
  return keys
}

/**
 * 解析 Koa 中间件首个形参（ctx 或其对象解构模式）
 * @param fnNode - 函数定义 UAST 节点
 * @returns {{ ctxIdent: string; destructuredKeys: Set<string> } | undefined} 上下文参数绑定描述
 */
function parseKoaContextParam(
  fnNode: FunctionDefinition | undefined
): { ctxIdent: string; destructuredKeys: Set<string> } | undefined {
  const param0 = fnNode?.parameters?.[0] as
    | {
        type?: string
        name?: string
        id?: {
          type?: string
          name?: string
          properties?: Array<{ key?: { name?: string }; value?: { name?: string } }>
        }
      }
    | undefined
  if (!param0) return undefined
  const target = param0.id ?? param0
  if (target.type === 'Identifier' && typeof target.name === 'string') {
    return { ctxIdent: target.name, destructuredKeys: new Set() }
  }
  const props = (target as { properties?: Array<{ key?: { name?: string }; value?: { name?: string } }> }).properties
  const keys = extractKoaDestructuredNames(props)
  return keys.size > 0 ? { ctxIdent: '', destructuredKeys: keys } : undefined
}

/**
 * 计算 AST 节点的源码行列定位签名
 * @param astNode - UAST 基础节点
 * @returns {string | undefined} 位置键字符串
 */
function formatNodeSpanKey(astNode: BaseNode | undefined): string | undefined {
  const loc = astNode?.loc
  if (!loc?.sourcefile || !loc.start || !loc.end) return undefined
  return `${loc.sourcefile}#${loc.start.line}:${loc.start.column}-${loc.end.line}:${loc.end.column}`
}

/**
 * 在全局闭包注册表或模块作用域中定位 Koa 中间件对应的 fclos
 * @param mwNode - 中间件节点
 * @param modScope - 模块导出作用域
 * @param registry - 全局闭包注册表
 * @returns {KoaSymbolClosure | undefined} 匹配到的符号闭包
 */
function findKoaMiddlewareClosure(
  mwNode: Node,
  modScope: unknown,
  registry: KoaClosureRegistry
): KoaSymbolClosure | undefined {
  if (mwNode.type === 'FunctionDefinition') {
    const span = formatNodeSpanKey(mwNode)
    return registry.nodeTable.get(mwNode) ?? (span ? registry.locTable.get(span) : undefined)
  }
  if (mwNode.type === 'Identifier' && modScope) {
    const hit = CommonUtil.getFclosFromScope(modScope, (mwNode as Identifier).name) as KoaSymbolClosure | undefined
    if (hit?.vtype === 'fclos') return hit
  }
  return undefined
}

/**
 * 校验 AST 节点是否处于当前激活的 Koa 中间件源码范围内
 * @param astNode - 待校验节点
 * @param binding - Koa 中间件绑定信息
 * @returns {boolean} 是否位于该中间件函数体内
 */
function isInsideKoaMiddleware(astNode: BaseNode | undefined, binding: KoaMiddlewareBinding): boolean {
  const srcFile = astNode?.loc?.sourcefile
  const lineNo = astNode?.loc?.start?.line
  if (srcFile && binding.file && srcFile !== binding.file) return false
  if (typeof lineNo === 'number' && lineNo > 0 && binding.beginLine > 0 && binding.finishLine > 0) {
    return lineNo >= binding.beginLine && lineNo <= binding.finishLine
  }
  return true
}

/**
 * 判断 MemberAccess 是否读取了受污染的 ctx.* 或 ctx.request.* 属性
 * @param accessNode - 成员访问 AST 节点
 * @param binding - 当前中间件上下文绑定
 * @returns {boolean} 是否命中不可信 HTTP 输入字段
 */
function matchesKoaTaintedMember(accessNode: MemberAccess, binding: KoaMiddlewareBinding): boolean {
  if (!binding.ctxIdent || accessNode.property?.type !== 'Identifier') return false
  const propName = (accessNode.property as Identifier).name
  const recv = accessNode.object
  if (recv?.type === 'Identifier' && (recv as Identifier).name === binding.ctxIdent) {
    return KOA_CTX_TAINTED_FIELDS.has(propName)
  }
  if (recv?.type === 'MemberAccess') {
    const outerRecv = recv as MemberAccess
    if (
      outerRecv.object?.type === 'Identifier' &&
      (outerRecv.object as Identifier).name === binding.ctxIdent &&
      outerRecv.property?.type === 'Identifier' &&
      (outerRecv.property as Identifier).name === 'request'
    ) {
      return KOA_REQUEST_TAINTED_FIELDS.has(propName)
    }
  }
  return false
}

/**
 * 判断 CallExpression 是否为 ctx.get(header) 或 ctx.cookies.get(name) 请求读取调用
 * @param callNode - 函数调用 AST 节点
 * @param binding - 当前中间件上下文绑定
 * @returns {boolean} 是否为返回不可信输入的方法调用
 */
function matchesKoaTaintedGetterCall(callNode: CallExpression, binding: KoaMiddlewareBinding): boolean {
  if (!binding.ctxIdent || callNode.callee?.type !== 'MemberAccess') return false
  const calleeAccess = callNode.callee as MemberAccess
  if (calleeAccess.property?.type !== 'Identifier' || (calleeAccess.property as Identifier).name !== 'get') {
    return false
  }
  const targetObj = calleeAccess.object
  if (targetObj?.type === 'Identifier' && (targetObj as Identifier).name === binding.ctxIdent) {
    return true
  }
  if (targetObj?.type === 'MemberAccess') {
    const subAccess = targetObj as MemberAccess
    return (
      subAccess.object?.type === 'Identifier' &&
      (subAccess.object as Identifier).name === binding.ctxIdent &&
      subAccess.property?.type === 'Identifier' &&
      (subAccess.property as Identifier).name === 'cookies'
    )
  }
  return false
}

/**
 * JavaScript / TypeScript Koa (koa & @koa/router & koa-router) 路由入口与污点分析检查器
 */
class KoaTaintChecker extends JsTaintChecker {
  static isKoaEcosystemSpecifier = isKoaEcosystemSpecifier

  static hasKoaAstImport = hasKoaAstImport

  static hasKoaDependencyInPkg = hasKoaDependencyInPkg

  static collectKoaMiddlewareArgs = collectKoaMiddlewareArgs

  private readonly bindingByEntryPoint = new Map<unknown, KoaMiddlewareBinding>()

  private readonly bindingByClosure = new Map<unknown, KoaMiddlewareBinding>()

  /**
   * 构造 Koa 污点检查器
   * @param resultManager - 结果管理器实例
   */
  constructor(resultManager: unknown) {
    super(resultManager, KOA_CHECKER_ID)
  }

  /**
   * 在分析开始阶段自动采集 Koa 中间件与路由处理器并注册入口点
   * @param analyzer - JavaScript 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: KoaAnalyzerRef): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    this.prepareEntryPoints(analyzer, analyzer.topScope, analyzer.fileManager)
    analyzer.entryPoints?.push(...this.entryPoints)
  }

  /**
   * 扫描工程编译单元并在确认存在 Koa 证据时提取全部路由与中间件入口
   * @param analyzer - JavaScript 分析器实例
   * @param topScope - 顶层作用域
   * @param fileManager - 文件管理器表
   */
  prepareEntryPoints(
    analyzer: KoaAnalyzerRef,
    topScope: KoaAnalyzerRef['topScope'],
    fileManager: Record<string, unknown> | undefined
  ): void {
    if (!fileManager || Config.entryPointMode === 'ONLY_CUSTOM') return
    this.bindingByEntryPoint.clear()
    this.bindingByClosure.clear()

    const registry = this.buildClosureRegistry(topScope)
    const modules = this.gatherModuleAstList(analyzer, fileManager)
    const pkgHasKoa = hasKoaDependencyInPkg(Config.maindirPrefix || Config.maindir)
    const astHasKoa = modules.some((m) => hasKoaAstImport(m.unit))
    if (!pkgHasKoa && !astHasKoa) return

    for (const mod of modules) {
      this.extractUnitKoaMiddlewares(mod.filePath, mod.modScope, mod.unit, registry)
    }
  }

  /**
   * 拦截对 ctx.query / ctx.params / ctx.request.body 等成员属性的读取并标记污点源
   * @param _analyzer - 分析器实例
   * @param _scope - 当前作用域
   * @param node - MemberAccess 节点
   * @param _state - 执行状态
   * @param info - 求值结果包装
   */
  triggerAtMemberAccess(
    _analyzer: unknown,
    _scope: unknown,
    node: MemberAccess,
    _state: unknown,
    info: KoaEvalHookInfo
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer' || !info?.res) return
    const binding = this.resolveCurrentBinding()
    if (!binding || !isInsideKoaMiddleware(node, binding)) return

    const objIsDestructuredRequest =
      node.object?.type === 'Identifier' &&
      binding.destructuredKeys.has((node.object as Identifier).name) &&
      node.property?.type === 'Identifier' &&
      (KOA_REQUEST_TAINTED_FIELDS.has((node.property as Identifier).name) ||
        !KOA_CTX_TAINTED_FIELDS.has((node.object as Identifier).name))

    if (!matchesKoaTaintedMember(node, binding) && !objIsDestructuredRequest) return
    if (info.res.taint?.containsTag?.(JS_TAINT_TAG)) return
    IntroduceTaint.markTaintSource(info.res, { path: node, kind: JS_TAINT_TAG })
  }

  /**
   * 拦截解构自 ctx 的顶层不可信局部变量（如 ({ query, params })）读取并标记污点源
   * @param _analyzer - 分析器实例
   * @param _scope - 当前作用域
   * @param node - Identifier 节点
   * @param _state - 执行状态
   * @param info - 求值结果包装
   */
  triggerAtIdentifier(
    _analyzer: unknown,
    _scope: unknown,
    node: Identifier,
    _state: unknown,
    info: KoaEvalHookInfo
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer' || !info?.res) return
    const binding = this.resolveCurrentBinding()
    if (!binding || binding.destructuredKeys.size === 0 || !isInsideKoaMiddleware(node, binding)) return
    if (!binding.destructuredKeys.has(node.name)) return
    if (info.res.taint?.containsTag?.(JS_TAINT_TAG)) return
    IntroduceTaint.markTaintSource(info.res, { path: node, kind: JS_TAINT_TAG })
  }

  /**
   * 函数调用后置钩子：为 ctx.get(header) 与 ctx.cookies.get(key) 的返回值标记污点源
   * @param analyzer - 分析器实例
   * @param scope - 当前作用域
   * @param node - CallExpression 节点
   * @param state - 执行状态
   * @param info - 调用结果信息
   */
  triggerAtFunctionCallAfter(
    analyzer: unknown,
    scope: unknown,
    node: CallExpression,
    state: unknown,
    info: KoaEvalHookInfo
  ): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    if (Config.analyzer !== 'JavaScriptAnalyzer' || !info?.ret) return
    const binding = this.resolveCurrentBinding()
    if (!binding || !isInsideKoaMiddleware(node, binding)) return
    if (!matchesKoaTaintedGetterCall(node, binding)) return
    if (info.ret.taint?.containsTag?.(JS_TAINT_TAG)) return
    IntroduceTaint.markTaintSource(info.ret, { path: node, kind: JS_TAINT_TAG })
  }

  /**
   * 建立顶层作用域中全部函数闭包的双索引查找表
   * @param topScope - 全局顶层作用域
   * @returns {KoaClosureRegistry} 节点与源码区间双索引注册表
   */
  private buildClosureRegistry(topScope: KoaAnalyzerRef['topScope']): KoaClosureRegistry {
    const nodeTable = new Map<unknown, KoaSymbolClosure>()
    const locTable = new Map<string, KoaSymbolClosure>()
    for (const closure of Object.values(topScope?.context?.funcs ?? {})) {
      const fnDef = closure?.ast?.node ?? closure?.ast?.fdef
      if (!fnDef) continue
      nodeTable.set(fnDef, closure)
      const locKey = formatNodeSpanKey(fnDef)
      if (locKey && !locTable.has(locKey)) locTable.set(locKey, closure)
    }
    return { nodeTable, locTable }
  }

  /**
   * 汇总所有已解析源文件的 CompileUnit 与模块作用域对象
   * @param analyzer - 分析器实例
   * @param fileManager - 文件管理器
   * @returns {Array<{ filePath: string; modScope: unknown; unit: CompileUnit }>} 模块 AST 列表
   */
  private gatherModuleAstList(
    analyzer: KoaAnalyzerRef,
    fileManager: Record<string, unknown>
  ): Array<{ filePath: string; modScope: unknown; unit: CompileUnit }> {
    const list: Array<{ filePath: string; modScope: unknown; unit: CompileUnit }> = []
    for (const [filePath, meta] of Object.entries(fileManager)) {
      const rec = meta as { uuid?: string; astNode?: CompileUnit } | string | undefined
      const uuid = typeof rec === 'string' ? rec : rec?.uuid
      const sym = uuid ? (analyzer.symbolTable?.get(uuid) as { ast?: { node?: CompileUnit } } | undefined) : undefined
      const exportsObj = analyzer.topScope?.context?.modules?.members?.get(filePath)
      const unit = (typeof rec === 'object' ? rec?.astNode : undefined) ?? sym?.ast?.node
      if (unit?.type === 'CompileUnit') {
        list.push({ filePath, modScope: exportsObj ?? sym, unit })
      }
    }
    return list
  }

  /**
   * 遍历单个文件的 AST 提取 Koa 路由与中间件并创建 EntryPoint
   * @param filePath - 源文件路径
   * @param modScope - 模块作用域
   * @param unit - 编译单元节点
   * @param registry - 函数闭包注册表
   */
  private extractUnitKoaMiddlewares(
    filePath: string,
    modScope: unknown,
    unit: CompileUnit,
    registry: KoaClosureRegistry
  ): void {
    AstUtil.visit(unit, {
      CallExpression: (callExpr: CallExpression) => {
        const mwNodes = collectKoaMiddlewareArgs(callExpr)
        for (const mwNode of mwNodes) {
          this.registerKoaMiddlewareEntry(filePath, modScope, mwNode, registry)
        }
      },
    })
  }

  /**
   * 为单个 Koa 中间件闭包构建 EntryPoint 并保存上下文参数元数据
   * @param filePath - 源文件路径
   * @param modScope - 模块作用域
   * @param mwNode - 中间件 AST 节点
   * @param registry - 闭包注册表
   */
  private registerKoaMiddlewareEntry(
    filePath: string,
    modScope: unknown,
    mwNode: Node,
    registry: KoaClosureRegistry
  ): void {
    const closure = findKoaMiddlewareClosure(mwNode, modScope, registry)
    const fnDef = closure?.ast?.node ?? closure?.ast?.fdef
    const ctxMeta = parseKoaContextParam(fnDef)
    if (!closure || !fnDef || !ctxMeta) return
    if (this.bindingByClosure.has(closure)) return

    const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    ep.scopeVal = closure.parent ?? modScope
    ep.argValues = []
    ep.filePath = filePath
    ep.functionName = fnDef.name || '<koaMiddleware>'
    ep.attribute = 'HTTP'
    ep.entryPointSymVal = closure

    const binding: KoaMiddlewareBinding = {
      ctxIdent: ctxMeta.ctxIdent,
      destructuredKeys: ctxMeta.destructuredKeys,
      file: fnDef.loc?.sourcefile || filePath,
      beginLine: fnDef.loc?.start?.line ?? 0,
      finishLine: fnDef.loc?.end?.line ?? 0,
    }
    this.bindingByClosure.set(closure, binding)
    this.bindingByEntryPoint.set(ep, binding)
    this.entryPoints.push(ep)
  }

  /**
   * 获取当前符号执行入口对应的 Koa 中间件参数绑定描述
   * @returns {KoaMiddlewareBinding | undefined} 当前激活的绑定描述
   */
  private resolveCurrentBinding(): KoaMiddlewareBinding | undefined {
    const activeEp = EntryPointConfig.getCurrentEntryPoint() as { entryPointSymVal?: unknown } | undefined
    if (!activeEp) return undefined
    return (
      this.bindingByEntryPoint.get(activeEp) ??
      (activeEp.entryPointSymVal ? this.bindingByClosure.get(activeEp.entryPointSymVal) : undefined)
    )
  }
}

export = KoaTaintChecker
