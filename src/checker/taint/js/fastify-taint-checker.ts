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
const AstUtil = require('../../../util/ast-util')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const EntryPointConfig = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')
const Constant = require('../../../util/constant')
const CommonUtil = require('../../../util/common-util')
const IntroduceTaint = require('../common-kit/source-util')

const CHECKER_ID_FASTIFY = 'taint_flow_fastify_input'
const TAINT_TAG_FASTIFY = 'JS_INPUT'

const FASTIFY_HTTP_VERBS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'all'])
const FASTIFY_REQUEST_HOOKS = new Set(['onRequest', 'preParsing', 'preValidation', 'preHandler'])
const FASTIFY_UNTRUSTED_REQ_PROPS = new Set(['query', 'body', 'params', 'headers', 'cookies', 'raw'])

interface FastifyRouteSpec {
  reqParamName: string
  sourcefile: string
  startLine: number
  endLine: number
}

interface ClosureLookupIndex {
  byNode: Map<unknown, FclosRecord>
  bySpan: Map<string, FclosRecord>
}

interface FclosRecord {
  vtype?: string
  parent?: unknown
  ast?: {
    node?: FunctionDefinition
    fdef?: FunctionDefinition
  }
}

interface TaintEvalInfo {
  res?: {
    taint?: {
      containsTag?: (tag: string) => boolean
    }
  }
}

interface JsAnalyzerHost {
  entryPoints?: unknown[]
  fileManager?: Record<string, unknown>
  symbolTable?: Map<string, unknown>
  topScope?: {
    context?: {
      funcs?: Record<string, FclosRecord>
      modules?: {
        members?: Map<string, unknown>
      }
    }
  }
}

/**
 * 判断模块名是否属于 Fastify 框架生态
 * @param modName - 模块导入字符串
 * @returns {boolean} 是否为 fastify 或 @fastify/* 模块
 */
function isFastifyModuleName(modName: string | undefined): boolean {
  if (typeof modName !== 'string' || modName.length === 0) return false
  return modName === 'fastify' || modName.startsWith('fastify/') || modName.startsWith('@fastify/')
}

/**
 * 检查编译单元中是否存在 Fastify 导入语句
 * @param unit - 编译单元 AST 节点
 * @returns {boolean} 是否检测到 Fastify 导入证据
 */
function detectFastifyImportInAst(unit: CompileUnit | undefined): boolean {
  if (!unit) return false
  let found = false
  AstUtil.visit(unit, {
    ImportExpression(node: { from?: { type?: string; value?: unknown } }) {
      if (
        node?.from?.type === 'Literal' &&
        typeof node.from.value === 'string' &&
        isFastifyModuleName(node.from.value)
      ) {
        found = true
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
        isFastifyModuleName(node.arguments[0].value)
      ) {
        found = true
      }
    },
  })
  return found
}

/**
 * 向上最多两层目录定位最近的 package.json
 * @param baseDir - 扫描起始目录
 * @returns {string | undefined} 找到的 package.json 完整路径
 */
function locatePackageJsonUpward(baseDir: string): string | undefined {
  let dir = path.resolve(baseDir)
  for (let step = 0; step < 3; step += 1) {
    const file = path.join(dir, 'package.json')
    if (fs.existsSync(file)) return file
    const up = path.dirname(dir)
    if (up === dir) break
    dir = up
  }
  return undefined
}

/**
 * 检查项目 package.json 是否依赖 Fastify
 * @param rootDir - 项目根目录或源码子目录路径
 * @returns {boolean} 是否声明了 Fastify 依赖
 */
function detectFastifyInPackageJson(rootDir: string | undefined): boolean {
  if (!rootDir) return false
  try {
    const pkgFile = locatePackageJsonUpward(rootDir)
    if (!pkgFile) return false
    const pkg = JSON.parse(fs.readFileSync(pkgFile, 'utf8')) as Record<string, Record<string, string> | undefined>
    const names = [
      ...Object.keys(pkg.dependencies ?? {}),
      ...Object.keys(pkg.devDependencies ?? {}),
      ...Object.keys(pkg.peerDependencies ?? {}),
    ]
    return names.some((n) => isFastifyModuleName(n))
  } catch {
    return false
  }
}

/**
 * 从 Fastify route({ handler, preHandler }) 配置对象提取处理函数节点列表
 * @param configNode - ObjectExpression 配置节点
 * @returns {Node[]} 匹配到的路由回调节点数组
 */
function extractRouteOptionHandlers(configNode: Node | undefined): Node[] {
  if (!configNode || configNode.type !== 'ObjectExpression') return []
  const props = (
    configNode as unknown as { properties?: Array<{ key?: { name?: string; value?: string }; value?: Node }> }
  ).properties
  if (!Array.isArray(props)) return []
  const handlers: Node[] = []
  for (const prop of props) {
    const key = prop?.key?.name ?? prop?.key?.value
    if ((key === 'handler' || key === 'preHandler' || key === 'onRequest') && prop?.value) {
      handlers.push(prop.value)
    }
  }
  return handlers
}

/**
 * 从单个调用表达式提取所有注册的 Fastify 路由或请求钩子回调节点
 * @param callNode - CallExpression 节点
 * @returns {Node[]} 提取到的处理函数 AST 节点列表
 */
function extractFastifyHandlerNodes(callNode: CallExpression): Node[] {
  const { callee } = callNode
  const args = callNode.arguments ?? []
  if (callee?.type !== 'MemberAccess' || callee.property?.type !== 'Identifier' || args.length === 0) {
    return []
  }
  const method = callee.property.name
  if (FASTIFY_HTTP_VERBS.has(method) && args.length >= 2) {
    const results: Node[] = [args[args.length - 1]]
    if (args.length >= 3) {
      results.push(...extractRouteOptionHandlers(args[1]))
    }
    return results
  }
  if (method === 'route' && args.length >= 1) {
    return extractRouteOptionHandlers(args[0])
  }
  if (method === 'addHook' && args.length >= 2) {
    const hookArg = args[0] as { type?: string; value?: unknown }
    if (hookArg?.type === 'Literal' && typeof hookArg.value === 'string' && FASTIFY_REQUEST_HOOKS.has(hookArg.value)) {
      return [args[args.length - 1]]
    }
  }
  return []
}

/**
 * 获取处理函数首个请求参数标识符名称
 * @param fdef - 函数定义 AST 节点
 * @returns {string | undefined} 请求对象形参名
 */
function getRequestParamIdentifier(fdef: FunctionDefinition | undefined): string | undefined {
  const param = fdef?.parameters?.[0] as
    | { id?: { type?: string; name?: string }; type?: string; name?: string }
    | undefined
  if (!param) return undefined
  if (param.id?.type === 'Identifier' && typeof param.id.name === 'string') return param.id.name
  if (param.type === 'Identifier' && typeof param.name === 'string') return param.name
  return undefined
}

/**
 * 格式化 AST 节点的源码起止坐标签名
 * @param node - AST 节点
 * @returns {string | undefined} 位置唯一签名
 */
function formatNodeSpan(node: BaseNode | undefined): string | undefined {
  const loc = node?.loc
  if (!loc?.sourcefile || !loc.start || !loc.end) return undefined
  return `${loc.sourcefile}#${loc.start.line},${loc.start.column}-${loc.end.line},${loc.end.column}`
}

/**
 * 从闭包索引或模块作用域查找路由回调对应的闭包对象
 * @param handlerNode - 路由回调 AST 节点
 * @param moduleScope - 模块导出作用域
 * @param fclosIndex - 闭包索引
 * @returns {FclosRecord | undefined} 解析到的闭包记录
 */
function lookupFastifyHandlerClosure(
  handlerNode: Node,
  moduleScope: unknown,
  fclosIndex: ClosureLookupIndex
): FclosRecord | undefined {
  if (handlerNode.type === 'FunctionDefinition') {
    const span = formatNodeSpan(handlerNode)
    return fclosIndex.byNode.get(handlerNode) ?? (span ? fclosIndex.bySpan.get(span) : undefined)
  }
  if (handlerNode.type === 'Identifier' && moduleScope) {
    const candidate = CommonUtil.getFclosFromScope(moduleScope, (handlerNode as Identifier).name) as
      | FclosRecord
      | undefined
    return candidate?.vtype === 'fclos' ? candidate : undefined
  }
  return undefined
}

/**
 * JavaScript / TypeScript Fastify Web 框架路由入口与污点分析检查器
 */
class FastifyTaintChecker extends JsTaintChecker {
  static isFastifyModuleName = isFastifyModuleName

  static detectFastifyImportInAst = detectFastifyImportInAst

  static detectFastifyInPackageJson = detectFastifyInPackageJson

  static extractFastifyHandlerNodes = extractFastifyHandlerNodes

  private readonly routeSpecByEp = new Map<unknown, FastifyRouteSpec>()

  private readonly routeSpecByFclos = new Map<unknown, FastifyRouteSpec>()

  /**
   * 构造 Fastify 污点检查器
   * @param resultManager - 结果管理器实例
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID_FASTIFY)
  }

  /**
   * 分析启动时自动收集 Fastify 路由处理函数并注入入口列表
   * @param analyzer - JavaScript 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: JsAnalyzerHost): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    this.prepareEntryPoints(analyzer, analyzer.topScope, analyzer.fileManager)
    analyzer.entryPoints?.push(...this.entryPoints)
  }

  /**
   * 扫描包含 Fastify 证据的文件并构建路由函数入口点
   * @param analyzer - JavaScript 分析器实例
   * @param topScope - 全局顶层作用域
   * @param fileManager - 已加载文件索引表
   */
  prepareEntryPoints(
    analyzer: JsAnalyzerHost,
    topScope: JsAnalyzerHost['topScope'],
    fileManager: Record<string, unknown> | undefined
  ): void {
    if (!fileManager || Config.entryPointMode === 'ONLY_CUSTOM') return
    this.routeSpecByEp.clear()
    this.routeSpecByFclos.clear()

    const fclosIndex = this.indexRegisteredClosures(topScope)
    const units = this.loadProjectUnits(analyzer, fileManager)
    const hasPkgFastify = detectFastifyInPackageJson(Config.maindirPrefix || Config.maindir)
    const hasAnyImportFastify = units.some((u) => detectFastifyImportInAst(u.unit))
    if (!hasPkgFastify && !hasAnyImportFastify) return

    for (const item of units) {
      this.registerUnitFastifyRoutes(item.filePath, item.moduleScope, item.unit, fclosIndex)
    }
  }

  /**
   * 拦截 Fastify 路由内对 request.query/body/params/headers/cookies 的属性访问并标记污点源
   * @param _analyzer - 分析器实例
   * @param _scope - 当前作用域
   * @param node - MemberAccess 节点
   * @param _state - 当前状态
   * @param info - 求值结果包装对象
   */
  triggerAtMemberAccess(
    _analyzer: unknown,
    _scope: unknown,
    node: MemberAccess,
    _state: unknown,
    info: TaintEvalInfo
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer' || !info?.res) return
    const activeSpec = this.resolveActiveRouteSpec()
    if (!activeSpec) return
    if (node.object?.type !== 'Identifier' || (node.object as Identifier).name !== activeSpec.reqParamName) return
    if (node.property?.type !== 'Identifier' || !FASTIFY_UNTRUSTED_REQ_PROPS.has((node.property as Identifier).name)) {
      return
    }
    const line = node.loc?.start?.line
    if (
      typeof line === 'number' &&
      line > 0 &&
      activeSpec.startLine > 0 &&
      (line < activeSpec.startLine || line > activeSpec.endLine)
    ) {
      return
    }
    if (info.res.taint?.containsTag?.(TAINT_TAG_FASTIFY)) return
    IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_FASTIFY })
  }

  /**
   * 建立函数定义节点及源码坐标到闭包符号的映射
   * @param topScope - 顶层作用域
   * @returns {ClosureLookupIndex} 闭包查找表
   */
  private indexRegisteredClosures(topScope: JsAnalyzerHost['topScope']): {
    byNode: Map<unknown, FclosRecord>
    bySpan: Map<string, FclosRecord>
  } {
    const byNode = new Map<unknown, FclosRecord>()
    const bySpan = new Map<string, FclosRecord>()
    for (const fn of Object.values(topScope?.context?.funcs ?? {})) {
      const fdef = fn?.ast?.node ?? fn?.ast?.fdef
      if (!fdef) continue
      byNode.set(fdef, fn)
      const span = formatNodeSpan(fdef)
      if (span && !bySpan.has(span)) bySpan.set(span, fn)
    }
    return { byNode, bySpan }
  }

  /**
   * 读取项目中全部有效的 JavaScript/TypeScript 编译单元
   * @param analyzer - 分析器实例
   * @param fileManager - 文件管理器记录
   * @returns {Array<{ filePath: string; moduleScope: unknown; unit: CompileUnit }>} 编译单元集合
   */
  private loadProjectUnits(
    analyzer: JsAnalyzerHost,
    fileManager: Record<string, unknown>
  ): Array<{ filePath: string; moduleScope: unknown; unit: CompileUnit }> {
    const results: Array<{ filePath: string; moduleScope: unknown; unit: CompileUnit }> = []
    for (const [filePath, meta] of Object.entries(fileManager)) {
      const entry = meta as { uuid?: string; astNode?: CompileUnit } | string | undefined
      const uuid = typeof entry === 'string' ? entry : entry?.uuid
      const fileSym = uuid
        ? (analyzer.symbolTable?.get(uuid) as { ast?: { node?: CompileUnit } } | undefined)
        : undefined
      const modScope = analyzer.topScope?.context?.modules?.members?.get(filePath) ?? fileSym
      const unit = (typeof entry === 'object' ? entry?.astNode : undefined) ?? fileSym?.ast?.node
      if (unit?.type === 'CompileUnit') {
        results.push({ filePath, moduleScope: modScope, unit })
      }
    }
    return results
  }

  /**
   * 访问单个编译单元中的全部调用表达式并登记 Fastify 路由入口
   * @param filePath - 源文件路径
   * @param moduleScope - 模块导出作用域
   * @param unit - 编译单元节点
   * @param fclosIndex - 闭包索引
   * @param fclosIndex.byNode - 按 AST 节点索引表
   * @param fclosIndex.bySpan - 按源码区间索引表
   */
  private registerUnitFastifyRoutes(
    filePath: string,
    moduleScope: unknown,
    unit: CompileUnit,
    fclosIndex: ClosureLookupIndex
  ): void {
    AstUtil.visit(unit, {
      CallExpression: (callNode: CallExpression) => {
        const handlerNodes = extractFastifyHandlerNodes(callNode)
        for (const handlerNode of handlerNodes) {
          this.registerSingleFastifyHandler(filePath, moduleScope, handlerNode, fclosIndex)
        }
      },
    })
  }

  /**
   * 将单个路由处理函数节点绑定为 YASA 函数级 EntryPoint
   * @param filePath - 源文件路径
   * @param moduleScope - 模块作用域
   * @param handlerNode - 回调 AST 节点
   * @param fclosIndex - 闭包查找表
   * @param fclosIndex.byNode - 按 AST 节点索引表
   * @param fclosIndex.bySpan - 按源码区间索引表
   */
  private registerSingleFastifyHandler(
    filePath: string,
    moduleScope: unknown,
    handlerNode: Node,
    fclosIndex: ClosureLookupIndex
  ): void {
    const fclos = lookupFastifyHandlerClosure(handlerNode, moduleScope, fclosIndex)
    const fdef = fclos?.ast?.node ?? fclos?.ast?.fdef
    const reqParamName = getRequestParamIdentifier(fdef)
    if (!fclos || !fdef || !reqParamName || this.routeSpecByFclos.has(fclos)) return

    const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    ep.scopeVal = fclos.parent ?? moduleScope
    ep.argValues = []
    ep.filePath = filePath
    ep.functionName = fdef.name || '<fastifyRouteHandler>'
    ep.attribute = 'FastifyRoute'
    ep.entryPointSymVal = fclos

    const spec: FastifyRouteSpec = {
      reqParamName,
      sourcefile: fdef.loc?.sourcefile || filePath,
      startLine: fdef.loc?.start?.line ?? 0,
      endLine: fdef.loc?.end?.line ?? 0,
    }
    this.routeSpecByFclos.set(fclos, spec)
    this.routeSpecByEp.set(ep, spec)
    this.entryPoints.push(ep)
  }

  /**
   * 查询当前符号执行入口对应的 Fastify 路由元数据
   * @returns {FastifyRouteSpec | undefined} 匹配到的路由规格
   */
  private resolveActiveRouteSpec(): FastifyRouteSpec | undefined {
    const ep = EntryPointConfig.getCurrentEntryPoint() as { entryPointSymVal?: unknown } | undefined
    if (!ep) return undefined
    return this.routeSpecByEp.get(ep) ?? this.routeSpecByFclos.get(ep.entryPointSymVal)
  }
}

export = FastifyTaintChecker
