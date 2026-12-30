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

const CHECKER_ID_MCP_JS = 'taint_flow_mcp_js_input'
const TAINT_TAG_MCP_JS = 'JS_INPUT'

const MCP_PACKAGE_PREFIXES = ['@modelcontextprotocol/sdk', 'fastmcp', '@mastra/mcp']
const MCP_DIRECT_REGISTER_METHODS = new Set([
  'tool',
  'registerTool',
  'prompt',
  'registerPrompt',
  'resource',
  'registerResource',
])
const MCP_OBJECT_CONFIG_METHODS = new Set(['addTool', 'addPrompt', 'addResource', 'addResourceTemplate'])
const MCP_SAFE_REQUEST_SCHEMAS = new Set([
  'ListToolsRequestSchema',
  'ListResourcesRequestSchema',
  'ListResourceTemplatesRequestSchema',
  'ListPromptsRequestSchema',
  'PingRequestSchema',
  'InitializeRequestSchema',
])
const AST_SKIP_KEYS = new Set(['parent', '_meta', 'loc'])

type McpHandlerMode = 'direct_arg0' | 'request_params'

interface McpHandlerSpec {
  mode: McpHandlerMode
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

interface FuncSymbolLike {
  vtype?: string
  parent?: unknown
  ast?: {
    node?: FunctionDefinition
    fdef?: FunctionDefinition
  }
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
 * 判断模块路径是否属于 MCP SDK 生态包
 * @param moduleSpec - import 或 require 的模块字符串
 * @returns {boolean} 是否匹配 MCP 框架包
 */
function isMcpModuleSpecifier(moduleSpec: string | undefined): boolean {
  if (typeof moduleSpec !== 'string' || moduleSpec.length === 0) return false
  return MCP_PACKAGE_PREFIXES.some((prefix) => moduleSpec === prefix || moduleSpec.startsWith(`${prefix}/`))
}

/**
 * 检查 AST 节点是否为单个模块导入证据
 * @param record - 待检查的 AST 对象记录
 * @returns {boolean} 是否命中 MCP 模块导入
 */
function isDirectMcpImportNode(record: Record<string, unknown>): boolean {
  if (record.type === 'ImportExpression') {
    const fromNode = record.from as { type?: string; value?: unknown } | undefined
    return fromNode?.type === 'Literal' && typeof fromNode.value === 'string' && isMcpModuleSpecifier(fromNode.value)
  }
  if (record.type !== 'CallExpression') return false
  const callee = record.callee as { type?: string; name?: string } | undefined
  const args = record.arguments as Array<{ type?: string; value?: unknown }> | undefined
  if (callee?.type !== 'Identifier' || callee.name !== 'require' || !Array.isArray(args) || args.length === 0) {
    return false
  }
  return args[0]?.type === 'Literal' && typeof args[0].value === 'string' && isMcpModuleSpecifier(args[0].value)
}

/**
 * 将对象节点的有效子属性压入遍历栈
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
 * 判断单个编译单元 AST 是否包含 MCP SDK 导入证据
 * @param unit - 文件级 CompileUnit 节点
 * @returns {boolean} 是否具有 MCP 导入证据
 */
function hasMcpImportEvidence(unit: CompileUnit | undefined): boolean {
  if (!unit) return false
  return walkAstUntil(unit, isDirectMcpImportNode)
}

/**
 * 向上最多回溯两级目录查找最近的 package.json 文件路径
 * @param startDir - 起始扫描目录
 * @returns {string | undefined} 命中的 package.json 路径
 */
function resolveNearestPackageJson(startDir: string): string | undefined {
  let current = path.resolve(startDir)
  for (let depth = 0; depth < 3; depth += 1) {
    const candidate = path.join(current, 'package.json')
    if (fs.existsSync(candidate)) return candidate
    const parent = path.dirname(current)
    if (parent === current) break
    current = parent
  }
  return undefined
}

/**
 * 判断项目或其上层目录 package.json 是否声明了 MCP SDK 依赖
 * @param projectRoot - 项目源码目录或根目录
 * @returns {boolean} 是否包含 MCP 相关依赖
 */
function hasMcpPackageJsonEvidence(projectRoot: string | undefined): boolean {
  if (!projectRoot) return false
  try {
    const pkgPath = resolveNearestPackageJson(projectRoot)
    if (!pkgPath) return false
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as PackageJsonDeps
    const allDepNames = [
      ...Object.keys(pkg.dependencies ?? {}),
      ...Object.keys(pkg.devDependencies ?? {}),
      ...Object.keys(pkg.peerDependencies ?? {}),
    ]
    return allDepNames.some((dep) => isMcpModuleSpecifier(dep))
  } catch {
    return false
  }
}

/**
 * 判断 setRequestHandler 的第一个 schema 参数是否携带用户可控输入
 * @param schemaNode - setRequestHandler 的首个参数节点
 * @returns {boolean} 是否需要作为污点入口分析
 */
function isTaintedRequestSchemaNode(schemaNode: Node | undefined): boolean {
  if (!schemaNode) return false
  if (schemaNode.type === 'Identifier') {
    const schemaName = (schemaNode as Identifier).name
    return !MCP_SAFE_REQUEST_SCHEMAS.has(schemaName) && schemaName.endsWith('RequestSchema')
  }
  if (schemaNode.type === 'MemberAccess') {
    const prop = (schemaNode as MemberAccess).property
    if (prop?.type === 'Identifier') {
      return !MCP_SAFE_REQUEST_SCHEMAS.has(prop.name) && prop.name.endsWith('RequestSchema')
    }
  }
  return false
}

const MCP_TOOL_SCHEMA_KEYS = new Set(['zodSchema', 'inputSchema', 'parameters', 'schema'])

/**
 * 识别 MCP 工具描述对象字面量（如 UnifiedTool { name, zodSchema/inputSchema, execute }）
 * @param objNode - ObjectExpression 节点
 * @returns {Node | undefined} 匹配到的 execute 回调节点
 */
function matchMcpToolDescriptorObject(objNode: Record<string, unknown>): Node | undefined {
  if (objNode.type !== 'ObjectExpression') return undefined
  const props = objNode.properties as Array<{ key?: { name?: string; value?: string }; value?: Node }> | undefined
  if (!Array.isArray(props)) return undefined
  let hasName = false
  let hasSchema = false
  let executeNode: Node | undefined
  for (const prop of props) {
    const key = prop?.key?.name ?? prop?.key?.value
    if (key === 'name') hasName = true
    else if (key && MCP_TOOL_SCHEMA_KEYS.has(key)) hasSchema = true
    else if (key === 'execute' && prop?.value) executeNode = prop.value
  }
  return hasName && hasSchema ? executeNode : undefined
}

/**
 * 识别 MCP SDK OAuthClientProvider 接口回调方法（如 redirectToAuthorization(authorizationUrl)）
 * @param record - AST 节点记录
 * @returns {Node | undefined} 命中的回调方法 FunctionDefinition 节点
 */
function matchMcpOAuthCallbackMethod(record: Record<string, unknown>): Node | undefined {
  if (record.type !== 'FunctionDefinition') return undefined
  const idNode = record.id as { type?: string; name?: string } | undefined
  if (idNode?.type === 'Identifier' && idNode.name === 'redirectToAuthorization') {
    return record as unknown as Node
  }
  return undefined
}

/**
 * 从对象配置字面量（如 FastMCP addTool({ execute })）提取回调属性节点
 * @param argNode - 调用参数节点
 * @returns {Node | undefined} 匹配到的处理器函数或标识符节点
 */
function extractObjectConfigHandler(argNode: Node | undefined): Node | undefined {
  if (!argNode || argNode.type !== 'ObjectExpression') return undefined
  const props = (
    argNode as unknown as { properties?: Array<{ key?: { name?: string; value?: string }; value?: Node }> }
  ).properties
  if (!Array.isArray(props)) return undefined
  const targetProp = props.find((p) => {
    const keyName = p?.key?.name ?? p?.key?.value
    return keyName === 'execute' || keyName === 'load'
  })
  return targetProp?.value
}

/**
 * 识别单个函数调用是否为 MCP 工具/资源/请求处理器注册点
 * @param callNode - CallExpression 节点
 * @returns {{ handlerNode: Node; mode: McpHandlerMode; attribute: string } | undefined} 识别出的注册描述
 */
function matchMcpRegistrationCall(
  callNode: CallExpression
): { handlerNode: Node; mode: McpHandlerMode; attribute: string } | undefined {
  const { callee } = callNode
  const args = callNode.arguments ?? []
  if (callee?.type !== 'MemberAccess' || callee.property?.type !== 'Identifier' || args.length === 0) {
    return undefined
  }
  const methodName = callee.property.name
  if (MCP_DIRECT_REGISTER_METHODS.has(methodName) && args.length >= 2) {
    return { handlerNode: args[args.length - 1], mode: 'direct_arg0', attribute: 'MCPTool' }
  }
  if (MCP_OBJECT_CONFIG_METHODS.has(methodName)) {
    const handlerNode = extractObjectConfigHandler(args[0])
    return handlerNode ? { handlerNode, mode: 'direct_arg0', attribute: 'MCPTool' } : undefined
  }
  if (methodName === 'setRequestHandler' && args.length >= 2 && isTaintedRequestSchemaNode(args[0])) {
    return { handlerNode: args[1], mode: 'request_params', attribute: 'MCPRequestHandler' }
  }
  return undefined
}

/**
 * 统一匹配 AST 节点中的 MCP 注册调用、工具描述对象或 OAuth 回调方法
 * @param record - 待匹配的 AST 记录节点
 * @returns {{ handlerNode: Node; mode: McpHandlerMode; attribute: string } | undefined} 匹配结果
 */
function matchAnyMcpHandlerRecord(
  record: Record<string, unknown>
): { handlerNode: Node; mode: McpHandlerMode; attribute: string } | undefined {
  if (record.type === 'CallExpression') {
    return matchMcpRegistrationCall(record as unknown as CallExpression)
  }
  if (record.type === 'ObjectExpression') {
    const execHandler = matchMcpToolDescriptorObject(record)
    return execHandler ? { handlerNode: execHandler, mode: 'direct_arg0', attribute: 'MCPTool' } : undefined
  }
  if (record.type === 'FunctionDefinition') {
    const oauthHandler = matchMcpOAuthCallbackMethod(record)
    return oauthHandler ? { handlerNode: oauthHandler, mode: 'direct_arg0', attribute: 'MCPOAuthCallback' } : undefined
  }
  return undefined
}

/**
 * 提取函数定义首个形参的名称
 * @param fdef - UAST FunctionDefinition 节点
 * @returns {string | undefined} 首个形参标识符名
 */
function extractFirstParamName(fdef: FunctionDefinition | undefined): string | undefined {
  const firstParam = fdef?.parameters?.[0] as
    | { id?: { type?: string; name?: string }; type?: string; name?: string }
    | undefined
  if (!firstParam) return undefined
  if (firstParam.id?.type === 'Identifier' && typeof firstParam.id.name === 'string') {
    return firstParam.id.name
  }
  if (firstParam.type === 'Identifier' && typeof firstParam.name === 'string') {
    return firstParam.name
  }
  return undefined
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
 * 从 analyzer 已构建的符号表中解析处理器 AST 节点对应的函数闭包 fclos
 * @param handlerNode - 回调 AST 节点（FunctionDefinition 或 Identifier）
 * @param moduleScope - 当前文件模块作用域
 * @param funcsByLoc - 按位置索引的全局函数闭包表
 * @param funcsByNode - 按 AST 节点引用索引的函数闭包表
 * @returns {FuncSymbolLike | undefined} 匹配到的函数闭包
 */
function resolveHandlerFclos(
  handlerNode: Node,
  moduleScope: unknown,
  funcsByLoc: Map<string, FuncSymbolLike>,
  funcsByNode: Map<unknown, FuncSymbolLike>
): FuncSymbolLike | undefined {
  if (handlerNode.type === 'FunctionDefinition') {
    const direct = funcsByNode.get(handlerNode)
    if (direct) return direct
    const key = buildLocKey(handlerNode)
    return key ? funcsByLoc.get(key) : undefined
  }
  if (handlerNode.type === 'Identifier' && moduleScope) {
    const resolved = CommonUtil.getFclosFromScope(moduleScope, (handlerNode as Identifier).name) as
      | FuncSymbolLike
      | undefined
    if (resolved?.vtype === 'fclos') return resolved
  }
  return undefined
}

/**
 * 判断当前节点是否位于指定处理器函数的位置区间内
 * @param node - 待检查节点
 * @param spec - MCP 处理器元数据
 * @returns {boolean} 节点是否落在该处理器函数内部
 */
function isNodeWithinHandler(node: BaseNode | undefined, spec: McpHandlerSpec): boolean {
  const file = node?.loc?.sourcefile
  const line = node?.loc?.start?.line
  if (file && spec.sourcefile && file !== spec.sourcefile) return false
  if (typeof line === 'number' && line > 0 && spec.funcStartLine > 0 && spec.funcEndLine > 0) {
    return line >= spec.funcStartLine && line <= spec.funcEndLine
  }
  return true
}

/**
 * Node.js / TypeScript MCP SDK (@modelcontextprotocol/sdk & FastMCP) 污点分析检查器
 */
class McpTaintChecker extends JsTaintChecker {
  static isMcpModuleSpecifier = isMcpModuleSpecifier

  static hasMcpImportEvidence = hasMcpImportEvidence

  static hasMcpPackageJsonEvidence = hasMcpPackageJsonEvidence

  static isTaintedRequestSchemaNode = isTaintedRequestSchemaNode

  static matchMcpRegistrationCall = matchMcpRegistrationCall

  private readonly handlerSpecsByFclos = new Map<unknown, McpHandlerSpec>()

  private readonly activeSpecsByEntrypoint = new Map<unknown, McpHandlerSpec>()

  /**
   * 构造 MCP JavaScript/TypeScript 污点检查器
   * @param resultManager - 分析结果管理器
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID_MCP_JS)
  }

  /**
   * 分析启动钩子：自动采集 MCP 工具入口点并注册到分析器
   * @param analyzer - JavaScript 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: AnalyzerContextLike): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    this.prepareEntryPoints(analyzer, analyzer.topScope, analyzer.fileManager)
    analyzer.entryPoints?.push(...this.entryPoints)
  }

  /**
   * 扫描工程文件，识别含 MCP SDK 证据的模块并提取全部工具与请求处理器入口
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

    const { funcsByLoc, funcsByNode } = this.buildFuncLookupTables(topScope)
    const compileUnits = this.collectCompileUnits(analyzer, fileManager)
    const projectHasPkgEvidence = hasMcpPackageJsonEvidence(Config.maindirPrefix || Config.maindir)
    const anyFileHasMcpImport = compileUnits.some((item) => hasMcpImportEvidence(item.unit))
    if (!projectHasPkgEvidence && !anyFileHasMcpImport) return

    for (const { filePath, moduleScope, unit } of compileUnits) {
      this.collectFileMcpHandlers(filePath, moduleScope, unit, funcsByLoc, funcsByNode)
    }
  }

  /**
   * 标识符访问钩子：在 direct_arg0 模式下为 MCP 工具回调首参标记污点源
   * @param _analyzer - 分析器实例
   * @param _scope - 当前作用域
   * @param node - Identifier 节点
   * @param _state - 执行状态
   * @param info - 节点求值结果信息
   */
  triggerAtIdentifier(
    _analyzer: unknown,
    _scope: unknown,
    node: Identifier,
    _state: unknown,
    info: EvalResCarrier
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer' || !info?.res) return
    const spec = this.getCurrentHandlerSpec()
    if (!spec || spec.mode !== 'direct_arg0') return
    if (node.name !== spec.param0Name || !isNodeWithinHandler(node, spec)) return
    if (info.res.taint?.containsTag?.(TAINT_TAG_MCP_JS)) return
    IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_MCP_JS })
  }

  /**
   * 成员访问钩子：处理解构形参属性读取与 setRequestHandler 的 request.params 污点源标记
   * @param _analyzer - 分析器实例
   * @param _scope - 当前作用域
   * @param node - MemberAccess 节点
   * @param _state - 执行状态
   * @param info - 成员访问求值信息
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
    if (!spec || !isNodeWithinHandler(node, spec)) return
    if (node.object?.type !== 'Identifier' || (node.object as Identifier).name !== spec.param0Name) return
    if (
      spec.mode === 'request_params' &&
      (node.property?.type !== 'Identifier' || (node.property as Identifier).name !== 'params')
    ) {
      return
    }
    if (info.res.taint?.containsTag?.(TAINT_TAG_MCP_JS)) return
    IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_MCP_JS })
  }

  /**
   * 构建全局函数闭包的节点与位置双索引表
   * @param topScope - 顶层作用域
   * @returns {{ funcsByLoc: Map<string, FuncSymbolLike>; funcsByNode: Map<unknown, FuncSymbolLike> }} 函数索引表
   */
  private buildFuncLookupTables(topScope: AnalyzerContextLike['topScope']): {
    funcsByLoc: Map<string, FuncSymbolLike>
    funcsByNode: Map<unknown, FuncSymbolLike>
  } {
    const funcsByLoc = new Map<string, FuncSymbolLike>()
    const funcsByNode = new Map<unknown, FuncSymbolLike>()
    const funcs = topScope?.context?.funcs ?? {}
    for (const fclos of Object.values(funcs)) {
      const fdef = fclos?.ast?.node ?? fclos?.ast?.fdef
      if (!fdef) continue
      funcsByNode.set(fdef, fclos)
      const key = buildLocKey(fdef)
      if (key && !funcsByLoc.has(key)) {
        funcsByLoc.set(key, fclos)
      }
    }
    return { funcsByLoc, funcsByNode }
  }

  /**
   * 收集所有已解析文件的 CompileUnit 与模块作用域
   * @param analyzer - 分析器实例
   * @param fileManager - 文件管理器
   * @returns {Array<{ filePath: string; moduleScope: unknown; unit: CompileUnit }>} 编译单元列表
   */
  private collectCompileUnits(
    analyzer: AnalyzerContextLike,
    fileManager: Record<string, unknown>
  ): Array<{ filePath: string; moduleScope: unknown; unit: CompileUnit }> {
    const list: Array<{ filePath: string; moduleScope: unknown; unit: CompileUnit }> = []
    for (const [filePath, entry] of Object.entries(fileManager)) {
      const record = entry as { uuid?: string; astNode?: CompileUnit } | string | undefined
      const uuid = typeof record === 'string' ? record : record?.uuid
      const sym = uuid ? (analyzer.symbolTable?.get(uuid) as { ast?: { node?: CompileUnit } } | undefined) : undefined
      const moduleExports = analyzer.topScope?.context?.modules?.members?.get(filePath)
      const unit = (typeof record === 'object' ? record?.astNode : undefined) ?? sym?.ast?.node
      if (unit?.type === 'CompileUnit') {
        list.push({ filePath, moduleScope: moduleExports ?? sym, unit })
      }
    }
    return list
  }

  /**
   * 从单个文件的 AST 中提取全部 MCP 注册处理器并生成 EntryPoint
   * @param filePath - 文件路径
   * @param moduleScope - 模块作用域
   * @param unit - 编译单元节点
   * @param funcsByLoc - 位置索引表
   * @param funcsByNode - 节点索引表
   */
  private collectFileMcpHandlers(
    filePath: string,
    moduleScope: unknown,
    unit: CompileUnit,
    funcsByLoc: Map<string, FuncSymbolLike>,
    funcsByNode: Map<unknown, FuncSymbolLike>
  ): void {
    walkAstUntil(unit, (record) => {
      const matched = matchAnyMcpHandlerRecord(record)
      if (!matched) return false
      const fclos = resolveHandlerFclos(matched.handlerNode, moduleScope, funcsByLoc, funcsByNode)
      const fdef = fclos?.ast?.node ?? fclos?.ast?.fdef
      const param0Name = extractFirstParamName(fdef)
      if (!fclos || !fdef || !param0Name) return false

      const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
      entryPoint.scopeVal = fclos.parent ?? moduleScope
      entryPoint.argValues = []
      entryPoint.filePath = filePath
      entryPoint.functionName = fdef.name || '<mcpHandler>'
      entryPoint.attribute = matched.attribute
      entryPoint.entryPointSymVal = fclos

      const spec: McpHandlerSpec = {
        mode: matched.mode,
        param0Name,
        sourcefile: fdef.loc?.sourcefile || filePath,
        funcStartLine: fdef.loc?.start?.line ?? 0,
        funcEndLine: fdef.loc?.end?.line ?? 0,
        attribute: matched.attribute,
      }
      this.handlerSpecsByFclos.set(fclos, spec)
      this.activeSpecsByEntrypoint.set(entryPoint, spec)
      this.entryPoints.push(entryPoint)
      return false
    })
  }

  /**
   * 获取当前正在符号执行中的 MCP 处理器配置
   * @returns {McpHandlerSpec | undefined} 当前入口关联的 MCP 处理器规格
   */
  private getCurrentHandlerSpec(): McpHandlerSpec | undefined {
    const currentEp = EntryPointConfig.getCurrentEntryPoint() as { entryPointSymVal?: unknown } | undefined
    if (!currentEp) return undefined
    return this.activeSpecsByEntrypoint.get(currentEp) ?? this.handlerSpecsByFclos.get(currentEp.entryPointSymVal)
  }
}

export = McpTaintChecker
