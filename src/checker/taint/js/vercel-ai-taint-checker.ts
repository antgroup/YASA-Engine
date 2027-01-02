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

const CHECKER_ID_VERCEL_AI_JS = 'taint_flow_vercel_ai_js_input'
const TAINT_TAG_VERCEL_AI_JS = 'JS_INPUT'

const NODE_IDENTIFIER = 'Identifier'
const NODE_MEMBER_ACCESS = 'MemberAccess'
const NODE_CALL_EXPRESSION = 'CallExpression'
const NODE_NEW_EXPRESSION = 'NewExpression'
const NODE_OBJECT_EXPRESSION = 'ObjectExpression'
const NODE_FUNC_DEFINITION = 'FunctionDefinition'
const NODE_LITERAL = 'Literal'

const VERCEL_AI_TOOL_FACTORIES = new Set(['tool', 'dynamicTool', 'createTool'])
const VERCEL_AI_GENERATION_FUNCS = new Set(['generateText', 'streamText', 'generateObject', 'streamObject', 'streamUI'])
const VERCEL_AI_AGENT_CLASSES = new Set(['Experimental_Agent', 'Agent', 'ToolLoopAgent'])
const VERCEL_AI_TOOL_SCHEMA_KEYS = new Set(['parameters', 'inputSchema'])
const VERCEL_AI_REPAIR_TAINTED_KEYS = new Set(['toolCall', 'messages'])
const VERCEL_AI_FINISH_TAINTED_KEYS = new Set(['text', 'object', 'toolCalls'])
const AST_SKIP_KEYS = new Set(['parent', '_meta', 'loc'])

type VercelAiHandlerMode = 'tool_args' | 'repair_callback' | 'generation_callback'

interface MatchedHandlerCandidate {
  handlerNode: Node
  mode: VercelAiHandlerMode
  attribute: string
}

interface VercelAiHandlerSpec {
  mode: VercelAiHandlerMode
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

interface ObjectPropLike {
  key?: { type?: string; name?: string; value?: string }
  value?: Node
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
 * 判断模块导入路径是否属于 Vercel AI SDK (ai / @ai-sdk/*) 生态
 * @param moduleSpec - import 或 require 的模块字符串
 * @returns {boolean} 是否命中 Vercel AI SDK 模块
 */
function isVercelAiModuleSpecifier(moduleSpec: string | undefined): boolean {
  if (typeof moduleSpec !== 'string' || moduleSpec.length === 0) return false
  return moduleSpec === 'ai' || moduleSpec.startsWith('ai/') || moduleSpec.startsWith('@ai-sdk/')
}

/**
 * 判断单个 AST 节点是否为 Vercel AI SDK 的直接导入语句
 * @param record - 待检查的 AST 节点记录
 * @returns {boolean} 是否为 ai 或 @ai-sdk/* 导入节点
 */
function isDirectVercelAiImportNode(record: Record<string, unknown>): boolean {
  if (record.type === 'ImportExpression') {
    const fromNode = record.from as { type?: string; value?: unknown } | undefined
    return (
      fromNode?.type === NODE_LITERAL && typeof fromNode.value === 'string' && isVercelAiModuleSpecifier(fromNode.value)
    )
  }
  if (record.type !== NODE_CALL_EXPRESSION) return false
  const callee = record.callee as { type?: string; name?: string } | undefined
  const args = record.arguments as Array<{ type?: string; value?: unknown }> | undefined
  if (callee?.type !== NODE_IDENTIFIER || callee.name !== 'require' || !Array.isArray(args) || args.length === 0) {
    return false
  }
  return args[0]?.type === NODE_LITERAL && typeof args[0].value === 'string' && isVercelAiModuleSpecifier(args[0].value)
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
 * 检查单个编译单元是否包含 Vercel AI SDK 导入证据
 * @param unit - 编译单元 AST 节点
 * @returns {boolean} 是否检测到 Vercel AI SDK 导入
 */
function hasVercelAiImportEvidence(unit: CompileUnit | undefined): boolean {
  if (!unit) return false
  return walkAstUntil(unit, isDirectVercelAiImportNode)
}

/**
 * 检查单个 package.json 文件是否声明了 Vercel AI SDK 依赖
 * @param pkgPath - package.json 路径
 * @returns {boolean} 是否包含 Vercel AI SDK 依赖
 */
function checkSinglePackageJsonForVercelAi(pkgPath: string): boolean {
  if (!fs.existsSync(pkgPath)) return false
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as PackageJsonDeps
    const allDepNames = [
      ...Object.keys(pkg.dependencies ?? {}),
      ...Object.keys(pkg.devDependencies ?? {}),
      ...Object.keys(pkg.peerDependencies ?? {}),
    ]
    return allDepNames.some((dep) => isVercelAiModuleSpecifier(dep))
  } catch {
    return false
  }
}

/**
 * 向上最多回溯 5 层目录查找包含 Vercel AI SDK 依赖的 package.json
 * @param startDir - 起始扫描目录
 * @returns {boolean} 是否声明了 ai 或 @ai-sdk/* 依赖
 */
function hasVercelAiPackageJsonEvidence(startDir: string | undefined): boolean {
  if (!startDir) return false
  let current = path.resolve(startDir)
  for (let depth = 0; depth < 6; depth += 1) {
    const candidate = path.join(current, 'package.json')
    if (checkSinglePackageJsonForVercelAi(candidate)) return true
    const parent = path.dirname(current)
    if (parent === current) break
    current = parent
  }
  return false
}

/**
 * 提取调用或构造表达式的末端函数/类名（支持直接标识符与命名空间成员访问如 ai.tool）
 * @param callee - callee AST 节点
 * @returns {string | undefined} 函数或构造器名称
 */
function extractCalleeShortName(callee: Node | undefined): string | undefined {
  if (!callee) return undefined
  if (callee.type === NODE_IDENTIFIER) {
    return (callee as Identifier).name
  }
  if (callee.type === NODE_MEMBER_ACCESS && (callee as MemberAccess).property?.type === NODE_IDENTIFIER) {
    return ((callee as MemberAccess).property as Identifier).name
  }
  return undefined
}

/**
 * 获取 ObjectExpression 的属性数组
 * @param node - 待读取的 AST 节点
 * @returns {ObjectPropLike[]} 属性列表
 */
function getObjectProperties(node: unknown): ObjectPropLike[] {
  const rec = node as { type?: string; properties?: ObjectPropLike[] } | undefined
  if (rec?.type !== NODE_OBJECT_EXPRESSION || !Array.isArray(rec.properties)) return []
  return rec.properties
}

/**
 * 从对象属性节点提取字符串键名
 * @param prop - 对象属性节点
 * @returns {string | undefined} 属性键名
 */
function getPropKeyName(prop: ObjectPropLike | undefined): string | undefined {
  return prop?.key?.name ?? prop?.key?.value
}

/**
 * 从单个工具配置对象字面量中提取 execute（或 streamUI 的 generate）回调节点
 * @param toolObj - 工具配置 ObjectExpression 节点
 * @param allowGenerate - 是否同时接受 generate 回调
 * @returns {Node | undefined} 匹配到的回调节点
 */
function extractToolExecuteNode(toolObj: unknown, allowGenerate = false): Node | undefined {
  for (const prop of getObjectProperties(toolObj)) {
    const key = getPropKeyName(prop)
    if ((key === 'execute' || (allowGenerate && key === 'generate')) && prop.value) {
      return prop.value
    }
  }
  return undefined
}

/**
 * 从 tools: { [toolName]: { parameters/inputSchema, execute } } 映射对象收集内联工具回调
 * @param toolsMapNode - tools 属性对应的 ObjectExpression
 * @param allowGenerate - 是否支持 streamUI 的 generate 方法
 * @param out - 结果收集数组
 */
function collectInlineToolsMapHandlers(
  toolsMapNode: Node,
  allowGenerate: boolean,
  out: MatchedHandlerCandidate[]
): void {
  for (const toolEntry of getObjectProperties(toolsMapNode)) {
    const execNode = extractToolExecuteNode(toolEntry.value, allowGenerate)
    if (execNode) {
      out.push({ handlerNode: execNode, mode: 'tool_args', attribute: 'VercelAITool' })
    }
  }
}

/**
 * 从 generateText / streamText / Agent 配置对象中提取内联 tools 与生成期回调
 * @param optionsObj - 调用或构造首参配置对象
 * @param isStreamUi - 是否为 streamUI 调用
 * @returns {MatchedHandlerCandidate[]} 提取到的全部工具与回调候选列表
 */
function extractGenerationOptionsHandlers(optionsObj: unknown, isStreamUi: boolean): MatchedHandlerCandidate[] {
  const candidates: MatchedHandlerCandidate[] = []
  for (const prop of getObjectProperties(optionsObj)) {
    const key = getPropKeyName(prop)
    if (key === 'tools' && prop.value) {
      collectInlineToolsMapHandlers(prop.value, isStreamUi, candidates)
    } else if (key === 'experimental_repairToolCall' && prop.value) {
      candidates.push({
        handlerNode: prop.value,
        mode: 'repair_callback',
        attribute: 'VercelAIRepairCallback',
      })
    } else if ((key === 'onFinish' || key === 'onStepFinish') && prop.value) {
      candidates.push({
        handlerNode: prop.value,
        mode: 'generation_callback',
        attribute: 'VercelAIGenerationCallback',
      })
    }
  }
  return candidates
}

/**
 * 识别独立工具描述对象字面量（同时包含 parameters/inputSchema 与 execute 属性）
 * @param objRecord - ObjectExpression 节点记录
 * @returns {MatchedHandlerCandidate | undefined} 匹配到的独立工具候选
 */
function matchStandaloneToolDescriptorObject(objRecord: Record<string, unknown>): MatchedHandlerCandidate | undefined {
  const props = getObjectProperties(objRecord)
  if (props.length === 0) return undefined
  let hasSchema = false
  let executeNode: Node | undefined
  for (const prop of props) {
    const key = getPropKeyName(prop)
    if (key && VERCEL_AI_TOOL_SCHEMA_KEYS.has(key)) hasSchema = true
    else if (key === 'execute' && prop.value) executeNode = prop.value
  }
  if (!hasSchema || !executeNode) return undefined
  return { handlerNode: executeNode, mode: 'tool_args', attribute: 'VercelAITool' }
}

/**
 * 识别单个 AST 节点中的所有 Vercel AI SDK 工具或生成回调入口点
 * @param record - 当前遍历到的 AST 记录
 * @returns {MatchedHandlerCandidate[]} 匹配到的处理器候选数组
 */
function matchVercelAiHandlersInRecord(record: Record<string, unknown>): MatchedHandlerCandidate[] {
  if (record.type === NODE_OBJECT_EXPRESSION) {
    const descriptor = matchStandaloneToolDescriptorObject(record)
    return descriptor ? [descriptor] : []
  }
  if (record.type !== NODE_CALL_EXPRESSION && record.type !== NODE_NEW_EXPRESSION) {
    return []
  }
  const expr = record as unknown as CallExpression
  const args = expr.arguments ?? []
  const calleeName = extractCalleeShortName(expr.callee)
  if (!calleeName || args.length === 0) return []

  if (record.type === NODE_CALL_EXPRESSION && VERCEL_AI_TOOL_FACTORIES.has(calleeName)) {
    const execNode = extractToolExecuteNode(args[0], false)
    return execNode ? [{ handlerNode: execNode, mode: 'tool_args', attribute: 'VercelAITool' }] : []
  }
  if (VERCEL_AI_GENERATION_FUNCS.has(calleeName) || VERCEL_AI_AGENT_CLASSES.has(calleeName)) {
    return extractGenerationOptionsHandlers(args[0], calleeName === 'streamUI')
  }
  return []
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
 * @param spec - 处理器元数据
 * @returns {boolean} 节点是否落在该处理器函数内部
 */
function isNodeWithinHandler(node: BaseNode | undefined, spec: VercelAiHandlerSpec): boolean {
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
 * 判断成员访问是否命中当前 Vercel AI SDK 回调模式的污点属性
 * @param propName - 访问的首参属性名称
 * @param mode - 处理器污点模式
 * @returns {boolean} 是否需要标记为污点源
 */
function shouldTaintMemberForMode(propName: string | undefined, mode: VercelAiHandlerMode): boolean {
  if (mode === 'tool_args') return true
  if (!propName) return false
  if (mode === 'repair_callback') return VERCEL_AI_REPAIR_TAINTED_KEYS.has(propName)
  return VERCEL_AI_FINISH_TAINTED_KEYS.has(propName)
}

/**
 * Node.js / TypeScript Vercel AI SDK (ai) 工具与生成回调污点分析检查器
 */
class VercelAiTaintChecker extends JsTaintChecker {
  static isVercelAiModuleSpecifier = isVercelAiModuleSpecifier

  static hasVercelAiImportEvidence = hasVercelAiImportEvidence

  static hasVercelAiPackageJsonEvidence = hasVercelAiPackageJsonEvidence

  static matchVercelAiHandlersInRecord = matchVercelAiHandlersInRecord

  private readonly handlerSpecsByFclos = new Map<unknown, VercelAiHandlerSpec>()

  private readonly activeSpecsByEntrypoint = new Map<unknown, VercelAiHandlerSpec>()

  private readonly synthesizedByNode = new Map<unknown, FuncSymbolLike>()

  /**
   * 构造 Vercel AI SDK JavaScript/TypeScript 污点检查器
   * @param resultManager - 分析结果管理器
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID_VERCEL_AI_JS)
  }

  /**
   * 分析启动钩子：自动采集 Vercel AI SDK 工具与生成回调入口并注册到分析器
   * @param analyzer - JavaScript 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: AnalyzerContextLike): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    this.prepareEntryPoints(analyzer, analyzer.topScope, analyzer.fileManager)
    analyzer.entryPoints?.push(...this.entryPoints)
  }

  /**
   * 扫描工程文件，在确认存在 Vercel AI SDK 证据时提取全部工具 execute 与生成期回调入口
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
    const projectHasPkgEvidence = hasVercelAiPackageJsonEvidence(Config.maindirPrefix || Config.maindir)
    const anyFileHasImport = compileUnits.some((item) => hasVercelAiImportEvidence(item.unit))
    if (!projectHasPkgEvidence && !anyFileHasImport) return

    for (const unitEntry of compileUnits) {
      this.collectUnitVercelAiHandlers(analyzer, unitEntry, lookupTables)
    }
  }

  /**
   * 标识符访问钩子：在 tool_args 模式下为 execute(args) 首参直接引用标记污点源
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
    if (!spec || spec.mode !== 'tool_args' || !spec.param0Name) return
    if (node.name !== spec.param0Name || !isNodeWithinHandler(node, spec)) return
    if (info.res.taint?.containsTag?.(TAINT_TAG_VERCEL_AI_JS)) return
    IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_VERCEL_AI_JS })
  }

  /**
   * 成员访问钩子：处理工具参数对象属性/解构读取、experimental_repairToolCall 及 onFinish/onStepFinish 污点标记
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
    if (!shouldTaintMemberForMode(propName, spec.mode)) return
    if (info.res.taint?.containsTag?.(TAINT_TAG_VERCEL_AI_JS)) return
    IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_VERCEL_AI_JS })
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
   * 遍历单个文件的 AST，提取全部 Vercel AI SDK 工具及生成回调并注册 EntryPoint
   * @param analyzer - 分析器实例
   * @param unitEntry - 当前编译单元信息
   * @param lookupTables - 函数闭包查找表
   */
  private collectUnitVercelAiHandlers(
    analyzer: AnalyzerContextLike,
    unitEntry: CompiledUnitEntry,
    lookupTables: FuncLookupTables
  ): void {
    walkAstUntil(unitEntry.unit, (record) => {
      const candidates = matchVercelAiHandlersInRecord(record)
      for (const candidate of candidates) {
        this.registerVercelAiHandler(analyzer, unitEntry, candidate, lookupTables)
      }
      return false
    })
  }

  /**
   * 解析处理器对应的函数闭包 fclos（若嵌套于路由函数/工厂函数或同名简写方法内则现场合成独立闭包）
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
      const locKey = buildLocKey(handlerNode)
      const existing =
        lookupTables.funcsByNode.get(handlerNode) ??
        (locKey ? lookupTables.funcsByLoc.get(locKey) : undefined) ??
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
      return this.lookupNamedFunctionInUnit((handlerNode as Identifier).name, unitEntry, lookupTables)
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
   * 将单个 Vercel AI SDK 工具或回调闭包登记为 YASA 函数级 EntryPoint
   * @param analyzer - 分析器实例
   * @param unitEntry - 当前编译单元信息
   * @param candidate - 匹配到的处理器候选描述
   * @param lookupTables - 闭包查找表
   */
  private registerVercelAiHandler(
    analyzer: AnalyzerContextLike,
    unitEntry: CompiledUnitEntry,
    candidate: MatchedHandlerCandidate,
    lookupTables: FuncLookupTables
  ): void {
    const fclos = this.resolveOrSynthesizeHandlerFclos(analyzer, unitEntry, candidate.handlerNode, lookupTables)
    const fdef = fclos?.ast?.node ?? fclos?.ast?.fdef
    if (!fclos || !fdef || this.handlerSpecsByFclos.has(fclos)) return

    const param0Name = extractFirstParamName(fdef)
    const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    entryPoint.scopeVal = fclos.parent ?? unitEntry.execScope ?? unitEntry.moduleScope
    entryPoint.argValues = []
    entryPoint.filePath = unitEntry.filePath
    entryPoint.functionName = fdef.name || '<vercelAiHandler>'
    entryPoint.attribute = candidate.attribute
    entryPoint.entryPointSymVal = fclos

    const spec: VercelAiHandlerSpec = {
      mode: candidate.mode,
      param0Name,
      sourcefile: fdef.loc?.sourcefile || unitEntry.filePath,
      funcStartLine: fdef.loc?.start?.line ?? 0,
      funcEndLine: fdef.loc?.end?.line ?? 0,
      attribute: candidate.attribute,
    }
    this.handlerSpecsByFclos.set(fclos, spec)
    this.activeSpecsByEntrypoint.set(entryPoint, spec)
    this.entryPoints.push(entryPoint)
  }

  /**
   * 获取当前正在符号执行中的 Vercel AI SDK 处理器配置
   * @returns {VercelAiHandlerSpec | undefined} 当前入口关联的处理器规格
   */
  private getCurrentHandlerSpec(): VercelAiHandlerSpec | undefined {
    const currentEp = EntryPointConfig.getCurrentEntryPoint() as { entryPointSymVal?: unknown } | undefined
    if (!currentEp) return undefined
    return this.activeSpecsByEntrypoint.get(currentEp) ?? this.handlerSpecsByFclos.get(currentEp.entryPointSymVal)
  }
}

export = VercelAiTaintChecker
