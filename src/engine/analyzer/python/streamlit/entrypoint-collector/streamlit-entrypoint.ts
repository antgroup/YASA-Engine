import {
  STREAMLIT_CALLBACK_WIDGETS,
  STREAMLIT_CONTAINER_METHODS,
  STREAMLIT_DECORATOR_ENTRYPOINTS,
  STREAMLIT_INPUT_WIDGETS,
  analyzeStreamlitImports,
  asRecord,
  extractLiteralString,
  getStringField,
  markStreamlitFile,
  registerStreamlitContainerVar,
  registerStreamlitWidgetKey,
} from '../streamlit-common'

const { extractRelativePath } = require('../../../../../util/file-util')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const logger = require('../../../../../util/logger')(__filename)

const MAX_AST_TRAVERSAL_DEPTH = 64
const STREAMLIT_PAGE_METHODS = new Set(['Page'])
const CALLBACK_KW_NAMES = ['on_click', 'on_change']
const FUNCTION_TRAVERSE_KEYS = [
  'body',
  'expressions',
  'expression',
  'consequent',
  'alternate',
  'cases',
  'handlers',
  'finalizer',
]
const CONTAINER_TRAVERSE_KEYS = [
  'body',
  'expressions',
  'expression',
  'consequent',
  'alternate',
  'handlers',
  'finalizer',
]
const ENTRY_TRAVERSE_KEYS = [
  'body',
  'expressions',
  'expression',
  'init',
  'right',
  'arguments',
  'elements',
  'properties',
  'value',
  'consequent',
  'alternate',
  'handlers',
  'finalizer',
]

interface ASTObject {
  body?: unknown[]
  [key: string]: unknown
}

interface FilenameAstMap {
  [filename: string]: ASTObject
}

interface StreamlitEntryPointResult {
  streamlitEntryPointArray: unknown[]
  streamlitEntryPointSourceArray: unknown[]
}

interface FileTraversalContext {
  filename: string
  shortFileName: string
  streamlitAliases: Set<string>
  directImportedApiMap: Map<string, string>
  containerVars: Set<string>
  funcDefs: Map<string, unknown[]>
  seenKeys: Set<string>
  entryPointArray: unknown[]
}

/**
 * 解析 callee 节点的对象名、属性名或直接标识符名
 * @param callee 调用目标 AST 节点
 * @returns {{ objName?: string; propName?: string; directName?: string }} 解析后的调用目标信息
 */
function getCalleeName(callee: unknown): { objName?: string; propName?: string; directName?: string } {
  const rec = asRecord(callee)
  if (!rec) return {}
  if (rec.type === 'Identifier' && typeof rec.name === 'string') {
    return { directName: rec.name }
  }
  if (rec.type !== 'MemberAccess') return {}

  const propName = getStringField(rec.property, 'name') ?? extractLiteralString(rec.property)
  const obj = asRecord(rec.object)
  if (obj?.type === 'Identifier' && typeof obj.name === 'string') {
    return { objName: obj.name, propName }
  }
  if (obj?.type === 'MemberAccess') {
    const innerObj = asRecord(obj.object)
    const innerProp = getStringField(obj.property, 'name')
    if (innerObj?.type === 'Identifier' && typeof innerObj.name === 'string' && innerProp) {
      return { objName: `${innerObj.name}.${innerProp}`, propName }
    }
  }
  return { propName }
}

/**
 * 从 CallExpression 参数列表中提取指定关键字参数的初值节点
 * @param args AST 参数数组
 * @param keywordName 关键字参数名
 * @returns {unknown} 关键字参数值节点
 */
function extractKeywordArgNode(args: unknown[], keywordName: string): unknown {
  if (!Array.isArray(args)) return undefined
  for (const arg of args) {
    const rec = asRecord(arg)
    if (rec?.type === 'VariableDeclaration' && getStringField(rec.id, 'name') === keywordName) {
      return rec.init
    }
  }
  return undefined
}

/**
 * 判断 callee 是否为目标集合中的 Streamlit API 调用
 * @param callee 调用目标 AST 节点
 * @param targetMethods 目标 API 名称集合
 * @param streamlitAliases streamlit 模块本地别名集合
 * @param directImportedApiMap 直接导入的 Streamlit API 映射
 * @param containerVars 已识别的容器变量集合
 * @returns {string | undefined} 匹配到的规范 API 名称
 */
function isStreamlitApiCall(
  callee: unknown,
  targetMethods: Set<string>,
  streamlitAliases: Set<string>,
  directImportedApiMap: Map<string, string>,
  containerVars: Set<string>
): string | undefined {
  const { objName, propName, directName } = getCalleeName(callee)
  if (directName) {
    const canonical = directImportedApiMap.get(directName)
    return canonical && targetMethods.has(canonical) ? canonical : undefined
  }
  if (!propName || !targetMethods.has(propName) || !objName) return undefined
  const rootObj = objName.split('.')[0]
  return streamlitAliases.has(rootObj) || containerVars.has(rootObj) ? propName : undefined
}

/**
 * 收集文件内所有函数定义节点（按函数名索引）
 * @param node 当前 AST 节点
 * @param result 函数定义索引表
 * @param depth 当前递归深度
 */
function collectFunctionDefinitions(node: unknown, result: Map<string, unknown[]>, depth: number): void {
  if (depth > MAX_AST_TRAVERSAL_DEPTH || !node) return
  if (Array.isArray(node)) {
    for (const item of node) collectFunctionDefinitions(item, result, depth + 1)
    return
  }
  const rec = asRecord(node)
  if (!rec) return

  if (rec.type === 'FunctionDefinition') {
    const funcName = getStringField(rec.id, 'name')
    if (funcName) {
      if (!result.has(funcName)) result.set(funcName, [])
      result.get(funcName)!.push(rec)
    }
  }

  for (const key of FUNCTION_TRAVERSE_KEYS) {
    if (rec[key]) collectFunctionDefinitions(rec[key], result, depth + 1)
  }
}

/**
 * 判断赋值右值是否为 Streamlit 布局容器创建调用或 st.sidebar
 * @param rhs 赋值右值节点
 * @param streamlitAliases streamlit 模块本地别名集合
 * @param directImportedApiMap 直接导入 API 映射
 * @param containerVars 已识别容器变量集合
 * @returns {boolean} 是否返回 Streamlit 布局容器
 */
function isStreamlitContainerRhs(
  rhs: unknown,
  streamlitAliases: Set<string>,
  directImportedApiMap: Map<string, string>,
  containerVars: Set<string>
): boolean {
  const rhsRec = asRecord(rhs)
  if (!rhsRec) return false
  if (rhsRec.type === 'CallExpression') {
    return Boolean(
      isStreamlitApiCall(
        rhsRec.callee,
        STREAMLIT_CONTAINER_METHODS,
        streamlitAliases,
        directImportedApiMap,
        containerVars
      )
    )
  }
  if (rhsRec.type === 'MemberAccess') {
    const { objName, propName } = getCalleeName(rhsRec)
    return Boolean(objName && streamlitAliases.has(objName.split('.')[0]) && propName === 'sidebar')
  }
  return false
}

/**
 * 递归登记赋值左值中的全部变量名（支持元组/数组拆包）
 * @param lhs 赋值左值节点
 * @param containerVars 容器变量集合
 */
function recordContainerLhsVars(lhs: unknown, containerVars: Set<string>): void {
  const lhsRec = asRecord(lhs)
  if (!lhsRec) return
  if (lhsRec.type === 'Identifier' && typeof lhsRec.name === 'string') {
    containerVars.add(lhsRec.name)
    return
  }
  if ((lhsRec.type === 'TupleExpression' || lhsRec.type === 'ArrayExpression') && Array.isArray(lhsRec.elements)) {
    for (const elem of lhsRec.elements) {
      recordContainerLhsVars(elem, containerVars)
    }
  }
}

/**
 * 收集 Streamlit 布局容器变量（如 col1, col2 = st.columns(2)、with st.form(...) as f:）
 * @param node 当前 AST 节点
 * @param streamlitAliases streamlit 模块本地别名集合
 * @param directImportedApiMap 直接导入 API 映射
 * @param containerVars 容器变量集合
 * @param depth 当前递归深度
 */
function collectStreamlitContainerVars(
  node: unknown,
  streamlitAliases: Set<string>,
  directImportedApiMap: Map<string, string>,
  containerVars: Set<string>,
  depth: number
): void {
  if (depth > MAX_AST_TRAVERSAL_DEPTH || !node) return
  if (Array.isArray(node)) {
    for (const item of node) {
      collectStreamlitContainerVars(item, streamlitAliases, directImportedApiMap, containerVars, depth + 1)
    }
    return
  }
  const rec = asRecord(node)
  if (!rec) return

  if (
    rec.type === 'AssignmentExpression' &&
    isStreamlitContainerRhs(rec.right, streamlitAliases, directImportedApiMap, containerVars)
  ) {
    recordContainerLhsVars(rec.left, containerVars)
  } else if (
    rec.type === 'VariableDeclaration' &&
    isStreamlitContainerRhs(rec.init, streamlitAliases, directImportedApiMap, containerVars)
  ) {
    recordContainerLhsVars(rec.id, containerVars)
  }

  for (const key of CONTAINER_TRAVERSE_KEYS) {
    if (rec[key]) {
      collectStreamlitContainerVars(rec[key], streamlitAliases, directImportedApiMap, containerVars, depth + 1)
    }
  }
}

/**
 * 注册去重后的函数级 Streamlit EntryPoint
 * @param ctx 文件遍历上下文
 * @param funcName 函数名
 * @param funcNode 函数定义 AST 节点
 * @param attribute 入口属性标识
 * @param skipDecorators 是否跳过外层装饰器包装
 */
function registerFunctionEntryPoint(
  ctx: FileTraversalContext,
  funcName: string,
  funcNode: unknown,
  attribute: string,
  skipDecorators: boolean
): void {
  const loc = asRecord(asRecord(funcNode)?.loc)
  const startLine = asRecord(loc?.start)?.line
  const endLine = asRecord(loc?.end)?.line
  const dedupKey = `${ctx.shortFileName}::${funcName}::${attribute}::${startLine ?? ''}`
  if (ctx.seenKeys.has(dedupKey)) return
  ctx.seenKeys.add(dedupKey)

  const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
  entryPoint.filePath = ctx.shortFileName
  entryPoint.functionName = funcName
  entryPoint.attribute = attribute
  if (skipDecorators) {
    entryPoint.skipDecorators = true
  }
  if (typeof startLine === 'number') entryPoint.funcLocStart = startLine
  if (typeof endLine === 'number') entryPoint.funcLocEnd = endLine
  ctx.entryPointArray.push(entryPoint)
}

/**
 * 匹配 @st.fragment / @st.dialog 装饰器对应的入口属性
 * @param decoratorNode 装饰器 AST 节点
 * @param streamlitAliases streamlit 模块本地别名集合
 * @param directImportedApiMap 直接导入 API 映射
 * @returns {string | undefined} 入口属性标识
 */
function matchDecoratorEntryPointAttribute(
  decoratorNode: unknown,
  streamlitAliases: Set<string>,
  directImportedApiMap: Map<string, string>
): string | undefined {
  const rec = asRecord(decoratorNode)
  if (!rec) return undefined
  if (rec.type === 'CallExpression') {
    return matchDecoratorEntryPointAttribute(rec.callee, streamlitAliases, directImportedApiMap)
  }
  if (rec.type !== 'MemberAccess' && rec.type !== 'Identifier') return undefined

  const { objName, propName, directName } = getCalleeName(rec)
  if (directName) {
    const canonical = directImportedApiMap.get(directName)
    return canonical ? STREAMLIT_DECORATOR_ENTRYPOINTS.get(canonical) : undefined
  }
  if (objName && streamlitAliases.has(objName.split('.')[0]) && propName) {
    return STREAMLIT_DECORATOR_ENTRYPOINTS.get(propName)
  }
  return undefined
}

/**
 * 检查 FunctionDefinition 是否带有 @st.fragment / @st.dialog 装饰器入口
 * @param rec 函数定义 AST 节点
 * @param ctx 文件遍历上下文
 */
function processDecoratedFunctionNode(rec: Record<string, unknown>, ctx: FileTraversalContext): void {
  const funcName = getStringField(rec.id, 'name')
  const decorators = asRecord(rec._meta)?.decorators
  if (!funcName || !Array.isArray(decorators) || decorators.length === 0) return

  for (const dec of decorators) {
    const attr = matchDecoratorEntryPointAttribute(dec, ctx.streamlitAliases, ctx.directImportedApiMap)
    if (attr) {
      registerFunctionEntryPoint(ctx, funcName, rec, attr, true)
      return
    }
  }
}

/**
 * 按函数名注册本文件内对应的函数入口点
 * @param ctx 文件遍历上下文
 * @param targetFuncName 目标函数名
 * @param attribute 入口属性标识
 */
function registerNamedFunctions(
  ctx: FileTraversalContext,
  targetFuncName: string | undefined,
  attribute: string
): void {
  if (!targetFuncName) return
  const defs = ctx.funcDefs.get(targetFuncName)
  if (!defs) return
  for (const fnNode of defs) {
    registerFunctionEntryPoint(ctx, targetFuncName, fnNode, attribute, false)
  }
}

/**
 * 处理 CallExpression 中的 st.Page、输入组件 key="..." 及 on_click / on_change 回调入口
 * @param rec 调用表达式 AST 节点
 * @param ctx 文件遍历上下文
 */
function processStreamlitCallNode(rec: Record<string, unknown>, ctx: FileTraversalContext): void {
  const args = Array.isArray(rec.arguments) ? rec.arguments : []

  if (
    isStreamlitApiCall(
      rec.callee,
      STREAMLIT_PAGE_METHODS,
      ctx.streamlitAliases,
      ctx.directImportedApiMap,
      ctx.containerVars
    ) &&
    args.length > 0
  ) {
    const pageArg = extractKeywordArgNode(args, 'page') ?? args[0]
    registerNamedFunctions(ctx, getStringField(pageArg, 'name'), 'StreamlitPage')
  }

  if (
    isStreamlitApiCall(
      rec.callee,
      STREAMLIT_INPUT_WIDGETS,
      ctx.streamlitAliases,
      ctx.directImportedApiMap,
      ctx.containerVars
    )
  ) {
    const keyLiteral = extractLiteralString(extractKeywordArgNode(args, 'key'))
    if (keyLiteral) registerStreamlitWidgetKey(ctx.filename, keyLiteral)
  }

  if (
    isStreamlitApiCall(
      rec.callee,
      STREAMLIT_CALLBACK_WIDGETS,
      ctx.streamlitAliases,
      ctx.directImportedApiMap,
      ctx.containerVars
    )
  ) {
    for (const cbKw of CALLBACK_KW_NAMES) {
      const cbName = getStringField(extractKeywordArgNode(args, cbKw), 'name')
      registerNamedFunctions(ctx, cbName, 'StreamlitCallback')
    }
  }
}

/**
 * 遍历文件 AST，收集装饰器入口、多页入口、组件回调入口及输入组件 key
 * @param node 当前 AST 节点
 * @param ctx 文件遍历上下文
 * @param depth 当前递归深度
 */
function traverseForStreamlitEntriesAndKeys(node: unknown, ctx: FileTraversalContext, depth: number): void {
  if (depth > MAX_AST_TRAVERSAL_DEPTH || !node) return
  if (Array.isArray(node)) {
    for (const item of node) traverseForStreamlitEntriesAndKeys(item, ctx, depth + 1)
    return
  }
  const rec = asRecord(node)
  if (!rec) return

  if (rec.type === 'FunctionDefinition') {
    processDecoratedFunctionNode(rec, ctx)
  } else if (rec.type === 'CallExpression') {
    processStreamlitCallNode(rec, ctx)
  }

  for (const key of ENTRY_TRAVERSE_KEYS) {
    if (rec[key]) traverseForStreamlitEntriesAndKeys(rec[key], ctx, depth + 1)
  }
}

/**
 * 解析单文件导入映射为模块别名集合与直接导入 API 映射
 * @param importMap analyzeStreamlitImports 返回的映射
 * @returns {{ streamlitAliases: Set<string>; directImportedApiMap: Map<string, string> }} 解析结果
 */
function splitStreamlitImportBindings(importMap: Map<string, string>): {
  streamlitAliases: Set<string>
  directImportedApiMap: Map<string, string>
} {
  const streamlitAliases = new Set<string>()
  const directImportedApiMap = new Map<string, string>()
  for (const [localName, canonical] of importMap) {
    if (canonical === 'streamlit') {
      streamlitAliases.add(localName)
    } else if (canonical.startsWith('streamlit.')) {
      const suffix = canonical.slice('streamlit.'.length)
      if (!suffix.includes('.')) {
        directImportedApiMap.set(localName, suffix)
      }
    }
  }
  return { streamlitAliases, directImportedApiMap }
}

/**
 * 扫描单个 Streamlit 文件并收集入口点、容器变量和输入组件 key
 * @param filename 文件绝对路径
 * @param body AST body 列表
 * @param dir 项目根目录
 * @param seenKeys 去重集合
 * @param entryPointArray 入口点输出数组
 */
function collectSingleStreamlitFile(
  filename: string,
  body: unknown[],
  dir: string,
  seenKeys: Set<string>,
  entryPointArray: unknown[]
): void {
  const importMap = analyzeStreamlitImports(body)
  if (importMap.size === 0) return

  markStreamlitFile(filename)
  const { streamlitAliases, directImportedApiMap } = splitStreamlitImportBindings(importMap)

  const containerVars = new Set<string>()
  collectStreamlitContainerVars(body, streamlitAliases, directImportedApiMap, containerVars, 0)
  for (const cVar of containerVars) {
    registerStreamlitContainerVar(filename, cVar)
  }

  const funcDefs = new Map<string, unknown[]>()
  collectFunctionDefinitions(body, funcDefs, 0)

  const ctx: FileTraversalContext = {
    filename,
    shortFileName: extractRelativePath(filename, dir),
    streamlitAliases,
    directImportedApiMap,
    containerVars,
    funcDefs,
    seenKeys,
    entryPointArray,
  }
  traverseForStreamlitEntriesAndKeys(body, ctx, 0)
}

/**
 * Streamlit 入口点与组件键预收集器
 * 支持：
 *   1. @st.fragment / @st.experimental_fragment / @st.dialog / @st.experimental_dialog 装饰器入口
 *   2. st.Page(fn) / st.navigation([...]) 多页应用入口
 *   3. 任意组件（含 sidebar / columns / tabs / form / container / expander）上的 on_click / on_change 回调入口
 *   4. 输入组件 key="xxx" 静态注册，支持精准的 st.session_state["xxx"] / st.session_state.xxx 污点传播
 * @param filenameAstObj 文件路径到 UAST 的映射
 * @param dir 项目根目录
 * @returns {StreamlitEntryPointResult} 收集到的入口点与源规则列表
 */
function findStreamlitEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string): StreamlitEntryPointResult {
  const streamlitEntryPointArray: unknown[] = []
  const streamlitEntryPointSourceArray: unknown[] = []
  const seenKeys = new Set<string>()

  for (const filename in filenameAstObj) {
    const body = filenameAstObj[filename]?.body
    if (!Array.isArray(body)) continue
    collectSingleStreamlitFile(filename, body, dir, seenKeys, streamlitEntryPointArray)
  }

  if (streamlitEntryPointArray.length > 0) {
    logger.info(`[STREAMLIT] Collected ${streamlitEntryPointArray.length} Streamlit entrypoint(s)`)
  }

  return { streamlitEntryPointArray, streamlitEntryPointSourceArray }
}

export = {
  findStreamlitEntryPointAndSource,
}
