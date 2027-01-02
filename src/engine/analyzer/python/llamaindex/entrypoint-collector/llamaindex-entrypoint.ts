/* eslint-disable import/no-commonjs */
const path = require('path')
const { extractRelativePath } = require('../../../../../util/file-util')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const { entryPointAndSourceAtSameTime } = require('../../../../../config')
const { findSourceOfFuncParam } = require('../../common/entrypoint-collector/python-entrypoint-source')

const LLAMAINDEX_MODULE_PREFIXES = ['llama_index', 'llama_hub', 'llama_deploy']
const WORKFLOW_ECOSYSTEM_SYMBOLS = new Set([
  'Workflow',
  'step',
  'Context',
  'Event',
  'StartEvent',
  'StopEvent',
  'InputRequiredEvent',
  'HumanResponseEvent',
])
const FUNCTION_TOOL_FACTORIES = new Set(['FunctionTool', 'OndemandLoaderTool'])
const QUERY_ENGINE_TOOL_FACTORIES = new Set(['QueryEngineTool', 'RetrieverTool'])
const TOOL_BASE_CLASSES = new Set(['BaseTool', 'AsyncBaseTool', 'CustomTool', 'FunctionTool'])
const TOOL_SPEC_BASE_CLASSES = new Set(['BaseToolSpec'])
const TOOL_LIFECYCLE_METHODS = new Set(['call', 'acall', '_run', '_arun', '__call__'])
const TOOL_SPEC_HELPER_METHODS = new Set([
  'to_tool_list',
  'to_tool_list_async',
  'get_fn_schema_from_fn_name',
  'get_metadata_from_fn_name',
])
const WORKFLOW_BASE_CLASSES = new Set(['Workflow'])
const READER_BASE_CLASSES = new Set(['BaseReader', 'BasePydanticReader'])
const READER_LIFECYCLE_METHODS = new Set(['load_data', 'aload_data', 'lazy_load_data'])
const QUERY_ENGINE_BASE_CLASSES = new Set(['CustomQueryEngine', 'BaseQueryEngine'])
const QUERY_ENGINE_LIFECYCLE_METHODS = new Set([
  'custom_query',
  'acustom_query',
  '_query',
  '_aquery',
  'query',
  'aquery',
])
const CALLBACK_KWARG_NAMES = new Set(['fn', 'async_fn', 'func', 'callable'])
const QUERY_ENGINE_KWARG_NAMES = new Set(['query_engine', 'retriever', 'fn', 'async_fn'])
const MAX_AST_DEPTH = 48
const MAX_INHERITANCE_DEPTH = 8

interface ImportedBinding {
  fromModule: string
  importedName: string
}

interface ClassRecord {
  className: string
  moduleName: string
  filename: string
  node: any
  superNames: string[]
  specFunctions: string[] | null
  hasFileEvidence: boolean
}

interface LlamaIndexFileContext {
  filename: string
  moduleName: string
  hasLlamaIndexEvidence: boolean
  functionToolAliases: Set<string>
  queryEngineToolAliases: Set<string>
  stepDecoratorAliases: Set<string>
  contextTypeAliases: Set<string>
  importedBindings: Map<string, ImportedBinding>
  funcDefs: Map<string, any>
  varClassBindings: Map<string, string>
  classes: ClassRecord[]
}

interface LlamaIndexProjectIndex {
  files: Map<string, LlamaIndexFileContext>
  moduleToFile: Map<string, LlamaIndexFileContext>
  classesByKey: Map<string, ClassRecord>
  classesByShortName: Map<string, ClassRecord[]>
}

interface EntryCollectorSink {
  entryPoints: any[]
  sources: any[]
  registeredKeys: Set<string>
  dir: string
}

/**
 * 提取字符串字面量值
 * @param node AST 节点
 * @returns {*} 字符串值或 undefined
 */
function extractLiteralStr(node: any): string | undefined {
  return node?.type === 'Literal' && typeof node.value === 'string' ? node.value : undefined
}

/**
 * 提取标识符或字符串字面量名称
 * @param node AST 节点
 * @returns {*} 标识符名或 undefined
 */
function extractIdentOrLiteral(node: any): string | undefined {
  if (node?.type === 'Identifier' && typeof node.name === 'string') return node.name
  return extractLiteralStr(node)
}

/**
 * 提取表达式对应的点分路径名（支持 Identifier 与嵌套 MemberAccess）
 * @param node 表达式节点
 * @returns {*} 点分名称或 undefined
 */
function extractQualifiedName(node: any): string | undefined {
  if (!node || typeof node !== 'object') return undefined
  if (node.type === 'Identifier' && typeof node.name === 'string') return node.name
  if (node.type === 'MemberAccess') {
    const objName = extractQualifiedName(node.object)
    const propName = extractIdentOrLiteral(node.property)
    if (objName && propName) return `${objName}.${propName}`
    return propName || objName
  }
  return undefined
}

/**
 * 将文件路径归一化为点分模块名
 * @param filename 源码文件路径
 * @param dir 扫描根目录
 * @returns {*} 点分模块名
 */
function toModuleName(filename: string, dir: string): string {
  const rel = extractRelativePath(filename, dir) || path.relative(dir || '', filename)
  const cleaned = String(rel || filename)
    .replace(/^[/\\]+/, '')
    .replace(/\.py$/, '')
    .replace(/[/\\]/g, '.')
  return cleaned.endsWith('.__init__') ? cleaned.slice(0, -'.__init__'.length) : cleaned
}

/**
 * 判断模块路径是否属于 LlamaIndex 核心或插件生态
 * @param modName 模块路径
 * @param importedName 导入符号名
 * @returns {*} 是否属于 LlamaIndex 生态
 */
function isLlamaIndexModule(modName: string | undefined, importedName: string | undefined): boolean {
  if (!modName) return false
  for (const prefix of LLAMAINDEX_MODULE_PREFIXES) {
    if (modName === prefix || modName.startsWith(`${prefix}.`)) return true
  }
  if (modName === 'workflows' || modName.startsWith('workflows.')) {
    return Boolean(importedName && WORKFLOW_ECOSYSTEM_SYMBOLS.has(importedName))
  }
  return false
}

/**
 * 根据导入符号更新当前文件的 LlamaIndex 别名集合
 * @param ctx 文件级上下文
 * @param localName 本地绑定名
 * @param importedName 原始导入名
 */
function registerLlamaIndexAlias(ctx: LlamaIndexFileContext, localName: string, importedName: string): void {
  if (FUNCTION_TOOL_FACTORIES.has(importedName)) {
    ctx.functionToolAliases.add(localName)
  } else if (QUERY_ENGINE_TOOL_FACTORIES.has(importedName)) {
    ctx.queryEngineToolAliases.add(localName)
  } else if (importedName === 'step') {
    ctx.stepDecoratorAliases.add(localName)
  } else if (importedName === 'Context') {
    ctx.contextTypeAliases.add(localName)
  }
}

/**
 * 处理单个 Import 声明节点并记录别名与跨文件绑定
 * @param node VariableDeclaration 节点
 * @param ctx 文件级上下文
 */
function recordImportDeclaration(node: any, ctx: LlamaIndexFileContext): void {
  const fromVal = extractLiteralStr(node.init?.from)
  const importedVal = extractIdentOrLiteral(node.init?.imported)
  const localName = node.id?.name
  if (localName && fromVal && importedVal) {
    ctx.importedBindings.set(localName, { fromModule: fromVal, importedName: importedVal })
  }
  const matched = isLlamaIndexModule(fromVal, importedVal) || isLlamaIndexModule(importedVal, importedVal)
  if (!matched) return
  ctx.hasLlamaIndexEvidence = true
  if (localName && importedVal) {
    registerLlamaIndexAlias(ctx, localName, importedVal)
  }
}

/**
 * 从 BaseToolSpec 子类的 spec_functions 赋值表达式中提取静态工具方法名列表
 * @param rhs 赋值右值表达式
 * @returns {*} 方法名列表
 */
function extractSpecFuncNamesFromExpr(rhs: any): string[] {
  const items = rhs?.type === 'TupleExpression' || rhs?.type === 'ArrayExpression' ? rhs.elements : rhs?.arguments
  if (!Array.isArray(items)) return []
  const names: string[] = []
  for (const elem of items) {
    const direct = extractLiteralStr(elem)
    if (direct) {
      names.push(direct)
    } else if (Array.isArray(elem?.elements)) {
      for (const sub of elem.elements) {
        const subStr = extractLiteralStr(sub)
        if (subStr) names.push(subStr)
      }
    }
  }
  return names
}

/**
 * 提取类体内的 spec_functions 静态列表（若未定义则返回 null）
 * @param classBody 类体语句数组
 * @returns {*} spec_functions 字符串数组或 null
 */
function extractClassSpecFunctions(classBody: any[]): string[] | null {
  for (const stmt of classBody) {
    const expr = stmt?.type === 'ExpressionStatement' ? stmt.expression : stmt
    const lhs = expr?.type === 'AssignmentExpression' ? expr.left : expr?.id
    const rhs = expr?.type === 'AssignmentExpression' ? expr.right : expr?.init
    if (lhs?.type === 'Identifier' && lhs.name === 'spec_functions' && rhs) {
      const parsed = extractSpecFuncNamesFromExpr(rhs)
      return parsed.length > 0 ? parsed : null
    }
  }
  return null
}

/**
 * 记录类定义及类内方法映射
 * @param node ClassDefinition 节点
 * @param ctx 文件级上下文
 */
function recordClassDefinition(node: any, ctx: LlamaIndexFileContext): void {
  const className = node.id?.name
  if (!className) return
  const rawSupers = Array.isArray(node.supers) ? node.supers : []
  const superNames = rawSupers
    .map((s: any) => extractQualifiedName(s))
    .filter((n: string | undefined): n is string => Boolean(n))
  if (superNames.some((s: string) => s.startsWith('llama_index.'))) {
    ctx.hasLlamaIndexEvidence = true
  }
  const classBody = Array.isArray(node.body) ? node.body : []
  for (const member of classBody) {
    if (member?.type === 'FunctionDefinition' && member.id?.name && !ctx.funcDefs.has(member.id.name)) {
      ctx.funcDefs.set(member.id.name, member)
    }
  }
  ctx.classes.push({
    className,
    moduleName: ctx.moduleName,
    filename: ctx.filename,
    node,
    superNames,
    specFunctions: extractClassSpecFunctions(classBody),
    hasFileEvidence: ctx.hasLlamaIndexEvidence,
  })
}

/**
 * 记录变量到类构造调用的绑定（如 qe = MyCustomQueryEngine(...)）
 * @param node 赋值或变量声明节点
 * @param ctx 文件级上下文
 */
function recordVarClassBinding(node: any, ctx: LlamaIndexFileContext): void {
  const lhs = node.type === 'AssignmentExpression' ? node.left : node.id
  const rhs = node.type === 'AssignmentExpression' ? node.right : node.init
  if (lhs?.type !== 'Identifier' || !lhs.name || rhs?.type !== 'CallExpression') return
  const calleeName = extractQualifiedName(rhs.callee)
  if (!calleeName) return
  const shortCallee = calleeName.split('.').pop()
  if (shortCallee) {
    ctx.varClassBindings.set(lhs.name, shortCallee)
  }
}

/**
 * 遍历常见 AST 容器子节点
 * @param node 当前 AST 节点
 * @param depth 当前递归深度
 * @param visitor 子节点回调
 */
function walkAstChildren(node: any, depth: number, visitor: (n: any, d: number) => void): void {
  const fields = ['body', 'expressions', 'expression', 'consequent', 'alternate', 'right', 'init', 'arguments']
  for (const field of fields) {
    const child = node[field]
    if (child) visitor(child, depth + 1)
  }
}

/**
 * 分发处理单文件上下文收集阶段的单个 AST 节点
 * @param node AST 节点
 * @param ctx 文件级上下文
 */
function dispatchContextNode(node: any, ctx: LlamaIndexFileContext): void {
  if (node.type === 'VariableDeclaration' && node.init?.type === 'ImportExpression') {
    recordImportDeclaration(node, ctx)
  } else if (node.type === 'ClassDefinition') {
    recordClassDefinition(node, ctx)
  } else if (node.type === 'FunctionDefinition' && node.id?.name) {
    if (!ctx.funcDefs.has(node.id.name)) ctx.funcDefs.set(node.id.name, node)
  } else if (node.type === 'AssignmentExpression' || node.type === 'VariableDeclaration') {
    recordVarClassBinding(node, ctx)
  }
}

/**
 * 扫描单个文件的 AST，构建 LlamaIndex 文件上下文
 * @param filename 完整文件路径
 * @param body AST 顶层语句列表
 * @param dir 项目根目录
 * @returns {*} 文件级上下文对象
 */
function collectSingleFileContext(filename: string, body: any[], dir: string): LlamaIndexFileContext {
  const ctx: LlamaIndexFileContext = {
    filename,
    moduleName: toModuleName(filename, dir),
    hasLlamaIndexEvidence: false,
    functionToolAliases: new Set<string>(['FunctionTool', 'OndemandLoaderTool']),
    queryEngineToolAliases: new Set<string>(['QueryEngineTool', 'RetrieverTool']),
    stepDecoratorAliases: new Set<string>(['step']),
    contextTypeAliases: new Set<string>(['Context']),
    importedBindings: new Map<string, ImportedBinding>(),
    funcDefs: new Map<string, any>(),
    varClassBindings: new Map<string, string>(),
    classes: [],
  }

  const visit = (node: any, depth: number): void => {
    if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH) return
    if (Array.isArray(node)) {
      for (const item of node) visit(item, depth + 1)
      return
    }
    dispatchContextNode(node, ctx)
    walkAstChildren(node, depth, visit)
  }

  visit(body, 0)
  for (const cls of ctx.classes) {
    cls.hasFileEvidence = ctx.hasLlamaIndexEvidence
  }
  return ctx
}

/**
 * 构建跨文件 LlamaIndex 项目级符号与类继承索引
 * @param filenameAstObj 文件名到 AST 的映射
 * @param dir 扫描根目录
 * @returns {*} 项目级索引对象
 */
function buildProjectIndex(filenameAstObj: Record<string, any>, dir: string): LlamaIndexProjectIndex {
  const files = new Map<string, LlamaIndexFileContext>()
  const moduleToFile = new Map<string, LlamaIndexFileContext>()
  const classesByKey = new Map<string, ClassRecord>()
  const classesByShortName = new Map<string, ClassRecord[]>()

  for (const filename of Object.keys(filenameAstObj || {})) {
    const body = filenameAstObj[filename]?.body
    if (!Array.isArray(body)) continue
    const ctx = collectSingleFileContext(filename, body, dir)
    files.set(filename, ctx)
    moduleToFile.set(ctx.moduleName, ctx)
    const baseMod = ctx.moduleName.split('.').pop()
    if (baseMod && !moduleToFile.has(baseMod)) {
      moduleToFile.set(baseMod, ctx)
    }
    for (const cls of ctx.classes) {
      classesByKey.set(`${ctx.moduleName}.${cls.className}`, cls)
      const bucket = classesByShortName.get(cls.className) || []
      bucket.push(cls)
      classesByShortName.set(cls.className, bucket)
    }
  }

  return { files, moduleToFile, classesByKey, classesByShortName }
}

/**
 * 判断形参是否为应跳过污点源标记的注入参数（self/cls 或 Workflow Context）
 * @param param 形参 AST 节点
 * @param contextTypeAliases Context 类型别名集合
 * @param skipContext 是否跳过 Context 类型参数
 * @returns {*} 是否跳过该参数
 */
function shouldSkipParamTaint(param: any, contextTypeAliases: Set<string>, skipContext: boolean): boolean {
  const paramName = param?.id?.name
  if (paramName === 'self' || paramName === 'cls') return true
  if (!skipContext) return false
  const typeIdName = param?.varType?.id?.name
  const propName = param?.varType?.property?.name
  return Boolean((typeIdName && contextTypeAliases.has(typeIdName)) || (propName && contextTypeAliases.has(propName)))
}

/**
 * 计算函数定义中应标记为外部输入污点源的参数下标数组
 * @param funcNode 函数定义 AST 节点
 * @param contextTypeAliases Context 类型别名集合
 * @param skipContext 是否跳过 Context 类型参数
 * @returns {*} 参数下标数组，若全部参数均需染色则返回 null
 */
function computeTaintedParamIndices(
  funcNode: any,
  contextTypeAliases: Set<string>,
  skipContext: boolean
): number[] | null {
  const params = funcNode?.parameters
  if (!Array.isArray(params) || params.length === 0) return null
  const indices: number[] = []
  let skippedAny = false
  for (let i = 0; i < params.length; i++) {
    if (shouldSkipParamTaint(params[i], contextTypeAliases, skipContext)) {
      skippedAny = true
    } else {
      indices.push(i)
    }
  }
  return skippedAny ? indices : null
}

/**
 * 向结果集注册一个去重后的 LlamaIndex 函数入口点及参数级污点源
 * @param sink 输出容器
 * @param targetFilename 目标函数所在文件路径
 * @param funcNode 目标 FunctionDefinition 节点
 * @param attribute 入口点属性名
 * @param contextAliases Context 类型别名集合
 * @param skipContext 是否跳过 Context 类型参数
 */
function registerFunctionEntry(
  sink: EntryCollectorSink,
  targetFilename: string,
  funcNode: any,
  attribute: string,
  contextAliases: Set<string>,
  skipContext: boolean
): void {
  const funcName = funcNode?.id?.name
  if (!funcName || !Array.isArray(funcNode?.parameters)) return
  const shortFile = extractRelativePath(targetFilename, sink.dir)
  const startLine = funcNode.loc?.start?.line
  const dedupKey = `${shortFile}::${funcName}::${startLine ?? 0}`
  if (sink.registeredKeys.has(dedupKey)) return
  sink.registeredKeys.add(dedupKey)

  const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
  ep.filePath = shortFile
  ep.functionName = funcName
  ep.attribute = attribute
  ep.funcLocStart = startLine as number | undefined
  ep.funcLocEnd = funcNode.loc?.end?.line as number | undefined
  ep.funcDefNode = funcNode
  sink.entryPoints.push(ep)

  if (!entryPointAndSourceAtSameTime) return
  const customIndices = computeTaintedParamIndices(funcNode, contextAliases, skipContext)
  if (customIndices !== null && customIndices.length === 0) return
  const paramSources = findSourceOfFuncParam(targetFilename, funcName, funcNode, customIndices)
  if (Array.isArray(paramSources)) {
    sink.sources.push(...paramSources)
  }
}

/**
 * 在当前文件或跨文件导入模块中解析函数名对应的 FunctionDefinition
 * @param identName 目标函数标识符名
 * @param fileCtx 当前文件上下文
 * @param projectIdx 项目级索引
 * @returns {*} 解析到的目标文件与函数节点，未命中则返回 undefined
 */
function resolveFunctionTarget(
  identName: string,
  fileCtx: LlamaIndexFileContext,
  projectIdx: LlamaIndexProjectIndex
): { filename: string; funcNode: any; contextAliases: Set<string> } | undefined {
  const localFn = fileCtx.funcDefs.get(identName)
  if (localFn) {
    return { filename: fileCtx.filename, funcNode: localFn, contextAliases: fileCtx.contextTypeAliases }
  }
  const binding = fileCtx.importedBindings.get(identName)
  if (!binding) return undefined
  const cleanedMod = binding.fromModule.replace(/^\.+/, '')
  const targetCtx =
    projectIdx.moduleToFile.get(cleanedMod) || projectIdx.moduleToFile.get(cleanedMod.split('.').pop() || '')
  const importedFn = targetCtx?.funcDefs.get(binding.importedName)
  if (!targetCtx || !importedFn) return undefined
  return { filename: targetCtx.filename, funcNode: importedFn, contextAliases: targetCtx.contextTypeAliases }
}

/**
 * 从实参表达式节点中提取被引用的函数标识符名（兼容 fn 与 self.fn）
 * @param expr 实参 AST 节点
 * @returns {*} 函数名或 undefined
 */
function extractCallableNameFromArg(expr: any): string | undefined {
  if (!expr || typeof expr !== 'object') return undefined
  if (expr.type === 'Identifier' && typeof expr.name === 'string') return expr.name
  if (expr.type === 'MemberAccess' && expr.property?.type === 'Identifier') return expr.property.name
  return undefined
}

/**
 * 从调用实参列表中提取位置参数 0 及指定关键字参数对应的所有目标名称
 * @param args CallExpression 实参列表
 * @param kwargNames 允许匹配的关键字参数名集合
 * @returns {*} 提取出的目标函数/变量名数组
 */
function extractTargetNamesFromArgs(args: any[], kwargNames: Set<string>): string[] {
  if (!Array.isArray(args) || args.length === 0) return []
  const targets: string[] = []
  if (args[0]?.type !== 'VariableDeclaration') {
    const posName = extractCallableNameFromArg(args[0])
    if (posName) targets.push(posName)
  }
  for (const arg of args) {
    if (arg?.type === 'VariableDeclaration' && arg.id?.name && kwargNames.has(arg.id.name)) {
      const kwTarget = extractCallableNameFromArg(arg.init)
      if (kwTarget) targets.push(kwTarget)
    }
  }
  return targets
}

/**
 * 判断调用表达式是否匹配给定工厂类集合的 from_defaults 或直接构造调用
 * @param node CallExpression 节点
 * @param factoryAliases 工厂类别名集合
 * @param canonicalFactories 标准工厂类名集合
 * @returns {*} 是否命中该工厂调用
 */
function matchesToolFactoryCall(node: any, factoryAliases: Set<string>, canonicalFactories: Set<string>): boolean {
  if (node?.type !== 'CallExpression') return false
  const { callee } = node
  if (callee?.type === 'Identifier') {
    return factoryAliases.has(callee.name)
  }
  if (callee?.type === 'MemberAccess') {
    const propName = callee.property?.name
    if (propName === 'from_defaults') {
      const objQual = extractQualifiedName(callee.object)
      const objShort = objQual?.split('.').pop()
      return Boolean((objQual && factoryAliases.has(objQual)) || (objShort && canonicalFactories.has(objShort)))
    }
    return Boolean(propName && canonicalFactories.has(propName))
  }
  return false
}

/**
 * 处理 FunctionTool.from_defaults(...) 与 FunctionTool(...) 工具注册
 * @param node CallExpression 节点
 * @param fileCtx 当前文件上下文
 * @param projectIdx 项目级索引
 * @param sink 输出容器
 */
function processFunctionToolCall(
  node: any,
  fileCtx: LlamaIndexFileContext,
  projectIdx: LlamaIndexProjectIndex,
  sink: EntryCollectorSink
): void {
  if (!fileCtx.hasLlamaIndexEvidence) return
  if (!matchesToolFactoryCall(node, fileCtx.functionToolAliases, FUNCTION_TOOL_FACTORIES)) return
  const targetNames = extractTargetNamesFromArgs(node.arguments, CALLBACK_KWARG_NAMES)
  for (const name of targetNames) {
    const resolved = resolveFunctionTarget(name, fileCtx, projectIdx)
    if (resolved) {
      registerFunctionEntry(
        sink,
        resolved.filename,
        resolved.funcNode,
        'LlamaIndexTool',
        resolved.contextAliases,
        false
      )
    }
  }
}

/**
 * 将类的指定生命周期方法集合注册为入口点
 * @param cls 类记录
 * @param methodSet 目标方法名集合
 * @param attribute 入口属性标签
 * @param projectIdx 项目级索引
 * @param sink 输出容器
 */
function registerClassLifecycleMethods(
  cls: ClassRecord,
  methodSet: Set<string>,
  attribute: string,
  projectIdx: LlamaIndexProjectIndex,
  sink: EntryCollectorSink
): void {
  const classBody = Array.isArray(cls.node?.body) ? cls.node.body : []
  const ownerCtx = projectIdx.files.get(cls.filename)
  const ctxAliases = ownerCtx ? ownerCtx.contextTypeAliases : new Set<string>(['Context'])
  for (const member of classBody) {
    if (member?.type === 'FunctionDefinition' && member.id?.name && methodSet.has(member.id.name)) {
      registerFunctionEntry(sink, cls.filename, member, attribute, ctxAliases, false)
    }
  }
}

/**
 * 处理 QueryEngineTool.from_defaults(...) 与 RetrieverTool.from_defaults(...) 调用
 * @param node CallExpression 节点
 * @param fileCtx 当前文件上下文
 * @param projectIdx 项目级索引
 * @param sink 输出容器
 */
function processQueryEngineToolCall(
  node: any,
  fileCtx: LlamaIndexFileContext,
  projectIdx: LlamaIndexProjectIndex,
  sink: EntryCollectorSink
): void {
  if (!fileCtx.hasLlamaIndexEvidence) return
  if (!matchesToolFactoryCall(node, fileCtx.queryEngineToolAliases, QUERY_ENGINE_TOOL_FACTORIES)) return
  const targetNames = extractTargetNamesFromArgs(node.arguments, QUERY_ENGINE_KWARG_NAMES)
  for (const name of targetNames) {
    const resolvedFn = resolveFunctionTarget(name, fileCtx, projectIdx)
    if (resolvedFn) {
      registerFunctionEntry(
        sink,
        resolvedFn.filename,
        resolvedFn.funcNode,
        'LlamaIndexQueryEngineTool',
        resolvedFn.contextAliases,
        false
      )
      continue
    }
    const boundClassName = fileCtx.varClassBindings.get(name) || name
    const candidateClasses = projectIdx.classesByShortName.get(boundClassName) || []
    for (const cls of candidateClasses) {
      registerClassLifecycleMethods(cls, QUERY_ENGINE_LIFECYCLE_METHODS, 'LlamaIndexQueryEngineTool', projectIdx, sink)
    }
  }
}

/**
 * 在项目索引中根据父类名查找父类记录
 * @param cls 当前子类记录
 * @param superName 父类表达式名
 * @param projectIdx 项目级索引
 * @returns {*} 匹配到的父类记录或 undefined
 */
function findParentClassRecord(
  cls: ClassRecord,
  superName: string,
  projectIdx: LlamaIndexProjectIndex
): ClassRecord | undefined {
  const sameModule = projectIdx.classesByKey.get(`${cls.moduleName}.${superName}`)
  if (sameModule) return sameModule
  const direct = projectIdx.classesByKey.get(superName)
  if (direct) return direct
  const shortName = superName.split('.').pop() || superName
  const candidates = projectIdx.classesByShortName.get(shortName)
  return candidates && candidates.length > 0 ? candidates[0] : undefined
}

/**
 * 判断某个类是否直接或跨文件继承自指定的 LlamaIndex 基类集合
 * @param cls 待判定类记录
 * @param targetBases 目标基类短名集合
 * @param projectIdx 项目级索引
 * @param depth 当前递归深度
 * @param visited 已访问类键集合
 * @returns {*} 是否继承自目标基类
 */
function inheritsFromLlamaIndexBase(
  cls: ClassRecord,
  targetBases: Set<string>,
  projectIdx: LlamaIndexProjectIndex,
  depth = 0,
  visited: Set<string> = new Set<string>()
): boolean {
  if (depth > MAX_INHERITANCE_DEPTH) return false
  const visitKey = `${cls.moduleName}.${cls.className}`
  if (visited.has(visitKey)) return false
  visited.add(visitKey)

  for (const sup of cls.superNames) {
    const shortSup = sup.split('.').pop() || sup
    const explicitLlamaPkg = sup.startsWith('llama_index.') || sup.startsWith('workflows.')
    if (targetBases.has(shortSup) && (cls.hasFileEvidence || explicitLlamaPkg)) {
      return true
    }
    const parentCls = findParentClassRecord(cls, sup, projectIdx)
    if (parentCls && inheritsFromLlamaIndexBase(parentCls, targetBases, projectIdx, depth + 1, visited)) {
      return true
    }
  }
  return false
}

/**
 * 将 BaseToolSpec 子类中暴露的 spec_functions 工具方法注册为入口点
 * @param cls BaseToolSpec 子类记录
 * @param projectIdx 项目级索引
 * @param sink 输出容器
 */
function registerToolSpecMethods(cls: ClassRecord, projectIdx: LlamaIndexProjectIndex, sink: EntryCollectorSink): void {
  const classBody = Array.isArray(cls.node?.body) ? cls.node.body : []
  const ownerCtx = projectIdx.files.get(cls.filename)
  const ctxAliases = ownerCtx ? ownerCtx.contextTypeAliases : new Set<string>(['Context'])
  const specSet = cls.specFunctions ? new Set<string>(cls.specFunctions) : null

  for (const member of classBody) {
    const methodName = member?.type === 'FunctionDefinition' ? member.id?.name : undefined
    if (!methodName) continue
    const isAllowed = specSet
      ? specSet.has(methodName)
      : !methodName.startsWith('_') && !TOOL_SPEC_HELPER_METHODS.has(methodName)
    if (isAllowed) {
      registerFunctionEntry(sink, cls.filename, member, 'LlamaIndexTool', ctxAliases, false)
    }
  }
}

/**
 * 判断装饰器节点是否为 LlamaIndex Workflow 的 @step 或 @step(...) 装饰器
 * @param dec 装饰器 AST 节点
 * @param fileCtx 当前文件上下文
 * @param insideWorkflowClass 当前函数是否位于 Workflow 子类内部
 * @returns {*} 是否匹配 @step 装饰器
 */
function isWorkflowStepDecorator(dec: any, fileCtx: LlamaIndexFileContext, insideWorkflowClass: boolean): boolean {
  const target = dec?.type === 'CallExpression' ? dec.callee : dec
  if (!target) return false
  if (target.type === 'Identifier') {
    const { name } = target
    if (!name) return false
    return (fileCtx.hasLlamaIndexEvidence || insideWorkflowClass) && fileCtx.stepDecoratorAliases.has(name)
  }
  if (target.type === 'MemberAccess') {
    const propName = target.property?.name
    return propName === 'step' && (fileCtx.hasLlamaIndexEvidence || insideWorkflowClass)
  }
  return false
}

/**
 * 检查函数定义是否带有 @step 装饰器，若命中则注册为 Workflow Step 入口
 * @param funcNode FunctionDefinition 节点
 * @param fileCtx 当前文件上下文
 * @param insideWorkflowClass 是否位于 Workflow 子类内部
 * @param sink 输出容器
 */
function checkAndRegisterWorkflowStep(
  funcNode: any,
  fileCtx: LlamaIndexFileContext,
  insideWorkflowClass: boolean,
  sink: EntryCollectorSink
): void {
  const decorators = funcNode?._meta?.decorators
  if (!Array.isArray(decorators) || decorators.length === 0) return
  for (const dec of decorators) {
    if (isWorkflowStepDecorator(dec, fileCtx, insideWorkflowClass)) {
      registerFunctionEntry(
        sink,
        fileCtx.filename,
        funcNode,
        'LlamaIndexWorkflowStep',
        fileCtx.contextTypeAliases,
        true
      )
      return
    }
  }
}

/**
 * 扫描单个类定义内带有 @step 装饰器的方法
 * @param cls 类记录
 * @param fileCtx 当前文件上下文
 * @param projectIdx 项目级索引
 * @param sink 输出容器
 */
function registerClassWorkflowSteps(
  cls: ClassRecord,
  fileCtx: LlamaIndexFileContext,
  projectIdx: LlamaIndexProjectIndex,
  sink: EntryCollectorSink
): void {
  const isWf = inheritsFromLlamaIndexBase(cls, WORKFLOW_BASE_CLASSES, projectIdx)
  const classBody = Array.isArray(cls.node?.body) ? cls.node.body : []
  for (const member of classBody) {
    if (member?.type === 'FunctionDefinition') {
      checkAndRegisterWorkflowStep(member, fileCtx, isWf, sink)
    }
  }
}

/**
 * 处理文件内所有继承自 BaseTool / BaseToolSpec / Workflow / BaseReader / BaseQueryEngine 的子类
 * @param fileCtx 当前文件上下文
 * @param projectIdx 项目级索引
 * @param sink 输出容器
 */
function processFileSubclasses(
  fileCtx: LlamaIndexFileContext,
  projectIdx: LlamaIndexProjectIndex,
  sink: EntryCollectorSink
): void {
  for (const cls of fileCtx.classes) {
    if (inheritsFromLlamaIndexBase(cls, TOOL_BASE_CLASSES, projectIdx)) {
      registerClassLifecycleMethods(cls, TOOL_LIFECYCLE_METHODS, 'LlamaIndexTool', projectIdx, sink)
    }
    if (inheritsFromLlamaIndexBase(cls, TOOL_SPEC_BASE_CLASSES, projectIdx)) {
      registerToolSpecMethods(cls, projectIdx, sink)
    }
    if (inheritsFromLlamaIndexBase(cls, READER_BASE_CLASSES, projectIdx)) {
      registerClassLifecycleMethods(cls, READER_LIFECYCLE_METHODS, 'LlamaIndexReader', projectIdx, sink)
    }
    if (inheritsFromLlamaIndexBase(cls, QUERY_ENGINE_BASE_CLASSES, projectIdx)) {
      registerClassLifecycleMethods(cls, QUERY_ENGINE_LIFECYCLE_METHODS, 'LlamaIndexQueryEngine', projectIdx, sink)
    }
    registerClassWorkflowSteps(cls, fileCtx, projectIdx, sink)
  }
}

/**
 * 遍历单文件 AST 采集工具工厂调用与独立 @step 函数入口
 * @param body 文件顶层语句数组
 * @param fileCtx 当前文件上下文
 * @param projectIdx 项目级索引
 * @param sink 输出容器
 */
function collectFileAstEntries(
  body: any[],
  fileCtx: LlamaIndexFileContext,
  projectIdx: LlamaIndexProjectIndex,
  sink: EntryCollectorSink
): void {
  const visit = (node: any, depth: number): void => {
    if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH) return
    if (Array.isArray(node)) {
      for (const item of node) visit(item, depth + 1)
      return
    }
    if (node.type === 'FunctionDefinition') {
      checkAndRegisterWorkflowStep(node, fileCtx, false, sink)
    } else if (node.type === 'CallExpression') {
      processFunctionToolCall(node, fileCtx, projectIdx, sink)
      processQueryEngineToolCall(node, fileCtx, projectIdx, sink)
    }
    if (node.type !== 'ClassDefinition') {
      walkAstChildren(node, depth, visit)
    }
  }

  visit(body, 0)
}

/**
 * 采集 Python LlamaIndex (llama_index / llama_index.core) 工具、Workflow、Reader 与 QueryEngine 入口点及污点源
 * @param filenameAstObj 文件路径到 UAST 根节点映射
 * @param dir 扫描根目录
 * @returns {*} 包含 llamaIndexEntryPointArray 与 llamaIndexEntryPointSourceArray 的结果对象
 */
function findLlamaIndexEntryPointAndSource(filenameAstObj: Record<string, any>, dir: string) {
  const sink: EntryCollectorSink = {
    entryPoints: [],
    sources: [],
    registeredKeys: new Set<string>(),
    dir,
  }

  const projectIdx = buildProjectIndex(filenameAstObj, dir)
  for (const [filename, fileCtx] of projectIdx.files.entries()) {
    processFileSubclasses(fileCtx, projectIdx, sink)
    const body = filenameAstObj[filename]?.body
    if (Array.isArray(body)) {
      collectFileAstEntries(body, fileCtx, projectIdx, sink)
    }
  }

  return {
    llamaIndexEntryPointArray: sink.entryPoints,
    llamaIndexEntryPointSourceArray: sink.sources,
  }
}

export = {
  findLlamaIndexEntryPointAndSource,
}
