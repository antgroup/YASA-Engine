/* eslint-disable import/no-commonjs */
const { extractRelativePath } = require('../../../../../util/file-util')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const { entryPointAndSourceAtSameTime } = require('../../../../../config')
const { findSourceOfFuncParam } = require('../../common/entrypoint-collector/python-entrypoint-source')

const MCP_TOOL_DECORATORS = new Set(['tool', 'call_tool'])
const MCP_RESOURCE_DECORATORS = new Set(['resource', 'resource_template', 'read_resource'])
const MCP_PROMPT_DECORATORS = new Set(['prompt', 'get_prompt'])
const MCP_IMPERATIVE_REGISTRARS = new Set(['add_tool', 'add_resource_fn', 'add_prompt'])
const DEFAULT_MCP_RECEIVERS = new Set(['mcp', 'server', 'fastmcp', 'mcp_server', 'app'])
const MAX_AST_DEPTH = 48

interface McpFileContext {
  hasMcpEvidence: boolean
  serverAliases: Set<string>
  contextTypeAliases: Set<string>
  toolClassAliases: Set<string>
  funcDefs: Map<string, any>
}

/**
 * 提取字符串字面量节点值
 * @param node AST 节点
 * @returns {*} 字符串值或 undefined
 */
function extractLiteralStr(node: any): string | undefined {
  return node?.type === 'Literal' && typeof node.value === 'string' ? node.value : undefined
}

/**
 * 提取标识符或字面量名称
 * @param node AST 节点
 * @returns {*} 名称字符串或 undefined
 */
function extractIdentName(node: any): string | undefined {
  if (node?.type === 'Identifier' && typeof node.name === 'string') return node.name
  return extractLiteralStr(node)
}

/**
 * 判断模块名是否属于 Python MCP / FastMCP 生态
 * @param modName 模块路径
 * @returns {*} 是否匹配 MCP 模块
 */
function isMcpModulePath(modName: string | undefined): boolean {
  if (!modName) return false
  return modName === 'mcp' || modName.startsWith('mcp.') || modName === 'fastmcp' || modName.startsWith('fastmcp.')
}

/**
 * 处理单个 Import 声明节点并更新文件级 MCP 上下文
 * @param node 变量声明节点
 * @param ctx 文件级 MCP 上下文
 * @param ctorAliases 构造器别名集合
 */
function recordMcpImportNode(node: any, ctx: McpFileContext, ctorAliases: Set<string>): void {
  const fromVal = extractLiteralStr(node.init?.from)
  const importedVal = extractIdentName(node.init?.imported)
  if (!isMcpModulePath(fromVal) && !isMcpModulePath(importedVal)) return
  ctx.hasMcpEvidence = true
  const localName = node.id?.name
  if (!localName) return
  if (importedVal === 'FastMCP' || importedVal === 'Server') {
    ctorAliases.add(localName)
  } else if (importedVal === 'Context') {
    ctx.contextTypeAliases.add(localName)
  } else if (importedVal === 'Tool') {
    ctx.toolClassAliases.add(localName)
  }
}

/**
 * 提取函数调用的被调函数简单名
 * @param callee 被调表达式节点
 * @returns {*} 函数名或 undefined
 */
function getCalleeSimpleName(callee: any): string | undefined {
  if (callee?.type === 'Identifier') return callee.name
  if (callee?.type === 'MemberAccess') return callee.property?.name
  return undefined
}

/**
 * 记录 FastMCP/Server 实例赋值绑定
 * @param node 赋值或变量声明节点
 * @param ctx 文件级 MCP 上下文
 * @param ctorAliases 构造器别名集合
 */
function recordServerBindingNode(node: any, ctx: McpFileContext, ctorAliases: Set<string>): void {
  const lhs = node.type === 'AssignmentExpression' ? node.left : node.id
  const rhs = node.type === 'AssignmentExpression' ? node.right : node.init
  if (lhs?.type !== 'Identifier' || !lhs.name || rhs?.type !== 'CallExpression') return
  const calleeName = getCalleeSimpleName(rhs.callee)
  if (calleeName && ctorAliases.has(calleeName)) {
    ctx.hasMcpEvidence = true
    ctx.serverAliases.add(lhs.name)
  }
}

/**
 * 记录函数定义及参数类型注解中的 FastMCP 实例别名
 * @param node 函数定义节点
 * @param ctx 文件级 MCP 上下文
 * @param ctorAliases 构造器别名集合
 */
function recordFuncDefContext(node: any, ctx: McpFileContext, ctorAliases: Set<string>): void {
  const funcName = node.id?.name
  if (!funcName || !Array.isArray(node.parameters)) return
  if (!ctx.funcDefs.has(funcName)) {
    ctx.funcDefs.set(funcName, node)
  }
  for (const param of node.parameters) {
    const typeName = param?.varType?.id?.name
    if (param?.id?.name && typeName && ctorAliases.has(typeName)) {
      ctx.hasMcpEvidence = true
      ctx.serverAliases.add(param.id.name)
    }
  }
}

/**
 * 遍历 AST 子节点辅助器
 * @param node 当前 AST 节点
 * @param depth 当前递归深度
 * @param visitor 节点访问回调
 */
function walkAstChildren(node: any, depth: number, visitor: (n: any, d: number) => void): void {
  const childFields = ['body', 'expressions', 'expression', 'consequent', 'alternate']
  for (const field of childFields) {
    const child = node[field]
    if (child) visitor(child, depth + 1)
  }
}

/**
 * 收集单文件内的 MCP 导入、服务器别名与函数定义上下文
 * @param body 编译单元顶层语句数组
 * @returns {*} 文件级 MCP 上下文
 */
function collectMcpFileContext(body: any[]): McpFileContext {
  const ctx: McpFileContext = {
    hasMcpEvidence: false,
    serverAliases: new Set<string>(),
    contextTypeAliases: new Set<string>(['Context']),
    toolClassAliases: new Set<string>(),
    funcDefs: new Map<string, any>(),
  }
  const ctorAliases = new Set<string>(['FastMCP', 'Server'])

  const visit = (node: any, depth: number): void => {
    if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH) return
    if (Array.isArray(node)) {
      for (const item of node) visit(item, depth + 1)
      return
    }
    if (node.type === 'VariableDeclaration' && node.init?.type === 'ImportExpression') {
      recordMcpImportNode(node, ctx, ctorAliases)
    } else if (node.type === 'AssignmentExpression' || node.type === 'VariableDeclaration') {
      recordServerBindingNode(node, ctx, ctorAliases)
    } else if (node.type === 'FunctionDefinition') {
      recordFuncDefContext(node, ctx, ctorAliases)
    }
    walkAstChildren(node, depth, visit)
  }

  visit(body, 0)
  return ctx
}

/**
 * 判断参数是否为框架运行时注入的 self/cls/Context 参数
 * @param param 形参节点
 * @param contextTypeAliases Context 类型别名集合
 * @returns {*} 是否应跳过污点源标记
 */
function isFastMcpInjectedParam(param: any, contextTypeAliases: Set<string>): boolean {
  const paramName = param?.id?.name
  if (paramName === 'self' || paramName === 'cls') return true
  const typeIdName = param?.varType?.id?.name
  const propName = param?.varType?.property?.name
  return Boolean((typeIdName && contextTypeAliases.has(typeIdName)) || (propName && contextTypeAliases.has(propName)))
}

/**
 * 计算需要标记为外部输入污点源的参数下标列表
 * @param funcNode 函数定义节点
 * @param contextTypeAliases Context 类型别名集合
 * @returns {*} 自定义参数下标列表，若无需跳过任何参数则返回 null
 */
function computeUserParamIndices(funcNode: any, contextTypeAliases: Set<string>): number[] | null {
  const params = funcNode?.parameters
  if (!Array.isArray(params) || params.length === 0) return null
  const indices: number[] = []
  let skippedAny = false
  for (let i = 0; i < params.length; i++) {
    if (isFastMcpInjectedParam(params[i], contextTypeAliases)) {
      skippedAny = true
    } else {
      indices.push(i)
    }
  }
  return skippedAny ? indices : null
}

/**
 * 从装饰器节点提取 MemberAccess 表达式（兼容 @mcp.tool() 与 @mcp.tool）
 * @param decoratorObj 装饰器 AST 节点
 * @returns {*} MemberAccess 节点或 undefined
 */
function unwrapDecoratorMember(decoratorObj: any): any {
  if (decoratorObj?.type === 'CallExpression' && decoratorObj.callee?.type === 'MemberAccess') {
    return decoratorObj.callee
  }
  if (decoratorObj?.type === 'MemberAccess') {
    return decoratorObj
  }
  return undefined
}

/**
 * 根据装饰器属性名映射 MCP 入口类型属性
 * @param propName 装饰器方法名
 * @returns {*} 入口属性标签或 undefined
 */
function mapDecoratorPropToAttr(propName: string): 'MCPTool' | 'MCPResource' | 'MCPPrompt' | undefined {
  if (MCP_TOOL_DECORATORS.has(propName)) return 'MCPTool'
  if (MCP_RESOURCE_DECORATORS.has(propName)) return 'MCPResource'
  if (MCP_PROMPT_DECORATORS.has(propName)) return 'MCPPrompt'
  return undefined
}

/**
 * 判断装饰器是否为合法的 MCP / FastMCP 入口装饰器
 * @param decoratorObj 装饰器 AST 节点
 * @param fileCtx 文件级 MCP 上下文
 * @returns {*} 入口属性标签或 undefined
 */
function classifyMcpDecorator(
  decoratorObj: any,
  fileCtx: McpFileContext
): 'MCPTool' | 'MCPResource' | 'MCPPrompt' | undefined {
  const memberNode = unwrapDecoratorMember(decoratorObj)
  const receiverName = memberNode?.object?.type === 'Identifier' ? memberNode.object.name : undefined
  const propName = memberNode?.property?.name
  if (!receiverName || !propName) return undefined
  const receiverAllowed =
    fileCtx.serverAliases.has(receiverName) ||
    fileCtx.hasMcpEvidence ||
    (DEFAULT_MCP_RECEIVERS.has(receiverName) && propName === 'call_tool')
  if (!receiverAllowed) return undefined
  return mapDecoratorPropToAttr(propName)
}

/**
 * 从命令式注册调用参数中提取目标函数名（如 mcp.add_tool(fn) 或 mcp.add_tool(fn=handler)）
 * @param args 调用实参列表
 * @returns {*} 目标回调函数名或 undefined
 */
function extractCallbackIdentFromCall(args: any[]): string | undefined {
  if (!Array.isArray(args) || args.length === 0) return undefined
  if (args[0]?.type === 'Identifier' && args[0].name) return args[0].name
  for (const arg of args) {
    if (
      arg?.type === 'VariableDeclaration' &&
      (arg.id?.name === 'fn' || arg.id?.name === 'func') &&
      arg.init?.type === 'Identifier'
    ) {
      return arg.init.name
    }
  }
  return undefined
}

/**
 * 将命令式注册方法名映射为 MCP 入口属性标签
 * @param propName 注册方法名
 * @returns {*} MCP 入口属性标签
 */
function mapImperativePropToAttr(propName: string): 'MCPTool' | 'MCPResource' | 'MCPPrompt' {
  if (propName === 'add_resource_fn') return 'MCPResource'
  if (propName === 'add_prompt') return 'MCPPrompt'
  return 'MCPTool'
}

/**
 * 尝试匹配命令式注册调用（mcp.add_tool / Tool.from_function）并返回目标函数定义与属性
 * @param node CallExpression 节点
 * @param fileCtx 文件级 MCP 上下文
 * @returns {*} 匹配到的目标函数与属性，未命中则返回 undefined
 */
function matchImperativeRegistration(
  node: any,
  fileCtx: McpFileContext
): { targetFunc: any; attr: string } | undefined {
  if (!fileCtx.hasMcpEvidence || node.type !== 'CallExpression' || node.callee?.type !== 'MemberAccess') {
    return undefined
  }
  const objName = node.callee.object?.type === 'Identifier' ? node.callee.object.name : undefined
  const propName = node.callee.property?.name
  if (!objName || !propName) return undefined
  const isServerAdd =
    (fileCtx.serverAliases.has(objName) || DEFAULT_MCP_RECEIVERS.has(objName)) &&
    MCP_IMPERATIVE_REGISTRARS.has(propName)
  const isToolFromFn = fileCtx.toolClassAliases.has(objName) && propName === 'from_function'
  if (!isServerAdd && !isToolFromFn) return undefined
  const targetName = extractCallbackIdentFromCall(node.arguments)
  const targetFunc = targetName ? fileCtx.funcDefs.get(targetName) : undefined
  if (!targetFunc) return undefined
  return { targetFunc, attr: mapImperativePropToAttr(propName) }
}

/**
 * 采集单文件内的全部 MCP / FastMCP 入口点与参数级污点源
 * @param filename 完整源码路径
 * @param body AST 顶层语句数组
 * @param dir 扫描根目录
 * @param mcpEntryPointArray 输出入口点数组
 * @param mcpEntryPointSourceArray 输出污点源数组
 */
function collectSingleFileMcpEntries(
  filename: string,
  body: any[],
  dir: any,
  mcpEntryPointArray: any[],
  mcpEntryPointSourceArray: any[]
): void {
  const fileCtx = collectMcpFileContext(body)
  const shortFileName = extractRelativePath(filename, dir)
  const registeredKeys = new Set<string>()

  const addFuncEntry = (funcNode: any, attribute: string): void => {
    const funcName = funcNode?.id?.name
    if (!funcName || !Array.isArray(funcNode?.parameters)) return
    const startLine = funcNode.loc?.start?.line
    const dedupKey = `${shortFileName}::${funcName}::${startLine ?? 0}`
    if (registeredKeys.has(dedupKey)) return
    registeredKeys.add(dedupKey)

    const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    entryPoint.filePath = shortFileName
    entryPoint.functionName = funcName
    entryPoint.attribute = attribute
    entryPoint.funcLocStart = startLine as number | undefined
    entryPoint.funcLocEnd = funcNode.loc?.end?.line as number | undefined
    entryPoint.funcDefNode = funcNode
    mcpEntryPointArray.push(entryPoint)

    if (!entryPointAndSourceAtSameTime) return
    const customIndices = computeUserParamIndices(funcNode, fileCtx.contextTypeAliases)
    if (customIndices !== null && customIndices.length === 0) return
    const paramSourceArray = findSourceOfFuncParam(filename, funcName, funcNode, customIndices)
    if (paramSourceArray) {
      mcpEntryPointSourceArray.push(...paramSourceArray)
    }
  }

  const visit = (node: any, depth: number): void => {
    if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH) return
    if (Array.isArray(node)) {
      for (const child of node) visit(child, depth + 1)
      return
    }
    if (node.type === 'FunctionDefinition' && Array.isArray(node._meta?.decorators)) {
      for (const dec of node._meta.decorators) {
        const attr = classifyMcpDecorator(dec, fileCtx)
        if (attr) {
          addFuncEntry(node, attr)
          break
        }
      }
    } else {
      const imp = matchImperativeRegistration(node, fileCtx)
      if (imp) addFuncEntry(imp.targetFunc, imp.attr)
    }
    walkAstChildren(node, depth, visit)
  }

  visit(body, 0)
}

/**
 * 采集 Python MCP / FastMCP 框架的装饰器与命令式注册入口点及污点源
 * @param filenameAstObj 文件路径到 UAST 根节点映射
 * @param dir 扫描根目录
 * @returns {*} 包含 mcpEntryPointArray 与 mcpEntryPointSourceArray 的结果对象
 */
function findMcpEntryPointAndSource(filenameAstObj: any, dir: any) {
  const mcpEntryPointArray: any[] = []
  const mcpEntryPointSourceArray: any[] = []

  for (const filename of Object.keys(filenameAstObj || {})) {
    const body = filenameAstObj[filename]?.body
    if (Array.isArray(body)) {
      collectSingleFileMcpEntries(filename, body, dir, mcpEntryPointArray, mcpEntryPointSourceArray)
    }
  }

  return { mcpEntryPointArray, mcpEntryPointSourceArray }
}

export = {
  findMcpEntryPointAndSource,
}
