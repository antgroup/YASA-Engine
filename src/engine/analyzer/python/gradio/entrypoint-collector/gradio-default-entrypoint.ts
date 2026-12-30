/* eslint-disable import/no-commonjs */
import type { Logger } from '../../../../../util/logger'

const { extractRelativePath } = require('../../../../../util/file-util')
const { entryPointAndSourceAtSameTime } = require('../../../../../config')
const { findSourceOfFuncParam } = require('../../common/entrypoint-collector/python-entrypoint-source')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const logger: Logger = require('../../../../../util/logger')(__filename)

const GRADIO_EVENT_METHODS = new Set([
  'click',
  'submit',
  'change',
  'input',
  'select',
  'upload',
  'load',
  'then',
  'success',
  'release',
  'blur',
  'focus',
  'edit',
  'clear',
  'stream',
  'tick',
])

const GRADIO_COMPONENT_TYPES = new Set([
  'Textbox',
  'MultimodalTextbox',
  'Number',
  'Slider',
  'Checkbox',
  'CheckboxGroup',
  'Radio',
  'Dropdown',
  'Image',
  'ImageEditor',
  'Video',
  'Audio',
  'File',
  'FileExplorer',
  'Model3D',
  'DataFrame',
  'Dataframe',
  'JSON',
  'HTML',
  'Markdown',
  'Code',
  'Button',
  'UploadButton',
  'DownloadButton',
  'Chatbot',
  'Gallery',
  'Label',
  'Plot',
  'HighlightedText',
  'ColorPicker',
  'DateTime',
  'Dataset',
  'State',
  'BrowserState',
])

const GRADIO_INTERFACE_APIS = new Set(['Interface', 'ChatInterface', 'TabbedInterface'])
const MAX_AST_DEPTH = 64

interface GradioInputRef {
  name: string
  paramIndex: number
}

interface GradioImportContext {
  hasGradio: boolean
  moduleAliases: Set<string>
  directInterfaces: Map<string, string>
  directComponents: Set<string>
  directOnAliases: Set<string>
}

interface ExtractedCallBinding {
  callbackName: string | null
  inputCount: number
  componentRefs: GradioInputRef[]
  hasExplicitInputs: boolean
}

/**
 * 提取字面量字符串
 * @param node AST 节点
 * @returns {*} 字符串或 null
 */
function extractLiteralString(node: any): string | null {
  return node?.type === 'Literal' && typeof node.value === 'string' ? node.value : null
}

/**
 * 提取 ImportExpression.imported 的名称
 * @param imported AST 节点
 * @returns {*} 模块或符号名称
 */
function extractImportedName(imported: any): string | null {
  if (!imported) return null
  if (imported.type === 'Identifier' && typeof imported.name === 'string') return imported.name
  return extractLiteralString(imported)
}

/**
 * 处理单条 import 语句并记录 Gradio 模块别名与直接导入组件/接口
 * @param obj 顶层语句节点
 * @param ctx Gradio 导入上下文
 */
function recordGradioImportStmt(obj: any, ctx: GradioImportContext): void {
  if (obj?.type !== 'VariableDeclaration' || obj.init?.type !== 'ImportExpression') return
  const fromValue = extractLiteralString(obj.init.from)
  const importedName = extractImportedName(obj.init.imported)
  const localName = obj.id?.name

  if (!fromValue && importedName === 'gradio') {
    ctx.hasGradio = true
    if (localName) ctx.moduleAliases.add(localName)
    return
  }
  if (fromValue !== 'gradio' && !fromValue?.startsWith('gradio.')) return
  ctx.hasGradio = true
  if (!localName || !importedName) return
  if (GRADIO_INTERFACE_APIS.has(importedName)) {
    ctx.directInterfaces.set(localName, importedName)
  } else if (GRADIO_COMPONENT_TYPES.has(importedName)) {
    ctx.directComponents.add(localName)
  } else if (importedName === 'on') {
    ctx.directOnAliases.add(localName)
  } else {
    ctx.moduleAliases.add(localName)
  }
}

/**
 * 提取顶层语句关联的框架入口调用表达式
 * @param obj 顶层语句节点
 * @returns {*} CallExpression 或 undefined
 */
function extractTopLevelCallCandidate(obj: any): any {
  if (!obj || typeof obj !== 'object') return undefined
  if (obj.type === 'ScopedStatement') return obj.object
  if (obj.type === 'VariableDeclaration') return obj.init
  if (obj.type === 'ExpressionStatement') return obj.expression
  if (obj.type === 'Sequence' && Array.isArray(obj.expressions) && obj.expressions[0]) {
    return obj.expressions[0].init || obj.expressions[0].object
  }
  return undefined
}

/**
 * 当未发现显式 import gradio 时，通过标志性 Blocks/Interface/ChatInterface 调用进行回退识别
 * @param body AST 顶层语句列表
 * @returns {*} 识别到的模块别名集合
 */
function detectGradioFrameworkUsage(body: any[]): Set<string> {
  const aliases = new Set<string>()
  const signatureApis = new Set(['Blocks', 'Interface', 'ChatInterface', 'TabbedInterface'])
  for (const obj of body) {
    const callExpr = extractTopLevelCallCandidate(obj)
    const callee = callExpr?.type === 'CallExpression' ? callExpr.callee : null
    if (
      callee?.type === 'MemberAccess' &&
      callee.object?.type === 'Identifier' &&
      callee.object.name &&
      callee.property?.name &&
      signatureApis.has(callee.property.name)
    ) {
      aliases.add(callee.object.name)
    }
  }
  return aliases
}

/**
 * 构建文件级 Gradio 导入与别名上下文
 * @param body AST 顶层语句列表
 * @param shortFileName 相对文件路径
 * @returns {*} GradioImportContext
 */
function buildGradioImportContext(body: any[], shortFileName: string): GradioImportContext {
  const ctx: GradioImportContext = {
    hasGradio: false,
    moduleAliases: new Set<string>(),
    directInterfaces: new Map<string, string>(),
    directComponents: new Set<string>(),
    directOnAliases: new Set<string>(),
  }
  for (const obj of body) {
    recordGradioImportStmt(obj, ctx)
  }
  if (!ctx.hasGradio) {
    const fallbackAliases = detectGradioFrameworkUsage(body)
    if (fallbackAliases.size > 0) {
      ctx.hasGradio = true
      for (const alias of fallbackAliases) ctx.moduleAliases.add(alias)
      logger.info(`[GRADIO-FALLBACK] ${shortFileName}: detected Gradio aliases [${[...fallbackAliases].join(', ')}]`)
    }
  }
  return ctx
}

/**
 * 通用 AST 子节点递归分发辅助函数
 * @param node 当前 AST 节点
 * @param depth 当前深度
 * @param visit 访问回调
 */
function walkGradioChildren(node: any, depth: number, visit: (n: any, d: number) => void): void {
  const fields = ['body', 'expressions', 'expression', 'init', 'right', 'consequent', 'alternate']
  for (const f of fields) {
    if (node[f]) visit(node[f], depth + 1)
  }
  if (Array.isArray(node.arguments)) {
    for (const arg of node.arguments) visit(arg, depth + 1)
  }
}

/**
 * 递归收集文件中所有函数定义（含嵌套于 Blocks / 类方法内的定义）
 * @param body AST 节点
 * @returns {*} 函数名到定义节点数组的映射
 */
function collectAllFunctionDefinitions(body: any[]): Map<string, any[]> {
  const result = new Map<string, any[]>()
  const visit = (node: any, depth: number): void => {
    if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH) return
    if (Array.isArray(node)) {
      for (const c of node) visit(c, depth + 1)
      return
    }
    if (node.type === 'FunctionDefinition' && node.id?.name && Array.isArray(node.parameters)) {
      const list = result.get(node.id.name) || []
      list.push(node)
      result.set(node.id.name, list)
    }
    walkGradioChildren(node, depth, visit)
  }
  visit(body, 0)
  return result
}

/**
 * 判断调用表达式是否为 Gradio 组件构造调用（支持 gr.Textbox(...) 与直接导入 Textbox(...)）
 * @param callNode CallExpression 节点
 * @param importCtx 导入上下文
 * @returns {*} 是否为组件构造
 */
function isGradioComponentCall(callNode: any, importCtx: GradioImportContext): boolean {
  if (callNode?.type !== 'CallExpression' || !callNode.callee) return false
  const { callee } = callNode
  if (callee.type === 'Identifier' && callee.name) {
    return importCtx.directComponents.has(callee.name)
  }
  return Boolean(
    callee.type === 'MemberAccess' &&
    callee.object?.type === 'Identifier' &&
    importCtx.moduleAliases.has(callee.object.name) &&
    callee.property?.name &&
    GRADIO_COMPONENT_TYPES.has(callee.property.name)
  )
}

/**
 * 提取赋值或变量声明语句中的左侧标识符与右侧调用节点
 * @param node AST 语句节点
 * @returns {*} lhsName 与 rhsCall
 */
function extractComponentBindingPair(node: any): { lhsName?: string; rhsCall?: any } {
  if (node?.type === 'VariableDeclaration' && node.id?.type === 'Identifier') {
    return { lhsName: node.id.name, rhsCall: node.init }
  }
  if (node?.type === 'AssignmentExpression' && node.left?.type === 'Identifier') {
    return { lhsName: node.left.name, rhsCall: node.right }
  }
  return {}
}

/**
 * 收集文件中所有 Gradio 组件变量定义位置
 * @param body AST 顶层语句列表
 * @param importCtx 导入上下文
 * @returns {*} 变量名到行号区间的映射
 */
function collectGradioComponentDefinitions(
  body: any[],
  importCtx: GradioImportContext
): Map<string, { lineStart: number; lineEnd: number }> {
  const result = new Map<string, { lineStart: number; lineEnd: number }>()
  const visit = (node: any, depth: number): void => {
    if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH) return
    if (Array.isArray(node)) {
      for (const c of node) visit(c, depth + 1)
      return
    }
    const { lhsName, rhsCall } = extractComponentBindingPair(node)
    if (lhsName && isGradioComponentCall(rhsCall, importCtx) && node.loc?.start?.line && node.loc?.end?.line) {
      result.set(lhsName, { lineStart: node.loc.start.line, lineEnd: node.loc.end.line })
    }
    walkGradioChildren(node, depth, visit)
  }
  visit(body, 0)
  return result
}

/**
 * 从函数引用表达式提取回调函数名（兼容 handler 与 self.handler）
 * @param expr AST 表达式节点
 * @returns {*} 函数名或 null
 */
function extractFuncRefName(expr: any): string | null {
  if (!expr) return null
  if (expr.type === 'Identifier' && typeof expr.name === 'string' && expr.name !== 'None') {
    return expr.name
  }
  if (expr.type === 'MemberAccess' && expr.property?.type === 'Identifier' && expr.property.name) {
    return expr.property.name
  }
  return null
}

/**
 * 从列表元素节点中提取组件标识符名称
 * @param elem 列表元素节点
 * @returns {*} 标识符名称或 null
 */
function extractListItemIdent(elem: any): string | null {
  if (elem?.type === 'Identifier') return elem.name || null
  if (elem?.type === 'ObjectProperty' && elem.value?.type === 'Identifier') return elem.value.name || null
  if (elem?.type === 'VariableDeclaration' && elem.init?.type === 'Identifier') return elem.init.name || null
  return null
}

/**
 * 解析列表形式的 inputs 节点
 * @param rawItems 列表元素数组
 * @returns {*} 元素总数与组件引用列表
 */
function parseInputsArrayItems(rawItems: any[]): { count: number; refs: GradioInputRef[] } {
  const refs: GradioInputRef[] = []
  for (let i = 0; i < rawItems.length; i++) {
    const ident = extractListItemIdent(rawItems[i])
    if (ident) refs.push({ name: ident, paramIndex: i })
  }
  return { count: rawItems.length, refs }
}

/**
 * 解析 inputs 参数节点（兼容列表、UAST ObjectExpression 列表表示、单组件及字符串简写）
 * @param inputsNode inputs 参数值节点
 * @returns {*} 元素总数与组件变量引用列表
 */
function parseInputsExpr(inputsNode: any): { count: number; refs: GradioInputRef[] } {
  if (!inputsNode) return { count: 0, refs: [] }
  if (inputsNode.type === 'Literal') {
    return typeof inputsNode.value === 'string' ? { count: 1, refs: [] } : { count: 0, refs: [] }
  }
  if (inputsNode.type === 'Identifier') {
    return inputsNode.name === 'None'
      ? { count: 0, refs: [] }
      : { count: 1, refs: [{ name: inputsNode.name, paramIndex: 0 }] }
  }
  if (inputsNode.type === 'CallExpression') return { count: 1, refs: [] }
  if (inputsNode.type === 'ArrayExpression' && Array.isArray(inputsNode.elements)) {
    return parseInputsArrayItems(inputsNode.elements)
  }
  if (inputsNode.type === 'ObjectExpression' && Array.isArray(inputsNode.properties)) {
    return parseInputsArrayItems(inputsNode.properties)
  }
  return { count: 0, refs: [] }
}

interface LineSpan {
  lineStart: number
  lineEnd: number
}

interface ParsedInputs {
  count: number
  refs: GradioInputRef[]
}

/**
 * 合并单组解析出的 inputs 信息到当前绑定状态
 * @param parsed 单次 inputs 解析结果
 * @param baseCount 已有参数偏移
 * @param refs 组件引用累积列表
 * @returns {*} 新增参数数量
 */
function mergeParsedInputs(parsed: ParsedInputs, baseCount: number, refs: GradioInputRef[]): number {
  for (const r of parsed.refs) {
    refs.push({ name: r.name, paramIndex: baseCount + r.paramIndex })
  }
  return parsed.count
}

/**
 * 统一解析位置参数与关键字参数中的 fn / inputs / additional_inputs
 * @param args 调用实参列表
 * @param fnPosIndex fn 的默认位置参数下标
 * @param inputsPosIndex inputs 的默认位置参数下标
 * @returns {*} 提取出的回调绑定信息
 */
function extractBindingArgs(args: any[], fnPosIndex: number, inputsPosIndex: number): ExtractedCallBinding {
  let callbackName: string | null = null
  let inputCount = 0
  let hasExplicitInputs = false
  const componentRefs: GradioInputRef[] = []
  const positionalArgs: any[] = []

  for (const arg of args || []) {
    const kw = arg?.type === 'VariableDeclaration' ? arg.id?.name : undefined
    if (kw === 'fn') {
      callbackName = extractFuncRefName(arg.init)
    } else if (kw === 'inputs' || kw === 'additional_inputs') {
      hasExplicitInputs = true
      inputCount += mergeParsedInputs(parseInputsExpr(arg.init), inputCount, componentRefs)
    } else if (!kw) {
      positionalArgs.push(arg)
    }
  }

  if (!callbackName && fnPosIndex >= 0 && positionalArgs.length > fnPosIndex) {
    callbackName = extractFuncRefName(positionalArgs[fnPosIndex])
  }
  if (!hasExplicitInputs && inputsPosIndex >= 0 && positionalArgs.length > inputsPosIndex) {
    hasExplicitInputs = true
    inputCount += mergeParsedInputs(parseInputsExpr(positionalArgs[inputsPosIndex]), inputCount, componentRefs)
  }

  return { callbackName, inputCount, componentRefs, hasExplicitInputs }
}

/**
 * 生成组件级 PYTHON_INPUT 污点源规则
 * @param componentRefs 组件引用列表
 * @param componentMap 组件定义表
 * @param filename 源码完整路径
 * @param loc 事件绑定行号范围
 * @returns {*} 组件 source 规则数组
 */
function generateComponentSourceRules(
  componentRefs: GradioInputRef[],
  componentMap: Map<string, LineSpan>,
  filename: string,
  loc: LineSpan
): any[] {
  const rules: any[] = []
  for (const ref of componentRefs) {
    if (!componentMap.has(ref.name)) continue
    rules.push({
      introPoint: 4,
      kind: 'PYTHON_INPUT',
      path: ref.name,
      scopeFunc: 'all',
      scopeFile: filename,
      locStart: loc.lineStart,
      locEnd: loc.lineEnd,
    })
  }
  return rules
}

/**
 * 提取函数定义中非 self/cls 的用户形参下标
 * @param params 函数形参列表
 * @returns {*} 用户形参下标列表
 */
function collectNonSelfParamIndices(params: any[]): number[] {
  const indices: number[] = []
  for (let i = 0; i < params.length; i++) {
    const pName = params[i]?.id?.name
    if (pName !== 'self' && pName !== 'cls') indices.push(i)
  }
  return indices
}

/**
 * 注册 Gradio 回调入口点与对应形参污点源（排除 self/cls）
 * @param funcNode 回调函数定义节点
 * @param maxTaintedParams 需要标记的外部输入参数个数
 * @param allowAllFallback 当未显式提取到 inputs 数量时是否回退标记全部用户形参
 * @param filename 完整路径
 * @param shortFileName 相对路径
 * @param dedupSet 去重集合
 * @param entryPointArray 入口输出数组
 * @param entryPointSourceArray 污点源输出数组
 */
function registerGradioCallbackNode(
  funcNode: any,
  maxTaintedParams: number,
  allowAllFallback: boolean,
  filename: string,
  shortFileName: string,
  dedupSet: Set<string>,
  entryPointArray: any[],
  entryPointSourceArray: any[]
): void {
  const funcName = funcNode?.id?.name
  if (!funcName || !Array.isArray(funcNode.parameters)) return
  const startLine = funcNode.loc?.start?.line
  const key = `${shortFileName}::${funcName}::${startLine ?? 0}`
  if (dedupSet.has(key)) return
  dedupSet.add(key)

  const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
  entryPoint.filePath = shortFileName
  entryPoint.functionName = funcName
  entryPoint.attribute = 'GradioEvent'
  entryPoint.funcLocStart = startLine as number | undefined
  entryPoint.funcLocEnd = funcNode.loc?.end?.line as number | undefined
  entryPoint.funcDefNode = funcNode
  entryPointArray.push(entryPoint)

  if (!entryPointAndSourceAtSameTime) return
  const nonSelfIndices = collectNonSelfParamIndices(funcNode.parameters)
  if (nonSelfIndices.length === 0) return
  if (maxTaintedParams <= 0 && !allowAllFallback) return
  const chosenIndices = maxTaintedParams > 0 ? nonSelfIndices.slice(0, maxTaintedParams) : nonSelfIndices
  const paramSources = findSourceOfFuncParam(filename, funcName, funcNode, chosenIndices)
  if (paramSources) entryPointSourceArray.push(...paramSources)
}

/**
 * 判断调用是否为 gr.Interface / gr.ChatInterface / gr.TabbedInterface（含直接导入）
 * @param callNode CallExpression 节点
 * @param importCtx 导入上下文
 * @returns {*} 命中的接口类型名或 null
 */
function matchInterfaceApiKind(callNode: any, importCtx: GradioImportContext): string | null {
  const callee = callNode?.callee
  if (!callee) return null
  if (callee.type === 'Identifier' && callee.name) {
    return importCtx.directInterfaces.get(callee.name) || null
  }
  if (
    callee.type === 'MemberAccess' &&
    callee.object?.type === 'Identifier' &&
    importCtx.moduleAliases.has(callee.object.name) &&
    callee.property?.name &&
    GRADIO_INTERFACE_APIS.has(callee.property.name)
  ) {
    return callee.property.name
  }
  return null
}

/**
 * 判断调用是否为 gr.on(...)（含 from gradio import on）
 * @param callNode CallExpression 节点
 * @param importCtx 导入上下文
 * @returns {*} 是否匹配 gr.on
 */
function isGradioOnCall(callNode: any, importCtx: GradioImportContext): boolean {
  const callee = callNode?.callee
  if (!callee) return false
  if (callee.type === 'Identifier' && callee.name) {
    return importCtx.directOnAliases.has(callee.name)
  }
  return Boolean(
    callee.type === 'MemberAccess' &&
    callee.object?.type === 'Identifier' &&
    importCtx.moduleAliases.has(callee.object.name) &&
    callee.property?.name === 'on'
  )
}

/**
 * 判断函数装饰器是否为 @gr.on(...) 或 @component.click(inputs=...) 等 Gradio 事件装饰器
 * @param dec 装饰器节点
 * @param importCtx 导入上下文
 * @returns {*} 装饰器参数数组，未命中返回 null
 */
function matchGradioDecoratorArgs(dec: any, importCtx: GradioImportContext): any[] | null {
  if (dec?.type !== 'CallExpression') return null
  if (isGradioOnCall(dec, importCtx)) return dec.arguments || []
  const { callee } = dec
  if (callee?.type === 'MemberAccess' && callee.property?.name && GRADIO_EVENT_METHODS.has(callee.property.name)) {
    return dec.arguments || []
  }
  return null
}

/**
 * 判断调用节点是否为组件事件绑定（如 btn.click(...)）
 * @param node CallExpression 节点
 * @returns {*} 是否为组件事件方法调用
 */
function isComponentEventCall(node: any): boolean {
  return Boolean(
    node?.callee?.type === 'MemberAccess' &&
    node.callee.property?.name &&
    GRADIO_EVENT_METHODS.has(node.callee.property.name)
  )
}

/**
 * 解析 CallExpression 形式的 Gradio 入口绑定配置
 * @param node CallExpression 节点
 * @param importCtx 导入上下文
 * @returns {*} 回调绑定配置或 null
 */
function resolveGradioCallBinding(
  node: any,
  importCtx: GradioImportContext
): { cbName: string | null; count: number; fallback: boolean; refs: GradioInputRef[] } | null {
  const ifaceKind = matchInterfaceApiKind(node, importCtx)
  if (ifaceKind === 'ChatInterface') {
    const info = extractBindingArgs(node.arguments, 0, -1)
    return { cbName: info.callbackName, count: 2 + info.inputCount, fallback: true, refs: info.componentRefs }
  }
  if (ifaceKind === 'Interface') {
    const info = extractBindingArgs(node.arguments, 0, 1)
    return {
      cbName: info.callbackName,
      count: info.inputCount,
      fallback: !info.hasExplicitInputs,
      refs: info.componentRefs,
    }
  }
  if (isGradioOnCall(node, importCtx)) {
    const info = extractBindingArgs(node.arguments, 1, 2)
    return {
      cbName: info.callbackName,
      count: info.inputCount,
      fallback: !info.hasExplicitInputs,
      refs: info.componentRefs,
    }
  }
  if (isComponentEventCall(node)) {
    const info = extractBindingArgs(node.arguments, 0, 1)
    return {
      cbName: info.callbackName,
      count: info.inputCount,
      fallback: !info.hasExplicitInputs,
      refs: info.componentRefs,
    }
  }
  return null
}

interface GradioCollectState {
  filename: string
  shortFileName: string
  importCtx: GradioImportContext
  funcDefs: Map<string, any[]>
  componentMap: Map<string, LineSpan>
  dedupSet: Set<string>
  entryPoints: any[]
  entryPointSources: any[]
}

/**
 * 追加事件绑定位置关联的组件级污点源规则
 * @param st 文件级收集状态
 * @param refs 组件引用列表
 * @param locNode 关联行号节点
 */
function appendGradioCompSources(st: GradioCollectState, refs: GradioInputRef[], locNode: any): void {
  const loc = { lineStart: locNode?.loc?.start?.line || 0, lineEnd: locNode?.loc?.end?.line || 0 }
  const compRules = generateComponentSourceRules(refs, st.componentMap, st.filename, loc)
  if (compRules.length > 0) st.entryPointSources.push(...compRules)
}

/**
 * 处理带有 @gr.on 或 @btn.click 装饰器的函数定义节点
 * @param node FunctionDefinition 节点
 * @param st 文件级收集状态
 */
function processDecoratedGradioFunc(node: any, st: GradioCollectState): void {
  const decorators = node._meta?.decorators
  if (!Array.isArray(decorators)) return
  for (const dec of decorators) {
    const decArgs = matchGradioDecoratorArgs(dec, st.importCtx)
    if (decArgs) {
      const info = extractBindingArgs(decArgs, -1, -1)
      registerGradioCallbackNode(
        node,
        info.inputCount,
        !info.hasExplicitInputs,
        st.filename,
        st.shortFileName,
        st.dedupSet,
        st.entryPoints,
        st.entryPointSources
      )
      appendGradioCompSources(st, info.componentRefs, dec)
      return
    }
  }
}

/**
 * 处理 CallExpression 类型的 Gradio 入口绑定节点
 * @param node CallExpression 节点
 * @param st 文件级收集状态
 */
function processGradioCallExpr(node: any, st: GradioCollectState): void {
  if (!Array.isArray(node.arguments)) return
  const bound = resolveGradioCallBinding(node, st.importCtx)
  const candidates = bound?.cbName ? st.funcDefs.get(bound.cbName) : undefined
  if (!bound || !candidates || candidates.length === 0) return
  registerGradioCallbackNode(
    candidates[0],
    bound.count,
    bound.fallback,
    st.filename,
    st.shortFileName,
    st.dedupSet,
    st.entryPoints,
    st.entryPointSources
  )
  appendGradioCompSources(st, bound.refs, node)
}

/**
 * 处理单个文件内的全部 Gradio 事件绑定、Interface/ChatInterface 与 @gr.on 装饰器入口
 * @param filename 完整文件路径
 * @param body AST 顶层语句数组
 * @param dir 扫描根目录
 * @param gradioEntryPointArray 输出入口数组
 * @param gradioEntryPointSourceArray 输出污点源数组
 */
function collectSingleFileGradioEntries(
  filename: string,
  body: any[],
  dir: string,
  gradioEntryPointArray: any[],
  gradioEntryPointSourceArray: any[]
): void {
  const shortFileName = extractRelativePath(filename, dir)
  const importCtx = buildGradioImportContext(body, shortFileName)
  if (!importCtx.hasGradio) return

  const st: GradioCollectState = {
    filename,
    shortFileName,
    importCtx,
    funcDefs: collectAllFunctionDefinitions(body),
    componentMap: collectGradioComponentDefinitions(body, importCtx),
    dedupSet: new Set<string>(),
    entryPoints: gradioEntryPointArray,
    entryPointSources: gradioEntryPointSourceArray,
  }

  const visit = (node: any, depth: number): void => {
    if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH) return
    if (Array.isArray(node)) {
      for (const c of node) visit(c, depth + 1)
      return
    }
    if (node.type === 'FunctionDefinition') {
      processDecoratedGradioFunc(node, st)
    } else if (node.type === 'CallExpression') {
      processGradioCallExpr(node, st)
    }
    walkGradioChildren(node, depth, visit)
  }

  visit(body, 0)
}

/**
 * 预收集 Python Gradio 框架的所有事件回调、Interface/ChatInterface 与 @gr.on 入口及污点源
 * @param filenameAstObj 文件名到 AST 根节点映射
 * @param dir 扫描根目录
 * @returns {*} gradioEntryPointArray 与 gradioEntryPointSourceArray
 */
function findGradioEntryPointAndSource(
  filenameAstObj: Record<string, any>,
  dir: string
): { gradioEntryPointArray: any[]; gradioEntryPointSourceArray: any[] } {
  const gradioEntryPointArray: any[] = []
  const gradioEntryPointSourceArray: any[] = []

  for (const filename of Object.keys(filenameAstObj || {})) {
    const body = filenameAstObj[filename]?.body
    if (Array.isArray(body)) {
      collectSingleFileGradioEntries(filename, body, dir, gradioEntryPointArray, gradioEntryPointSourceArray)
    }
  }

  return { gradioEntryPointArray, gradioEntryPointSourceArray }
}

export = {
  findGradioEntryPointAndSource,
}
