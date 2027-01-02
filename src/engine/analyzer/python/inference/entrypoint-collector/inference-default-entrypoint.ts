const { extractRelativePath } = require('../../../../../util/file-util')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const { entryPointAndSourceAtSameTime } = require('../../../../../config')
const { findSourceOfFuncParam } = require('../../common/entrypoint-collector/python-entrypoint-source')

const MAX_AST_DEPTH = 64

interface BindingState {
  moduleAliases: Map<string, string>
  symbolAliases: Map<string, string>
  shadowedNames: Set<string>
}

/**
 * 创建空的源码顺序绑定状态
 * @returns {BindingState} 绑定状态对象
 */
function createBindingState(): BindingState {
  return {
    moduleAliases: new Map<string, string>(),
    symbolAliases: new Map<string, string>(),
    shadowedNames: new Set<string>(),
  }
}

/**
 * 复制当前绑定状态快照，用于类体内独立追踪遮蔽关系
 * @param state 外层绑定状态
 * @returns {BindingState} 绑定状态快照
 */
function cloneBindingState(state: BindingState): BindingState {
  return {
    moduleAliases: new Map<string, string>(state.moduleAliases),
    symbolAliases: new Map<string, string>(state.symbolAliases),
    shadowedNames: new Set<string>(state.shadowedNames),
  }
}

/**
 * 判断名称是否为内建方法装饰器名（classmethod / staticmethod）
 * @param name 标识符名称
 * @returns {boolean} 是否为 classmethod 或 staticmethod
 */
function isBuiltinMethodDecoratorName(name: string): name is 'classmethod' | 'staticmethod' {
  return name === 'classmethod' || name === 'staticmethod'
}

/**
 * 判断模块路径是否为可信的 Maya / AI Studio 模块路径
 * @param modulePath 模块路径字符串
 * @returns {boolean} 是否为 maya / maya.* / aistudio / aistudio.*
 */
function isTrustedMayaModulePath(modulePath: string): boolean {
  return (
    modulePath === 'maya' ||
    modulePath.startsWith('maya.') ||
    modulePath === 'aistudio' ||
    modulePath.startsWith('aistudio.')
  )
}

/**
 * 判断模块路径是否为可追踪的可信模块路径（maya / aistudio / builtins）
 * @param modulePath 模块路径字符串
 * @returns {boolean} 是否可信
 */
function isTrustedModulePath(modulePath: string): boolean {
  return modulePath === 'builtins' || isTrustedMayaModulePath(modulePath)
}

/**
 * 清除已有可信绑定并标记该局部名称已被遮蔽
 * @param state 绑定状态
 * @param name 局部绑定名称
 */
function shadowBinding(state: BindingState, name: string): void {
  state.moduleAliases.delete(name)
  state.symbolAliases.delete(name)
  state.shadowedNames.add(name)
}

/**
 * 注册可信模块别名
 * @param state 绑定状态
 * @param localName 局部名称
 * @param modulePath 可信模块路径
 */
function setModuleAlias(state: BindingState, localName: string, modulePath: string): void {
  state.shadowedNames.delete(localName)
  state.symbolAliases.delete(localName)
  state.moduleAliases.set(localName, modulePath)
}

/**
 * 注册可信符号别名
 * @param state 绑定状态
 * @param localName 局部名称
 * @param symbolName 规范符号名
 */
function setSymbolAlias(state: BindingState, localName: string, symbolName: string): void {
  state.shadowedNames.delete(localName)
  state.moduleAliases.delete(localName)
  state.symbolAliases.set(localName, symbolName)
}

/**
 * 递归收集赋值左侧被重绑定的标识符名（带深度与路径级环保护）
 * @param target 赋值左侧 AST 节点
 * @param names 输出名称数组
 * @param depth 当前递归深度
 * @param visited 当前递归路径已访问节点集合
 */
function collectAssignedNames(target: any, names: string[], depth = 0, visited = new Set<any>()): void {
  if (!target || typeof target !== 'object' || depth >= MAX_AST_DEPTH || visited.has(target)) {
    return
  }
  if (target.type === 'Identifier' && typeof target.name === 'string' && target.name.length > 0) {
    names.push(target.name)
    return
  }
  if (!Array.isArray(target.elements)) {
    return
  }
  visited.add(target)
  try {
    for (const element of target.elements) {
      collectAssignedNames(element, names, depth + 1, visited)
    }
  } finally {
    visited.delete(target)
  }
}

/**
 * 处理无 from 的 import 语句（如 import maya、import aistudio.maya、import maya as m）
 * @param state 绑定状态
 * @param localName 局部绑定名称
 * @param imported imported AST 节点
 */
function applyPlainImport(state: BindingState, localName: string, imported: any): void {
  const importedPath = imported?.type === 'Literal' && typeof imported.value === 'string' ? imported.value : null
  if (!importedPath) {
    shadowBinding(state, localName)
    return
  }
  if (localName === importedPath && localName.includes('.')) {
    const rootName = localName.split('.')[0]
    if (isTrustedModulePath(rootName)) {
      setModuleAlias(state, rootName, rootName)
    } else {
      shadowBinding(state, rootName)
    }
    return
  }
  if (isTrustedModulePath(importedPath)) {
    setModuleAlias(state, localName, importedPath)
  } else {
    shadowBinding(state, localName)
  }
}

/**
 * 处理带 from 的 import 语句（如 from maya import MayaBaseHandler as MBH）
 * @param state 绑定状态
 * @param localName 局部绑定名称
 * @param from from AST 节点
 * @param imported imported AST 节点
 */
function applyFromImport(state: BindingState, localName: string, from: any, imported: any): void {
  const fromPath = from?.type === 'Literal' && typeof from.value === 'string' ? from.value : null
  const importedName = imported?.type === 'Identifier' && typeof imported.name === 'string' ? imported.name : null
  if (!fromPath || !importedName) {
    shadowBinding(state, localName)
    return
  }
  if (importedName === '*') {
    return
  }
  if (isTrustedMayaModulePath(fromPath) && importedName === 'MayaBaseHandler') {
    setSymbolAlias(state, localName, 'MayaBaseHandler')
    return
  }
  if (fromPath === 'builtins' && isBuiltinMethodDecoratorName(importedName)) {
    setSymbolAlias(state, localName, importedName)
    return
  }
  const fullPath = `${fromPath}.${importedName}`
  if (isTrustedModulePath(fullPath)) {
    setModuleAlias(state, localName, fullPath)
    return
  }
  shadowBinding(state, localName)
}

/**
 * 按 import 声明更新绑定状态
 * @param state 绑定状态
 * @param localName 局部绑定名称
 * @param importExpr ImportExpression AST 节点
 */
function applyImportBinding(state: BindingState, localName: string, importExpr: any): void {
  const { from, imported } = importExpr
  if (from === null || from === undefined) {
    applyPlainImport(state, localName, imported)
    return
  }
  applyFromImport(state, localName, from, imported)
}

/**
 * 读取标识符节点的字符串名称
 * @param node AST 节点
 * @returns {string | null} 标识符名称或 null
 */
function getIdentifierName(node: any): string | null {
  return node?.type === 'Identifier' && typeof node.name === 'string' && node.name.length > 0 ? node.name : null
}

/**
 * 处理变量声明节点：跳过无初始化表达式的裸类型注解，导入节点更新绑定，其余赋值遮蔽旧绑定
 * @param state 绑定状态
 * @param stmt VariableDeclaration AST 节点
 */
function updateVariableDeclarationBinding(state: BindingState, stmt: any): void {
  const localName = getIdentifierName(stmt.id)
  if (!localName || stmt.init === null || stmt.init === undefined) {
    return
  }
  if (stmt.init.type === 'ImportExpression') {
    applyImportBinding(state, localName, stmt.init)
  } else {
    shadowBinding(state, localName)
  }
}

/**
 * 按源码顺序根据单个语句更新绑定状态（支持 Sequence 链式/多目标赋值，跳过裸类型注解）
 * @param state 绑定状态
 * @param stmt AST 语句节点
 * @param depth 当前递归深度
 * @param visited 当前递归路径已访问节点集合
 */
function updateBindingsForStatement(state: BindingState, stmt: any, depth = 0, visited = new Set<any>()): void {
  if (!stmt || typeof stmt !== 'object' || depth >= MAX_AST_DEPTH || visited.has(stmt)) {
    return
  }
  if (stmt.type === 'Sequence' && Array.isArray(stmt.expressions)) {
    visited.add(stmt)
    try {
      stmt.expressions.forEach((expr: any) => updateBindingsForStatement(state, expr, depth + 1, visited))
    } finally {
      visited.delete(stmt)
    }
    return
  }
  if (stmt.type === 'VariableDeclaration') {
    updateVariableDeclarationBinding(state, stmt)
    return
  }
  if (stmt.type === 'AssignmentExpression') {
    const names: string[] = []
    collectAssignedNames(stmt.left, names)
    names.forEach((name) => shadowBinding(state, name))
    return
  }
  if (stmt.type === 'FunctionDefinition' || stmt.type === 'ClassDefinition') {
    const name = getIdentifierName(stmt.id)
    if (name) {
      shadowBinding(state, name)
    }
  }
}

/**
 * 提取非计算的 MemberAccess 链路（如 aistudio.maya.MayaBaseHandler），带深度与环保护
 * @param node AST 节点
 * @returns {string[] | null} 由根到末端的标识符名数组，无法提取时返回 null
 */
function extractMemberChain(node: any): string[] | null {
  const parts: string[] = []
  const visited = new Set<any>()
  let current = node
  let depth = 0
  while (current && current.type === 'MemberAccess') {
    if (
      depth >= MAX_AST_DEPTH ||
      visited.has(current) ||
      current.computed ||
      current.property?.type !== 'Identifier' ||
      !current.property.name
    ) {
      return null
    }
    visited.add(current)
    parts.unshift(current.property.name)
    current = current.object
    depth += 1
  }
  if (current?.type === 'Identifier' && typeof current.name === 'string' && current.name.length > 0) {
    parts.unshift(current.name)
    return parts
  }
  return null
}

/**
 * 解析标识符形态的内建装饰器引用
 * @param name 装饰器标识符名称
 * @param bindings 当前源码位置的绑定状态
 * @returns {'classmethod' | 'staticmethod' | null} 命中的内建装饰器名或 null
 */
function resolveIdentifierDecorator(name: string, bindings: BindingState): 'classmethod' | 'staticmethod' | null {
  const aliased = bindings.symbolAliases.get(name)
  if (aliased === 'classmethod' || aliased === 'staticmethod') {
    return aliased
  }
  if (bindings.shadowedNames.has(name)) {
    return null
  }
  return isBuiltinMethodDecoratorName(name) ? name : null
}

/**
 * 将装饰器 AST 解析为内建 classmethod / staticmethod 身份，排除调用形式、无关模块与被遮蔽名称
 * @param decorator 装饰器 AST 节点
 * @param bindings 当前源码位置的绑定状态
 * @returns {'classmethod' | 'staticmethod' | null} 命中的内建装饰器名或 null
 */
function resolveBuiltinDecorator(decorator: any, bindings: BindingState): 'classmethod' | 'staticmethod' | null {
  if (!decorator || typeof decorator !== 'object' || decorator.type === 'CallExpression') {
    return null
  }
  const identName = getIdentifierName(decorator)
  if (identName) {
    return resolveIdentifierDecorator(identName, bindings)
  }
  if (decorator.type !== 'MemberAccess') {
    return null
  }
  const chain = extractMemberChain(decorator)
  if (!chain || chain.length !== 2) {
    return null
  }
  const [root, member] = chain
  if (bindings.moduleAliases.get(root) !== 'builtins') {
    return null
  }
  return isBuiltinMethodDecoratorName(member) ? member : null
}

/**
 * 判断函数是否携带指定的内建装饰器
 * @param funcAst 函数定义 AST 节点
 * @param targetName 目标内建装饰器名称
 * @param bindings 当前源码位置的绑定状态
 * @returns {boolean} 是否命中装饰器
 */
function hasBuiltinDecorator(
  funcAst: any,
  targetName: 'classmethod' | 'staticmethod',
  bindings: BindingState
): boolean {
  const decorators = funcAst?._meta?.decorators
  if (!Array.isArray(decorators)) {
    return false
  }
  return decorators.some((decorator: any) => resolveBuiltinDecorator(decorator, bindings) === targetName)
}

/**
 * 计算方法首个业务输入参数索引：
 * - 内建 @staticmethod: 索引 0
 * - 内建 @classmethod: uast4py 会保留 cls 参数，跳过索引 0 取索引 1
 * - 实例方法: uast4py 默认剥离 self，但若 AST 仍保留首个参数为 self 则跳过取索引 1
 * @param funcAst 函数定义 AST 节点
 * @param bindings 当前源码位置的绑定状态
 * @returns {number[]} 需要标记为污点源的参数索引数组
 */
function getInputParamIndexArray(funcAst: any, bindings: BindingState): number[] {
  const params = Array.isArray(funcAst?.parameters) ? funcAst.parameters : []
  if (params.length === 0) {
    return []
  }
  if (hasBuiltinDecorator(funcAst, 'staticmethod', bindings)) {
    return [0]
  }
  if (hasBuiltinDecorator(funcAst, 'classmethod', bindings)) {
    return params.length > 1 ? [1] : []
  }
  const firstParam = params[0]
  if (
    firstParam?.type === 'VariableDeclaration' &&
    firstParam.id?.type === 'Identifier' &&
    firstParam.id.name === 'self'
  ) {
    return params.length > 1 ? [1] : []
  }
  return [0]
}

/**
 * 判断 Identifier 形态基类是否为可信 MayaBaseHandler
 * @param name 基类标识符名
 * @param bindings 当前源码位置的绑定状态
 * @returns {boolean} 是否命中可信基类
 */
function isTrustedMayaIdentifierSuper(name: string, bindings: BindingState): boolean {
  if (bindings.symbolAliases.get(name) === 'MayaBaseHandler') {
    return true
  }
  if (bindings.shadowedNames.has(name)) {
    return false
  }
  return name === 'MayaBaseHandler'
}

/**
 * 判断 MemberAccess 形态基类是否为可信 MayaBaseHandler
 * @param superCls 基类 AST 节点
 * @param bindings 当前源码位置的绑定状态
 * @returns {boolean} 是否命中可信基类
 */
function isTrustedMayaMemberSuper(superCls: any, bindings: BindingState): boolean {
  const chain = extractMemberChain(superCls)
  if (!chain || chain.length < 2 || chain[chain.length - 1] !== 'MayaBaseHandler') {
    return false
  }
  const rootModule = bindings.moduleAliases.get(chain[0])
  if (!rootModule || !isTrustedMayaModulePath(rootModule)) {
    return false
  }
  const parentModule = [rootModule, ...chain.slice(1, -1)].join('.')
  return isTrustedMayaModulePath(parentModule)
}

/**
 * 判断单个基类 AST 节点是否为可信的 MayaBaseHandler 引用
 * @param superCls 基类 AST 节点
 * @param bindings 当前源码位置的绑定状态
 * @returns {boolean} 是否命中可信 MayaBaseHandler
 */
function isTrustedMayaBaseSuper(superCls: any, bindings: BindingState): boolean {
  if (!superCls || typeof superCls !== 'object') {
    return false
  }
  if (typeof superCls.name === 'string' && (!superCls.type || superCls.type === 'Identifier')) {
    return isTrustedMayaIdentifierSuper(superCls.name, bindings)
  }
  if (superCls.type === 'MemberAccess') {
    return isTrustedMayaMemberSuper(superCls, bindings)
  }
  return false
}

/**
 * 判断类定义是否为 AI Studio Handler（UserHandler 或继承自可信 MayaBaseHandler）
 * @param classNode 类定义 AST 节点
 * @param bindings 当前源码位置的绑定状态
 * @returns {boolean} 是否命中 AI Studio Handler 类
 */
function isAiStudioHandlerClass(classNode: any, bindings: BindingState): boolean {
  if (classNode.id?.name === 'UserHandler') {
    return true
  }
  if (!Array.isArray(classNode.supers)) {
    return false
  }
  return classNode.supers.some((superCls: any) => isTrustedMayaBaseSuper(superCls, bindings))
}

/**
 * 注册单个命中方法的入口点与参数污点源
 * @param bodyObj 方法定义 AST 节点
 * @param methodName 目标方法名
 * @param filename 源文件路径
 * @param dir 项目根目录
 * @param classBindings 类体内当前源码位置的绑定状态
 * @param entryPointArray 入口点输出数组
 * @param sourceArray 污点源输出数组
 */
function registerMethodEntryPoint(
  bodyObj: any,
  methodName: string,
  filename: string,
  dir: string,
  classBindings: BindingState,
  entryPointArray: any[],
  sourceArray: any[]
): void {
  const shortFileName = extractRelativePath(filename, dir)
  const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
  entryPoint.filePath = shortFileName
  entryPoint.functionName = methodName
  entryPoint.attribute = 'inference'
  // 携带函数定义行号，用于精确匹配 overloaded 同名函数
  entryPoint.funcLocStart = bodyObj.loc?.start?.line as number | undefined
  entryPoint.funcLocEnd = bodyObj.loc?.end?.line as number | undefined
  entryPointArray.push(entryPoint)

  if (!entryPointAndSourceAtSameTime) {
    return
  }
  const paramIndexArray = getInputParamIndexArray(bodyObj, classBindings)
  if (paramIndexArray.length === 0) {
    return
  }
  const paramSourceArray = findSourceOfFuncParam(filename, methodName, bodyObj, paramIndexArray)
  if (paramSourceArray) {
    sourceArray.push(...paramSourceArray)
  }
}

/**
 * 按源码顺序收集匹配类中指定方法名的 inference 入口点与参数污点源
 * @param classNode 类定义 AST 节点
 * @param methodName 目标方法名
 * @param filename 源文件路径
 * @param dir 项目根目录
 * @param fileBindings 类定义所在源码位置的外层绑定状态
 * @param entryPointArray 入口点输出数组
 * @param sourceArray 污点源输出数组
 */
function collectClassMethodEntryPoints(
  classNode: any,
  methodName: string,
  filename: string,
  dir: string,
  fileBindings: BindingState,
  entryPointArray: any[],
  sourceArray: any[]
): void {
  const classBody = Array.isArray(classNode.body) ? classNode.body : []
  const classBindings = cloneBindingState(fileBindings)
  for (const bodyObj of classBody) {
    if (bodyObj?.type === 'FunctionDefinition' && bodyObj.id?.name === methodName) {
      registerMethodEntryPoint(bodyObj, methodName, filename, dir, classBindings, entryPointArray, sourceArray)
    }
    updateBindingsForStatement(classBindings, bodyObj)
  }
}

/**
 * 收集 AI Studio 模板（UserHandler / 可信 MayaBaseHandler 子类）的 predict_np 入口点与污点源
 * @param filenameAstObj 文件名到 AST 的映射
 * @param dir 项目根目录
 * @returns {{inferenceAiStudioTplEntryPointArray: any[], inferenceAiStudioTplEntryPointSourceArray: any[]}} AI Studio 入口点与污点源集合
 */
function findInferenceAiStudioTplEntryPointAndSource(filenameAstObj: Record<string, any>, dir: string) {
  const inferenceAiStudioTplEntryPointArray: any[] = []
  const inferenceAiStudioTplEntryPointSourceArray: any[] = []

  for (const filename in filenameAstObj) {
    const body = filenameAstObj[filename]?.body
    if (!Array.isArray(body)) {
      continue
    }
    const bindings = createBindingState()
    for (const obj of body) {
      if (obj?.type === 'ClassDefinition' && obj.body && isAiStudioHandlerClass(obj, bindings)) {
        collectClassMethodEntryPoints(
          obj,
          'predict_np',
          filename,
          dir,
          bindings,
          inferenceAiStudioTplEntryPointArray,
          inferenceAiStudioTplEntryPointSourceArray
        )
      }
      updateBindingsForStatement(bindings, obj)
    }
  }

  return { inferenceAiStudioTplEntryPointArray, inferenceAiStudioTplEntryPointSourceArray }
}

/**
 * 收集 Triton（TritonPythonModel）的 execute 入口点与污点源
 * @param filenameAstObj 文件名到 AST 的映射
 * @param dir 项目根目录
 * @returns {{inferenceTritonEntryPointArray: any[], inferenceTritonEntryPointSourceArray: any[]}} Triton 入口点与污点源集合
 */
function findInferenceTritonEntryPointAndSource(filenameAstObj: Record<string, any>, dir: string) {
  const inferenceTritonEntryPointArray: any[] = []
  const inferenceTritonEntryPointSourceArray: any[] = []

  for (const filename in filenameAstObj) {
    const body = filenameAstObj[filename]?.body
    if (!Array.isArray(body)) {
      continue
    }
    const bindings = createBindingState()
    for (const obj of body) {
      if (obj?.type === 'ClassDefinition' && obj.body && obj.id?.name === 'TritonPythonModel') {
        collectClassMethodEntryPoints(
          obj,
          'execute',
          filename,
          dir,
          bindings,
          inferenceTritonEntryPointArray,
          inferenceTritonEntryPointSourceArray
        )
      }
      updateBindingsForStatement(bindings, obj)
    }
  }

  return { inferenceTritonEntryPointArray, inferenceTritonEntryPointSourceArray }
}

export = {
  findInferenceAiStudioTplEntryPointAndSource,
  findInferenceTritonEntryPointAndSource,
}
