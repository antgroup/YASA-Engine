/* eslint-disable @typescript-eslint/no-require-imports, import/no-commonjs */
import path from 'path'

const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const Config = require('../../../../../config')
const { extractRelativePath } = require('../../../../../util/file-util')

const NESTJS_PACKAGES = new Set<string>([
  '@nestjs/common',
  '@nestjs/core',
  '@nestjs/graphql',
  '@nestjs/websockets',
  '@nestjs/microservices',
  '@nestjs/platform-express',
  '@nestjs/platform-fastify',
])

const HTTP_METHOD_DECORATORS = new Set<string>([
  'Get',
  'Post',
  'Put',
  'Delete',
  'Patch',
  'Options',
  'Head',
  'All',
  'Sse',
])

const GRAPHQL_METHOD_DECORATORS = new Set<string>(['Query', 'Mutation', 'Subscription', 'ResolveField'])

const WS_METHOD_DECORATORS = new Set<string>(['SubscribeMessage'])

const RPC_METHOD_DECORATORS = new Set<string>(['MessagePattern', 'EventPattern', 'GrpcMethod', 'GrpcStreamMethod'])

const ALL_TAINT_PARAM_DECORATORS = new Set<string>([
  'Body',
  'Query',
  'Param',
  'Headers',
  'Req',
  'Request',
  'Ip',
  'HostParam',
  'UploadedFile',
  'UploadedFiles',
  'Session',
  'Args',
  'Context',
  'Root',
  'Parent',
  'MessageBody',
  'ConnectedSocket',
  'Payload',
  'Ctx',
])

const NON_TAINT_PARAM_DECORATORS = new Set<string>(['Res', 'Response', 'Next'])

export interface NestDecoratorOrigin {
  canonical: string
  pkg: string
}

export interface FileNestImports {
  decorators: Map<string, NestDecoratorOrigin>
  namespaces: Map<string, string>
  relativeImports: Map<string, { source: string; importedName: string }>
}

export interface NestTaintSourceSpec {
  path: string
  scopeFile: string
  scopeFunc: string
  locStart: number
  locEnd: number
  kind?: string
}

export interface NestCollectionStats {
  http: number
  graphql: number
  websocket: number
  rpc: number
  lifecycle: number
  sources: number
}

export interface NestCollectionResult {
  entryPoints: any[]
  taintSources: NestTaintSourceSpec[]
  stats: NestCollectionStats
}

interface ParsedClassContext {
  filePath: string
  astNode: any
  classNode: any
  className: string
  imports: FileNestImports
  moduleScope: any
  sourceLines: string[]
}

/**
 * 将路径分隔符统一为 POSIX 正斜杠
 * @param filePath - 原始文件路径
 * @returns {string} POSIX 风格路径
 */
function toPosixPath(filePath: string): string {
  return filePath.replace(/\\/g, '/')
}

/**
 * 判断模块名是否属于 NestJS 官方包集合
 * @param moduleName - 导入模块路径
 * @returns {boolean} 是否为受信任的 NestJS 包
 */
function isNestjsPackage(moduleName: string): boolean {
  if (NESTJS_PACKAGES.has(moduleName)) return true
  return moduleName.startsWith('@nestjs/common/') || moduleName.startsWith('@nestjs/graphql/')
}

/**
 * 提取单个字符串字面量参数值
 * @param node - AST 节点
 * @returns {string | null} 字符串字面量值或 null
 */
function getStringLiteralValue(node: any): string | null {
  if (!node || typeof node !== 'object') return null
  if (node.type === 'Literal' && typeof node.value === 'string') {
    return node.value
  }
  return null
}

/**
 * 从 CommonJS 导入调用节点提取模块名
 * @param node - AST 节点
 * @returns {string | null} 模块名或 null
 */
function extractRequireModuleName(node: any): string | null {
  if (!node || node.type !== 'CallExpression') return null
  if (node.callee?.type !== 'Identifier' || node.callee.name !== 'require') return null
  const firstArg = Array.isArray(node.arguments) ? node.arguments[0] : null
  return getStringLiteralValue(firstArg)
}

/**
 * 记录单个具名导入绑定到 FileNestImports
 * @param localName - 本地标识符名
 * @param importedName - 原始导出名
 * @param source - 模块来源
 * @param result - 目标导入表
 */
function recordNamedImport(localName: string, importedName: string, source: string, result: FileNestImports): void {
  if (isNestjsPackage(source)) {
    result.decorators.set(localName, { canonical: importedName, pkg: source })
  } else if (source.startsWith('.')) {
    result.relativeImports.set(localName, { source, importedName })
  }
}

/**
 * 记录模块命名空间导入绑定
 * @param localName - 本地标识符名
 * @param source - 模块来源
 * @param tempSourceMap - 临时变量到模块来源的映射
 * @param result - 目标导入表
 */
function recordNamespaceSource(
  localName: string,
  source: string,
  tempSourceMap: Map<string, string>,
  result: FileNestImports
): void {
  tempSourceMap.set(localName, source)
  if (isNestjsPackage(source)) {
    result.namespaces.set(localName, source)
  }
}

/**
 * 处理单条导入变量声明节点
 * @param expr - VariableDeclaration AST 节点
 * @param tempSourceMap - 临时变量到模块来源映射
 * @param result - 目标导入表
 */
function processSingleImportDecl(expr: any, tempSourceMap: Map<string, string>, result: FileNestImports): void {
  if (expr?.type !== 'VariableDeclaration' || !expr.id?.name || !expr.init) return
  const localName: string = expr.id.name
  const { init } = expr

  if (init.type === 'ImportExpression') {
    const source = getStringLiteralValue(init.from)
    if (source) recordNamespaceSource(localName, source, tempSourceMap, result)
    return
  }

  const reqSource = extractRequireModuleName(init)
  if (reqSource) {
    recordNamespaceSource(localName, reqSource, tempSourceMap, result)
    return
  }

  if (init.type === 'Identifier' && init.name && tempSourceMap.has(init.name)) {
    const source = tempSourceMap.get(init.name)!
    recordNamespaceSource(localName, source, tempSourceMap, result)
    return
  }

  if (init.type === 'MemberAccess' && init.object?.type === 'Identifier' && init.property?.name) {
    const source = tempSourceMap.get(init.object.name)
    if (source) {
      recordNamedImport(localName, init.property.name, source, result)
    }
  }
}

/**
 * 处理 Sequence 形态的 ESM/CJS 导入解构声明
 * @param expressions - Sequence.expressions 数组
 * @param result - 目标导入表
 */
function collectSequenceImports(expressions: any[], result: FileNestImports): void {
  const tempSourceMap = new Map<string, string>()
  for (const expr of expressions) {
    processSingleImportDecl(expr, tempSourceMap, result)
  }
}

/**
 * 扫描 CompileUnit 中的所有 NestJS 导入与相对导入，构建装饰器溯源表
 * @param compileUnit - CompileUnit AST 节点
 * @returns {FileNestImports} 文件级导入溯源表
 */
function collectFileNestImports(compileUnit: any): FileNestImports {
  const result: FileNestImports = {
    decorators: new Map(),
    namespaces: new Map(),
    relativeImports: new Map(),
  }
  const body = Array.isArray(compileUnit?.body) ? compileUnit.body : []

  for (const stmt of body) {
    if (!stmt || typeof stmt !== 'object') continue
    if (stmt.type === 'Sequence' && Array.isArray(stmt.expressions)) {
      collectSequenceImports(stmt.expressions, result)
    } else if (stmt.type === 'VariableDeclaration') {
      collectSequenceImports([stmt], result)
    }
  }

  return result
}

/**
 * 解析装饰器节点对应的 NestJS 规范名称与包来源
 * @param decoratorNode - 装饰器 AST 节点
 * @param imports - 当前文件的 NestJS 导入表
 * @returns {NestDecoratorOrigin | null} 规范装饰器来源，非 NestJS 装饰器返回 null
 */
function resolveNestDecorator(decoratorNode: any, imports: FileNestImports): NestDecoratorOrigin | null {
  if (!decoratorNode || typeof decoratorNode !== 'object') return null
  const target = decoratorNode.type === 'CallExpression' ? decoratorNode.callee : decoratorNode
  if (!target) return null

  if (target.type === 'Identifier' && target.name) {
    return imports.decorators.get(target.name) || null
  }
  if (target.type === 'MemberAccess' && target.object?.type === 'Identifier' && target.property?.name) {
    const pkg = imports.namespaces.get(target.object.name)
    if (pkg) {
      return { canonical: target.property.name, pkg }
    }
  }
  return null
}

/**
 * 提取装饰器节点的本地标识符名（用于自定义参数装饰器匹配）
 * @param decoratorNode - 装饰器 AST 节点
 * @returns {string | null} 装饰器本地标识符名
 */
function extractDecoratorLocalName(decoratorNode: any): string | null {
  if (!decoratorNode || typeof decoratorNode !== 'object') return null
  const target = decoratorNode.type === 'CallExpression' ? decoratorNode.callee : decoratorNode
  if (target?.type === 'Identifier' && target.name) {
    return target.name
  }
  return null
}

/**
 * 将相对导入路径解析为项目中已加载文件的规范化 POSIX 路径
 * @param fromFile - 发起导入的源文件路径
 * @param relativeSpec - 相对导入路径
 * @param knownPosixFiles - 项目已加载文件的 POSIX 路径集合
 * @returns {string | null} 解析命中的 POSIX 文件路径或 null
 */
function resolveRelativeFilePath(fromFile: string, relativeSpec: string, knownPosixFiles: Set<string>): string | null {
  const baseDir = path.dirname(fromFile)
  const resolvedBase = toPosixPath(path.resolve(baseDir, relativeSpec))
  const candidates = [
    resolvedBase,
    `${resolvedBase}.ts`,
    `${resolvedBase}.tsx`,
    `${resolvedBase}.js`,
    `${resolvedBase}.mjs`,
    `${resolvedBase}.cjs`,
    `${resolvedBase}/index.ts`,
    `${resolvedBase}/index.tsx`,
    `${resolvedBase}/index.js`,
  ]
  for (const candidate of candidates) {
    if (knownPosixFiles.has(candidate)) {
      return candidate
    }
  }
  return null
}

/**
 * 检查变量初始化表达式是否为来自 @nestjs/common 的 createParamDecorator 调用
 * @param initNode - 变量初始化表达式节点
 * @param imports - 文件导入溯源表
 * @returns {boolean} 是否为 createParamDecorator 工厂调用
 */
function isCreateParamDecoratorCall(initNode: any, imports: FileNestImports): boolean {
  if (!initNode || initNode.type !== 'CallExpression') return false
  const origin = resolveNestDecorator(initNode, imports)
  return origin !== null && origin.canonical === 'createParamDecorator'
}

/**
 * 收集单个文件内通过 createParamDecorator 定义的自定义参数装饰器名称
 * @param compileUnit - CompileUnit AST 节点
 * @param imports - 文件导入溯源表
 * @returns {Set<string>} 该文件定义的自定义参数装饰器名称集合
 */
function collectFileCustomParamDecorators(compileUnit: any, imports: FileNestImports): Set<string> {
  const names = new Set<string>()
  const body = Array.isArray(compileUnit?.body) ? compileUnit.body : []
  const inspectStmt = (stmt: any): void => {
    if (!stmt || typeof stmt !== 'object') return
    if (stmt.type === 'VariableDeclaration' && stmt.id?.name && isCreateParamDecoratorCall(stmt.init, imports)) {
      names.add(stmt.id.name)
    } else if (stmt.type === 'ExportStatement' && stmt.argument) {
      inspectStmt(stmt.argument)
    } else if (stmt.type === 'Sequence' && Array.isArray(stmt.expressions)) {
      stmt.expressions.forEach((expr: any) => inspectStmt(expr))
    }
  }
  body.forEach((stmt: any) => inspectStmt(stmt))
  return names
}

/**
 * 收集项目所有文件中导出的自定义参数装饰器集合
 * @param fileAstMap - 文件路径到 CompileUnit AST 的映射
 * @param fileImportsMap - 文件路径到导入溯源表的映射
 * @returns {Set<string>} 全局自定义参数装饰器键集合
 */
function collectProjectCustomParamDecorators(
  fileAstMap: Map<string, any>,
  fileImportsMap: Map<string, FileNestImports>
): Set<string> {
  const customKeys = new Set<string>()
  for (const [filePath, ast] of fileAstMap.entries()) {
    const imports = fileImportsMap.get(filePath)
    if (!imports) continue
    const localNames = collectFileCustomParamDecorators(ast, imports)
    const posixFile = toPosixPath(filePath)
    for (const name of localNames) {
      customKeys.add(`${posixFile}::${name}`)
    }
  }
  return customKeys
}

/**
 * 判断参数装饰器是否命中自定义 createParamDecorator 装饰器
 * @param decoratorNode - 装饰器 AST 节点
 * @param filePath - 当前文件路径
 * @param imports - 当前文件导入表
 * @param customDecoratorKeys - 项目级自定义装饰器键集合
 * @param knownPosixFiles - 项目文件 POSIX 路径集合
 * @returns {boolean} 是否为已验证的自定义参数装饰器
 */
function isVerifiedCustomParamDecorator(
  decoratorNode: any,
  filePath: string,
  imports: FileNestImports,
  customDecoratorKeys: Set<string>,
  knownPosixFiles: Set<string>
): boolean {
  const localName = extractDecoratorLocalName(decoratorNode)
  if (!localName) return false

  const selfKey = `${toPosixPath(filePath)}::${localName}`
  if (customDecoratorKeys.has(selfKey)) return true

  const relImport = imports.relativeImports.get(localName)
  if (!relImport) return false
  const targetFile = resolveRelativeFilePath(filePath, relImport.source, knownPosixFiles)
  if (!targetFile) return false
  return customDecoratorKeys.has(`${targetFile}::${relImport.importedName}`)
}

/**
 * 递归提取节点及其 ExportStatement/Sequence 子节点中的 ClassDefinition
 * @param node - AST 节点
 * @param seen - 去重集合
 * @param classes - 输出数组
 */
function collectClassNodeRecursive(node: any, seen: Set<string>, classes: any[]): void {
  if (!node || typeof node !== 'object') return
  if (node.type === 'ClassDefinition') {
    const key = `${node.id?.name || ''}:${node.loc?.start?.line ?? -1}`
    if (!seen.has(key)) {
      seen.add(key)
      classes.push(node)
    }
    return
  }
  if (node.type === 'ExportStatement') {
    collectClassNodeRecursive(node.argument, seen, classes)
    return
  }
  if (node.type === 'Sequence' && Array.isArray(node.expressions)) {
    for (const expr of node.expressions) {
      collectClassNodeRecursive(expr, seen, classes)
    }
  }
}

/**
 * 从 CompileUnit 中提取去重后的全部顶层 ClassDefinition 节点
 * @param compileUnit - CompileUnit AST 节点
 * @returns {any[]} 去重后的 ClassDefinition 节点数组
 */
function extractClassDefinitions(compileUnit: any): any[] {
  const classes: any[] = []
  const seen = new Set<string>()
  const body = Array.isArray(compileUnit?.body) ? compileUnit.body : []
  for (const stmt of body) {
    collectClassNodeRecursive(stmt, seen, classes)
  }
  return classes
}

/**
 * 从作用域中按名称读取成员符号（兼容 members Map 与 UUID 字段引用）
 * @param scope - 符号作用域对象
 * @param name - 成员名
 * @returns {any} 成员符号或 undefined
 */
function getScopeMember(scope: any, name: string): any {
  if (!scope) return undefined
  if (typeof scope.getMemberValue === 'function') {
    return scope.getMemberValue(name)
  }
  return scope.value?.[name]
}

/**
 * 从模块作用域中解析指定类名的 class 符号对象
 * @param moduleScope - 模块导出或模块作用域对象
 * @param className - 类名
 * @returns {any | null} class 符号对象或 null
 */
function resolveClassScope(moduleScope: any, className: string): any | null {
  if (!moduleScope) return null
  const direct = getScopeMember(moduleScope, className)
  if (direct?.vtype === 'class') return direct

  const parentMatch = getScopeMember(moduleScope.parent, className)
  if (parentMatch?.vtype === 'class') return parentMatch

  const defaultExport = getScopeMember(moduleScope, 'default')
  if (defaultExport?.vtype === 'class' && defaultExport.ast?.node?.id?.name === className) {
    return defaultExport
  }
  return null
}

/**
 * 从源代码类声明行判断类是否实现指定 NestJS 接口
 * @param classNode - ClassDefinition AST 节点
 * @param sourceLines - 当前文件源码行数组
 * @param interfaceName - 目标接口名
 * @returns {boolean} 是否实现该接口
 */
function classImplementsInterface(classNode: any, sourceLines: string[], interfaceName: string): boolean {
  const startLine: number = classNode?.loc?.start?.line || 0
  if (startLine <= 0 || sourceLines.length === 0) return false
  const headerSlice = sourceLines
    .slice(Math.max(0, startLine - 1), Math.min(sourceLines.length, startLine + 4))
    .join(' ')
  const headerBeforeBrace = headerSlice.split('{')[0] || ''
  const pattern = new RegExp(`\\bimplements\\b[^\\{]*\\b${interfaceName}\\b`)
  return pattern.test(headerBeforeBrace)
}

/**
 * 判断类上的 NestJS 角色装饰器集合
 * @param classNode - ClassDefinition AST 节点
 * @param imports - 当前文件导入表
 * @returns {Set<string>} 规范化类角色集合
 */
function getClassNestRoles(classNode: any, imports: FileNestImports): Set<string> {
  const roles = new Set<string>()
  const decorators = Array.isArray(classNode?._meta?.decorators) ? classNode._meta.decorators : []
  for (const dec of decorators) {
    const origin = resolveNestDecorator(dec, imports)
    if (origin) {
      roles.add(origin.canonical)
    }
  }
  return roles
}

/**
 * 根据方法装饰器判定 NestJS 入口协议类型
 * @param methodNode - FunctionDefinition AST 节点
 * @param classRoles - 所属类的 NestJS 角色集合
 * @param imports - 当前文件导入表
 * @returns {string | null} 入口属性名（HTTP/GraphQL/WebSocket/RPC）或 null
 */
function classifyDecoratedHandlerMethod(methodNode: any, classRoles: Set<string>, imports: FileNestImports): string | null {
  const decorators = Array.isArray(methodNode?._meta?.decorators) ? methodNode._meta.decorators : []
  for (const dec of decorators) {
    const origin = resolveNestDecorator(dec, imports)
    if (!origin) continue
    if (HTTP_METHOD_DECORATORS.has(origin.canonical)) return 'HTTP'
    if (GRAPHQL_METHOD_DECORATORS.has(origin.canonical) && (classRoles.has('Resolver') || origin.pkg.includes('graphql'))) {
      return 'GraphQL'
    }
    if (WS_METHOD_DECORATORS.has(origin.canonical)) return 'WebSocket'
    if (RPC_METHOD_DECORATORS.has(origin.canonical)) return 'RPC'
  }
  return null
}

/**
 * 判定 NestJS 生命周期组件入口方法（Middleware/Guard/Pipe/Interceptor）
 * @param methodName - 方法名
 * @param classNode - 所属 ClassDefinition AST 节点
 * @param classRoles - 所属类的 NestJS 角色集合
 * @param sourceLines - 源码行数组
 * @returns {string | null} 生命周期入口类型或 null
 */
function classifyLifecycleMethod(
  methodName: string,
  classNode: any,
  classRoles: Set<string>,
  sourceLines: string[]
): string | null {
  if (!classRoles.has('Injectable') && !classRoles.has('Catch')) return null
  const checks: Array<[string, string, string]> = [
    ['use', 'NestMiddleware', 'Middleware'],
    ['canActivate', 'CanActivate', 'Guard'],
    ['transform', 'PipeTransform', 'Pipe'],
    ['intercept', 'NestInterceptor', 'Interceptor'],
  ]
  for (const [expectedMethod, expectedIface, attr] of checks) {
    if (methodName === expectedMethod && classImplementsInterface(classNode, sourceLines, expectedIface)) {
      return attr
    }
  }
  return null
}

/**
 * 提取参数节点上的全部装饰器列表
 * @param paramNode - 方法参数 AST 节点
 * @returns {any[]} 装饰器节点列表
 */
function getParamDecorators(paramNode: any): any[] {
  const direct = Array.isArray(paramNode?._meta?.decorators) ? paramNode._meta.decorators : []
  const onId = Array.isArray(paramNode?.id?._meta?.decorators) ? paramNode.id._meta.decorators : []
  return [...direct, ...onId]
}

/**
 * 判断方法参数上的装饰器是否表示不可信外部输入 source
 * @param paramNode - 方法参数 VariableDeclaration AST 节点
 * @param ctx - 类上下文
 * @param customDecoratorKeys - 项目级自定义参数装饰器集合
 * @param knownPosixFiles - 项目文件 POSIX 路径集合
 * @returns {boolean} 该参数是否应标记为污点源
 */
function isTaintedParamByDecorator(
  paramNode: any,
  ctx: ParsedClassContext,
  customDecoratorKeys: Set<string>,
  knownPosixFiles: Set<string>
): boolean {
  const rawDecorators = getParamDecorators(paramNode)
  for (const dec of rawDecorators) {
    const origin = resolveNestDecorator(dec, ctx.imports)
    if (origin) {
      if (NON_TAINT_PARAM_DECORATORS.has(origin.canonical)) continue
      if (ALL_TAINT_PARAM_DECORATORS.has(origin.canonical)) return true
    }
    if (isVerifiedCustomParamDecorator(dec, ctx.filePath, ctx.imports, customDecoratorKeys, knownPosixFiles)) {
      return true
    }
  }
  return false
}

/**
 * 为单条方法参数构造污点源配置（若不符合条件返回 null）
 * @param param - 参数节点
 * @param idx - 参数下标
 * @param methodNode - 所属方法节点
 * @param attribute - 入口协议类型
 * @param ctx - 类上下文
 * @param customDecoratorKeys - 自定义装饰器集合
 * @param knownPosixFiles - 项目 POSIX 路径集合
 * @returns {NestTaintSourceSpec | null} 参数污点源或 null
 */
function buildSingleParamSource(
  param: any,
  idx: number,
  methodNode: any,
  attribute: string,
  ctx: ParsedClassContext,
  customDecoratorKeys: Set<string>,
  knownPosixFiles: Set<string>
): NestTaintSourceSpec | null {
  const paramName: string | undefined = param?.id?.name
  if (!paramName) return null

  const isLifecycleTainted = (attribute === 'Middleware' || attribute === 'Pipe') && idx === 0
  if (!isLifecycleTainted && !isTaintedParamByDecorator(param, ctx, customDecoratorKeys, knownPosixFiles)) {
    return null
  }

  const locStart = param?.id?.loc?.start?.line ?? param?.loc?.start?.line ?? methodNode?.loc?.start?.line
  const locEnd = param?.id?.loc?.end?.line ?? param?.loc?.end?.line ?? methodNode?.loc?.end?.line
  if (typeof locStart !== 'number' || typeof locEnd !== 'number') return null

  return {
    path: paramName,
    scopeFile: methodNode?.loc?.sourcefile || ctx.filePath,
    scopeFunc: methodNode?.id?.name || '',
    locStart,
    locEnd,
  }
}

/**
 * 为已识别的 NestJS 入口方法收集参数级污点源配置
 * @param methodNode - FunctionDefinition AST 节点
 * @param attribute - 入口协议类型
 * @param ctx - 类上下文
 * @param customDecoratorKeys - 自定义参数装饰器键集合
 * @param knownPosixFiles - 项目 POSIX 路径集合
 * @returns {NestTaintSourceSpec[]} 参数污点源配置列表
 */
function collectMethodParamSources(
  methodNode: any,
  attribute: string,
  ctx: ParsedClassContext,
  customDecoratorKeys: Set<string>,
  knownPosixFiles: Set<string>
): NestTaintSourceSpec[] {
  const sources: NestTaintSourceSpec[] = []
  const params = Array.isArray(methodNode?.parameters) ? methodNode.parameters : []

  for (let idx = 0; idx < params.length; idx++) {
    const spec = buildSingleParamSource(params[idx], idx, methodNode, attribute, ctx, customDecoratorKeys, knownPosixFiles)
    if (spec) sources.push(spec)
  }
  return sources
}

/**
 * 累加协议入口统计计数
 * @param stats - 统计对象
 * @param attribute - 入口协议类型
 */
function incrementProtocolStat(stats: NestCollectionStats, attribute: string): void {
  if (attribute === 'HTTP') stats.http += 1
  else if (attribute === 'GraphQL') stats.graphql += 1
  else if (attribute === 'WebSocket') stats.websocket += 1
  else if (attribute === 'RPC') stats.rpc += 1
  else stats.lifecycle += 1
}

/**
 * 构造单条 NestJS 方法入口对象
 * @param classScope - 类作用域符号
 * @param methodFclos - 方法闭包符号
 * @param className - 类名
 * @param methodName - 方法名
 * @param relativeFilePath - 相对路径
 * @param attribute - 协议属性
 * @returns {any} EntryPoint 实例
 */
function createNestEntryPoint(
  classScope: any,
  methodFclos: any,
  className: string,
  methodName: string,
  relativeFilePath: string,
  attribute: string
): any {
  const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
  entryPoint.scopeVal = classScope
  entryPoint.entryPointSymVal = methodFclos
  entryPoint.functionName = methodName
  entryPoint.funcReceiverType = className
  entryPoint.filePath = relativeFilePath
  entryPoint.attribute = attribute
  entryPoint.argValues = []
  return entryPoint
}

/**
 * 处理单个类成员函数，若为 NestJS 入口则登记入口点与参数污点源
 * @param member - 类成员 AST 节点
 * @param classScope - 类符号作用域
 * @param classRoles - 类 NestJS 角色集合
 * @param relativeFilePath - 规范化相对文件路径
 * @param ctx - 类上下文
 * @param customDecoratorKeys - 自定义参数装饰器集合
 * @param knownPosixFiles - 项目 POSIX 路径集合
 * @param result - 聚合结果容器
 */
function processNestClassMember(
  member: any,
  classScope: any,
  classRoles: Set<string>,
  relativeFilePath: string,
  ctx: ParsedClassContext,
  customDecoratorKeys: Set<string>,
  knownPosixFiles: Set<string>,
  result: NestCollectionResult
): void {
  if (member?.type !== 'FunctionDefinition' || !member.id?.name) return
  const methodName: string = member.id.name
  if (member._meta?.isConstructor || methodName === 'constructor') return

  const attribute =
    classifyDecoratedHandlerMethod(member, classRoles, ctx.imports) ||
    classifyLifecycleMethod(methodName, ctx.classNode, classRoles, ctx.sourceLines)
  if (!attribute) return

  const methodFclos = getScopeMember(classScope, methodName)
  if (methodFclos?.vtype !== 'fclos') return

  result.entryPoints.push(
    createNestEntryPoint(classScope, methodFclos, ctx.className, methodName, relativeFilePath, attribute)
  )
  incrementProtocolStat(result.stats, attribute)

  const methodSources = collectMethodParamSources(member, attribute, ctx, customDecoratorKeys, knownPosixFiles)
  if (methodSources.length > 0) {
    result.taintSources.push(...methodSources)
    result.stats.sources += methodSources.length
  }
}

/**
 * 扫描单个 NestJS 类，收集所有入口方法与参数污点源
 * @param ctx - 类上下文
 * @param customDecoratorKeys - 自定义参数装饰器集合
 * @param knownPosixFiles - 项目 POSIX 路径集合
 * @param result - 聚合结果容器
 */
function collectFromNestClass(
  ctx: ParsedClassContext,
  customDecoratorKeys: Set<string>,
  knownPosixFiles: Set<string>,
  result: NestCollectionResult
): void {
  const classRoles = getClassNestRoles(ctx.classNode, ctx.imports)
  if (classRoles.size === 0) return

  const classScope = resolveClassScope(ctx.moduleScope, ctx.className)
  if (!classScope) return

  const members = Array.isArray(ctx.classNode.body) ? ctx.classNode.body : []
  const relativeFilePath = toPosixPath(extractRelativePath(ctx.filePath, Config.maindir) || ctx.filePath)

  for (const member of members) {
    processNestClassMember(
      member,
      classScope,
      classRoles,
      relativeFilePath,
      ctx,
      customDecoratorKeys,
      knownPosixFiles,
      result
    )
  }
}

/**
 * 将模块表中的 CompileUnit AST 补充到文件 AST 映射中
 * @param modMembers - topScope.context.modules.members Map
 * @param fileAstMap - 目标映射表
 */
function appendModuleAstEntries(modMembers: any, fileAstMap: Map<string, any>): void {
  if (!modMembers || typeof modMembers.entries !== 'function') return
  for (const [filePath, modVal] of modMembers.entries()) {
    if (fileAstMap.has(filePath)) continue
    const astNode = modVal?.ast?.node || modVal?.ast
    if (astNode?.type === 'CompileUnit') {
      fileAstMap.set(filePath, astNode)
    }
  }
}

/**
 * 从 analyzer 中提取已加载文件的 AST 映射
 * @param analyzer - JavaScriptAnalyzer 实例
 * @returns {Map<string, any>} 文件路径到 CompileUnit AST 的映射
 */
function buildFileAstMap(analyzer: any): Map<string, any> {
  const fileAstMap = new Map<string, any>()
  const fileManager = analyzer?.fileManager || {}
  for (const filePath of Object.keys(fileManager)) {
    const entry = fileManager[filePath]
    const astNode = entry?.astNode || analyzer?.symbolTable?.get?.(entry?.uuid)?.ast?.node
    if (astNode?.type === 'CompileUnit') {
      fileAstMap.set(filePath, astNode)
    }
  }
  appendModuleAstEntries(analyzer?.topScope?.context?.modules?.members, fileAstMap)
  return fileAstMap
}

/**
 * 采集项目中所有 NestJS 入口点与参数污点源
 * @param analyzer - JavaScriptAnalyzer 实例
 * @returns {NestCollectionResult} 采集到的入口点、污点源及统计信息
 */
function collectNestjsEntryPointsAndSources(analyzer: any): NestCollectionResult {
  const result: NestCollectionResult = {
    entryPoints: [],
    taintSources: [],
    stats: { http: 0, graphql: 0, websocket: 0, rpc: 0, lifecycle: 0, sources: 0 },
  }
  const fileAstMap = buildFileAstMap(analyzer)
  if (fileAstMap.size === 0) return result

  const fileImportsMap = new Map<string, FileNestImports>()
  const knownPosixFiles = new Set<string>()
  for (const [filePath, astNode] of fileAstMap.entries()) {
    knownPosixFiles.add(toPosixPath(filePath))
    fileImportsMap.set(filePath, collectFileNestImports(astNode))
  }

  const customDecoratorKeys = collectProjectCustomParamDecorators(fileAstMap, fileImportsMap)
  const modMembers = analyzer?.topScope?.context?.modules?.members

  for (const [filePath, astNode] of fileAstMap.entries()) {
    const imports = fileImportsMap.get(filePath)
    if (!imports || (imports.decorators.size === 0 && imports.namespaces.size === 0)) continue

    const moduleScope = modMembers?.get?.(filePath)
    if (!moduleScope) continue

    const sourceLines: string[] = analyzer?.sourceCodeCache?.get?.(filePath) || []
    for (const classNode of extractClassDefinitions(astNode)) {
      const className: string | undefined = classNode?.id?.name
      if (!className) continue
      collectFromNestClass(
        { filePath, astNode, classNode, className, imports, moduleScope, sourceLines },
        customDecoratorKeys,
        knownPosixFiles,
        result
      )
    }
  }

  return result
}

export {
  collectFileNestImports,
  collectNestjsEntryPointsAndSources,
  extractClassDefinitions,
  resolveClassScope,
  resolveNestDecorator,
  resolveRelativeFilePath,
  toPosixPath,
}
