import {
  collectFileNestImports,
  extractClassDefinitions,
  resolveClassScope,
  resolveNestDecorator,
  resolveRelativeFilePath,
  toPosixPath,
} from './nestjs-entrypoint'

interface ClassIndexEntry {
  filePath: string
  posixFile: string
  className: string
  classNode: any
  classScope: any
  imports: any
  sourceLines: string[]
}

interface ProjectClassIndex {
  entries: ClassIndexEntry[]
  byFileAndName: Map<string, ClassIndexEntry>
  byName: Map<string, ClassIndexEntry[]>
  knownPosixFiles: Set<string>
}

interface DiDependency {
  fieldName: string
  typeName?: string
  injectToken?: string
}

export interface NestDiWireStats {
  classesInspected: number
  bindingsWired: number
  providerTokensResolved: number
}

/**
 * 从源码文本提取构造器参数列表字符串（兼容嵌套括号与泛型）
 * @param text - 从 constructor 关键字开始的源码切片
 * @returns {string} 括号内的参数列表文本
 */
function extractConstructorParamText(text: string): string {
  const ctorIdx = text.search(/\bconstructor\s*\(/)
  if (ctorIdx === -1) return ''
  const openParen = text.indexOf('(', ctorIdx)
  if (openParen === -1) return ''

  let depth = 0
  for (let i = openParen; i < text.length; i++) {
    const ch = text[i]
    if (ch === '(') depth += 1
    else if (ch === ')') {
      depth -= 1
      if (depth === 0) {
        return text.slice(openParen + 1, i)
      }
    }
  }
  return ''
}

/**
 * 按顶层逗号切分 TypeScript 参数列表（忽略括号与尖括号内的逗号）
 * @param paramText - 构造器参数列表原文
 * @returns {string[]} 切分后的单参数文本数组
 */
function splitTopLevelParams(paramText: string): string[] {
  const parts: string[] = []
  let depthParen = 0
  let depthAngle = 0
  let depthBrace = 0
  let start = 0

  for (let i = 0; i < paramText.length; i++) {
    const ch = paramText[i]
    if (ch === '(') depthParen += 1
    else if (ch === ')') depthParen = Math.max(0, depthParen - 1)
    else if (ch === '<') depthAngle += 1
    else if (ch === '>') depthAngle = Math.max(0, depthAngle - 1)
    else if (ch === '{') depthBrace += 1
    else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1)
    else if (ch === ',' && depthParen === 0 && depthAngle === 0 && depthBrace === 0) {
      parts.push(paramText.slice(start, i))
      start = i + 1
    }
  }
  const tail = paramText.slice(start).trim()
  if (tail) parts.push(tail)
  return parts
}

/**
 * 从单条 TypeScript 构造器参数文本提取 @Inject(token) 声明中的 token
 * @param rawParam - 单条参数源码文本
 * @returns {string | undefined} 提取到的 token 名或 undefined
 */
function extractInjectTokenFromRawParam(rawParam: string): string | undefined {
  const match = rawParam.match(/@(?:[A-Za-z_$][\w$]*\.)?Inject\s*\(\s*(?:['"]([^'"]+)['"]|([A-Za-z_$][\w$]*))\s*\)/)
  if (!match) return undefined
  return match[1] || match[2]
}

/**
 * 解析单条 TypeScript 构造器参数的字段名、依赖类型名与 @Inject token
 * @param rawParam - 单条参数源码文本
 * @returns {{ paramName: string; typeName: string; isPropertyParam: boolean; injectToken?: string } | null} 解析结果
 */
function parseTsConstructorParam(
  rawParam: string
): { paramName: string; typeName: string; isPropertyParam: boolean; injectToken?: string } | null {
  const injectToken = extractInjectTokenFromRawParam(rawParam)
  const cleaned = rawParam.replace(/@[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?(?:\s*\([^)]*\))?\s*/g, '').trim()
  const isPropertyParam = /\b(private|protected|public|readonly)\b/.test(cleaned)
  const withoutMods = cleaned.replace(/\b(private|protected|public|readonly|override)\b/g, '').trim()
  const match = withoutMods.match(/^([A-Za-z_$][\w$]*)\s*\??\s*:\s*([A-Za-z_$][\w$]*)/)
  if (!match) return null
  const result: { paramName: string; typeName: string; isPropertyParam: boolean; injectToken?: string } = {
    paramName: match[1],
    typeName: match[2],
    isPropertyParam,
  }
  if (injectToken) {
    result.injectToken = injectToken
  }
  return result
}

/**
 * 判断赋值表达式是否为 `this.<field> = <param>` 形态
 * @param node - AST 节点
 * @returns {{ fieldName: string; paramName: string } | null} 提取到的赋值对或 null
 */
function extractThisFieldAssignment(node: any): { fieldName: string; paramName: string } | null {
  if (node?.type !== 'AssignmentExpression') return null
  const isThisAccess =
    node.left?.type === 'MemberAccess' &&
    node.left.object?.type === 'ThisExpression' &&
    typeof node.left.property?.name === 'string'
  if (!isThisAccess) return null
  if (node.right?.type !== 'Identifier' || typeof node.right.name !== 'string') return null
  return { fieldName: node.left.property.name, paramName: node.right.name }
}

/**
 * 从构造器体 AST 中收集 `this.<field> = <param>` 赋值映射
 * @param ctorNode - constructor 的 FunctionDefinition AST 节点
 * @returns {Map<string, string>} 参数名到实例字段名的映射
 */
function collectConstructorThisAssignments(ctorNode: any): Map<string, string> {
  const paramToField = new Map<string, string>()
  const visit = (node: any): void => {
    if (!node || typeof node !== 'object') return
    if (Array.isArray(node)) {
      node.forEach((item) => visit(item))
      return
    }
    const pair = extractThisFieldAssignment(node)
    if (pair) {
      paramToField.set(pair.paramName, pair.fieldName)
      return
    }
    if (node.body) visit(node.body)
    if (node.expressions) visit(node.expressions)
  }
  visit(ctorNode?.body)
  return paramToField
}

/**
 * 提取单个参数 AST 节点上 @Inject(token) 装饰器中的 token 名称
 * @param paramNode - 构造器参数 AST 节点
 * @param imports - 文件导入溯源表
 * @returns {string | undefined} token 名称或 undefined
 */
function extractInjectTokenFromParamAst(paramNode: any, imports: any): string | undefined {
  const decorators = [
    ...(Array.isArray(paramNode?._meta?.decorators) ? paramNode._meta.decorators : []),
    ...(Array.isArray(paramNode?.id?._meta?.decorators) ? paramNode.id._meta.decorators : []),
  ]
  for (const dec of decorators) {
    const origin = resolveNestDecorator(dec, imports)
    if (!origin || origin.canonical !== 'Inject') continue
    const firstArg = Array.isArray(dec.arguments) ? dec.arguments[0] : null
    if (firstArg?.type === 'Literal' && typeof firstArg.value === 'string') return firstArg.value
    if (firstArg?.type === 'Identifier' && firstArg.name) return firstArg.name
  }
  return undefined
}

/**
 * 读取构造器对应的源码文本切片
 * @param ctorNode - 构造器 AST 节点
 * @param sourceLines - 文件源码行数组
 * @returns {string} 构造器源码文本
 */
function getConstructorSourceSlice(ctorNode: any, sourceLines: string[]): string {
  const startLine: number = ctorNode?.loc?.start?.line || 0
  if (startLine <= 0 || sourceLines.length === 0) return ''
  const endLine: number = ctorNode?.loc?.end?.line || startLine
  return sourceLines.slice(Math.max(0, startLine - 1), Math.min(sourceLines.length, endLine)).join('\n')
}

/**
 * 将单条构造器参数与源码解析结果合并为一条 DI 依赖记录
 * @param astParam - 参数 AST 节点
 * @param rawParam - 对应的源码参数片段
 * @param thisAssignMap - 构造器体 `this.x = param` 映射
 * @param imports - 文件导入表
 * @returns {DiDependency | null} 依赖描述或 null
 */
function resolveSingleConstructorDep(
  astParam: any,
  rawParam: string | undefined,
  thisAssignMap: Map<string, string>,
  imports: any
): DiDependency | null {
  const paramName: string | undefined = astParam?.id?.name
  if (!paramName) return null

  const parsed = rawParam ? parseTsConstructorParam(rawParam) : null
  const fieldName = parsed?.isPropertyParam ? parsed.paramName : thisAssignMap.get(paramName)
  if (!fieldName) return null

  const injectToken = extractInjectTokenFromParamAst(astParam, imports) || parsed?.injectToken
  const typeName = parsed?.typeName && parsed.typeName !== 'any' ? parsed.typeName : undefined
  if (!typeName && !injectToken) return null

  return { fieldName, typeName, injectToken }
}

/**
 * 从类的 constructor 提取所有 DI 依赖
 * @param entry - 类索引项
 * @returns {DiDependency[]} 依赖描述列表
 */
function extractConstructorDependencies(entry: ClassIndexEntry): DiDependency[] {
  const body = Array.isArray(entry.classNode?.body) ? entry.classNode.body : []
  const ctorNode = body.find(
    (m: any) => m?.type === 'FunctionDefinition' && (m._meta?.isConstructor || m.id?.name === 'constructor')
  )
  if (!ctorNode) return []

  const astParams = Array.isArray(ctorNode.parameters) ? ctorNode.parameters : []
  const thisAssignMap = collectConstructorThisAssignments(ctorNode)
  const parsedParams = splitTopLevelParams(extractConstructorParamText(getConstructorSourceSlice(ctorNode, entry.sourceLines)))

  const deps: DiDependency[] = []
  const seenFields = new Set<string>()
  for (let i = 0; i < astParams.length; i++) {
    const dep = resolveSingleConstructorDep(astParams[i], parsedParams[i], thisAssignMap, entry.imports)
    if (!dep || seenFields.has(dep.fieldName)) continue
    seenFields.add(dep.fieldName)
    deps.push(dep)
  }
  return deps
}

/**
 * 从单个 ObjectExpression 提取 `{ provide, useClass }` 自定义 provider 映射
 * @param propObj - ObjectExpression AST 节点
 * @param tokenMap - 目标 token 到 useClass 名的映射
 */
function extractCustomProviderObject(propObj: any, tokenMap: Map<string, string>): void {
  if (propObj?.type !== 'ObjectExpression' || !Array.isArray(propObj.properties)) return
  let tokenKey: string | null = null
  let useClassName: string | null = null

  for (const prop of propObj.properties) {
    const keyName: string | undefined = prop?.key?.name || prop?.key?.value
    const val = prop?.value
    if (keyName === 'provide') {
      tokenKey = (val?.type === 'Literal' && typeof val.value === 'string' ? val.value : val?.name) || null
    } else if (keyName === 'useClass' && val?.type === 'Identifier' && val.name) {
      useClassName = val.name
    }
  }
  if (tokenKey && useClassName) {
    tokenMap.set(tokenKey, useClassName)
  }
}

/**
 * 从单个 @Module 装饰器提取 providers 列表中的自定义 token 映射
 * @param dec - 装饰器 AST 节点
 * @param imports - 文件导入表
 * @param tokenMap - 目标映射表
 */
function collectProvidersFromModuleDecorator(dec: any, imports: any, tokenMap: Map<string, string>): void {
  const origin = resolveNestDecorator(dec, imports)
  if (!origin || origin.canonical !== 'Module') return
  const metaObj = Array.isArray(dec.arguments) ? dec.arguments[0] : null
  if (metaObj?.type !== 'ObjectExpression' || !Array.isArray(metaObj.properties)) return
  const providersProp = metaObj.properties.find((p: any) => (p?.key?.name || p?.key?.value) === 'providers')
  const providersArr = providersProp?.value
  if (providersArr?.type !== 'ObjectExpression' || !Array.isArray(providersArr.properties)) return
  for (const item of providersArr.properties) {
    extractCustomProviderObject(item?.value, tokenMap)
  }
}

/**
 * 扫描所有 @Module({ providers: [...] }) 装饰器，收集自定义 token 映射
 * @param classEntries - 项目全部类索引项
 * @returns {Map<string, string>} token 到目标类名的映射
 */
function collectModuleProviderTokenMap(classEntries: ClassIndexEntry[]): Map<string, string> {
  const tokenMap = new Map<string, string>()
  for (const entry of classEntries) {
    const decorators = Array.isArray(entry.classNode?._meta?.decorators) ? entry.classNode._meta.decorators : []
    for (const dec of decorators) {
      collectProvidersFromModuleDecorator(dec, entry.imports, tokenMap)
    }
  }
  return tokenMap
}

/**
 * 将单个文件内的所有类注册到项目类索引中
 * @param filePath - 文件路径
 * @param moduleScope - 模块作用域
 * @param astNode - CompileUnit AST 节点
 * @param sourceLines - 源码行数组
 * @param index - 目标类索引
 */
function indexClassesInFile(
  filePath: string,
  moduleScope: any,
  astNode: any,
  sourceLines: string[],
  index: ProjectClassIndex
): void {
  const posixFile = toPosixPath(filePath)
  index.knownPosixFiles.add(posixFile)
  const imports = collectFileNestImports(astNode)

  for (const classNode of extractClassDefinitions(astNode)) {
    const className: string | undefined = classNode?.id?.name
    if (!className) continue
    const classScope = resolveClassScope(moduleScope, className)
    if (!classScope) continue

    const item: ClassIndexEntry = {
      filePath,
      posixFile,
      className,
      classNode,
      classScope,
      imports,
      sourceLines,
    }
    index.entries.push(item)
    index.byFileAndName.set(`${posixFile}::${className}`, item)
    const list = index.byName.get(className) || []
    list.push(item)
    index.byName.set(className, list)
  }
}

/**
 * 构建项目全部类的符号索引表
 * @param analyzer - JavaScriptAnalyzer 实例
 * @returns {ProjectClassIndex} 类索引结构
 */
function buildProjectClassIndex(analyzer: any): ProjectClassIndex {
  const index: ProjectClassIndex = {
    entries: [],
    byFileAndName: new Map(),
    byName: new Map(),
    knownPosixFiles: new Set(),
  }
  const modMembers = analyzer?.topScope?.context?.modules?.members
  if (!modMembers || typeof modMembers.entries !== 'function') return index

  const fileManager = analyzer?.fileManager || {}
  for (const [filePath, moduleScope] of modMembers.entries()) {
    const astNode = fileManager[filePath]?.astNode || moduleScope?.ast?.node || moduleScope?.ast
    if (astNode?.type !== 'CompileUnit') continue
    const sourceLines: string[] = analyzer?.sourceCodeCache?.get?.(filePath) || []
    indexClassesInFile(filePath, moduleScope, astNode, sourceLines, index)
  }

  return index
}

/**
 * 解析单条 DI 依赖对应的目标服务类符号
 * @param dep - DI 依赖描述
 * @param host - 宿主类索引项
 * @param index - 项目类索引
 * @param tokenMap - 自定义 provider token 映射
 * @returns {{ scope: any; fromToken: boolean } | null} 目标类符号或 null
 */
function resolveDiTargetClass(
  dep: DiDependency,
  host: ClassIndexEntry,
  index: ProjectClassIndex,
  tokenMap: Map<string, string>
): { scope: any; fromToken: boolean } | null {
  const tokenMappedClass = dep.injectToken ? tokenMap.get(dep.injectToken) : undefined
  const targetName = tokenMappedClass || dep.typeName || dep.injectToken
  if (!targetName) return null

  const sameFile = index.byFileAndName.get(`${host.posixFile}::${targetName}`)
  if (sameFile) {
    return { scope: sameFile.classScope, fromToken: !!tokenMappedClass }
  }

  const relImport = host.imports.relativeImports.get(targetName)
  if (relImport) {
    const resolvedPosix = resolveRelativeFilePath(host.filePath, relImport.source, index.knownPosixFiles)
    if (resolvedPosix) {
      const importedEntry = index.byFileAndName.get(`${resolvedPosix}::${relImport.importedName}`)
      if (importedEntry) {
        return { scope: importedEntry.classScope, fromToken: !!tokenMappedClass }
      }
    }
  }

  const candidates = index.byName.get(targetName)
  if (candidates && candidates.length === 1) {
    return { scope: candidates[0].classScope, fromToken: !!tokenMappedClass }
  }
  return null
}

/**
 * 确保 NestJS 类符号及其成员方法的 _this 指向类符号本身，支持跨类 this.service.method() 链式调用
 * @param classScope - NestJS 类符号对象
 */
function ensureClassAndMethodThisRefs(classScope: any): void {
  if (!classScope) return
  classScope._this = classScope
  const keys = new Set<string>([
    ...Object.keys(classScope.value && typeof classScope.value === 'object' ? classScope.value : {}),
    ...(classScope.members && typeof classScope.members.keys === 'function' ? [...classScope.members.keys()] : []),
  ])
  for (const key of keys) {
    const member =
      typeof classScope.getMemberValue === 'function' ? classScope.getMemberValue(key) : classScope.value?.[key]
    if (member?.vtype === 'fclos') {
      member._this = classScope
    }
  }
}

/**
 * 为单个受 NestJS 管理的类绑定构造器依赖字段
 * @param host - 宿主类索引项
 * @param index - 项目类索引
 * @param tokenMap - 自定义 provider token 映射
 * @param stats - DI 统计对象
 */
function wireDependenciesForClass(
  host: ClassIndexEntry,
  index: ProjectClassIndex,
  tokenMap: Map<string, string>,
  stats: NestDiWireStats
): void {
  const deps = extractConstructorDependencies(host)
  for (const dep of deps) {
    const existing =
      typeof host.classScope.getMemberValue === 'function'
        ? host.classScope.getMemberValue(dep.fieldName)
        : host.classScope.value?.[dep.fieldName]
    if (existing && existing.vtype !== 'undefine' && existing.vtype !== 'symbol') continue

    const resolved = resolveDiTargetClass(dep, host, index, tokenMap)
    if (!resolved) continue

    ensureClassAndMethodThisRefs(resolved.scope)
    if (typeof host.classScope.setFieldValue === 'function') {
      host.classScope.setFieldValue(dep.fieldName, resolved.scope)
    } else if (host.classScope.value) {
      host.classScope.value[dep.fieldName] = resolved.scope
    }
    stats.bindingsWired += 1
    if (resolved.fromToken) stats.providerTokensResolved += 1
  }
}

/**
 * 为 NestJS 项目中的 Controller/Resolver/Gateway/Service 类绑定构造器依赖注入字段
 * @param analyzer - JavaScriptAnalyzer 实例
 * @returns {NestDiWireStats} DI 绑定统计信息
 */
function wireNestjsConstructorDI(analyzer: any): NestDiWireStats {
  const stats: NestDiWireStats = { classesInspected: 0, bindingsWired: 0, providerTokensResolved: 0 }
  const index = buildProjectClassIndex(analyzer)
  if (index.entries.length === 0) return stats

  const tokenMap = collectModuleProviderTokenMap(index.entries)

  for (const host of index.entries) {
    const decorators = Array.isArray(host.classNode?._meta?.decorators) ? host.classNode._meta.decorators : []
    const isNestManagedClass = decorators.some((dec: any) => resolveNestDecorator(dec, host.imports) !== null)
    if (!isNestManagedClass) continue

    stats.classesInspected += 1
    ensureClassAndMethodThisRefs(host.classScope)
    wireDependenciesForClass(host, index, tokenMap, stats)
  }

  return stats
}

export { extractConstructorParamText, parseTsConstructorParam, wireNestjsConstructorDI }
