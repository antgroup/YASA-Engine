const AstUtil = require('../../../../../util/ast-util')
const Config = require('../../../../../config')

const SERVLET_BASE_SIMPLE_NAMES = new Set(['HttpServlet', 'GenericServlet', 'Servlet'])
const SERVLET_BASE_FQNS = new Set([
  'javax.servlet.http.HttpServlet',
  'jakarta.servlet.http.HttpServlet',
  'javax.servlet.GenericServlet',
  'jakarta.servlet.GenericServlet',
  'javax.servlet.Servlet',
  'jakarta.servlet.Servlet',
])

const FILTER_BASE_SIMPLE_NAMES = new Set(['Filter', 'HttpFilter', 'GenericFilterBean', 'OncePerRequestFilter'])
const FILTER_BASE_FQNS = new Set([
  'javax.servlet.Filter',
  'jakarta.servlet.Filter',
  'javax.servlet.http.HttpFilter',
  'jakarta.servlet.http.HttpFilter',
  'org.springframework.web.filter.GenericFilterBean',
  'org.springframework.web.filter.OncePerRequestFilter',
])

const SERVLET_ANNOTATIONS = new Set([
  'WebServlet',
  'javax.servlet.annotation.WebServlet',
  'jakarta.servlet.annotation.WebServlet',
])

const FILTER_ANNOTATIONS = new Set([
  'WebFilter',
  'javax.servlet.annotation.WebFilter',
  'jakarta.servlet.annotation.WebFilter',
])

const SERVLET_HANDLER_METHODS = new Set([
  'doGet',
  'doPost',
  'doPut',
  'doDelete',
  'doHead',
  'doOptions',
  'doTrace',
  'service',
])

const FILTER_HANDLER_METHODS = new Set(['doFilter', 'doFilterInternal'])

const REQUEST_PARAM_SIMPLE_NAMES = new Set([
  'HttpServletRequest',
  'ServletRequest',
  'HttpServletRequestWrapper',
  'ServletRequestWrapper',
  'MultipartHttpServletRequest',
])

const NON_SOURCE_PARAM_SIMPLE_NAMES = new Set([
  'HttpServletResponse',
  'ServletResponse',
  'HttpServletResponseWrapper',
  'ServletResponseWrapper',
  'FilterChain',
  'ServletConfig',
  'ServletContext',
  'FilterConfig',
])

type ServletEntryPointKind = 'servlet' | 'filter'

interface ServletEntryPointRecord {
  fclos: any
  classVal: any
  className: string
  handlerName: string
  kind: ServletEntryPointKind
  urlPatterns: string[]
  requestParamNames: string[]
}

/**
 * 提取类型名的简单短名（去除包前缀与数组/泛型后缀）
 * @param rawType 原始类型名
 * @returns {string} 归一化后的短类型名
 */
function toSimpleTypeName(rawType: string | undefined): string {
  if (!rawType) return ''
  const cleaned = rawType.replace(/<.*>$/, '').replace(/\[\]$/, '').trim()
  const dotIdx = cleaned.lastIndexOf('.')
  return dotIdx >= 0 ? cleaned.slice(dotIdx + 1) : cleaned
}

/**
 * 从参数 AST 节点的 varType 中提取类型字符串
 * @param paramNode 参数 AST 节点
 * @returns {string} 类型字符串
 */
function extractParamTypeName(paramNode: any): string {
  if (!paramNode || typeof paramNode !== 'object') return ''
  const { varType } = paramNode
  if (!varType) return ''
  if (typeof varType === 'string') return varType
  if (varType.id?.name) return String(varType.id.name)
  try {
    return String(AstUtil.prettyPrint(varType) || '').trim()
  } catch {
    return ''
  }
}

/**
 * 判断参数类型是否为 Servlet/HTTP 请求类型
 * @param typeName 类型字符串
 * @returns {boolean} 是否为请求类型
 */
function isServletRequestTypeName(typeName: string | undefined): boolean {
  if (!typeName) return false
  return REQUEST_PARAM_SIMPLE_NAMES.has(toSimpleTypeName(typeName))
}

/**
 * 判断参数类型是否为响应/过滤器链等非污点参数类型
 * @param typeName 类型字符串
 * @returns {boolean} 是否为非污点参数类型
 */
function isNonSourceServletParamType(typeName: string | undefined): boolean {
  if (!typeName) return false
  return NON_SOURCE_PARAM_SIMPLE_NAMES.has(toSimpleTypeName(typeName))
}

/**
 * 将单个 super 节点规范化为字符串名称
 * @param sup 父类或接口 AST 节点
 * @returns {string} 名称字符串
 */
function formatSuperName(sup: any): string {
  if (!sup) return ''
  if (typeof sup === 'string') return sup
  if (typeof sup.name === 'string') return sup.name
  if (typeof sup.id?.name === 'string') return sup.id.name
  try {
    return String(AstUtil.prettyPrint(sup) || '').trim()
  } catch {
    return ''
  }
}

/**
 * 从类定义 AST 中收集所有直接父类与接口名称
 * @param classNode 类定义 AST 节点
 * @returns {string[]} 父类/接口名称列表
 */
function extractDirectSuperNames(classNode: any): string[] {
  const supers = classNode?.supers
  if (!Array.isArray(supers)) return []
  const names: string[] = []
  for (const sup of supers) {
    const name = formatSuperName(sup)
    if (name) names.push(name)
  }
  return names
}

/**
 * 从单个注解 AST 节点中提取注解名或 URL 路由字面量
 * @param node 注解 AST 子节点
 * @param annotationNames 注解名集合
 * @param urlPatterns URL 路径列表
 */
function collectAnnotationToken(node: any, annotationNames: Set<string>, urlPatterns: string[]): void {
  if (node.type === 'VariableDeclaration' && typeof node.id?.name === 'string') {
    annotationNames.add(node.id.name)
    return
  }
  if ((node.type === 'NewExpression' || node.type === 'CallExpression') && typeof node.callee?.name === 'string') {
    annotationNames.add(node.callee.name)
    return
  }
  if (
    node.type === 'Identifier' &&
    typeof node.name === 'string' &&
    (SERVLET_ANNOTATIONS.has(node.name) || FILTER_ANNOTATIONS.has(node.name))
  ) {
    annotationNames.add(node.name)
    return
  }
  if (
    node.type === 'Literal' &&
    node.literalType === 'string' &&
    typeof node.value === 'string' &&
    (node.value.startsWith('/') || node.value.includes('*'))
  ) {
    urlPatterns.push(node.value)
  }
}

/**
 * 递归扫描注解 AST，收集注解标识符与 URL 模式
 * @param node 注解 AST 节点
 * @param annotationNames 注解名集合
 * @param urlPatterns URL 路径列表
 * @param visited 已访问节点集合
 */
function visitAnnotationAst(node: any, annotationNames: Set<string>, urlPatterns: string[], visited: Set<any>): void {
  if (!node || typeof node !== 'object' || visited.has(node)) return
  visited.add(node)
  collectAnnotationToken(node, annotationNames, urlPatterns)

  for (const key of Object.keys(node)) {
    if (key === 'parent' || key === 'loc' || key === '_meta') continue
    const child = node[key]
    if (Array.isArray(child)) {
      child.forEach((item) => visitAnnotationAst(item, annotationNames, urlPatterns, visited))
    } else if (child && typeof child === 'object') {
      visitAnnotationAst(child, annotationNames, urlPatterns, visited)
    }
  }
}

/**
 * 从类定义 AST 的 modifiers 与 annotations 中提取注解名与 URL Pattern 字符串
 * @param classNode 类定义 AST 节点
 * @returns {{ annotationNames: Set<string>; urlPatterns: string[] }} 注解名集合与 URL 路径列表
 */
function extractClassAnnotations(classNode: any): { annotationNames: Set<string>; urlPatterns: string[] } {
  const annotationNames = new Set<string>()
  const urlPatterns: string[] = []
  const meta = classNode?._meta
  if (!meta) return { annotationNames, urlPatterns }

  if (Array.isArray(meta.modifiers)) {
    for (const mod of meta.modifiers) {
      if (typeof mod !== 'string') continue
      const trimmed = mod.trim()
      if (!trimmed.startsWith('@')) continue
      const parenIdx = trimmed.indexOf('(')
      const name = (parenIdx >= 0 ? trimmed.slice(1, parenIdx) : trimmed.slice(1)).trim()
      if (name) annotationNames.add(name)
    }
  }

  if (Array.isArray(meta.annotations)) {
    const visited = new Set<any>()
    meta.annotations.forEach((ann: any) => visitAnnotationAst(ann, annotationNames, urlPatterns, visited))
  }

  return { annotationNames, urlPatterns }
}

/**
 * 判断名称是否命中已知 Servlet 或 Filter 基类/接口
 * @param rawName 父类或接口名
 * @returns {ServletEntryPointKind | null} 命中的类型，未命中返回 null
 */
function matchBaseKind(rawName: string): ServletEntryPointKind | null {
  if (!rawName) return null
  if (SERVLET_BASE_FQNS.has(rawName) || SERVLET_BASE_SIMPLE_NAMES.has(toSimpleTypeName(rawName))) {
    return 'servlet'
  }
  if (FILTER_BASE_FQNS.has(rawName) || FILTER_BASE_SIMPLE_NAMES.has(toSimpleTypeName(rawName))) {
    return 'filter'
  }
  return null
}

/**
 * 根据注解集合判定类是否直接标注了 @WebServlet 或 @WebFilter
 * @param annotationNames 注解名集合
 * @returns {ServletEntryPointKind | null} 命中的类型
 */
function matchAnnotationKind(annotationNames: Set<string>): ServletEntryPointKind | null {
  for (const ann of annotationNames) {
    if (SERVLET_ANNOTATIONS.has(ann) || SERVLET_ANNOTATIONS.has(toSimpleTypeName(ann))) return 'servlet'
    if (FILTER_ANNOTATIONS.has(ann) || FILTER_ANNOTATIONS.has(toSimpleTypeName(ann))) return 'filter'
  }
  return null
}

/**
 * 通过 typeResolver 继承层级表匹配基类类型
 * @param classVal 类符号值
 * @param analyzer 可选分析器实例
 * @returns {ServletEntryPointKind | null} 命中的类型
 */
function matchTypeResolverBaseKind(classVal: any, analyzer: any): ServletEntryPointKind | null {
  const qid = classVal.logicalQid || classVal.qid
  const hierarchy = qid ? analyzer?.typeResolver?.classHierarchyMap?.get(qid) : undefined
  if (!hierarchy || typeof analyzer?.typeResolver?.findBaseTypes !== 'function') return null
  const baseTypes: string[] = analyzer.typeResolver.findBaseTypes(hierarchy) || []
  for (const baseType of baseTypes) {
    const hit = matchBaseKind(baseType)
    if (hit) return hit
  }
  return null
}

/**
 * 收集与父类名称列表对应的项目内候选类符号值
 * @param directSupers 直接父类名称列表
 * @param classVal 当前类符号值（提供运行时 super 链）
 * @param classBySimpleName 项目内类索引（按短名）
 * @param classByQid 项目内类索引（按逻辑全限定名）
 * @returns {any[]} 候选父类符号值列表
 */
function resolveSuperClassCandidates(
  directSupers: string[],
  classVal: any,
  classBySimpleName: Map<string, any[]>,
  classByQid: Map<string, any>
): any[] {
  const candidates: any[] = []
  let superRef = classVal.super
  const seenSuper = new Set<any>()
  while (superRef && !seenSuper.has(superRef)) {
    seenSuper.add(superRef)
    candidates.push(superRef)
    superRef = superRef.super
  }
  for (const supName of directSupers) {
    const byQid = classByQid.get(supName)
    if (byQid) candidates.push(byQid)
    const bySimple = classBySimpleName.get(toSimpleTypeName(supName))
    if (bySimple) candidates.push(...bySimple)
  }
  return candidates
}

/**
 * 在直接父类名与候选父类符号列表中查找直接命中基类的类型
 * @param directSupers 直接父类名称列表
 * @param superCandidates 候选父类符号值列表
 * @returns {ServletEntryPointKind | null} 命中的类型
 */
function matchDirectSuperKind(directSupers: string[], superCandidates: any[]): ServletEntryPointKind | null {
  for (const supName of directSupers) {
    const directHit = matchBaseKind(supName)
    if (directHit) return directHit
  }
  for (const supVal of superCandidates) {
    const hit = matchBaseKind(supVal.logicalQid || supVal.qid || supVal.sid || '')
    if (hit) return hit
  }
  return null
}

/**
 * 递归判定一个类（含继承链与注解）属于 Servlet、Filter 还是普通类
 * @param classVal 类符号值
 * @param classBySimpleName 项目内类索引（按短名）
 * @param classByQid 项目内类索引（按逻辑全限定名）
 * @param analyzer 可选分析器实例（利用 typeResolver 继承层级）
 * @param visiting 循环继承防护集合
 * @returns {{ kind: ServletEntryPointKind | null; urlPatterns: string[] }} 判定结果及 URL 模式
 */
function classifyServletOrFilterClass(
  classVal: any,
  classBySimpleName: Map<string, any[]>,
  classByQid: Map<string, any>,
  analyzer: any,
  visiting: Set<any> = new Set()
): { kind: ServletEntryPointKind | null; urlPatterns: string[] } {
  if (!classVal || visiting.has(classVal)) {
    return { kind: null, urlPatterns: [] }
  }
  visiting.add(classVal)

  const classNode = classVal.ast?.node || classVal.ast?.fdef
  const { annotationNames, urlPatterns } = extractClassAnnotations(classNode)
  const directSupers = extractDirectSuperNames(classNode)
  const superCandidates = resolveSuperClassCandidates(directSupers, classVal, classBySimpleName, classByQid)

  const directKind =
    matchAnnotationKind(annotationNames) ||
    matchTypeResolverBaseKind(classVal, analyzer) ||
    matchDirectSuperKind(directSupers, superCandidates)
  if (directKind) return { kind: directKind, urlPatterns }

  for (const candidate of superCandidates) {
    const inherited = classifyServletOrFilterClass(candidate, classBySimpleName, classByQid, analyzer, visiting)
    if (inherited.kind) {
      return {
        kind: inherited.kind,
        urlPatterns: urlPatterns.length > 0 ? urlPatterns : inherited.urlPatterns,
      }
    }
  }

  return { kind: null, urlPatterns }
}

/**
 * 收集函数闭包及其重载方法中的有效方法定义列表
 * @param methodVal 方法闭包符号值
 * @returns {any[]} FunctionDefinition AST 列表
 */
function getMethodDefinitions(methodVal: any): any[] {
  const defs: any[] = []
  const seen = new Set<any>()
  const addDef = (def: any): void => {
    if (def && def.type === 'FunctionDefinition' && !seen.has(def)) {
      seen.add(def)
      defs.push(def)
    }
  }
  addDef(methodVal?.ast?.node)
  addDef(methodVal?.ast?.fdef)
  if (Array.isArray(methodVal?.overloaded)) {
    methodVal.overloaded.forEach(addDef)
  }
  return defs
}

/**
 * 从 Servlet/Filter 入口方法的参数列表中识别请求参数名
 * @param fdef 方法定义 AST
 * @returns {string[]} 请求参数名列表
 */
function extractRequestParamNames(fdef: any): string[] {
  const params = Array.isArray(fdef?.parameters) ? fdef.parameters : []
  const typedRequestParams: string[] = []
  let hasAnyTypedParam = false

  for (const param of params) {
    if (param?.type !== 'VariableDeclaration' || param.id?.type !== 'Identifier') continue
    const typeName = extractParamTypeName(param)
    if (!typeName) continue
    hasAnyTypedParam = true
    if (isServletRequestTypeName(typeName)) {
      typedRequestParams.push(param.id.name)
    }
  }

  if (typedRequestParams.length > 0) {
    return typedRequestParams
  }

  // 若所有参数都缺少类型标注，仅对第 0 个参数做保守兜底（同时排除明显非请求类型）
  if (!hasAnyTypedParam && params.length > 0 && params[0]?.id?.name) {
    const firstType = extractParamTypeName(params[0])
    if (!isNonSourceServletParamType(firstType)) {
      return [params[0].id.name]
    }
  }

  return []
}

/**
 * 规范化文件路径（与 spring-default-entrypoint 保持一致）
 * @param sourcefile 源文件路径
 * @returns {string} 相对或规范化后的文件路径
 */
function normalizeEntryFilePath(sourcefile: string | undefined): string {
  if (!sourcefile) return ''
  const mainDirPrefix = Config.maindirPrefix
  if (mainDirPrefix && sourcefile.includes(mainDirPrefix)) {
    return sourcefile.substring(sourcefile.indexOf(mainDirPrefix) + mainDirPrefix.length)
  }
  return sourcefile
}

/**
 * 遍历 packageManager 收集所有类符号及其短名/QID 索引
 * @param packageManager 顶层包作用域
 * @returns {{ allClasses: any[]; classBySimpleName: Map<string, any[]>; classByQid: Map<string, any> }} 类集合与索引
 */
function indexAllJavaClasses(packageManager: any): {
  allClasses: any[]
  classBySimpleName: Map<string, any[]>
  classByQid: Map<string, any>
} {
  const allClasses: any[] = []
  const classBySimpleName = new Map<string, any[]>()
  const classByQid = new Map<string, any>()
  const visited = new Set<any>()
  const queue: any[] = [packageManager]

  while (queue.length > 0) {
    const item = queue.shift()
    if (!item || visited.has(item)) continue
    visited.add(item)

    if (item.vtype === 'class') {
      allClasses.push(item)
      const simpleName = item.ast?.node?.id?.name || item.sid
      if (simpleName) {
        const list = classBySimpleName.get(simpleName) || []
        list.push(item)
        classBySimpleName.set(simpleName, list)
      }
      const qid = item.logicalQid || item.qid
      if (qid) classByQid.set(qid, item)
    }

    if ((item.vtype === 'class' || item.vtype === 'package') && item.members?.size > 0) {
      for (const key of item.members.keys()) {
        const member = item.members.get(key)
        if (member) queue.push(member)
      }
    }
  }

  return { allClasses, classBySimpleName, classByQid }
}

/**
 * 将单个符合签名的 Servlet/Filter 方法闭包封装为入口记录
 * @param classVal 所属类符号值
 * @param memberName 方法名
 * @param methodVal 方法闭包符号值
 * @param kind Servlet 或 Filter 类型
 * @param urlPatterns 路由模式
 * @returns {ServletEntryPointRecord | null} 入口记录或 null
 */
function buildHandlerRecord(
  classVal: any,
  memberName: string,
  methodVal: any,
  kind: ServletEntryPointKind,
  urlPatterns: string[]
): ServletEntryPointRecord | null {
  const concreteDef = getMethodDefinitions(methodVal).find((d) => Boolean(d.body))
  if (!concreteDef) return null

  const requestParamNames = extractRequestParamNames(concreteDef)
  if (requestParamNames.length === 0) return null

  const sourcefile = concreteDef.loc?.sourcefile || methodVal.ast?.node?.loc?.sourcefile
  if (sourcefile) methodVal.filePath = normalizeEntryFilePath(sourcefile)
  methodVal.functionName = methodVal.sid || memberName
  methodVal.attribute = kind === 'servlet' ? 'HTTP_SERVLET' : 'HTTP_FILTER'

  return {
    fclos: methodVal,
    classVal,
    className: classVal.ast?.node?.id?.name || classVal.sid || '',
    handlerName: memberName,
    kind,
    urlPatterns,
    requestParamNames,
  }
}

/**
 * 从单个已识别的 Servlet/Filter 类中提取全部符合签名的生命周期入口方法
 * @param classVal 类符号值
 * @param kind Servlet 或 Filter 类型
 * @param urlPatterns 路由模式
 * @param seenEntryPoints 去重集合
 * @returns {ServletEntryPointRecord[]} 提取的入口记录列表
 */
function collectHandlersFromClass(
  classVal: any,
  kind: ServletEntryPointKind,
  urlPatterns: string[],
  seenEntryPoints: Set<any>
): ServletEntryPointRecord[] {
  const records: ServletEntryPointRecord[] = []
  const allowedHandlers = kind === 'servlet' ? SERVLET_HANDLER_METHODS : FILTER_HANDLER_METHODS
  if (!classVal.members || classVal.members.size === 0) return records

  for (const memberName of classVal.members.keys()) {
    if (!allowedHandlers.has(memberName)) continue
    const methodVal = classVal.members.get(memberName)
    if (!methodVal || methodVal.vtype !== 'fclos' || methodVal.inherited || seenEntryPoints.has(methodVal)) continue

    const record = buildHandlerRecord(classVal, memberName, methodVal, kind, urlPatterns)
    if (!record) continue
    seenEntryPoints.add(methodVal)
    records.push(record)
  }
  return records
}

/**
 * 遍历 Java packageManager，自动采集所有 Servlet / Filter 生命周期入口与请求参数元信息
 * @param packageManager topScope.context.packages
 * @param analyzer 可选 Java/Spring Analyzer 实例
 * @returns {{ selfCollectServletEntryPoints: any[]; servletEntryPointRecords: ServletEntryPointRecord[] }} 采集到的入口列表与记录
 */
function getServletEntryPointAndSource(
  packageManager: any,
  analyzer?: any
): {
  selfCollectServletEntryPoints: any[]
  servletEntryPointRecords: ServletEntryPointRecord[]
} {
  const { allClasses, classBySimpleName, classByQid } = indexAllJavaClasses(packageManager)
  const entryPoints: any[] = []
  const records: ServletEntryPointRecord[] = []
  const seenEntryPoints = new Set<any>()

  for (const classVal of allClasses) {
    const classNode = classVal.ast?.node || classVal.ast?.fdef
    if (classNode?._meta?.isInterface || classNode?._meta?.isAbstract) continue

    const { kind, urlPatterns } = classifyServletOrFilterClass(classVal, classBySimpleName, classByQid, analyzer)
    if (!kind) continue

    const classRecords = collectHandlersFromClass(classVal, kind, urlPatterns, seenEntryPoints)
    for (const rec of classRecords) {
      entryPoints.push(rec.fclos)
      records.push(rec)
    }
  }

  return {
    selfCollectServletEntryPoints: entryPoints,
    servletEntryPointRecords: records,
  }
}

module.exports = {
  getServletEntryPointAndSource,
  isServletRequestTypeName,
  isNonSourceServletParamType,
  extractParamTypeName,
  extractClassAnnotations,
  toSimpleTypeName,
}
