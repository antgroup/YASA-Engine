import fs from 'fs'

const AstUtil = require('../../../../../util/ast-util')
const Config = require('../../../../../config')
const { entryPointAndSourceAtSameTime } = require('../../../../../config')

export interface JaxrsTaintSourceEntry {
  introPoint: number
  path: string
  scopeFunc: string
  scopeFile: string
  locStart?: number | string
  locEnd?: number | string
  locColumnStart?: number | string
  locColumnEnd?: number | string
}

export interface JaxrsTaintedFieldMeta {
  classQid: string
  className: string
  sourceFile: string
  fieldName: string
}

export interface JaxrsCollectResult {
  selfCollectJaxrsEntryPoints: any[]
  selfCollectJaxrsTaintSource: JaxrsTaintSourceEntry[]
  selfCollectJaxrsTaintedFields: JaxrsTaintedFieldMeta[]
}

export const JAXRS_HTTP_METHOD_ANNOTATIONS = [
  'GET',
  'POST',
  'PUT',
  'DELETE',
  'PATCH',
  'HEAD',
  'OPTIONS',
] as const

export const JAXRS_BODY_HTTP_METHODS = new Set<string>(['POST', 'PUT', 'PATCH'])

export const JAXRS_PARAM_SOURCE_ANNOTATIONS = [
  'QueryParam',
  'PathParam',
  'HeaderParam',
  'CookieParam',
  'FormParam',
  'MatrixParam',
  'BeanParam',
  // Quarkus REST / RESTEasy Reactive & Jersey multipart extensions
  'RestQuery',
  'RestPath',
  'RestHeader',
  'RestCookie',
  'RestForm',
  'RestMatrix',
  'MultipartForm',
  'FormDataParam',
] as const

export const JAXRS_CONTEXT_ANNOTATIONS = ['Context', 'Suspended'] as const

export const JAXRS_CONTEXT_TYPES = new Set<string>([
  'UriInfo',
  'HttpHeaders',
  'SecurityContext',
  'Request',
  'AsyncResponse',
  'ResourceContext',
  'Providers',
  'Configuration',
  'Application',
  'Sse',
  'SseEventSink',
  'ServletConfig',
  'ServletContext',
  'HttpServletRequest',
  'HttpServletResponse',
])

const NON_JAXRS_CLIENT_IMPORTS = ['retrofit2.http', 'feign']

/**
 * Normalize an annotation token such as `@jakarta.ws.rs.QueryParam("q")` or `javax.ws.rs.GET`
 * into its simple annotation identifier (`QueryParam`, `GET`, `Path`, etc.).
 */
export function extractAnnotationSimpleNames(rawText: string): string[] {
  if (!rawText || typeof rawText !== 'string') return []
  const results: string[] = []
  const regex = /@([A-Za-z_$][\w$.]*)/g
  let match: RegExpExecArray | null = regex.exec(rawText)
  while (match !== null) {
    const fullName = match[1]
    const parts = fullName.split('.')
    const simple = parts[parts.length - 1]
    if (simple) results.push(simple)
    match = regex.exec(rawText)
  }
  return results
}

function extractAnnotationSimpleNamesFromAstList(annotations: unknown[] | undefined): string[] {
  if (!Array.isArray(annotations) || annotations.length === 0) return []
  const names: string[] = []
  for (const rawAnno of annotations) {
    if (!rawAnno) continue
    if (typeof rawAnno === 'string') {
      names.push(...extractAnnotationSimpleNames(rawAnno))
      continue
    }
    const annoObj = rawAnno as Record<string, any>
    // ClassDefinition annotations in @ant-yasa/uast-parser-java-js are ScopedStatement with VariableDeclaration
    if (annoObj.type === 'ScopedStatement' && Array.isArray(annoObj.body) && annoObj.body.length > 0) {
      const first = annoObj.body[0]
      const rawName = first?.id?.name || first?.varType?.id?.name
      if (typeof rawName === 'string' && rawName.length > 0) {
        const simple = rawName.split('.').pop()
        if (simple) names.push(simple)
        continue
      }
    }
    try {
      const printed = AstUtil.prettyPrintAST ? AstUtil.prettyPrintAST(rawAnno) : AstUtil.prettyPrint(rawAnno)
      if (typeof printed === 'string' && printed.length > 0) {
        const extracted = extractAnnotationSimpleNames(printed.startsWith('@') ? printed : `@${printed}`)
        names.push(...extracted)
      }
    } catch {
      // Ignore malformed AST node printing errors
    }
  }
  return names
}

function getFileLinesCached(sourceFile: string | undefined, cache: Map<string, string[]>): string[] | null {
  if (!sourceFile || typeof sourceFile !== 'string') return null
  const existing = cache.get(sourceFile)
  if (existing) return existing
  try {
    if (!fs.existsSync(sourceFile)) return null
    const content = fs.readFileSync(sourceFile, 'utf8')
    const lines = content.split(/\r?\n/)
    cache.set(sourceFile, lines)
    return lines
  } catch {
    return null
  }
}

/**
 * Slice source text between [startLine:startCol .. endLine:endCol) (1-based line and column).
 */
function sliceSourceRange(
  lines: string[] | null,
  startLine: number | undefined,
  startCol: number | undefined,
  endLine: number | undefined,
  endCol: number | undefined
): string {
  if (
    !lines ||
    typeof startLine !== 'number' ||
    typeof endLine !== 'number' ||
    startLine < 1 ||
    endLine < startLine ||
    startLine > lines.length
  ) {
    return ''
  }
  const sCol = Math.max(0, (startCol ?? 1) - 1)
  const eLine = Math.min(lines.length, endLine)
  if (startLine === eLine) {
    const lineText = lines[startLine - 1] ?? ''
    const eCol = typeof endCol === 'number' ? Math.max(sCol, endCol - 1) : lineText.length
    return lineText.slice(sCol, eCol)
  }
  const chunks: string[] = []
  for (let ln = startLine; ln <= eLine; ln++) {
    const lineText = lines[ln - 1] ?? ''
    if (ln === startLine) {
      chunks.push(lineText.slice(sCol))
    } else if (ln === eLine) {
      const eCol = typeof endCol === 'number' ? Math.max(0, endCol - 1) : lineText.length
      chunks.push(lineText.slice(0, eCol))
    } else {
      chunks.push(lineText)
    }
  }
  return chunks.join(' ')
}

function slicePrecedingMemberHeader(
  lines: string[] | null,
  startLine: number | undefined,
  startCol: number | undefined
): string {
  if (!lines || typeof startLine !== 'number' || startLine < 1 || startLine > lines.length) {
    return ''
  }
  const minLine = Math.max(1, startLine - 15)
  const segments: string[] = []
  for (let ln = startLine; ln >= minLine; ln--) {
    const rawLine = lines[ln - 1] ?? ''
    const sub =
      ln === startLine
        ? rawLine.slice(0, Math.max(0, (startCol ?? 1) - 1))
        : rawLine
    // Strip single-line comments so ';' inside comments does not truncate header
    const noComment = sub.replace(/\/\/.*$/, '')
    let boundaryIdx = -1
    let parenDepth = 0
    for (let idx = noComment.length - 1; idx >= 0; idx--) {
      const ch = noComment[idx]
      if (ch === ')') parenDepth++
      else if (ch === '(' && parenDepth > 0) parenDepth--
      else if (parenDepth === 0 && (ch === '{' || ch === ';' || ch === '}')) {
        boundaryIdx = idx
        break
      }
    }
    if (boundaryIdx >= 0) {
      segments.unshift(noComment.slice(boundaryIdx + 1))
      break
    }
    segments.unshift(noComment)
  }
  return segments.join(' ')
}

/**
 * Collect all simple annotation names attached to a ClassDefinition, FunctionDefinition, or VariableDeclaration.
 * Handles UAST `_meta.modifiers` / `_meta.annotations`, formal parameter source-location slices,
 * and Java `interface` method headers (where `@ant-yasa/uast-parser-java-js` anchors `loc.start` at the return type).
 */
export function collectNodeAnnotations(node: any, fileCache: Map<string, string[]>): string[] {
  if (!node || typeof node !== 'object') return []
  const collected = new Set<string>()

  if (Array.isArray(node._meta?.modifiers)) {
    for (const mod of node._meta.modifiers) {
      if (typeof mod === 'string') {
        for (const name of extractAnnotationSimpleNames(mod)) {
          collected.add(name)
        }
      } else if (mod && typeof mod === 'object') {
        for (const name of extractAnnotationSimpleNamesFromAstList([mod])) {
          collected.add(name)
        }
      }
    }
  }

  if (Array.isArray(node._meta?.annotations)) {
    for (const name of extractAnnotationSimpleNamesFromAstList(node._meta.annotations)) {
      collected.add(name)
    }
  }

  // Fallback for Java formal parameters & declarations: slice source prefix before varType/id
  if (node.type === 'VariableDeclaration' && node.loc?.sourcefile) {
    const anchorLoc = node.varType?.loc?.start ?? node.id?.loc?.start
    const startLoc = node.loc?.start
    if (
      startLoc &&
      anchorLoc &&
      (startLoc.line < anchorLoc.line || (startLoc.line === anchorLoc.line && startLoc.column < anchorLoc.column))
    ) {
      const lines = getFileLinesCached(node.loc.sourcefile, fileCache)
      const prefixText = sliceSourceRange(lines, startLoc.line, startLoc.column, anchorLoc.line, anchorLoc.column)
      for (const name of extractAnnotationSimpleNames(prefixText)) {
        collected.add(name)
      }
    }
  }

  // Fallback for Java interface method declarations whose annotations precede FunctionDefinition.loc.start
  if (node.type === 'FunctionDefinition' && collected.size === 0 && node.loc?.sourcefile && node.loc?.start) {
    const lines = getFileLinesCached(node.loc.sourcefile, fileCache)
    const headerText = slicePrecedingMemberHeader(lines, node.loc.start.line, node.loc.start.column)
    for (const name of extractAnnotationSimpleNames(headerText)) {
      collected.add(name)
    }
  }

  return Array.from(collected)
}

function isNonJaxrsHttpClientFile(sourceFile: string | undefined, fileCache: Map<string, string[]>): boolean {
  const lines = getFileLinesCached(sourceFile, fileCache)
  if (!lines) return false
  const headerLimit = Math.min(lines.length, 80)
  for (let i = 0; i < headerLimit; i++) {
    const line = lines[i]
    if (!line.includes('import ')) continue
    for (const clientPkg of NON_JAXRS_CLIENT_IMPORTS) {
      if (line.includes(clientPkg)) return true
    }
  }
  return false
}

function getSimpleTypeName(varType: any): string {
  const raw = varType?.id?.name
  if (typeof raw !== 'string' || raw.length === 0) return ''
  const withoutArray = raw.endsWith('[]') ? raw.slice(0, -2) : raw
  const withoutGenerics = withoutArray.split('<')[0]
  const parts = withoutGenerics.split('.')
  return parts[parts.length - 1] || ''
}

function hasAnyAnnotation(annotations: readonly string[], targets: readonly string[]): boolean {
  for (const anno of annotations) {
    if (targets.includes(anno)) return true
  }
  return false
}

function getHttpVerbs(annotations: readonly string[]): string[] {
  return annotations.filter((anno) =>
    (JAXRS_HTTP_METHOD_ANNOTATIONS as readonly string[]).includes(anno)
  )
}

interface DiscoveredClassInfo {
  classScope: any
  classNode: any
  className: string
  classQid: string
  sourceFile: string
  annotations: string[]
  hasClassPath: boolean
  methods: Map<string, any>
}

function collectAllClassesFromPackages(
  packageManager: any,
  fileCache: Map<string, string[]>
): Map<string, DiscoveredClassInfo> {
  const classesByQid = new Map<string, DiscoveredClassInfo>()
  const visited = new Set<any>()
  let queue: any[] = [packageManager]

  while (queue.length > 0) {
    const nextQueue: any[] = []
    for (const item of queue) {
      if (!item || typeof item !== 'object' || visited.has(item)) continue
      visited.add(item)

      if (item.vtype === 'class') {
        const classNode = item.ast?.node || item.ast?.fdef
        const sourceFile: string = classNode?.loc?.sourcefile || ''
        if (!isNonJaxrsHttpClientFile(sourceFile, fileCache)) {
          const className: string = classNode?.id?.name || item.sid || ''
          const classQid: string = item.logicalQid || item.qid || className
          const annotations = collectNodeAnnotations(classNode, fileCache)
          const hasClassPath = annotations.includes('Path') || annotations.includes('ApplicationPath')
          const methods = new Map<string, any>()
          if (item.members?.size > 0) {
            for (const key of item.members.keys()) {
              const member = item.members.get(key)
              if (member?.vtype === 'fclos') {
                methods.set(key, member)
              } else if (member?.vtype === 'class') {
                nextQueue.push(member)
              }
            }
          }
          if (item.value && typeof item.value === 'object') {
            for (const [key, member] of Object.entries(item.value) as [string, any][]) {
              if (member?.vtype === 'fclos' && !methods.has(key)) {
                methods.set(key, member)
              }
            }
          }
          if (classQid) {
            classesByQid.set(classQid, {
              classScope: item,
              classNode,
              className,
              classQid,
              sourceFile,
              annotations,
              hasClassPath,
              methods,
            })
          }
        }
      } else if (item.vtype === 'package') {
        if (item.members?.size > 0) {
          for (const key of item.members.keys()) {
            const member = item.members.get(key)
            if (member) nextQueue.push(member)
          }
        }
      }
    }
    queue = nextQueue
  }

  return classesByQid
}

function findSuperClassInfos(
  info: DiscoveredClassInfo,
  classesByQid: Map<string, DiscoveredClassInfo>,
  classesBySimpleName: Map<string, DiscoveredClassInfo[]>
): DiscoveredClassInfo[] {
  const supers = info.classNode?.supers
  if (!Array.isArray(supers) || supers.length === 0) return []
  const result: DiscoveredClassInfo[] = []
  for (const sup of supers) {
    const rawName: string | undefined = sup?.name || sup?.id?.name
    if (!rawName) continue
    const exact = classesByQid.get(rawName)
    if (exact && exact !== info) {
      result.push(exact)
      continue
    }
    const simple = rawName.split('.').pop() || rawName
    const candidates = classesBySimpleName.get(simple) || []
    for (const cand of candidates) {
      if (cand !== info) result.push(cand)
    }
  }
  return result
}

function classifyJaxrsParameter(
  paramNode: any,
  httpVerbs: readonly string[],
  fileCache: Map<string, string[]>
): { isSource: boolean; isBeanParam: boolean; paramTypeSimpleName: string } {
  const paramTypeSimpleName = getSimpleTypeName(paramNode?.varType)
  const annotations = collectNodeAnnotations(paramNode, fileCache)

  // @Context and @Suspended inject container/runtime objects, not direct user parameter values
  if (hasAnyAnnotation(annotations, JAXRS_CONTEXT_ANNOTATIONS)) {
    return { isSource: false, isBeanParam: false, paramTypeSimpleName }
  }
  if (paramTypeSimpleName && JAXRS_CONTEXT_TYPES.has(paramTypeSimpleName)) {
    return { isSource: false, isBeanParam: false, paramTypeSimpleName }
  }

  const isBeanParam = annotations.includes('BeanParam') || annotations.includes('MultipartForm')
  if (hasAnyAnnotation(annotations, JAXRS_PARAM_SOURCE_ANNOTATIONS)) {
    return { isSource: true, isBeanParam, paramTypeSimpleName }
  }

  // Unannotated request entity body parameter on @POST / @PUT / @PATCH methods
  // (Bean validation annotations like @Valid, @NotNull, @NotBlank may still be present)
  const acceptsEntityBody = httpVerbs.some((verb) => JAXRS_BODY_HTTP_METHODS.has(verb))
  if (acceptsEntityBody) {
    return { isSource: true, isBeanParam: false, paramTypeSimpleName }
  }

  return { isSource: false, isBeanParam: false, paramTypeSimpleName }
}

function collectClassJaxrsAnnotatedFields(
  classInfo: DiscoveredClassInfo,
  fileCache: Map<string, string[]>,
  taintSources: JaxrsTaintSourceEntry[],
  taintedFields: JaxrsTaintedFieldMeta[],
  seenSourceKeys: Set<string>,
  beanParamTypeNames: Set<string>
): void {
  const body = classInfo.classNode?.body
  const bodyItems: any[] = Array.isArray(body)
    ? body
    : Array.isArray(body?.body)
      ? body.body
      : []

  for (const memberNode of bodyItems) {
    if (!memberNode || typeof memberNode !== 'object') continue

    // Field injection: @QueryParam("x") private String x;
    if (memberNode.type === 'VariableDeclaration' && memberNode.id?.type === 'Identifier') {
      const annotations = collectNodeAnnotations(memberNode, fileCache)
      if (!hasAnyAnnotation(annotations, JAXRS_PARAM_SOURCE_ANNOTATIONS)) continue

      const fieldName: string = memberNode.id.name
      const fieldTypeSimple = getSimpleTypeName(memberNode.varType)
      if (
        (annotations.includes('BeanParam') || annotations.includes('MultipartForm')) &&
        fieldTypeSimple
      ) {
        beanParamTypeNames.add(fieldTypeSimple)
      }

      taintedFields.push({
        classQid: classInfo.classQid,
        className: classInfo.className,
        sourceFile: classInfo.sourceFile,
        fieldName,
      })

      const classStart = classInfo.classNode?.loc?.start?.line
      const classEnd = classInfo.classNode?.loc?.end?.line
      const key = `field::${classInfo.sourceFile}::${fieldName}::${classStart}-${classEnd}`
      if (!seenSourceKeys.has(key) && classInfo.sourceFile && classStart && classEnd) {
        seenSourceKeys.add(key)
        taintSources.push({
          introPoint: 4,
          path: fieldName,
          scopeFunc: 'all',
          scopeFile: classInfo.sourceFile,
          locStart: classStart,
          locEnd: classEnd,
        })
      }
    }

    // Setter property injection: @QueryParam("x") public void setX(String x)
    if (
      memberNode.type === 'FunctionDefinition' &&
      memberNode.id?.type === 'Identifier' &&
      Array.isArray(memberNode.parameters) &&
      memberNode.parameters.length === 1
    ) {
      const annotations = collectNodeAnnotations(memberNode, fileCache)
      if (!hasAnyAnnotation(annotations, JAXRS_PARAM_SOURCE_ANNOTATIONS)) continue
      const param = memberNode.parameters[0]
      if (param?.id?.type === 'Identifier') {
        const paramName = param.id.name
        const key = `setter::${classInfo.sourceFile}::${memberNode.id.name}::${paramName}`
        if (!seenSourceKeys.has(key)) {
          seenSourceKeys.add(key)
          taintSources.push({
            introPoint: 4,
            path: paramName,
            scopeFunc: memberNode.id.name,
            scopeFile: classInfo.sourceFile,
            locStart: param.id.loc?.start?.line ?? param.loc?.start?.line,
            locEnd: param.id.loc?.end?.line ?? param.loc?.end?.line,
            locColumnStart: param.id.loc?.start?.column,
            locColumnEnd: param.id.loc?.end?.column,
          })
        }
      }
      const methodName: string = memberNode.id.name
      if (methodName.startsWith('set') && methodName.length > 3) {
        const inferredField = methodName.charAt(3).toLowerCase() + methodName.slice(4)
        taintedFields.push({
          classQid: classInfo.classQid,
          className: classInfo.className,
          sourceFile: classInfo.sourceFile,
          fieldName: inferredField,
        })
      }
    }
  }
}

/**
 * Collect Jakarta / Java EE JAX-RS (`jakarta.ws.rs.*` & `javax.ws.rs.*`) resource entrypoints and taint sources.
 */
export function getJaxrsEntryPointAndSource(packageManager: any): JaxrsCollectResult {
  const TaintSource: JaxrsTaintSourceEntry[] = []
  const taintedFields: JaxrsTaintedFieldMeta[] = []
  const entryPoints: any[] = []
  const seenEntryPoints = new Set<any>()
  const seenSourceKeys = new Set<string>()
  const beanParamTypeNames = new Set<string>()
  const fileCache = new Map<string, string[]>()

  if (!packageManager) {
    return {
      selfCollectJaxrsEntryPoints: entryPoints,
      selfCollectJaxrsTaintSource: TaintSource,
      selfCollectJaxrsTaintedFields: taintedFields,
    }
  }

  const classesByQid = collectAllClassesFromPackages(packageManager, fileCache)
  const classesBySimpleName = new Map<string, DiscoveredClassInfo[]>()
  for (const info of classesByQid.values()) {
    const list = classesBySimpleName.get(info.className) || []
    list.push(info)
    classesBySimpleName.set(info.className, list)
  }

  for (const classInfo of classesByQid.values()) {
    const isInterface = Boolean(classInfo.classNode?._meta?.isInterface)
    const isAbstract = Boolean(classInfo.classNode?._meta?.isAbstract)
    const superInfos = findSuperClassInfos(classInfo, classesByQid, classesBySimpleName)
    const hasInheritedClassPath = superInfos.some((sup) => sup.hasClassPath)
    const isJaxrsResourceClass = classInfo.hasClassPath || hasInheritedClassPath

    // Collect class-level @*Param fields on any concrete class or resource class
    collectClassJaxrsAnnotatedFields(
      classInfo,
      fileCache,
      TaintSource,
      taintedFields,
      seenSourceKeys,
      beanParamTypeNames
    )

    // Skip registering interface/abstract methods directly when concrete implementations will be collected
    if (isInterface || isAbstract) {
      continue
    }

    for (const [methodName, fclos] of classInfo.methods.entries()) {
      // Skip constructors
      if (methodName === classInfo.className || methodName === '<init>') continue

      const candidateNodes: any[] = [
        fclos?.ast?.node || fclos?.ast?.fdef,
        ...(Array.isArray(fclos?.overloaded) ? fclos.overloaded : []),
      ].filter((n) => n && n.type === 'FunctionDefinition')
      const uniqueNodes = Array.from(new Set(candidateNodes))

      let matchedAsEntryPoint = false

      for (const methodNode of uniqueNodes) {
        const ownAnnotations = collectNodeAnnotations(methodNode, fileCache)
        let httpVerbs = getHttpVerbs(ownAnnotations)
        let hasMethodPath = ownAnnotations.includes('Path')

        // Check overridden interface / superclass method annotations if implementation omits them
        let inheritedMethodNode: any = null
        if (httpVerbs.length === 0 && !hasMethodPath && superInfos.length > 0) {
          for (const sup of superInfos) {
            const supFclos = sup.methods.get(methodName)
            const supNode = supFclos?.ast?.node || supFclos?.ast?.fdef
            if (!supNode || supNode.type !== 'FunctionDefinition') continue
            const supParams = Array.isArray(supNode.parameters) ? supNode.parameters : []
            const curParams = Array.isArray(methodNode.parameters) ? methodNode.parameters : []
            if (supParams.length !== curParams.length) continue
            const supAnnos = collectNodeAnnotations(supNode, fileCache)
            const supVerbs = getHttpVerbs(supAnnos)
            const supHasPath = supAnnos.includes('Path')
            if (supVerbs.length > 0 || (sup.hasClassPath && supHasPath)) {
              httpVerbs = supVerbs
              hasMethodPath = supHasPath
              inheritedMethodNode = supNode
              break
            }
          }
        }

        const isJaxrsEndpointMethod =
          httpVerbs.length > 0 || (isJaxrsResourceClass && hasMethodPath)
        if (!isJaxrsEndpointMethod) continue

        matchedAsEntryPoint = true

        if (entryPointAndSourceAtSameTime && Array.isArray(methodNode.parameters)) {
          const inheritedParams: any[] = Array.isArray(inheritedMethodNode?.parameters)
            ? inheritedMethodNode.parameters
            : []

          for (let idx = 0; idx < methodNode.parameters.length; idx++) {
            const param = methodNode.parameters[idx]
            if (!param || param.type !== 'VariableDeclaration' || param.id?.type !== 'Identifier') {
              continue
            }

            let decision = classifyJaxrsParameter(param, httpVerbs, fileCache)
            if (!decision.isSource && inheritedParams[idx]) {
              const inheritedDecision = classifyJaxrsParameter(inheritedParams[idx], httpVerbs, fileCache)
              if (inheritedDecision.isSource) {
                decision = {
                  isSource: true,
                  isBeanParam: inheritedDecision.isBeanParam,
                  paramTypeSimpleName: decision.paramTypeSimpleName || inheritedDecision.paramTypeSimpleName,
                }
              }
            }

            if (decision.isBeanParam && decision.paramTypeSimpleName) {
              beanParamTypeNames.add(decision.paramTypeSimpleName)
            }

            if (!decision.isSource) continue

            const sourceFile = methodNode.loc?.sourcefile || classInfo.sourceFile
            const funcName = methodNode.id?.name || methodName
            const locStart = param.id.loc?.start?.line ?? param.loc?.start?.line
            const locEnd = param.id.loc?.end?.line ?? param.loc?.end?.line
            const sourceKey = `param::${sourceFile}::${funcName}::${param.id.name}::${locStart}`
            if (!seenSourceKeys.has(sourceKey)) {
              seenSourceKeys.add(sourceKey)
              TaintSource.push({
                introPoint: 4,
                path: param.id.name,
                scopeFunc: funcName,
                scopeFile: sourceFile,
                locStart,
                locEnd,
                locColumnStart: param.id.loc?.start?.column,
                locColumnEnd: param.id.loc?.end?.column,
              })
            }
          }
        }
      }

      if (matchedAsEntryPoint && !seenEntryPoints.has(fclos)) {
        seenEntryPoints.add(fclos)
        const fnNode = fclos.ast?.node || fclos.ast?.fdef
        const sourceFile: string | undefined = fnNode?.loc?.sourcefile || classInfo.sourceFile
        if (sourceFile) {
          const mainDirPrefix = Config.maindirPrefix
          fclos.filePath =
            mainDirPrefix && sourceFile.includes(mainDirPrefix)
              ? sourceFile.substring(sourceFile.indexOf(mainDirPrefix) + mainDirPrefix.length)
              : sourceFile
        }
        fclos.functionName = fclos.sid || methodName
        fclos.attribute = 'HTTP'
        entryPoints.push(fclos)
      }
    }
  }

  // Ensure any @BeanParam DTO classes discovered during method scanning also have their @*Param fields collected
  for (const beanSimpleName of beanParamTypeNames) {
    const candidates = classesBySimpleName.get(beanSimpleName) || []
    for (const beanClassInfo of candidates) {
      collectClassJaxrsAnnotatedFields(
        beanClassInfo,
        fileCache,
        TaintSource,
        taintedFields,
        seenSourceKeys,
        beanParamTypeNames
      )
    }
  }

  return {
    selfCollectJaxrsEntryPoints: entryPoints,
    selfCollectJaxrsTaintSource: TaintSource,
    selfCollectJaxrsTaintedFields: taintedFields,
  }
}

module.exports = {
  JAXRS_HTTP_METHOD_ANNOTATIONS,
  JAXRS_BODY_HTTP_METHODS,
  JAXRS_PARAM_SOURCE_ANNOTATIONS,
  JAXRS_CONTEXT_ANNOTATIONS,
  JAXRS_CONTEXT_TYPES,
  extractAnnotationSimpleNames,
  collectNodeAnnotations,
  getJaxrsEntryPointAndSource,
}
