import * as path from 'path'
import { extractRelativePath } from '../../../../../util/file-util'
import * as Constant from '../../../../../util/constant'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const config = require('../../../../../config')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { findSourceOfFuncParam } = require('../../common/entrypoint-collector/python-entrypoint-source')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const EntryPointClass = require('../../../common/entrypoint/entrypoint')

interface ASTObject {
  type?: string
  body?: any
  [key: string]: any
}

interface FilenameAstMap {
  [filename: string]: ASTObject
}

interface LocalImportOrigin {
  fromModule: string
  importedName: string
}

interface FileImportInfo {
  aiohttpMap: Map<string, string>
  localImports: Map<string, LocalImportOrigin>
  moduleImports: Map<string, string>
  hasAiohttpImport: boolean
}

interface ClassRecord {
  key: string
  filename: string
  shortFileName: string
  className: string
  node: ASTObject
  superNodes: any[]
  importInfo: FileImportInfo
  directAiohttpView: boolean
}

interface FileSymbols {
  filename: string
  shortFileName: string
  body: any[]
  importInfo: FileImportInfo
  topLevelFuncs: Map<string, ASTObject[]>
  topLevelClasses: Map<string, ASTObject[]>
  localFuncsByScope: WeakMap<ASTObject, Map<string, ASTObject[]>>
  localClassesByScope: WeakMap<ASTObject, Map<string, ASTObject[]>>
  classes: ClassRecord[]
}

interface TaintSourceItem {
  introPoint: number
  kind: string
  path: string
  scopeFunc: string
  scopeFile: string
  attribute?: string
  locStart?: number
  locEnd?: number
  locColumnStart?: number
  locColumnEnd?: number
}

interface AiohttpCollectorResult {
  aiohttpEntryPointArray: EntryPoint[]
  aiohttpEntryPointSourceArray: TaintSourceItem[]
}

interface CollectorState {
  entryPoints: EntryPoint[]
  entryPointSources: TaintSourceItem[]
  seenEntryPoints: Set<string>
  seenSources: Set<string>
  filesByName: Map<string, FileSymbols>
  classesByName: Map<string, ClassRecord[]>
  classByFileAndName: Map<string, ClassRecord>
  viewStatusCache: Map<string, boolean>
}

interface ScopeBindings {
  validApps: Set<string>
  validRouters: Set<string>
  validRouteTables: Set<string>
  instanceClasses: Map<string, string>
  funcScopes: ASTObject[]
}

const AIOHTTP_VIEW_REQUEST_SOURCE_ATTR = 'aiohttp_view_request'
const HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options'])
const ROUTE_TABLE_FUNC_DECORATORS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'route'])
const ROUTE_DEF_FACTORY_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'view', 'route'])
const ROUTER_ADD_METHODS = new Set([
  'add_get',
  'add_post',
  'add_put',
  'add_delete',
  'add_patch',
  'add_head',
  'add_options',
  'add_route',
  'add_view',
])
const MAX_INHERITANCE_DEPTH = 10
const MAX_AST_TRAVERSAL_DEPTH = 64

/**
 * Extracts literal string value from an AST node.
 * @param node AST node
 * @returns {string | null} String value or null
 */
function extractStringValue(node: any): string | null {
  if (!node || typeof node !== 'object') return null
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value
  if (node.type === 'Identifier' && typeof node.name === 'string') return node.name
  return null
}

/**
 * Checks whether a module path refers to aiohttp or one of its submodules.
 * @param name Module or canonical name
 * @returns {boolean} True if it belongs to aiohttp
 */
function isAiohttpModuleName(name: string): boolean {
  return name === 'aiohttp' || name.startsWith('aiohttp.')
}

/**
 * Normalizes a file path into a dotted Python module name.
 * @param filePath Relative or absolute file path
 * @returns {string} Dotted module name
 */
function normalizeModulePath(filePath: string): string {
  const normalized = filePath.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\.py$/, '').replace(/\//g, '.')
  return normalized.endsWith('.__init__') ? normalized.slice(0, -'.__init__'.length) : normalized
}

/**
 * Normalizes a filesystem path to POSIX format for exact comparison.
 * @param filePath Raw filesystem path
 * @returns {string} Normalized absolute path
 */
function normalizeFileIdentity(filePath: string): string {
  const normalized = path.resolve(filePath).replace(/\\/g, '/')
  return process.platform === 'win32' ? normalized.toLowerCase() : normalized
}

/**
 * Records a single ImportExpression declaration into file import info.
 * @param node Statement node
 * @param info File import info to mutate
 * @returns {void}
 */
function recordImportDeclaration(node: any, info: FileImportInfo): void {
  if (node?.type !== 'VariableDeclaration' || node.init?.type !== 'ImportExpression') return
  const localName = node.id?.name
  if (typeof localName !== 'string' || !localName) return

  const fromValue = extractStringValue(node.init.from)
  const importedName = extractStringValue(node.init.imported)
  if (!importedName || importedName === '*') return

  if (fromValue) {
    if (isAiohttpModuleName(fromValue)) {
      info.aiohttpMap.set(localName, `${fromValue}.${importedName}`)
      info.hasAiohttpImport = true
    } else {
      info.localImports.set(localName, { fromModule: fromValue, importedName })
    }
    return
  }

  if (isAiohttpModuleName(importedName)) {
    info.aiohttpMap.set(localName, importedName)
    info.hasAiohttpImport = true
    if (localName === importedName && importedName.startsWith('aiohttp.')) {
      info.aiohttpMap.set('aiohttp', 'aiohttp')
    }
  } else {
    info.moduleImports.set(localName, importedName)
  }
}

/**
 * Analyzes top-level import declarations inside a Python AST body.
 * @param body AST body statements
 * @returns {FileImportInfo} Collected import provenance info
 */
function analyzeImports(body: any[]): FileImportInfo {
  const info: FileImportInfo = {
    aiohttpMap: new Map(),
    localImports: new Map(),
    moduleImports: new Map(),
    hasAiohttpImport: false,
  }
  if (!Array.isArray(body)) return info
  for (const stmt of body) {
    recordImportDeclaration(stmt, info)
  }
  return info
}

/**
 * Resolves an Identifier or MemberAccess chain to its canonical aiohttp name.
 * @param node AST expression node
 * @param aiohttpMap File aiohttp import map
 * @returns {string | null} Canonical aiohttp symbol name or null
 */
function resolveCanonicalName(node: any, aiohttpMap: Map<string, string>): string | null {
  if (!node || typeof node !== 'object') return null
  if (node.type === 'Identifier' && typeof node.name === 'string') {
    return aiohttpMap.get(node.name) || null
  }
  if (node.type === 'MemberAccess') {
    const objectCanonical = resolveCanonicalName(node.object, aiohttpMap)
    const propertyName = node.property?.name
    if (objectCanonical && typeof propertyName === 'string') {
      return `${objectCanonical}.${propertyName}`
    }
  }
  return null
}

/**
 * Checks whether a canonical name identifies aiohttp.web.Application.
 * @param canonical Canonical symbol name
 * @returns {boolean} True if it references Application
 */
function isApplicationCanonical(canonical: string | null): boolean {
  return canonical === 'aiohttp.web.Application' || canonical === 'aiohttp.web_app.Application'
}

/**
 * Checks whether a canonical name identifies aiohttp.web.RouteTableDef.
 * @param canonical Canonical symbol name
 * @returns {boolean} True if it references RouteTableDef
 */
function isRouteTableDefCanonical(canonical: string | null): boolean {
  return canonical === 'aiohttp.web.RouteTableDef' || canonical === 'aiohttp.web_routedef.RouteTableDef'
}

/**
 * Checks whether a canonical name identifies aiohttp.web.View.
 * @param canonical Canonical symbol name
 * @returns {boolean} True if it references View
 */
function isViewCanonical(canonical: string | null): boolean {
  return canonical === 'aiohttp.web.View' || canonical === 'aiohttp.web_urldispatcher.View'
}

/**
 * Checks whether a canonical name identifies aiohttp.web.middleware.
 * @param canonical Canonical symbol name
 * @returns {boolean} True if it references middleware
 */
function isMiddlewareCanonical(canonical: string | null): boolean {
  return canonical === 'aiohttp.web.middleware' || canonical === 'aiohttp.web_middlewares.middleware'
}

/**
 * Extracts the route factory method name if callee references aiohttp.web.get/post/view/etc.
 * @param callee Call callee node
 * @param aiohttpMap File aiohttp import map
 * @returns {string | null} Factory method name or null
 */
function getRouteDefFactoryMethod(callee: any, aiohttpMap: Map<string, string>): string | null {
  const canonical = resolveCanonicalName(callee, aiohttpMap)
  if (!canonical) return null
  const prefixes = ['aiohttp.web.', 'aiohttp.web_routedef.']
  for (const prefix of prefixes) {
    if (canonical.startsWith(prefix)) {
      const method = canonical.slice(prefix.length)
      if (ROUTE_DEF_FACTORY_METHODS.has(method)) return method
    }
  }
  return null
}

/**
 * Extracts child statement lists from block/compound AST nodes.
 * @param node AST node
 * @returns {any[]} Array of child nodes or lists
 */
function getChildStatements(node: any): any[] {
  if (!node || typeof node !== 'object') return []
  const children: any[] = []
  if (Array.isArray(node.body)) children.push(...node.body)
  else if (node.body && typeof node.body === 'object') children.push(node.body)
  if (node.consequent) children.push(node.consequent)
  if (node.alternate) children.push(node.alternate)
  if (node.block) children.push(node.block)
  if (node.handler) children.push(node.handler)
  if (Array.isArray(node.handlers)) children.push(...node.handlers)
  if (node.finalizer) children.push(node.finalizer)
  if (Array.isArray(node.expressions)) children.push(...node.expressions)
  if (node.expression) children.push(node.expression)
  return children
}

/**
 * Pushes an AST definition node into a name-keyed index map.
 * @param map Target index map
 * @param name Symbol name
 * @param node AST definition node
 * @returns {void}
 */
function appendDefinition(map: Map<string, ASTObject[]>, name: string, node: ASTObject): void {
  const list = map.get(name)
  if (list) list.push(node)
  else map.set(name, [node])
}

/**
 * Collects direct function and class definitions inside a single lexical scope (never descending into classes or nested functions).
 * @param stmts Statement list for the scope
 * @param funcs Function definition map to populate
 * @param classes Class definition map to populate
 * @param depth Current recursion depth
 * @returns {void}
 */
function collectDirectScopeDefinitions(
  stmts: any[],
  funcs: Map<string, ASTObject[]>,
  classes: Map<string, ASTObject[]>,
  depth: number
): void {
  if (depth > MAX_AST_TRAVERSAL_DEPTH) return
  for (const node of stmts) {
    if (!node || typeof node !== 'object') continue
    if (node.type === 'FunctionDefinition' && typeof node.id?.name === 'string') {
      appendDefinition(funcs, node.id.name, node)
      continue
    }
    if (node.type === 'ClassDefinition' && typeof node.id?.name === 'string') {
      appendDefinition(classes, node.id.name, node)
      continue
    }
    const children = getChildStatements(node)
    if (children.length > 0) {
      collectDirectScopeDefinitions(children, funcs, classes, depth + 1)
    }
  }
}

/**
 * Indexes nested function scopes so factory-local handlers resolve lexically without leaking into other scopes.
 * @param funcs Function definitions in current scope
 * @param localFuncsByScope WeakMap of enclosing function -> direct inner funcs
 * @param localClassesByScope WeakMap of enclosing function -> direct inner classes
 * @param depth Current recursion depth
 * @returns {void}
 */
function indexNestedFunctionScopes(
  funcs: Map<string, ASTObject[]>,
  localFuncsByScope: WeakMap<ASTObject, Map<string, ASTObject[]>>,
  localClassesByScope: WeakMap<ASTObject, Map<string, ASTObject[]>>,
  depth: number
): void {
  if (depth > MAX_AST_TRAVERSAL_DEPTH) return
  for (const defs of funcs.values()) {
    for (const fn of defs) {
      const innerFuncs = new Map<string, ASTObject[]>()
      const innerClasses = new Map<string, ASTObject[]>()
      const children = getChildStatements(fn)
      collectDirectScopeDefinitions(children, innerFuncs, innerClasses, 0)
      localFuncsByScope.set(fn, innerFuncs)
      localClassesByScope.set(fn, innerClasses)
      indexNestedFunctionScopes(innerFuncs, localFuncsByScope, localClassesByScope, depth + 1)
    }
  }
}

/**
 * Extracts a simple relative path for a source file inside the project directory.
 * @param filename Absolute or relative file path
 * @param dir Project root directory
 * @returns {string} Relative path used by YASA entrypoints
 */
function getShortFileName(filename: string, dir: string): string {
  const normalizedFile = filename.replace(/\\/g, '/')
  const normalizedDir = dir.replace(/\\/g, '/')
  if (normalizedFile.startsWith(normalizedDir)) {
    return extractRelativePath(normalizedFile, normalizedDir) || normalizedFile
  }
  return extractRelativePath(filename, dir) || filename
}

/**
 * Registers top-level class definitions of a file into the global collector maps.
 * @param body File AST body statements
 * @param filename Absolute or relative file path
 * @param shortFileName Normalized relative file path
 * @param importInfo File import provenance info
 * @param state Collector state
 * @returns {ClassRecord[]} Class records discovered in the file
 */
function registerTopLevelClasses(
  body: any[],
  filename: string,
  shortFileName: string,
  importInfo: FileImportInfo,
  state: CollectorState
): ClassRecord[] {
  const classes: ClassRecord[] = []
  for (const stmt of body) {
    if (stmt?.type !== 'ClassDefinition' || typeof stmt.id?.name !== 'string') continue
    const superNodes = Array.isArray(stmt.supers) ? stmt.supers : []
    const directAiohttpView = superNodes.some((s: any) =>
      isViewCanonical(resolveCanonicalName(s, importInfo.aiohttpMap))
    )
    const record: ClassRecord = {
      key: `${filename}::${stmt.id.name}`,
      filename,
      shortFileName,
      className: stmt.id.name,
      node: stmt,
      superNodes,
      importInfo,
      directAiohttpView,
    }
    classes.push(record)
    state.classByFileAndName.set(record.key, record)
    const list = state.classesByName.get(record.className)
    if (list) list.push(record)
    else state.classesByName.set(record.className, [record])
  }
  return classes
}

/**
 * Collects per-file symbols and registers top-level classes into global maps.
 * @param filenameAstObj Filename to AST map
 * @param dir Project root directory
 * @param state Collector state
 * @returns {FileSymbols[]} Per-file symbol descriptors
 */
function collectProjectSymbols(filenameAstObj: FilenameAstMap, dir: string, state: CollectorState): FileSymbols[] {
  const files: FileSymbols[] = []
  for (const filename in filenameAstObj) {
    if (!Object.prototype.hasOwnProperty.call(filenameAstObj, filename)) continue
    const body = filenameAstObj[filename]?.body
    if (!Array.isArray(body)) continue

    const shortFileName = getShortFileName(filename, dir)
    const importInfo = analyzeImports(body)
    const topLevelFuncs = new Map<string, ASTObject[]>()
    const topLevelClasses = new Map<string, ASTObject[]>()
    const localFuncsByScope = new WeakMap<ASTObject, Map<string, ASTObject[]>>()
    const localClassesByScope = new WeakMap<ASTObject, Map<string, ASTObject[]>>()
    collectDirectScopeDefinitions(body, topLevelFuncs, topLevelClasses, 0)
    indexNestedFunctionScopes(topLevelFuncs, localFuncsByScope, localClassesByScope, 0)
    const classes = registerTopLevelClasses(body, filename, shortFileName, importInfo, state)

    const symbols: FileSymbols = {
      filename,
      shortFileName,
      body,
      importInfo,
      topLevelFuncs,
      topLevelClasses,
      localFuncsByScope,
      localClassesByScope,
      classes,
    }
    files.push(symbols)
    state.filesByName.set(filename, symbols)
  }
  return files
}

/**
 * Resolves a relative Python module import against the owner file's directory.
 * @param ownerFilename Importing file path
 * @param fromModule Raw module specifier starting with '.'
 * @param filesByName Project file symbol map
 * @returns {FileSymbols | null} Unique matching file symbol or null
 */
function resolveRelativeModuleFile(
  ownerFilename: string,
  fromModule: string,
  filesByName: Map<string, FileSymbols>
): FileSymbols | null {
  const match = fromModule.match(/^(\.+)(.*)$/)
  if (!match) return null
  const upLevels = match[1].length - 1
  const subModule = match[2].replace(/\./g, '/')
  let baseDir = path.dirname(ownerFilename)
  for (let i = 0; i < upLevels; i++) {
    baseDir = path.dirname(baseDir)
  }
  const candidates = subModule
    ? [path.join(baseDir, `${subModule}.py`), path.join(baseDir, subModule, '__init__.py')]
    : [path.join(baseDir, '__init__.py')]
  const candidateIds = new Set(candidates.map(normalizeFileIdentity))
  for (const file of filesByName.values()) {
    if (candidateIds.has(normalizeFileIdentity(file.filename))) return file
  }
  return null
}

/**
 * Resolves a Python module specifier to a unique parsed file in the project.
 * Fails closed (returns null) when the module name is empty or matches ambiguously.
 * @param ownerFile Importing file descriptor
 * @param fromModule Module specifier (e.g., 'handlers', 'pkg.handlers', '.handlers')
 * @param state Collector state
 * @returns {FileSymbols | null} Unique matching file descriptor or null
 */
function resolveModuleFile(ownerFile: FileSymbols, fromModule: string, state: CollectorState): FileSymbols | null {
  if (!fromModule) return null
  if (fromModule.startsWith('.')) {
    return resolveRelativeModuleFile(ownerFile.filename, fromModule, state.filesByName)
  }

  const exactMatches: FileSymbols[] = []
  const suffixMatches: FileSymbols[] = []
  for (const file of state.filesByName.values()) {
    const modName = normalizeModulePath(file.shortFileName)
    if (!modName) continue
    if (modName === fromModule) exactMatches.push(file)
    else if (modName.endsWith(`.${fromModule}`)) suffixMatches.push(file)
  }
  if (exactMatches.length === 1) return exactMatches[0]
  if (exactMatches.length === 0 && suffixMatches.length === 1) return suffixMatches[0]
  return null
}

/**
 * Resolves a local import origin to a matching ClassRecord across files without empty-module wildcards.
 * @param owner Class record defining the subclass
 * @param origin Local import origin
 * @param state Collector state
 * @returns {ClassRecord[]} Matching class records (at most one unambiguous target)
 */
function findClassesByImportOrigin(
  owner: ClassRecord,
  origin: LocalImportOrigin,
  state: CollectorState
): ClassRecord[] {
  const ownerFile = state.filesByName.get(owner.filename)
  if (!ownerFile) return []
  const moduleSpec =
    origin.fromModule.startsWith('.') && origin.fromModule.replace(/^\.+/, '') === ''
      ? `${origin.fromModule}${origin.importedName}`
      : origin.fromModule
  const targetFile = resolveModuleFile(ownerFile, moduleSpec, state)
  if (!targetFile) return []
  const targetClass = state.classByFileAndName.get(`${targetFile.filename}::${origin.importedName}`)
  return targetClass ? [targetClass] : []
}

/**
 * Resolves the parent class records referenced by a superclass AST node.
 * @param owner Class record defining the subclass
 * @param superNode Superclass AST node
 * @param state Collector state
 * @returns {ClassRecord[]} Candidate parent class records
 */
function resolveParentClasses(owner: ClassRecord, superNode: any, state: CollectorState): ClassRecord[] {
  if (!superNode || typeof superNode !== 'object') return []
  if (superNode.type !== 'Identifier' || typeof superNode.name !== 'string') return []

  const superName = superNode.name
  const sameFile = state.classByFileAndName.get(`${owner.filename}::${superName}`)
  if (sameFile) return [sameFile]

  const origin = owner.importInfo.localImports.get(superName)
  if (origin) return findClassesByImportOrigin(owner, origin, state)

  return []
}

/**
 * Checks whether a class record directly or transitively inherits from aiohttp.web.View.
 * @param record Class record to evaluate
 * @param state Collector state
 * @param visited Visited class keys for cycle protection
 * @returns {boolean} True if the class is an aiohttp View subclass
 */
function isAiohttpViewSubclass(record: ClassRecord, state: CollectorState, visited: Set<string> = new Set()): boolean {
  const cached = state.viewStatusCache.get(record.key)
  if (cached !== undefined) return cached
  if (record.directAiohttpView) {
    state.viewStatusCache.set(record.key, true)
    return true
  }
  if (visited.has(record.key) || visited.size >= MAX_INHERITANCE_DEPTH) return false
  visited.add(record.key)

  for (const superNode of record.superNodes) {
    const parents = resolveParentClasses(record, superNode, state)
    if (parents.some((parent) => isAiohttpViewSubclass(parent, state, visited))) {
      state.viewStatusCache.set(record.key, true)
      return true
    }
  }
  if (visited.size === 1) {
    state.viewStatusCache.set(record.key, false)
  }
  return false
}

/**
 * Appends an EntryPoint if not already registered.
 * @param state Collector state
 * @param shortFileName Relative file path
 * @param functionName Function or method name
 * @param funcNode Function AST node
 * @param receiverType Optional owning class name
 * @returns {void}
 */
function addEntryPoint(
  state: CollectorState,
  shortFileName: string,
  functionName: string,
  funcNode: ASTObject,
  receiverType?: string
): void {
  const funcLocStart = funcNode.loc?.start?.line as number | undefined
  const funcLocEnd = funcNode.loc?.end?.line as number | undefined
  const key = `${shortFileName}::${functionName}::${funcLocStart ?? ''}::${funcLocEnd ?? ''}`
  if (state.seenEntryPoints.has(key)) return
  state.seenEntryPoints.add(key)

  const entryPoint = new EntryPointClass(Constant.ENGIN_START_FUNCALL) as EntryPoint
  entryPoint.filePath = shortFileName
  entryPoint.functionName = functionName
  entryPoint.attribute = 'HTTP'
  entryPoint.funcLocStart = funcLocStart
  entryPoint.funcLocEnd = funcLocEnd
  if (receiverType) {
    entryPoint.funcReceiverType = receiverType
  }
  state.entryPoints.push(entryPoint)
}

/**
 * Appends a TaintSource item if not already registered.
 * @param state Collector state
 * @param source TaintSource descriptor
 * @returns {void}
 */
function addSource(state: CollectorState, source: TaintSourceItem): void {
  const key = `${source.scopeFile}::${source.scopeFunc}::${source.path}::${source.locStart ?? ''}::${source.locEnd ?? ''}`
  if (state.seenSources.has(key)) return
  state.seenSources.add(key)
  state.entryPointSources.push(source)
}

/**
 * Extracts the receiver identifier name of a Python class method (handles non-standard names and uast4py's stripped self).
 * @param methodNode FunctionDefinition AST node inside a class body
 * @returns {{ name: string; isExplicitParam: boolean } | null} Receiver descriptor or null if static/missing
 */
function getMethodReceiver(methodNode: ASTObject): { name: string; isExplicitParam: boolean } | null {
  const decorators = Array.isArray(methodNode._meta?.decorators) ? methodNode._meta.decorators : []
  if (decorators.some((d: any) => d?.type === 'Identifier' && d.name === 'staticmethod')) {
    return null
  }
  let bodyStmts: any[] = []
  if (methodNode.body?.type === 'ScopedStatement' && Array.isArray(methodNode.body.body)) {
    bodyStmts = methodNode.body.body
  } else if (Array.isArray(methodNode.body)) {
    bodyStmts = methodNode.body
  }
  const firstStmt = bodyStmts[0]
  if (
    firstStmt?.type === 'VariableDeclaration' &&
    firstStmt.init?.type === 'ThisExpression' &&
    typeof firstStmt.id?.name === 'string' &&
    firstStmt.id.name
  ) {
    return { name: firstStmt.id.name, isExplicitParam: false }
  }
  const firstParam = Array.isArray(methodNode.parameters) ? methodNode.parameters[0] : null
  if (firstParam?.type === 'VariableDeclaration' && typeof firstParam.id?.name === 'string' && firstParam.id.name) {
    return { name: firstParam.id.name, isExplicitParam: true }
  }
  return null
}

/**
 * Registers a regular aiohttp handler or middleware function and its request parameter source.
 * @param state Collector state
 * @param file File symbols descriptor
 * @param funcNode FunctionDefinition AST node
 * @param isBoundMethod True if registering a class method (skips explicit receiver param if present)
 * @returns {void}
 */
function registerFunctionHandler(
  state: CollectorState,
  file: FileSymbols,
  funcNode: ASTObject,
  isBoundMethod = false
): void {
  const funcName = funcNode.id?.name
  if (typeof funcName !== 'string' || !funcName) return
  addEntryPoint(state, file.shortFileName, funcName, funcNode)

  if (!config.entryPointAndSourceAtSameTime) return
  const receiver = isBoundMethod ? getMethodReceiver(funcNode) : null
  const paramIndex = receiver?.isExplicitParam ? 1 : 0
  const sources = findSourceOfFuncParam(file.filename, funcName, funcNode, [paramIndex]) as TaintSourceItem[]
  if (Array.isArray(sources)) {
    for (const source of sources) addSource(state, source)
  }
}

/**
 * Registers HTTP method handlers of an aiohttp View class and marks `<receiver>.request` as an aiohttp View source.
 * @param state Collector state
 * @param file File symbols descriptor
 * @param classNode ClassDefinition AST node
 * @returns {void}
 */
function registerViewClass(state: CollectorState, file: FileSymbols, classNode: ASTObject): void {
  const classBody = Array.isArray(classNode.body) ? classNode.body : []
  const className = typeof classNode.id?.name === 'string' ? classNode.id.name : undefined
  for (const member of classBody) {
    if (member?.type !== 'FunctionDefinition' || typeof member.id?.name !== 'string') continue
    const methodName = member.id.name
    if (!HTTP_METHODS.has(methodName)) continue

    addEntryPoint(state, file.shortFileName, methodName, member, className)
    if (!config.entryPointAndSourceAtSameTime) continue
    const receiver = getMethodReceiver(member)
    if (!receiver) continue
    addSource(state, {
      introPoint: 4,
      kind: 'PYTHON_INPUT',
      path: `${receiver.name}.request`,
      scopeFunc: methodName,
      scopeFile: file.filename,
      attribute: AIOHTTP_VIEW_REQUEST_SOURCE_ATTR,
      locStart: member.loc?.start?.line,
      locEnd: member.loc?.end?.line,
      locColumnStart: member.loc?.start?.column,
      locColumnEnd: member.loc?.end?.column,
    })
  }
}

/**
 * Checks whether a decorator attaches a function to a known RouteTableDef instance.
 * @param deco Decorator AST node
 * @param validRouteTables Known RouteTableDef variable names
 * @param allowedMethods Set of allowed decorator method names
 * @returns {boolean} True if decorator matches
 */
function isRouteTableDecorator(deco: any, validRouteTables: Set<string>, allowedMethods: Set<string>): boolean {
  if (deco?.type !== 'CallExpression' || deco.callee?.type !== 'MemberAccess') return false
  const objectName = deco.callee.object?.type === 'Identifier' ? deco.callee.object.name : null
  const methodName = deco.callee.property?.name
  return Boolean(objectName && validRouteTables.has(objectName) && allowedMethods.has(methodName))
}

/**
 * Checks whether a decorator references aiohttp.web.middleware.
 * @param deco Decorator AST node
 * @param aiohttpMap File aiohttp import map
 * @returns {boolean} True if decorator is aiohttp middleware
 */
function isAiohttpMiddlewareDecorator(deco: any, aiohttpMap: Map<string, string>): boolean {
  if (!deco || (deco.type !== 'MemberAccess' && deco.type !== 'Identifier')) return false
  return isMiddlewareCanonical(resolveCanonicalName(deco, aiohttpMap))
}

/**
 * Extracts a positional or keyword argument from a CallExpression.
 * @param callNode CallExpression AST node
 * @param posIndex Positional argument index
 * @param kwName Keyword argument name
 * @returns {any} Argument AST node or null
 */
function getCallArg(callNode: any, posIndex: number, kwName: string): any {
  const args = Array.isArray(callNode?.arguments) ? callNode.arguments : []
  let positionalCount = 0
  for (const arg of args) {
    if (arg?.type === 'VariableDeclaration' && typeof arg.id?.name === 'string') {
      if (arg.id.name === kwName) return arg.init || null
      continue
    }
    if (positionalCount === posIndex) return arg
    positionalCount++
  }
  return null
}

/**
 * Extracts list elements from a uast4py list literal (ObjectExpression or ArrayExpression).
 * @param listNode List AST node
 * @returns {any[]} Array of element AST nodes
 */
function extractListElements(listNode: any): any[] {
  if (!listNode || typeof listNode !== 'object') return []
  if (Array.isArray(listNode.elements)) return listNode.elements
  if (listNode.type === 'ObjectExpression' && Array.isArray(listNode.properties)) {
    return listNode.properties.map((prop: any) => prop?.value).filter(Boolean)
  }
  return []
}

/**
 * Looks up a unique lexical function or class definition by name, walking enclosing function scopes then module scope.
 * Fails closed when multiple definitions share the same name in the matched scope.
 * @param name Symbol name
 * @param file File symbols descriptor
 * @param funcScopes Active enclosing function scopes
 * @returns {{ kind: 'func' | 'class'; node: ASTObject } | 'ambiguous' | null} Resolved target
 */
function lookupLexicalDefinition(
  name: string,
  file: FileSymbols,
  funcScopes: ASTObject[]
): { kind: 'func' | 'class'; node: ASTObject } | 'ambiguous' | null {
  for (let i = funcScopes.length - 1; i >= 0; i--) {
    const scopeNode = funcScopes[i]
    const localFuncs = file.localFuncsByScope.get(scopeNode)?.get(name) || []
    const localClasses = file.localClassesByScope.get(scopeNode)?.get(name) || []
    if (localFuncs.length + localClasses.length > 1) return 'ambiguous'
    if (localFuncs.length === 1) return { kind: 'func', node: localFuncs[0] }
    if (localClasses.length === 1) return { kind: 'class', node: localClasses[0] }
  }
  const topFuncs = file.topLevelFuncs.get(name) || []
  const topClasses = file.topLevelClasses.get(name) || []
  if (topFuncs.length + topClasses.length > 1) return 'ambiguous'
  if (topFuncs.length === 1) return { kind: 'func', node: topFuncs[0] }
  if (topClasses.length === 1) return { kind: 'class', node: topClasses[0] }
  return null
}

/**
 * Resolves a direct method inside a ClassDefinition node.
 * @param classNode ClassDefinition AST node
 * @param methodName Method name to find
 * @returns {ASTObject | null} Unique matching FunctionDefinition node or null
 */
function findUniqueClassMethod(classNode: ASTObject, methodName: string): ASTObject | null {
  const classBody = Array.isArray(classNode.body) ? classNode.body : []
  const matches = classBody.filter(
    (member: any) => member?.type === 'FunctionDefinition' && member.id?.name === methodName
  )
  return matches.length === 1 ? matches[0] : null
}

/**
 * Registers a unique top-level symbol (function or View class) imported from another module file.
 * @param state Collector state
 * @param ownerFile Importing file descriptor
 * @param moduleSpec Module specifier
 * @param symbolName Exported symbol name in target module
 * @returns {boolean} True if resolved and registered
 */
function registerImportedSymbol(
  state: CollectorState,
  ownerFile: FileSymbols,
  moduleSpec: string,
  symbolName: string
): boolean {
  const targetFile = resolveModuleFile(ownerFile, moduleSpec, state)
  if (!targetFile) return false
  const resolved = lookupLexicalDefinition(symbolName, targetFile, [])
  if (!resolved || resolved === 'ambiguous') return false
  if (resolved.kind === 'func') registerFunctionHandler(state, targetFile, resolved.node)
  else registerViewClass(state, targetFile, resolved.node)
  return true
}

/**
 * Resolves and registers an Identifier handler by lexical scope, then explicit cross-file imports.
 * @param state Collector state
 * @param file File symbols descriptor
 * @param name Identifier name
 * @param bindings Current scope bindings
 * @returns {void}
 */
function registerIdentifierHandler(
  state: CollectorState,
  file: FileSymbols,
  name: string,
  bindings: ScopeBindings
): void {
  const local = lookupLexicalDefinition(name, file, bindings.funcScopes)
  if (local === 'ambiguous') return
  if (local) {
    if (local.kind === 'func') registerFunctionHandler(state, file, local.node)
    else registerViewClass(state, file, local.node)
    return
  }

  const origin = file.importInfo.localImports.get(name)
  if (!origin) return
  registerImportedSymbol(state, file, origin.fromModule, origin.importedName)
}

/**
 * Resolves a MemberAccess handler (e.g., `handlers.get_user` or `controller.handle`) without short-name bulk matching.
 * @param state Collector state
 * @param file File symbols descriptor
 * @param handlerNode MemberAccess AST node
 * @param bindings Current scope bindings
 * @returns {void}
 */
function registerMemberHandler(
  state: CollectorState,
  file: FileSymbols,
  handlerNode: any,
  bindings: ScopeBindings
): void {
  const objName = handlerNode.object?.type === 'Identifier' ? handlerNode.object.name : null
  const propName = handlerNode.property?.name
  if (!objName || typeof propName !== 'string' || !propName) return

  const moduleImport = file.importInfo.moduleImports.get(objName)
  if (moduleImport) {
    registerImportedSymbol(state, file, moduleImport, propName)
    return
  }

  const fromImport = file.importInfo.localImports.get(objName)
  if (fromImport) {
    const subModule =
      fromImport.fromModule.startsWith('.') && fromImport.fromModule.replace(/^\.+/, '') === ''
        ? `${fromImport.fromModule}${fromImport.importedName}`
        : `${fromImport.fromModule}.${fromImport.importedName}`
    if (registerImportedSymbol(state, file, subModule, propName)) return
  }

  const targetClassName = bindings.instanceClasses.get(objName) || objName
  const cls = lookupLexicalDefinition(targetClassName, file, bindings.funcScopes)
  if (!cls || cls === 'ambiguous' || cls.kind !== 'class') return
  const method = findUniqueClassMethod(cls.node, propName)
  if (method) registerFunctionHandler(state, file, method, true)
}

/**
 * Resolves and registers a handler reference (Identifier or MemberAccess) strictly by scope/receiver/import.
 * @param state Collector state
 * @param file File symbols descriptor
 * @param handlerNode Handler expression node
 * @param bindings Current scope bindings
 * @returns {void}
 */
function registerHandlerReference(
  state: CollectorState,
  file: FileSymbols,
  handlerNode: any,
  bindings: ScopeBindings
): void {
  if (!handlerNode || typeof handlerNode !== 'object') return
  if (handlerNode.type === 'Identifier' && typeof handlerNode.name === 'string') {
    registerIdentifierHandler(state, file, handlerNode.name, bindings)
    return
  }
  if (handlerNode.type === 'MemberAccess') {
    registerMemberHandler(state, file, handlerNode, bindings)
  }
}

/**
 * Records bindings from `var = SomeCall(...)` assignments (Application, RouteTableDef, or local class instances).
 * @param varName Target variable name
 * @param init CallExpression AST node
 * @param bindings Current scope bindings
 * @param file File symbols descriptor
 * @returns {void}
 */
function collectCallBinding(varName: string, init: any, bindings: ScopeBindings, file: FileSymbols): void {
  const canonical = resolveCanonicalName(init.callee, file.importInfo.aiohttpMap)
  if (isApplicationCanonical(canonical)) {
    bindings.validApps.add(varName)
    return
  }
  if (isRouteTableDefCanonical(canonical)) {
    bindings.validRouteTables.add(varName)
    return
  }
  if (init.callee?.type !== 'Identifier' || typeof init.callee.name !== 'string') return
  const def = lookupLexicalDefinition(init.callee.name, file, bindings.funcScopes)
  if (def && def !== 'ambiguous' && def.kind === 'class') {
    bindings.instanceClasses.set(varName, init.callee.name)
  }
}

/**
 * Invalidates any tracked aiohttp/router/RouteTableDef/instance binding for a variable name.
 * @param bindings Current scope bindings
 * @param varName Variable name to clear
 * @returns {void}
 */
function clearBinding(bindings: ScopeBindings, varName: string): void {
  bindings.validApps.delete(varName)
  bindings.validRouters.delete(varName)
  bindings.validRouteTables.delete(varName)
  bindings.instanceClasses.delete(varName)
}

/**
 * Records Application, router, RouteTableDef, and class-instance variable bindings from an assignment node.
 * Invalidates prior bindings when reassigned to a non-aiohttp RHS.
 * @param node AssignmentExpression AST node
 * @param bindings Current scope bindings
 * @param file File symbols descriptor
 * @returns {void}
 */
function collectAssignmentBinding(node: any, bindings: ScopeBindings, file: FileSymbols): void {
  if (node?.type !== 'AssignmentExpression' || node.operator !== '=' || node.left?.type !== 'Identifier') return
  const varName = node.left.name
  const init = node.right
  if (!init || typeof varName !== 'string') return

  const isAppRouter =
    init.type === 'MemberAccess' &&
    init.object?.type === 'Identifier' &&
    bindings.validApps.has(init.object.name) &&
    init.property?.name === 'router'

  clearBinding(bindings, varName)

  if (init.type === 'CallExpression') {
    collectCallBinding(varName, init, bindings, file)
    return
  }

  if (isAppRouter) {
    bindings.validRouters.add(varName)
  }
}

/**
 * Checks whether a callee object represents `app.router` or a tracked router alias.
 * @param objNode Callee object AST node
 * @param bindings Current scope bindings
 * @returns {boolean} True if it references a valid aiohttp router
 */
function isValidRouterObject(objNode: any, bindings: ScopeBindings): boolean {
  if (!objNode || typeof objNode !== 'object') return false
  if (objNode.type === 'Identifier') return bindings.validRouters.has(objNode.name)
  return (
    objNode.type === 'MemberAccess' &&
    objNode.object?.type === 'Identifier' &&
    bindings.validApps.has(objNode.object.name) &&
    objNode.property?.name === 'router'
  )
}

/**
 * Processes an `add_routes([...])` call expression.
 * @param callNode CallExpression AST node
 * @param bindings Current scope bindings
 * @param file File symbols descriptor
 * @param state Collector state
 * @returns {void}
 */
function processAddRoutesCall(callNode: any, bindings: ScopeBindings, file: FileSymbols, state: CollectorState): void {
  const routesArg = getCallArg(callNode, 0, 'routes')
  const elements = extractListElements(routesArg)
  for (const elem of elements) {
    if (elem?.type !== 'CallExpression') continue
    const factoryMethod = getRouteDefFactoryMethod(elem.callee, file.importInfo.aiohttpMap)
    if (!factoryMethod) continue
    const handlerArg = factoryMethod === 'route' ? getCallArg(elem, 2, 'handler') : getCallArg(elem, 1, 'handler')
    registerHandlerReference(state, file, handlerArg, bindings)
  }
}

/**
 * Processes imperative aiohttp route registration calls.
 * @param node CallExpression AST node
 * @param bindings Current scope bindings
 * @param file File symbols descriptor
 * @param state Collector state
 * @returns {void}
 */
function processRegistrationCall(node: any, bindings: ScopeBindings, file: FileSymbols, state: CollectorState): void {
  if (node?.type !== 'CallExpression' || node.callee?.type !== 'MemberAccess') return
  const methodName = node.callee.property?.name
  const objNode = node.callee.object
  if (typeof methodName !== 'string' || !objNode) return

  const isAppCall = objNode.type === 'Identifier' && bindings.validApps.has(objNode.name)
  const isRouterCall = isValidRouterObject(objNode, bindings)

  if (methodName === 'add_routes' && (isAppCall || isRouterCall)) {
    processAddRoutesCall(node, bindings, file, state)
    return
  }

  if (isRouterCall && ROUTER_ADD_METHODS.has(methodName)) {
    const handlerArg = methodName === 'add_route' ? getCallArg(node, 2, 'handler') : getCallArg(node, 1, 'handler')
    registerHandlerReference(state, file, handlerArg, bindings)
  }
}

/**
 * Creates a shallow copy of scope bindings for nested function scopes and removes shadowed parameter names.
 * @param parent Parent scope bindings
 * @param funcNode Entering FunctionDefinition AST node
 * @returns {ScopeBindings} Cloned scope bindings
 */
function cloneBindings(parent: ScopeBindings, funcNode: ASTObject): ScopeBindings {
  const next: ScopeBindings = {
    validApps: new Set(parent.validApps),
    validRouters: new Set(parent.validRouters),
    validRouteTables: new Set(parent.validRouteTables),
    instanceClasses: new Map(parent.instanceClasses),
    funcScopes: [...parent.funcScopes, funcNode],
  }
  const params = Array.isArray(funcNode.parameters) ? funcNode.parameters : []
  for (const param of params) {
    const paramName = param?.id?.name
    if (typeof paramName === 'string' && paramName) {
      clearBinding(next, paramName)
    }
  }
  return next
}

/**
 * Checks decorators on a function or class definition and registers matching entrypoints.
 * @param node FunctionDefinition or ClassDefinition AST node
 * @param bindings Current scope bindings
 * @param file File symbols descriptor
 * @param state Collector state
 * @returns {void}
 */
function processDefinitionDecorators(
  node: any,
  bindings: ScopeBindings,
  file: FileSymbols,
  state: CollectorState
): void {
  const decorators = node._meta?.decorators
  if (!Array.isArray(decorators) || decorators.length === 0) return

  if (node.type === 'FunctionDefinition') {
    const matched = decorators.some(
      (deco: any) =>
        isRouteTableDecorator(deco, bindings.validRouteTables, ROUTE_TABLE_FUNC_DECORATORS) ||
        isAiohttpMiddlewareDecorator(deco, file.importInfo.aiohttpMap)
    )
    if (matched) registerFunctionHandler(state, file, node)
    return
  }

  if (node.type === 'ClassDefinition') {
    const viewSet = new Set(['view'])
    if (decorators.some((deco: any) => isRouteTableDecorator(deco, bindings.validRouteTables, viewSet))) {
      registerViewClass(state, file, node)
    }
  }
}

/**
 * Recursively traverses a file AST scope to discover aiohttp bindings, decorators, and route registrations.
 * @param node Current AST node
 * @param bindings Current scope bindings
 * @param file File symbols descriptor
 * @param state Collector state
 * @param depth Current traversal depth
 * @returns {void}
 */
function walkScope(node: any, bindings: ScopeBindings, file: FileSymbols, state: CollectorState, depth: number): void {
  if (!node || depth > MAX_AST_TRAVERSAL_DEPTH) return
  if (Array.isArray(node)) {
    for (const stmt of node) walkScope(stmt, bindings, file, state, depth + 1)
    return
  }
  if (typeof node !== 'object') return

  collectAssignmentBinding(node, bindings, file)
  processDefinitionDecorators(node, bindings, file, state)
  processRegistrationCall(node, bindings, file, state)

  const nextBindings = node.type === 'FunctionDefinition' ? cloneBindings(bindings, node) : bindings
  for (const child of getChildStatements(node)) {
    walkScope(child, nextBindings, file, state, depth + 1)
  }
}

/**
 * Collects aiohttp web framework entrypoints and taint sources across all parsed Python files.
 * @param filenameAstObj Map from file path to parsed UAST object
 * @param dir Project root directory
 * @returns {AiohttpCollectorResult} Collected aiohttp entrypoints and taint sources
 */
function findAiohttpEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string): AiohttpCollectorResult {
  const state: CollectorState = {
    entryPoints: [],
    entryPointSources: [],
    seenEntryPoints: new Set(),
    seenSources: new Set(),
    filesByName: new Map(),
    classesByName: new Map(),
    classByFileAndName: new Map(),
    viewStatusCache: new Map(),
  }

  const files = collectProjectSymbols(filenameAstObj, dir, state)

  for (const file of files) {
    if (file.importInfo.hasAiohttpImport) {
      const bindings: ScopeBindings = {
        validApps: new Set(),
        validRouters: new Set(),
        validRouteTables: new Set(),
        instanceClasses: new Map(),
        funcScopes: [],
      }
      walkScope(file.body, bindings, file, state, 0)
    }

    for (const cls of file.classes) {
      if (isAiohttpViewSubclass(cls, state)) {
        registerViewClass(state, file, cls.node)
      }
    }
  }

  return {
    aiohttpEntryPointArray: state.entryPoints,
    aiohttpEntryPointSourceArray: state.entryPointSources,
  }
}

export = {
  findAiohttpEntryPointAndSource,
}
