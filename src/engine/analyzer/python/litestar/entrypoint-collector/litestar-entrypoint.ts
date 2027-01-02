import * as Constant from '../../../../../util/constant'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'
import {
  LITESTAR_PARAM_SOURCE_ATTR,
  LITESTAR_REQUEST_SOURCE_ATTR,
  LITESTAR_RESERVED_NON_INPUT_PARAMS,
  LITESTAR_TAINT_TAG,
  LITESTAR_WEBSOCKET_SOURCE_ATTR,
  extractLitestarUriPathParams,
  getParamName,
  isLitestarAppCanonical,
  isLitestarControllerCanonical,
  isLitestarModuleName,
  isLitestarParamHelperCanonical,
  isLitestarProvideCanonical,
  isLitestarRequestCanonical,
  isLitestarRouteDecoratorCanonical,
  isLitestarRouterCanonical,
  isLitestarWebSocketCanonical,
  isLitestarWebsocketDecoratorCanonical,
  isLitestarWebsocketListenerCanonical,
  toRelativePosixPath,
  type LitestarSourceScopeEntry,
} from '../../../../../checker/taint/python/litestar-util'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const EntryPointClass = require('../../../common/entrypoint/entrypoint')

const MAX_AST_TRAVERSAL_DEPTH = 64
const MAX_INHERITANCE_DEPTH = 10
const MAX_FIXED_POINT_PASSES = 4
const MAX_ROUTER_DEPTH = 16

const FUNC_DEF_TYPE = 'FunctionDefinition'
const CLASS_DEF_TYPE = 'ClassDefinition'
const IDENTIFIER_TYPE = 'Identifier'
const MEMBER_ACCESS_TYPE = 'MemberAccess'
const CALL_EXPR_TYPE = 'CallExpression'
const VAR_DECL_TYPE = 'VariableDeclaration'
const ASSIGN_EXPR_TYPE = 'AssignmentExpression'

interface AstNode {
  type?: string
  body?: unknown
  [key: string]: any
}

interface FilenameAstMap {
  [filename: string]: AstNode
}

interface LocalImportOrigin {
  fromModule: string
  importedName: string
}

interface FileImportInfo {
  litestarMap: Map<string, string>
  localImports: Map<string, LocalImportOrigin>
  moduleImports: Map<string, string>
}

interface ClassRecord {
  key: string
  filename: string
  shortFileName: string
  className: string
  node: AstNode
  superNodes: AstNode[]
  importInfo: FileImportInfo
  shadowedImports: Set<string>
}

type HandlerRole = 'http' | 'websocket' | 'websocket_listener' | 'before_request'

interface DecoratorInfo {
  role: HandlerRole
  pathParams: Set<string>
  dependencyNames: Set<string>
  beforeRequestTargets: ResolvedHandlerTarget[]
}

interface ResolvedHandlerTarget {
  file: FileSymbols
  funcNode: AstNode
  shadowedImports: Set<string>
}

interface FrozenControllerEntry {
  kind: 'controller'
  record: ClassRecord
}

interface FrozenRouterEntry {
  kind: 'router'
  router: RouterRecord
}

interface FrozenHandlerEntry {
  kind: 'handler'
  target: ResolvedHandlerTarget
  decInfo: DecoratorInfo
}

type ResolvedRouteEntry = FrozenControllerEntry | FrozenRouterEntry | FrozenHandlerEntry

interface RouterRecord {
  identity: string
  pathParams: Set<string>
  dependencyNames: Set<string>
  resolvedEntries: ResolvedRouteEntry[]
  beforeRequestTargets: ResolvedHandlerTarget[]
}

interface AppRecord {
  identity: string
  dependencyNames: Set<string>
  resolvedEntries: ResolvedRouteEntry[]
  beforeRequestTargets: ResolvedHandlerTarget[]
}

interface PendingHandlerReg {
  file: FileSymbols
  funcNode: AstNode
  role: HandlerRole
  pathParams: Set<string>
  dependencyNames: Set<string>
  shadowedImports: Set<string>
  receiverType?: string
}

interface StaticSeqBinding {
  frozenEntries: ResolvedRouteEntry[]
}

interface StaticDictBinding {
  keys: Set<string>
}

interface FileSymbols {
  filename: string
  shortFileName: string
  body: AstNode[]
  importInfo: FileImportInfo
  topLevelFuncs: Map<string, AstNode[]>
  topLevelClasses: Map<string, AstNode[]>
  localFuncsByScope: WeakMap<AstNode, Map<string, AstNode[]>>
  localClassesByScope: WeakMap<AstNode, Map<string, AstNode[]>>
  classes: ClassRecord[]
  exportedRouters: Map<string, RouterRecord>
  exportedApps: Map<string, AppRecord>
  exportedSequences: Map<string, StaticSeqBinding>
  exportedDicts: Map<string, StaticDictBinding>
}

interface ScopeFrame {
  parent: ScopeFrame | null
  isFunctionBoundary: boolean
  routers: Map<string, RouterRecord>
  apps: Map<string, AppRecord>
  sequences: Map<string, StaticSeqBinding>
  dicts: Map<string, StaticDictBinding>
  shadowedVars: Set<string>
  funcs: Map<string, AstNode[]>
  classes: Map<string, AstNode[]>
  activeFuncs: Map<string, AstNode>
  activeClasses: Map<string, AstNode>
  scopeId: string
}

interface CollectorState {
  entryPoints: EntryPoint[]
  entryPointSources: LitestarSourceScopeEntry[]
  seenEntryPoints: Set<string>
  seenSources: Set<string>
  filesByName: Map<string, FileSymbols>
  filesByModule: Map<string, FileSymbols[]>
  classByFileAndName: Map<string, ClassRecord>
  classDefShadowedImports: WeakMap<AstNode, Set<string>>
  funcDefShadowedImports: WeakMap<AstNode, Set<string>>
  classDefDicts: WeakMap<AstNode, Map<string, StaticDictBinding>>
  funcDefDicts: WeakMap<AstNode, Map<string, StaticDictBinding>>
  isControllerCache: Map<string, boolean>
  allApps: AppRecord[]
  allRouters: RouterRecord[]
  pendingHandlers: PendingHandlerReg[]
}

export interface LitestarEntryPointResult {
  litestarEntryPointArray: EntryPoint[]
  litestarEntryPointSourceArray: LitestarSourceScopeEntry[]
  litestarRouterRegistrations: string[]
}

/**
 * Checks whether an AST node is an Identifier with a string name.
 * @param node Candidate AST node
 * @returns {boolean} True if node is a named Identifier
 */
function isNamedIdentifier(node: any): boolean {
  return node?.type === IDENTIFIER_TYPE && typeof node.name === 'string'
}

/**
 * Checks whether an AST node is a MemberAccess with Identifier object and named property.
 * @param node Candidate AST node
 * @returns {boolean} True for simple obj.prop MemberAccess
 */
function isSimpleMemberAccess(node: any): boolean {
  return node?.type === MEMBER_ACCESS_TYPE && isNamedIdentifier(node.object) && typeof node.property?.name === 'string'
}

/**
 * Returns the leftmost root Identifier name of an Identifier or MemberAccess chain.
 * @param node AST expression node
 * @returns {string | null} Root identifier name or null
 */
function getRootIdentifierName(node: any): string | null {
  let cur = node
  while (cur && typeof cur === 'object') {
    if (isNamedIdentifier(cur)) return cur.name
    if (cur.type === MEMBER_ACCESS_TYPE) {
      cur = cur.object
      continue
    }
    return null
  }
  return null
}

/**
 * Extracts a string value from a Literal or Identifier AST node.
 * @param node AST node
 * @returns {string | null} Extracted string name or null
 */
function extractStringValue(node: any): string | null {
  if (!node || typeof node !== 'object') return null
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value
  if (isNamedIdentifier(node)) return node.name
  return null
}

/**
 * Extracts direct element AST nodes from a literal Python list, tuple, or numeric-keyed ObjectExpression.
 * @param node AST sequence node
 * @returns {AstNode[] | null} Element array for literal sequences, or null for non-literals
 */
function extractLiteralSequence(node: AstNode | null | undefined): AstNode[] | null {
  if (!node || typeof node !== 'object') return null
  if (node.type === 'ArrayExpression' || node.type === 'TupleExpression') {
    return Array.isArray(node.elements) ? node.elements : []
  }
  if (node.type === 'ObjectExpression' && Array.isArray(node.properties)) {
    const isSeqLike = node.properties.every((p: any) => p?.key?.type === 'Literal' && typeof p.key.value === 'number')
    if (!isSeqLike) return null
    return node.properties.map((p: any) => p?.value).filter((v: any) => v && typeof v === 'object')
  }
  return null
}

/**
 * Extracts literal string dict keys from a Python dict literal (ObjectExpression).
 * @param node AST dict node
 * @returns {Set<string> | null} String keys when node is a dict literal, or null otherwise
 */
function extractLiteralDictKeys(node: AstNode | null | undefined): Set<string> | null {
  if (!node || node.type !== 'ObjectExpression' || !Array.isArray(node.properties)) {
    return null
  }
  const keys = new Set<string>()
  for (const prop of node.properties) {
    if (prop?.key?.type === 'Literal' && typeof prop.key.value === 'string') {
      keys.add(prop.key.value)
    }
  }
  return keys
}

/**
 * Extracts all URI path parameter names from a literal string or sequence of literal strings.
 * @param node AST argument node for path
 * @returns {Set<string>} Union of extracted path parameter names
 */
function extractPathParamsFromNode(node: AstNode | null | undefined): Set<string> {
  const params = new Set<string>()
  if (!node || typeof node !== 'object') return params
  if (node.type === 'Literal' && typeof node.value === 'string') {
    return extractLitestarUriPathParams(node.value)
  }
  const elems = extractLiteralSequence(node) ?? []
  for (const elem of elems) {
    if (elem?.type === 'Literal' && typeof elem.value === 'string') {
      for (const name of extractLitestarUriPathParams(elem.value)) {
        params.add(name)
      }
    }
  }
  return params
}

/**
 * Normalizes a file path into a dotted Python module name.
 * @param filePath Relative or absolute file path
 * @returns {string} Dotted Python module name
 */
function normalizeModulePath(filePath: string): string {
  const normalized = filePath.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\.py$/, '').replace(/\//g, '.')
  return normalized.endsWith('.__init__') ? normalized.slice(0, -'.__init__'.length) : normalized
}

/**
 * Records a single ImportExpression VariableDeclaration into FileImportInfo.
 * @param stmt Top-level statement node
 * @param info FileImportInfo to populate
 * @returns {void}
 */
function recordImportDeclaration(stmt: AstNode, info: FileImportInfo): void {
  if (stmt?.type !== VAR_DECL_TYPE || stmt.init?.type !== 'ImportExpression') return
  const localName = stmt.id?.name
  if (typeof localName !== 'string' || !localName) return

  const fromValue = extractStringValue(stmt.init.from)
  const importedName = extractStringValue(stmt.init.imported)
  if (!importedName || importedName === '*') return

  if (fromValue) {
    if (isLitestarModuleName(fromValue)) {
      info.litestarMap.set(localName, `${fromValue}.${importedName}`)
    } else {
      info.localImports.set(localName, { fromModule: fromValue, importedName })
    }
    return
  }

  if (isLitestarModuleName(importedName)) {
    info.litestarMap.set(localName, importedName)
    if (localName === importedName && importedName.startsWith('litestar.')) {
      info.litestarMap.set('litestar', 'litestar')
    }
  } else {
    info.moduleImports.set(localName, importedName)
  }
}

/**
 * Collects top-level import declarations inside a Python module body.
 * @param body Module AST statements
 * @returns {FileImportInfo} Extracted import provenance map
 */
function analyzeImports(body: AstNode[]): FileImportInfo {
  const info: FileImportInfo = {
    litestarMap: new Map(),
    localImports: new Map(),
    moduleImports: new Map(),
  }
  if (!Array.isArray(body)) return info
  for (const stmt of body) {
    recordImportDeclaration(stmt, info)
  }
  return info
}

/**
 * Resolves an Identifier or MemberAccess chain to a canonical litestar.* symbol.
 * Rejects any reference whose root identifier is in shadowedImports.
 * @param node AST expression node
 * @param litestarMap File litestar import map
 * @param shadowedImports Optional set of import names shadowed at the definition/use site
 * @returns {string | null} Canonical litestar symbol path or null
 */
function resolveCanonicalLitestarName(
  node: any,
  litestarMap: Map<string, string>,
  shadowedImports?: Set<string>
): string | null {
  if (!node || typeof node !== 'object') return null
  if (shadowedImports) {
    const rootName = getRootIdentifierName(node)
    if (rootName && shadowedImports.has(rootName)) return null
  }
  if (isNamedIdentifier(node)) {
    return litestarMap.get(node.name) || null
  }
  if (node.type === MEMBER_ACCESS_TYPE) {
    const objCanonical = resolveCanonicalLitestarName(node.object, litestarMap)
    const propName = node.property?.name
    if (objCanonical && typeof propName === 'string') {
      return `${objCanonical}.${propName}`
    }
  }
  return null
}

/**
 * Resolves a parameter varType AST node to a canonical litestar.* symbol when not shadowed.
 * @param varType UAST parameter varType node
 * @param litestarMap File litestar import map
 * @param shadowedImports Shadowed import names captured at function definition time
 * @returns {string | null} Canonical litestar type name or null
 */
function resolveCanonicalVarType(
  varType: any,
  litestarMap: Map<string, string>,
  shadowedImports?: Set<string>
): string | null {
  if (!varType || typeof varType !== 'object') return null
  if (varType.type === 'ScopedType') {
    if (varType.scope) {
      const scopeCanonical = resolveCanonicalLitestarName(varType.scope, litestarMap, shadowedImports)
      const typeName = varType.id?.name
      return scopeCanonical && typeof typeName === 'string' ? `${scopeCanonical}.${typeName}` : null
    }
    return resolveCanonicalLitestarName(varType.id, litestarMap, shadowedImports)
  }
  return resolveCanonicalLitestarName(varType, litestarMap, shadowedImports)
}

/**
 * Returns direct child statement nodes for compound statements.
 * @param node Compound AST node
 * @returns {AstNode[]} Child statements or expressions
 */
function getChildStatements(node: AstNode): AstNode[] {
  if (!node || typeof node !== 'object') return []
  const children: AstNode[] = []
  if (Array.isArray(node.body)) children.push(...node.body)
  else if (node.body && typeof node.body === 'object') children.push(node.body as AstNode)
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
 * Appends a definition node into a name-keyed map.
 * @param map Target definition map
 * @param name Symbol identifier name
 * @param node AST definition node
 * @returns {void}
 */
function appendDef(map: Map<string, AstNode[]>, name: string, node: AstNode): void {
  const existing = map.get(name)
  if (existing) existing.push(node)
  else map.set(name, [node])
}

/**
 * Collects direct function and class definitions in a single lexical scope.
 * @param stmts Statement array for the scope
 * @param funcs Function map to populate
 * @param classes Class map to populate
 * @param depth Current traversal depth
 * @returns {void}
 */
function collectDirectScopeDefs(
  stmts: AstNode[],
  funcs: Map<string, AstNode[]>,
  classes: Map<string, AstNode[]>,
  depth: number
): void {
  if (depth > MAX_AST_TRAVERSAL_DEPTH) return
  for (const node of stmts) {
    if (!node || typeof node !== 'object') continue
    if (node.type === FUNC_DEF_TYPE && typeof node.id?.name === 'string') {
      appendDef(funcs, node.id.name, node)
      continue
    }
    if (node.type === CLASS_DEF_TYPE && typeof node.id?.name === 'string') {
      appendDef(classes, node.id.name, node)
      continue
    }
    const children = getChildStatements(node)
    if (children.length > 0) collectDirectScopeDefs(children, funcs, classes, depth + 1)
  }
}

/**
 * Indexes nested function scopes so factory-local handlers resolve lexically.
 * @param funcs Map of functions in the enclosing scope
 * @param localFuncsByScope WeakMap storing inner functions per function node
 * @param localClassesByScope WeakMap storing inner classes per function node
 * @param depth Current recursion depth
 * @returns {void}
 */
function indexNestedScopes(
  funcs: Map<string, AstNode[]>,
  localFuncsByScope: WeakMap<AstNode, Map<string, AstNode[]>>,
  localClassesByScope: WeakMap<AstNode, Map<string, AstNode[]>>,
  depth: number
): void {
  if (depth > MAX_AST_TRAVERSAL_DEPTH) return
  for (const defList of funcs.values()) {
    for (const funcNode of defList) {
      const innerFuncs = new Map<string, AstNode[]>()
      const innerClasses = new Map<string, AstNode[]>()
      collectDirectScopeDefs(getChildStatements(funcNode), innerFuncs, innerClasses, depth + 1)
      localFuncsByScope.set(funcNode, innerFuncs)
      localClassesByScope.set(funcNode, innerClasses)
      indexNestedScopes(innerFuncs, localFuncsByScope, localClassesByScope, depth + 1)
    }
  }
}

/**
 * Computes the base module segments for a relative Python import.
 * @param currentFile FileSymbols of the importing module
 * @param moduleName Raw imported module string (with leading dots)
 * @returns {string} Combined dotted module name
 */
function buildRelativeModuleName(currentFile: FileSymbols, moduleName: string): string {
  const cleanName = moduleName.replace(/^\.+/, '')
  const currentMod = normalizeModulePath(currentFile.shortFileName)
  const dirParts = currentMod.split('.')
  if (!currentFile.shortFileName.endsWith('__init__.py')) dirParts.pop()
  const leadingDots = moduleName.match(/^\.+/)?.[0]?.length ?? 0
  const upCount = Math.max(0, leadingDots - 1)
  const baseParts = dirParts.slice(0, Math.max(0, dirParts.length - upCount))
  return cleanName ? [...baseParts, cleanName].join('.') : baseParts.join('.')
}

/**
 * Resolves a local Python module import against indexed files.
 * Fails closed when multiple candidates match.
 * @param moduleName Imported dotted module path (may start with dots)
 * @param currentFile FileSymbols for the importing file
 * @param state Collector state containing filesByModule
 * @returns {FileSymbols | null} Unique matched FileSymbols or null
 */
function resolveImportedModule(
  moduleName: string,
  currentFile: FileSymbols,
  state: CollectorState
): FileSymbols | null {
  if (moduleName.startsWith('.')) {
    const relTarget = state.filesByModule.get(buildRelativeModuleName(currentFile, moduleName))
    return relTarget && relTarget.length === 1 ? relTarget[0] : null
  }
  const cleanName = moduleName.replace(/^\.+/, '')
  if (!cleanName) return null
  const exact = state.filesByModule.get(cleanName)
  if (exact && exact.length === 1) return exact[0]
  if (exact && exact.length > 1) return null
  const suffixMatches: FileSymbols[] = []
  for (const [modName, files] of state.filesByModule.entries()) {
    if (modName.endsWith(`.${cleanName}`)) suffixMatches.push(...files)
  }
  return suffixMatches.length === 1 ? suffixMatches[0] : null
}

/**
 * Creates a module-level ScopeFrame for a FileSymbols instance.
 * @param file Target FileSymbols
 * @returns {ScopeFrame} Fresh module ScopeFrame
 */
function createModuleFrame(file: FileSymbols): ScopeFrame {
  return {
    parent: null,
    isFunctionBoundary: false,
    routers: new Map(),
    apps: new Map(),
    sequences: new Map(),
    dicts: new Map(),
    shadowedVars: new Set(),
    funcs: file.topLevelFuncs,
    classes: file.topLevelClasses,
    activeFuncs: new Map(),
    activeClasses: new Map(),
    scopeId: file.shortFileName,
  }
}

/**
 * Checks whether an imported symbol or variable name is shadowed by any local binding, class, or function.
 * @param frame Active ScopeFrame
 * @param name Symbol identifier name
 * @returns {boolean} True when shadowed in any enclosing frame
 */
function isImportShadowed(frame: ScopeFrame, name: string): boolean {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (
      cur.shadowedVars.has(name) ||
      cur.routers.has(name) ||
      cur.apps.has(name) ||
      cur.sequences.has(name) ||
      cur.dicts.has(name) ||
      cur.activeFuncs.has(name) ||
      cur.activeClasses.has(name)
    ) {
      return true
    }
    cur = cur.parent
  }
  return false
}

/**
 * Snapshots all Litestar import names currently shadowed in frame.
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame at definition site
 * @returns {Set<string>} Set of shadowed import names
 */
function snapshotShadowedImports(file: FileSymbols, frame: ScopeFrame): Set<string> {
  const shadowed = new Set<string>()
  for (const name of file.importInfo.litestarMap.keys()) {
    if (isImportShadowed(frame, name)) shadowed.add(name)
  }
  return shadowed
}

/**
 * Looks up a Router binding respecting shadowing across ScopeFrames.
 * @param frame Starting ScopeFrame
 * @param name Variable name
 * @returns {RouterRecord | null} Matched RouterRecord or null
 */
function lookupRouter(frame: ScopeFrame, name: string): RouterRecord | null {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.routers.has(name)) return cur.routers.get(name) ?? null
    if (cur.shadowedVars.has(name) || cur.apps.has(name) || cur.activeFuncs.has(name) || cur.activeClasses.has(name)) {
      return null
    }
    cur = cur.parent
  }
  return null
}

/**
 * Looks up a Litestar app binding respecting shadowing across ScopeFrames.
 * @param frame Starting ScopeFrame
 * @param name Variable name
 * @returns {AppRecord | null} Matched AppRecord or null
 */
function lookupApp(frame: ScopeFrame, name: string): AppRecord | null {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.apps.has(name)) return cur.apps.get(name) ?? null
    if (
      cur.shadowedVars.has(name) ||
      cur.routers.has(name) ||
      cur.activeFuncs.has(name) ||
      cur.activeClasses.has(name)
    ) {
      return null
    }
    cur = cur.parent
  }
  return null
}

/**
 * Looks up a static sequence binding respecting shadowing across ScopeFrames.
 * @param frame Starting ScopeFrame
 * @param name Variable name
 * @returns {StaticSeqBinding | null} Matched StaticSeqBinding or null
 */
function lookupSequence(frame: ScopeFrame, name: string): StaticSeqBinding | null {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.sequences.has(name)) return cur.sequences.get(name) ?? null
    if (cur.shadowedVars.has(name) || cur.activeFuncs.has(name) || cur.activeClasses.has(name)) {
      return null
    }
    cur = cur.parent
  }
  return null
}

/**
 * Looks up a static dict binding respecting shadowing across ScopeFrames.
 * @param frame Starting ScopeFrame
 * @param name Variable name
 * @returns {StaticDictBinding | null} Matched StaticDictBinding or null
 */
function lookupDict(frame: ScopeFrame, name: string): StaticDictBinding | null {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.dicts.has(name)) return cur.dicts.get(name) ?? null
    if (cur.shadowedVars.has(name) || cur.activeFuncs.has(name) || cur.activeClasses.has(name)) {
      return null
    }
    cur = cur.parent
  }
  return null
}

/**
 * Looks up a function definition in lexical ScopeFrames, respecting shadowing.
 * @param frame Starting ScopeFrame
 * @param name Function name
 * @returns {{ node?: AstNode; shadowed: boolean }} Lookup result
 */
function lookupFuncWithShadow(frame: ScopeFrame, name: string): { node?: AstNode; shadowed: boolean } {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.activeFuncs.has(name)) return { node: cur.activeFuncs.get(name), shadowed: false }
    if (cur.shadowedVars.has(name) || cur.routers.has(name) || cur.apps.has(name) || cur.activeClasses.has(name)) {
      return { shadowed: true }
    }
    const found = cur.funcs.get(name)
    if (found && found.length > 0) return { node: found[found.length - 1], shadowed: false }
    cur = cur.parent
  }
  return { shadowed: false }
}

/**
 * Looks up a class definition in lexical ScopeFrames, respecting shadowing.
 * @param frame Starting ScopeFrame
 * @param name Class name
 * @returns {{ node?: AstNode; shadowed: boolean }} Lookup result
 */
function lookupClassWithShadow(frame: ScopeFrame, name: string): { node?: AstNode; shadowed: boolean } {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.activeClasses.has(name)) return { node: cur.activeClasses.get(name), shadowed: false }
    if (cur.shadowedVars.has(name) || cur.routers.has(name) || cur.apps.has(name) || cur.activeFuncs.has(name)) {
      return { shadowed: true }
    }
    const found = cur.classes.get(name)
    if (found && found.length > 0) return { node: found[found.length - 1], shadowed: false }
    cur = cur.parent
  }
  return { shadowed: false }
}

/**
 * Invalidates a binding name in the active frame due to reassignment or parameter shadowing.
 * @param frame Active ScopeFrame
 * @param name Variable name
 * @returns {void}
 */
function invalidateBinding(frame: ScopeFrame, name: string): void {
  frame.routers.delete(name)
  frame.apps.delete(name)
  frame.sequences.delete(name)
  frame.dicts.delete(name)
  frame.activeFuncs.delete(name)
  frame.activeClasses.delete(name)
  frame.shadowedVars.add(name)
}

/**
 * Resolves a class name reference inside a file to its ClassRecord.
 * @param file FileSymbols containing the reference
 * @param className Simple class name
 * @param state Collector state
 * @param visited Guard against circular imports
 * @returns {ClassRecord | null} Resolved ClassRecord or null
 */
function resolveClassRecordByName(
  file: FileSymbols,
  className: string,
  state: CollectorState,
  visited: Set<string> = new Set()
): ClassRecord | null {
  const visitKey = `${file.filename}::${className}`
  if (visited.has(visitKey)) return null
  visited.add(visitKey)
  const localClass = state.classByFileAndName.get(visitKey)
  if (localClass) return localClass
  const imported = file.importInfo.localImports.get(className)
  if (!imported) return null
  const targetFile = resolveImportedModule(imported.fromModule, file, state)
  return targetFile ? resolveClassRecordByName(targetFile, imported.importedName, state, visited) : null
}

/**
 * Builds a fallback ClassRecord for a class declared inside a function scope.
 * @param file Owning FileSymbols
 * @param className Class identifier name
 * @param classNode ClassDefinition AST node
 * @param shadowedImports Shadowed import snapshot captured at class definition time
 * @returns {ClassRecord} ClassRecord representing the local class
 */
function buildLocalClassRecord(
  file: FileSymbols,
  className: string,
  classNode: AstNode,
  shadowedImports: Set<string>
): ClassRecord {
  const line = classNode.loc?.start?.line ?? 0
  return {
    key: `${file.filename}::local::${className}::${line}`,
    filename: file.filename,
    shortFileName: file.shortFileName,
    className,
    node: classNode,
    superNodes: Array.isArray(classNode.supers) ? classNode.supers : [],
    importInfo: file.importInfo,
    shadowedImports,
  }
}

/**
 * Resolves a bare class Identifier using lexical scope lookup or file imports.
 * @param name Class identifier name
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ClassRecord | null} Matched ClassRecord or null
 */
function resolveLocalClassRef(
  name: string,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ClassRecord | null {
  const lookup = lookupClassWithShadow(frame, name)
  if (lookup.shadowed) return null
  if (!lookup.node) return resolveClassRecordByName(file, name, state)
  const moduleRecord = state.classByFileAndName.get(`${file.filename}::${name}`)
  if (moduleRecord && moduleRecord.node === lookup.node) return moduleRecord
  const snap = state.classDefShadowedImports.get(lookup.node) ?? new Set<string>()
  return buildLocalClassRecord(file, name, lookup.node, snap)
}

/**
 * Resolves an AST node referencing a class respecting lexical shadowing.
 * @param node AST expression node
 * @param file FileSymbols containing the node
 * @param frame Active lexical ScopeFrame
 * @param state Collector state
 * @returns {ClassRecord | null} Resolved ClassRecord or null
 */
function resolveClassNode(
  node: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ClassRecord | null {
  if (!node || typeof node !== 'object') return null
  if (isNamedIdentifier(node)) return resolveLocalClassRef(node.name, file, frame, state)
  if (!isSimpleMemberAccess(node) || isImportShadowed(frame, node.object.name)) return null
  const modName = file.importInfo.moduleImports.get(node.object.name)
  const targetFile = modName ? resolveImportedModule(modName, file, state) : null
  return targetFile ? resolveClassRecordByName(targetFile, node.property.name, state) : null
}

/**
 * Resolves the effective shadowed import snapshot for a ClassRecord.
 * @param record ClassRecord to inspect
 * @param state Collector state holding classDefShadowedImports
 * @returns {Set<string>} Shadowed import names active when the class was defined
 */
function getClassShadowedImports(record: ClassRecord, state: CollectorState): Set<string> {
  return state.classDefShadowedImports.get(record.node) ?? record.shadowedImports
}

/**
 * Determines whether a ClassRecord transitively inherits from litestar.Controller.
 * Respects class definition-time import shadowing snapshots.
 * @param record ClassRecord to classify
 * @param state Collector state
 * @param depth Current inheritance traversal depth
 * @param visited Cycle guard set
 * @returns {boolean} True when record subclasses litestar.Controller
 */
function isControllerSubclass(
  record: ClassRecord,
  state: CollectorState,
  depth: number = 0,
  visited: Set<string> = new Set()
): boolean {
  const cached = state.isControllerCache.get(record.key)
  if (typeof cached === 'boolean') return cached
  if (depth > MAX_INHERITANCE_DEPTH || visited.has(record.key)) return false
  visited.add(record.key)

  const shadowedImports = getClassShadowedImports(record, state)
  const ownerFile = state.filesByName.get(record.filename)
  for (const superNode of record.superNodes) {
    const canonical = resolveCanonicalLitestarName(superNode, record.importInfo.litestarMap, shadowedImports)
    if (isLitestarControllerCanonical(canonical)) {
      state.isControllerCache.set(record.key, true)
      return true
    }
    if (!ownerFile) continue
    const parentRecord = resolveClassNode(superNode, ownerFile, createModuleFrame(ownerFile), state)
    if (parentRecord && isControllerSubclass(parentRecord, state, depth + 1, visited)) {
      state.isControllerCache.set(record.key, true)
      return true
    }
  }
  state.isControllerCache.set(record.key, false)
  return false
}

/**
 * Extracts a positional or keyword argument from a CallExpression.
 * @param callNode CallExpression AST node
 * @param positionalIndex Positional argument index
 * @param keywordName Keyword argument name
 * @returns {AstNode | null} Matched argument value AST node or null
 */
function extractCallArg(callNode: AstNode, positionalIndex: number, keywordName: string): AstNode | null {
  const args = Array.isArray(callNode.arguments) ? callNode.arguments : []
  let posCount = 0
  for (const arg of args) {
    if (arg?.type === VAR_DECL_TYPE && arg.id?.name) {
      if (arg.id.name === keywordName) return arg.init ?? null
      continue
    }
    if (posCount === positionalIndex) return arg
    posCount++
  }
  return null
}

/**
 * Resolves an exported static dict binding from a local or module-qualified import.
 * @param node Identifier or MemberAccess node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {StaticDictBinding | null} Matched StaticDictBinding or null
 */
function resolveImportedDict(
  node: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): StaticDictBinding | null {
  if (isNamedIdentifier(node)) {
    if (isImportShadowed(frame, node.name)) return null
    const imported = file.importInfo.localImports.get(node.name)
    return imported
      ? (resolveImportedModule(imported.fromModule, file, state)?.exportedDicts.get(imported.importedName) ?? null)
      : null
  }
  if (!isSimpleMemberAccess(node) || isImportShadowed(frame, node.object.name)) return null
  const modName = file.importInfo.moduleImports.get(node.object.name)
  return modName ? (resolveImportedModule(modName, file, state)?.exportedDicts.get(node.property.name) ?? null) : null
}

/**
 * Resolves static dependency names from a dependencies dict literal or variable reference.
 * @param node AST node passed to dependencies=
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {Set<string>} Extracted dependency injection parameter names
 */
function extractDependencyNames(
  node: AstNode | null | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): Set<string> {
  const literalKeys = extractLiteralDictKeys(node)
  if (literalKeys) return literalKeys
  if (!node || typeof node !== 'object') return new Set()
  if (isNamedIdentifier(node)) {
    const local = lookupDict(frame, node.name)
    if (local) return new Set(local.keys)
  }
  const imported = resolveImportedDict(node, file, frame, state)
  return imported ? new Set(imported.keys) : new Set()
}

/**
 * Resolves an exported static sequence binding from a local or module-qualified import.
 * @param node Identifier or MemberAccess node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {StaticSeqBinding | null} Matched StaticSeqBinding or null
 */
function resolveImportedSequence(
  node: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): StaticSeqBinding | null {
  if (isNamedIdentifier(node)) {
    if (isImportShadowed(frame, node.name)) return null
    const imported = file.importInfo.localImports.get(node.name)
    return imported
      ? (resolveImportedModule(imported.fromModule, file, state)?.exportedSequences.get(imported.importedName) ?? null)
      : null
  }
  if (!isSimpleMemberAccess(node) || isImportShadowed(frame, node.object.name)) return null
  const modName = file.importInfo.moduleImports.get(node.object.name)
  return modName
    ? (resolveImportedModule(modName, file, state)?.exportedSequences.get(node.property.name) ?? null)
    : null
}

/**
 * Creates a module-level ScopeFrame optionally seeded with a frozen DI dict snapshot.
 * @param file Owning FileSymbols
 * @param dicts Optional DI dict binding snapshot from definition time
 * @returns {ScopeFrame} ScopeFrame populated with snapshot dicts
 */
function createFrameWithDicts(file: FileSymbols, dicts?: Map<string, StaticDictBinding>): ScopeFrame {
  const frame = createModuleFrame(file)
  if (dicts) frame.dicts = new Map(dicts)
  return frame
}

/**
 * Snapshots all currently visible non-shadowed DI dict bindings in lexical frame order.
 * @param frame Active ScopeFrame at definition site
 * @returns {Map<string, StaticDictBinding>} Frozen copy of visible dict bindings
 */
function snapshotDictBindings(frame: ScopeFrame): Map<string, StaticDictBinding> {
  const snapshot = new Map<string, StaticDictBinding>()
  const blocked = new Set<string>()
  let cur: ScopeFrame | null = frame
  while (cur) {
    for (const [k, v] of cur.dicts.entries()) {
      if (!blocked.has(k) && !snapshot.has(k)) {
        snapshot.set(k, { keys: new Set(v.keys) })
      }
    }
    for (const name of cur.shadowedVars) blocked.add(name)
    for (const name of cur.activeFuncs.keys()) blocked.add(name)
    for (const name of cur.activeClasses.keys()) blocked.add(name)
    cur = cur.parent
  }
  return snapshot
}

/**
 * Resolves frozen route handler entries from a static sequence variable reference, or null for literal sequences.
 * @param node AST node passed to route_handlers=
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ResolvedRouteEntry[] | null} Frozen entries when referencing a static sequence, else null
 */
function resolveFrozenSequenceEntries(
  node: AstNode | null | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ResolvedRouteEntry[] | null {
  if (!node || typeof node !== 'object' || extractLiteralSequence(node)) return null
  if (isNamedIdentifier(node)) {
    const local = lookupSequence(frame, node.name)
    if (local) return [...local.frozenEntries]
  }
  const imported = resolveImportedSequence(node, file, frame, state)
  return imported ? [...imported.frozenEntries] : []
}

/**
 * Builds a stable AST location suffix for distinguishing distinct constructor sites.
 * @param node AST node carrying loc metadata
 * @returns {string} Compact line:col span key
 */
function buildNodeLocKey(node: AstNode | undefined): string {
  const sLine = node?.loc?.start?.line ?? -1
  const sCol = node?.loc?.start?.column ?? -1
  const eLine = node?.loc?.end?.line ?? -1
  const eCol = node?.loc?.end?.column ?? -1
  return `${sLine}:${sCol}-${eLine}:${eCol}`
}

/**
 * Builds a unique deduplication key for an EntryPoint.
 * @param filePath Relative file path
 * @param funcName Function name
 * @param funcNode FunctionDefinition AST node
 * @returns {string} Deduplication key
 */
function buildEntryPointKey(filePath: string, funcName: string, funcNode: AstNode): string {
  return `${filePath}::${funcName}::${buildNodeLocKey(funcNode)}`
}

/**
 * Looks up the latest top-level handler definition inside an imported module.
 * @param fromModule Imported module path
 * @param importedName Exported function name
 * @param file Importing FileSymbols
 * @param state Collector state
 * @returns {ResolvedHandlerTarget | null} Resolved target or null
 */
function resolveImportedHandler(
  fromModule: string,
  importedName: string,
  file: FileSymbols,
  state: CollectorState
): ResolvedHandlerTarget | null {
  const targetFile = resolveImportedModule(fromModule, file, state)
  const targetFuncs = targetFile?.topLevelFuncs.get(importedName)
  if (!targetFile || !targetFuncs || targetFuncs.length === 0) return null
  const funcNode = targetFuncs[targetFuncs.length - 1]
  return {
    file: targetFile,
    funcNode,
    shadowedImports: state.funcDefShadowedImports.get(funcNode) ?? new Set<string>(),
  }
}

/**
 * Resolves a handler reference (Identifier or module.func) respecting lexical shadowing.
 * @param node Handler reference AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ResolvedHandlerTarget | null} Unique resolved handler or null
 */
function resolveHandlerTarget(
  node: AstNode | null | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ResolvedHandlerTarget | null {
  if (!node || typeof node !== 'object') return null
  if (isNamedIdentifier(node)) {
    const lookup = lookupFuncWithShadow(frame, node.name)
    if (lookup.shadowed) return null
    if (lookup.node) {
      return {
        file,
        funcNode: lookup.node,
        shadowedImports: state.funcDefShadowedImports.get(lookup.node) ?? new Set<string>(),
      }
    }
    const imported = file.importInfo.localImports.get(node.name)
    return imported ? resolveImportedHandler(imported.fromModule, imported.importedName, file, state) : null
  }
  if (!isSimpleMemberAccess(node) || isImportShadowed(frame, node.object.name)) return null
  const modName = file.importInfo.moduleImports.get(node.object.name)
  return modName ? resolveImportedHandler(modName, node.property.name, file, state) : null
}

/**
 * Maps a canonical Litestar decorator symbol to its HandlerRole.
 * @param canonical Canonical litestar symbol path
 * @returns {HandlerRole | null} HandlerRole or null
 */
function mapDecoratorCanonicalToRole(canonical: string | null): HandlerRole | null {
  if (isLitestarRouteDecoratorCanonical(canonical)) return 'http'
  if (isLitestarWebsocketListenerCanonical(canonical)) return 'websocket_listener'
  if (isLitestarWebsocketDecoratorCanonical(canonical)) return 'websocket'
  return null
}

/**
 * Matches a single decorator node against verified Litestar HTTP or WebSocket decorators.
 * @param decorator Decorator AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param shadowedImports Import names shadowed at the function definition site
 * @returns {DecoratorInfo | null} Match descriptor or null
 */
function matchLitestarDecorator(
  decorator: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  shadowedImports: Set<string>
): DecoratorInfo | null {
  if (!decorator || typeof decorator !== 'object') return null
  const callee = decorator.type === CALL_EXPR_TYPE ? decorator.callee : decorator
  if (!callee) return null
  const canonical = resolveCanonicalLitestarName(callee, file.importInfo.litestarMap, shadowedImports)
  const role = mapDecoratorCanonicalToRole(canonical)
  if (!role) return null

  const pathNode = decorator.type === CALL_EXPR_TYPE ? extractCallArg(decorator, 0, 'path') : null
  const depsNode = decorator.type === CALL_EXPR_TYPE ? extractCallArg(decorator, -1, 'dependencies') : null
  const beforeNode = decorator.type === CALL_EXPR_TYPE ? extractCallArg(decorator, -1, 'before_request') : null
  const beforeTarget = beforeNode ? resolveHandlerTarget(beforeNode, file, frame, state) : null
  return {
    role,
    pathParams: extractPathParamsFromNode(pathNode),
    dependencyNames: extractDependencyNames(depsNode, file, frame, state),
    beforeRequestTargets: beforeTarget ? [beforeTarget] : [],
  }
}

/**
 * Merges a single matched DecoratorInfo into an accumulator.
 * @param acc Accumulated DecoratorInfo or null
 * @param next Newly matched DecoratorInfo
 * @returns {DecoratorInfo} Merged DecoratorInfo
 */
function mergeDecoratorInfo(acc: DecoratorInfo | null, next: DecoratorInfo): DecoratorInfo {
  if (!acc) return next
  if (next.role === 'websocket_listener' || next.role === 'websocket') acc.role = next.role
  for (const p of next.pathParams) acc.pathParams.add(p)
  for (const d of next.dependencyNames) acc.dependencyNames.add(d)
  acc.beforeRequestTargets.push(...next.beforeRequestTargets)
  return acc
}

/**
 * Inspects a FunctionDefinition's decorators and returns merged Litestar route metadata if any match.
 * @param funcNode FunctionDefinition AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param shadowedImports Import names shadowed at definition time
 * @returns {DecoratorInfo | null} Merged decorator info or null
 */
function inspectFunctionLitestarDecorators(
  funcNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  shadowedImports: Set<string>
): DecoratorInfo | null {
  const decorators = funcNode._meta?.decorators
  if (!Array.isArray(decorators) || decorators.length === 0) return null
  let merged: DecoratorInfo | null = null
  for (const decorator of decorators) {
    const matched = matchLitestarDecorator(decorator, file, frame, state, shadowedImports)
    if (matched) merged = mergeDecoratorInfo(merged, matched)
  }
  return merged
}

/**
 * Checks whether a parameter default expression calls Litestar's Provide(...) DI helper.
 * @param param UAST parameter node
 * @param file Owning FileSymbols
 * @param shadowedImports Shadowed import names at function definition site
 * @returns {boolean} True when parameter is dependency-injected via Provide
 */
function isProvideDefaultParam(param: AstNode, file: FileSymbols, shadowedImports: Set<string>): boolean {
  const init = param?.init
  if (!init || init.type !== CALL_EXPR_TYPE || !init.callee) return false
  const canonical = resolveCanonicalLitestarName(init.callee, file.importInfo.litestarMap, shadowedImports)
  return isLitestarProvideCanonical(canonical)
}

/**
 * Checks whether a parameter default expression calls Litestar's Parameter(...) or Body(...) helper.
 * @param param UAST parameter node
 * @param file Owning FileSymbols
 * @param shadowedImports Shadowed import names at function definition site
 * @returns {boolean} True when parameter is explicitly annotated with Parameter() or Body()
 */
function isParamHelperDefault(param: AstNode, file: FileSymbols, shadowedImports: Set<string>): boolean {
  const init = param?.init
  if (!init || init.type !== CALL_EXPR_TYPE || !init.callee) return false
  const canonical = resolveCanonicalLitestarName(init.callee, file.importInfo.litestarMap, shadowedImports)
  return isLitestarParamHelperCanonical(canonical)
}

/**
 * Emits a scoped source entry with exact FunctionDefinition span metadata.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param paramName Parameter identifier name
 * @param attribute Litestar source attribute tag
 * @returns {void}
 */
function addScopedSource(
  state: CollectorState,
  file: FileSymbols,
  funcNode: AstNode,
  paramName: string,
  attribute: string
): void {
  const funcName = funcNode.id?.name
  const locStart = funcNode.loc?.start?.line
  const locEnd = funcNode.loc?.end?.line
  if (typeof funcName !== 'string' || typeof locStart !== 'number' || typeof locEnd !== 'number') return
  const locColumnStart = funcNode.loc?.start?.column
  const locColumnEnd = funcNode.loc?.end?.column
  const key = `${file.shortFileName}::${funcName}::${paramName}::${attribute}::${locStart}:${locColumnStart ?? -1}-${locEnd}:${locColumnEnd ?? -1}`
  if (state.seenSources.has(key)) return
  state.seenSources.add(key)
  state.entryPointSources.push({
    introPoint: 4,
    kind: LITESTAR_TAINT_TAG,
    path: paramName,
    scopeFunc: funcName,
    scopeFile: file.shortFileName,
    attribute,
    locStart,
    locEnd,
    locColumnStart,
    locColumnEnd,
  })
}

/**
 * Classifies a WebSocket or websocket_listener parameter into its source attribute.
 * @param param UAST parameter node
 * @param paramName Parameter identifier name
 * @param role Either websocket or websocket_listener
 * @param file Owning FileSymbols
 * @param pathParams Extracted URI path params
 * @param shadowedImports Shadowed import snapshot
 * @returns {string | null} Scoped source attribute tag or null
 */
function classifyWsParamSource(
  param: AstNode,
  paramName: string,
  role: 'websocket' | 'websocket_listener',
  file: FileSymbols,
  pathParams: Set<string>,
  shadowedImports: Set<string>
): string | null {
  if (paramName === 'socket') return LITESTAR_WEBSOCKET_SOURCE_ATTR
  if (pathParams.has(paramName) || isParamHelperDefault(param, file, shadowedImports)) {
    return LITESTAR_PARAM_SOURCE_ATTR
  }
  if (role === 'websocket_listener' && paramName === 'data') {
    return LITESTAR_PARAM_SOURCE_ATTR
  }
  return null
}

/**
 * Classifies a single handler parameter into its Litestar taint source attribute, if any.
 * @param param UAST parameter node
 * @param paramIndex Effective index after optional self/cls stripping
 * @param reg PendingHandlerReg carrying role, pathParams, dependencyNames, and shadowing snapshot
 * @returns {string | null} Scoped source attribute tag or null
 */
function classifyHandlerParamSource(param: AstNode, paramIndex: number, reg: PendingHandlerReg): string | null {
  const paramName = getParamName(param)
  if (!paramName || LITESTAR_RESERVED_NON_INPUT_PARAMS.has(paramName)) return null
  if (reg.dependencyNames.has(paramName) || isProvideDefaultParam(param, reg.file, reg.shadowedImports)) return null

  const typeCanonical = resolveCanonicalVarType(param.varType, reg.file.importInfo.litestarMap, reg.shadowedImports)
  if (isLitestarRequestCanonical(typeCanonical)) return LITESTAR_REQUEST_SOURCE_ATTR
  if (isLitestarWebSocketCanonical(typeCanonical)) return LITESTAR_WEBSOCKET_SOURCE_ATTR
  if (reg.role === 'before_request') return paramIndex === 0 ? LITESTAR_REQUEST_SOURCE_ATTR : null
  if (reg.role === 'websocket' || reg.role === 'websocket_listener') {
    return classifyWsParamSource(param, paramName, reg.role, reg.file, reg.pathParams, reg.shadowedImports)
  }
  return paramName === 'request' ? LITESTAR_REQUEST_SOURCE_ATTR : LITESTAR_PARAM_SOURCE_ATTR
}

/**
 * Registers taint source entries for a Litestar handler's request, websocket, and input parameters.
 * @param state Collector state
 * @param reg Merged PendingHandlerReg metadata
 * @returns {void}
 */
function registerHandlerParamSources(state: CollectorState, reg: PendingHandlerReg): void {
  const params = Array.isArray(reg.funcNode.parameters) ? reg.funcNode.parameters : []
  if (params.length === 0) return
  const firstParamName = getParamName(params[0])
  const startIndex = firstParamName === 'self' || firstParamName === 'cls' ? 1 : 0
  const effectiveParams = params.slice(startIndex)
  for (let i = 0; i < effectiveParams.length; i++) {
    const param = effectiveParams[i]
    const paramName = getParamName(param)
    if (!paramName) continue
    const attr = classifyHandlerParamSource(param, i, reg)
    if (attr) addScopedSource(state, reg.file, reg.funcNode, paramName, attr)
  }
}

/**
 * Emits a deduplicated Litestar EntryPoint and its scoped parameter taint sources.
 * @param state Collector state
 * @param reg Merged PendingHandlerReg metadata
 * @returns {void}
 */
function emitHandler(state: CollectorState, reg: PendingHandlerReg): void {
  const funcName = reg.funcNode.id?.name
  if (typeof funcName !== 'string' || !funcName) return
  const epKey = buildEntryPointKey(reg.file.shortFileName, funcName, reg.funcNode)
  if (!state.seenEntryPoints.has(epKey)) {
    state.seenEntryPoints.add(epKey)
    const ep = new EntryPointClass(Constant.ENGIN_START_FUNCALL)
    ep.filePath = reg.file.shortFileName
    ep.functionName = funcName
    ep.attribute = reg.role === 'websocket' || reg.role === 'websocket_listener' ? 'WEBSOCKET' : 'HTTP'
    ep.funcLocStart = reg.funcNode.loc?.start?.line
    ep.funcLocEnd = reg.funcNode.loc?.end?.line
    ep.funcColStart = reg.funcNode.loc?.start?.column
    ep.funcColEnd = reg.funcNode.loc?.end?.column
    if (reg.receiverType) ep.funcReceiverType = reg.receiverType
    state.entryPoints.push(ep)
  }
  registerHandlerParamSources(state, reg)
}

/**
 * Resolves a RouterRecord from an Identifier or module.router reference.
 * @param node Candidate AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {RouterRecord | null} Resolved RouterRecord or null
 */
function resolveRouterRef(
  node: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): RouterRecord | null {
  if (isNamedIdentifier(node)) {
    const local = lookupRouter(frame, node.name)
    if (local) return local
    if (isImportShadowed(frame, node.name)) return null
    const imported = file.importInfo.localImports.get(node.name)
    if (!imported) return null
    return resolveImportedModule(imported.fromModule, file, state)?.exportedRouters.get(imported.importedName) ?? null
  }
  if (!isSimpleMemberAccess(node) || isImportShadowed(frame, node.object.name)) return null
  const modName = file.importInfo.moduleImports.get(node.object.name)
  if (!modName) return null
  return resolveImportedModule(modName, file, state)?.exportedRouters.get(node.property.name) ?? null
}

/**
 * Resolves a Litestar AppRecord from an Identifier or module.app reference.
 * @param node Receiver AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {AppRecord | null} Resolved AppRecord or null
 */
function resolveAppRef(
  node: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): AppRecord | null {
  if (!node || typeof node !== 'object') return null
  if (isNamedIdentifier(node)) {
    const local = lookupApp(frame, node.name)
    if (local) return local
    if (isImportShadowed(frame, node.name)) return null
    const imported = file.importInfo.localImports.get(node.name)
    if (!imported) return null
    return resolveImportedModule(imported.fromModule, file, state)?.exportedApps.get(imported.importedName) ?? null
  }
  if (!isSimpleMemberAccess(node) || isImportShadowed(frame, node.object.name)) return null
  const modName = file.importInfo.moduleImports.get(node.object.name)
  if (!modName) return null
  return resolveImportedModule(modName, file, state)?.exportedApps.get(node.property.name) ?? null
}

/**
 * Resolves a single route_handlers element at registration time into a frozen ResolvedRouteEntry.
 * @param node AST element node inside route_handlers
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame at registration site
 * @param state Collector state
 * @param inlineRouterBuilder Callback for inline Router(...) expressions
 * @returns {ResolvedRouteEntry | null} Frozen route entry or null
 */
function freezeRouteEntry(
  node: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  inlineRouterBuilder: (expr: AstNode, identity: string) => RouterRecord | null
): ResolvedRouteEntry | null {
  if (!node || typeof node !== 'object') return null
  if (node.type === CALL_EXPR_TYPE) {
    const inlineRouter = inlineRouterBuilder(node, `${frame.scopeId}::inline_router@${buildNodeLocKey(node)}`)
    return inlineRouter ? { kind: 'router', router: inlineRouter } : null
  }
  const routerRec = resolveRouterRef(node, file, frame, state)
  if (routerRec) return { kind: 'router', router: routerRec }

  const clsRec = resolveClassNode(node, file, frame, state)
  if (clsRec && isControllerSubclass(clsRec, state)) return { kind: 'controller', record: clsRec }

  const fnTarget = resolveHandlerTarget(node, file, frame, state)
  if (!fnTarget) return null
  const fnFrame = createFrameWithDicts(fnTarget.file, state.funcDefDicts.get(fnTarget.funcNode))
  const decInfo = inspectFunctionLitestarDecorators(
    fnTarget.funcNode,
    fnTarget.file,
    fnFrame,
    state,
    fnTarget.shadowedImports
  )
  return decInfo ? { kind: 'handler', target: fnTarget, decInfo } : null
}

/**
 * Resolves route_handlers= into a frozen list of ResolvedRouteEntry snapshots.
 * Uses pre-frozen entries for sequence variables and resolves literal sequences immediately in frame.
 * @param handlersNode AST node passed to route_handlers=
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param inlineRouterBuilder Callback for inline Router(...) expressions
 * @returns {ResolvedRouteEntry[]} Frozen route entries
 */
function collectFrozenRouteEntries(
  handlersNode: AstNode | null | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  inlineRouterBuilder: (inner: AstNode, innerId: string) => RouterRecord | null
): ResolvedRouteEntry[] {
  const fromSeq = resolveFrozenSequenceEntries(handlersNode, file, frame, state)
  if (fromSeq) return fromSeq
  const literal = extractLiteralSequence(handlersNode) ?? []
  const resolvedEntries: ResolvedRouteEntry[] = []
  for (const elem of literal) {
    const frozen = freezeRouteEntry(elem, file, frame, state, inlineRouterBuilder)
    if (frozen) resolvedEntries.push(frozen)
  }
  return resolvedEntries
}

/**
 * Builds a RouterRecord from a verified Router(...) CallExpression, freezing registered entries immediately.
 * @param expr Router CallExpression node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param identity Canonical router identity
 * @returns {RouterRecord | null} Constructed RouterRecord or null if callee is not a verified Router
 */
function buildRouterRecord(
  expr: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  identity: string
): RouterRecord | null {
  if (!expr.callee || isImportShadowed(frame, getRootIdentifierName(expr.callee) ?? '')) return null
  const canonical = resolveCanonicalLitestarName(expr.callee, file.importInfo.litestarMap)
  if (!isLitestarRouterCanonical(canonical)) return null

  const pathNode = extractCallArg(expr, 0, 'path')
  const handlersNode = extractCallArg(expr, 1, 'route_handlers')
  const depsNode = extractCallArg(expr, -1, 'dependencies')
  const beforeNode = extractCallArg(expr, -1, 'before_request')
  const beforeTarget = beforeNode ? resolveHandlerTarget(beforeNode, file, frame, state) : null
  const buildInline = (inner: AstNode, innerId: string): RouterRecord | null =>
    buildRouterRecord(inner, file, frame, state, innerId)

  return {
    identity,
    pathParams: extractPathParamsFromNode(pathNode),
    dependencyNames: extractDependencyNames(depsNode, file, frame, state),
    resolvedEntries: collectFrozenRouteEntries(handlersNode, file, frame, state, buildInline),
    beforeRequestTargets: beforeTarget ? [beforeTarget] : [],
  }
}

/**
 * Builds an AppRecord from a verified Litestar(...) CallExpression, freezing registered entries immediately.
 * @param expr Litestar CallExpression node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param identity Canonical app identity
 * @returns {AppRecord} Constructed AppRecord
 */
function buildAppRecord(
  expr: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  identity: string
): AppRecord {
  const handlersNode = extractCallArg(expr, 0, 'route_handlers')
  const depsNode = extractCallArg(expr, -1, 'dependencies')
  const beforeNode = extractCallArg(expr, -1, 'before_request')
  const beforeTarget = beforeNode ? resolveHandlerTarget(beforeNode, file, frame, state) : null
  const buildInline = (inner: AstNode, innerId: string): RouterRecord | null =>
    buildRouterRecord(inner, file, frame, state, innerId)

  return {
    identity,
    dependencyNames: extractDependencyNames(depsNode, file, frame, state),
    resolvedEntries: collectFrozenRouteEntries(handlersNode, file, frame, state, buildInline),
    beforeRequestTargets: beforeTarget ? [beforeTarget] : [],
  }
}

/**
 * Extracts the simple left-hand-side identifier name from an assignment or declaration.
 * @param node AssignmentExpression or VariableDeclaration node
 * @returns {string | null} Assigned variable name or null
 */
function getAssignmentTargetName(node: AstNode): string | null {
  if (node.type === ASSIGN_EXPR_TYPE) return isNamedIdentifier(node.left) ? node.left.name : null
  return isNamedIdentifier(node.id) ? node.id.name : null
}

/**
 * Updates active function/class alias bindings when an assignment targets a simple identifier.
 * @param lhsName Assigned variable name
 * @param rhs Right-hand-side expression AST node
 * @param frame Active ScopeFrame
 * @returns {void}
 */
function tryBindFuncOrClassAlias(lhsName: string, rhs: AstNode | undefined, frame: ScopeFrame): void {
  if (!rhs || !isNamedIdentifier(rhs) || typeof rhs.name !== 'string') return
  const funcLookup = lookupFuncWithShadow(frame, rhs.name)
  if (!funcLookup.shadowed && funcLookup.node) {
    frame.shadowedVars.delete(lhsName)
    frame.activeFuncs.set(lhsName, funcLookup.node)
    return
  }
  const classLookup = lookupClassWithShadow(frame, rhs.name)
  if (!classLookup.shadowed && classLookup.node) {
    frame.shadowedVars.delete(lhsName)
    frame.activeClasses.set(lhsName, classLookup.node)
  }
}

/**
 * Stores an app binding in frame and optionally records it globally.
 * @param lhsName Variable name bound to the app
 * @param appRec AppRecord to store
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param recordGlobal Whether to add to state.allApps
 * @returns {void}
 */
function storeAppBinding(
  lhsName: string,
  appRec: AppRecord,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  recordGlobal: boolean
): void {
  invalidateBinding(frame, lhsName)
  frame.shadowedVars.delete(lhsName)
  frame.apps.set(lhsName, appRec)
  if (!frame.parent) file.exportedApps.set(lhsName, appRec)
  if (recordGlobal) state.allApps.push(appRec)
}

/**
 * Stores a Router binding in frame and optionally records it globally.
 * @param lhsName Variable name bound to the router
 * @param routerRec RouterRecord to store
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param recordGlobal Whether to add to state.allRouters
 * @returns {void}
 */
function storeRouterBinding(
  lhsName: string,
  routerRec: RouterRecord,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  recordGlobal: boolean
): void {
  invalidateBinding(frame, lhsName)
  frame.shadowedVars.delete(lhsName)
  frame.routers.set(lhsName, routerRec)
  if (!frame.parent) file.exportedRouters.set(lhsName, routerRec)
  if (recordGlobal) state.allRouters.push(routerRec)
}

/**
 * Handles assignment of a Litestar(...) or Router(...) constructor call.
 * @param lhsName Assigned variable name
 * @param rhs CallExpression RHS node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param recordGlobal Whether to record globally
 * @returns {boolean} True when a Litestar app or Router was bound
 */
function tryBindCallConstruct(
  lhsName: string,
  rhs: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  recordGlobal: boolean
): boolean {
  if (!rhs.callee) return false
  const rootName = getRootIdentifierName(rhs.callee)
  if (rootName && isImportShadowed(frame, rootName)) return false
  const canonical = resolveCanonicalLitestarName(rhs.callee, file.importInfo.litestarMap)
  const identity = `${frame.scopeId}::${lhsName}@${buildNodeLocKey(rhs)}`
  if (isLitestarAppCanonical(canonical)) {
    storeAppBinding(lhsName, buildAppRecord(rhs, file, frame, state, identity), file, frame, state, recordGlobal)
    return true
  }
  if (!isLitestarRouterCanonical(canonical)) return false
  const routerRec = buildRouterRecord(rhs, file, frame, state, identity)
  if (!routerRec) return false
  storeRouterBinding(lhsName, routerRec, file, frame, state, recordGlobal)
  return true
}

/**
 * Stores a static sequence (with immediately frozen element identities) or dict literal binding onto lhsName.
 * @param lhsName Assigned variable name
 * @param rhs Literal collection RHS node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {boolean} True when a literal collection was bound
 */
function tryBindLiteralCollection(
  lhsName: string,
  rhs: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): boolean {
  const literalSeq = extractLiteralSequence(rhs)
  if (literalSeq) {
    const buildInline = (inner: AstNode, innerId: string): RouterRecord | null =>
      buildRouterRecord(inner, file, frame, state, innerId)
    const frozenEntries: ResolvedRouteEntry[] = []
    for (const elem of literalSeq) {
      const frozen = freezeRouteEntry(elem, file, frame, state, buildInline)
      if (frozen) frozenEntries.push(frozen)
    }
    invalidateBinding(frame, lhsName)
    frame.shadowedVars.delete(lhsName)
    const seqBind: StaticSeqBinding = { frozenEntries }
    frame.sequences.set(lhsName, seqBind)
    if (!frame.parent) file.exportedSequences.set(lhsName, seqBind)
    return true
  }
  const literalDict = extractLiteralDictKeys(rhs)
  if (!literalDict || literalDict.size === 0) return false
  invalidateBinding(frame, lhsName)
  frame.shadowedVars.delete(lhsName)
  const dictBind: StaticDictBinding = { keys: new Set(literalDict) }
  frame.dicts.set(lhsName, dictBind)
  if (!frame.parent) file.exportedDicts.set(lhsName, dictBind)
  return true
}

/**
 * Handles assignment of a Litestar app, Router, static route sequence, or dependencies dict.
 * @param lhsName Assigned variable name
 * @param rhs Right-hand-side AST expression
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param recordGlobal Whether to record app/router definitions globally
 * @returns {boolean} True when lhsName received a tracked binding
 */
function tryBindLitestarConstruct(
  lhsName: string,
  rhs: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  recordGlobal: boolean
): boolean {
  if (!rhs || typeof rhs !== 'object') return false
  if (rhs.type === CALL_EXPR_TYPE) {
    return tryBindCallConstruct(lhsName, rhs, file, frame, state, recordGlobal)
  }
  return tryBindLiteralCollection(lhsName, rhs, file, frame, state)
}

/**
 * Copies an existing app, router, sequence, or dict alias onto lhsName when rhs is a bare Identifier.
 * @param lhsName Assigned variable name
 * @param rhs Identifier RHS node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @returns {boolean} True when an alias binding was copied
 */
function tryBindIdentifierAlias(
  lhsName: string,
  rhs: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame
): boolean {
  if (!isNamedIdentifier(rhs)) return false
  const appAlias = lookupApp(frame, rhs!.name)
  if (appAlias) {
    invalidateBinding(frame, lhsName)
    frame.shadowedVars.delete(lhsName)
    frame.apps.set(lhsName, appAlias)
    if (!frame.parent) file.exportedApps.set(lhsName, appAlias)
    return true
  }
  const routerAlias = lookupRouter(frame, rhs!.name)
  if (routerAlias) {
    invalidateBinding(frame, lhsName)
    frame.shadowedVars.delete(lhsName)
    frame.routers.set(lhsName, routerAlias)
    if (!frame.parent) file.exportedRouters.set(lhsName, routerAlias)
    return true
  }
  const seqAlias = lookupSequence(frame, rhs!.name)
  if (seqAlias) {
    invalidateBinding(frame, lhsName)
    frame.shadowedVars.delete(lhsName)
    frame.sequences.set(lhsName, seqAlias)
    if (!frame.parent) file.exportedSequences.set(lhsName, seqAlias)
    return true
  }
  const dictAlias = lookupDict(frame, rhs!.name)
  if (dictAlias) {
    invalidateBinding(frame, lhsName)
    frame.shadowedVars.delete(lhsName)
    frame.dicts.set(lhsName, dictAlias)
    if (!frame.parent) file.exportedDicts.set(lhsName, dictAlias)
    return true
  }
  return false
}

/**
 * Processes an assignment or variable declaration to update lexical bindings.
 * @param node AssignmentExpression or VariableDeclaration node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param recordGlobal Whether to record app/router instances globally
 * @returns {void}
 */
function handleBindingAssignment(
  node: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  recordGlobal: boolean
): void {
  const lhsName = getAssignmentTargetName(node)
  const rhs = node.type === ASSIGN_EXPR_TYPE ? node.right : node.init
  if (!lhsName || rhs?.type === 'ImportExpression') return

  if (tryBindLitestarConstruct(lhsName, rhs, file, frame, state, recordGlobal)) return
  if (tryBindIdentifierAlias(lhsName, rhs, file, frame)) return

  invalidateBinding(frame, lhsName)
  tryBindFuncOrClassAlias(lhsName, rhs, frame)
  if (!frame.parent) {
    file.exportedApps.delete(lhsName)
    file.exportedRouters.delete(lhsName)
    file.exportedSequences.delete(lhsName)
    file.exportedDicts.delete(lhsName)
  }
}

/**
 * Handles imperative app.register(handler) and router.register(handler) calls.
 * Freezes the registered entry using the caller's file and scope frame immediately.
 * @param callNode CallExpression node
 * @param file Caller FileSymbols
 * @param frame Caller ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleRegisterCall(callNode: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  if (callNode.callee?.type !== MEMBER_ACCESS_TYPE || callNode.callee.property?.name !== 'register') return
  const arg = extractCallArg(callNode, 0, 'value')
  if (!arg) return
  const buildInline = (inner: AstNode, innerId: string): RouterRecord | null =>
    buildRouterRecord(inner, file, frame, state, innerId)
  const frozen = freezeRouteEntry(arg, file, frame, state, buildInline)
  if (!frozen) return

  const appRec = resolveAppRef(callNode.callee.object, file, frame, state)
  if (appRec) {
    appRec.resolvedEntries.push(frozen)
    return
  }
  const routerRec = resolveRouterRef(callNode.callee.object, file, frame, state)
  if (routerRec) routerRec.resolvedEntries.push(frozen)
}

/**
 * Creates an isolated ScopeFrame for a nested function body, shadowing its parameters.
 * @param funcNode FunctionDefinition AST node
 * @param file Owning FileSymbols
 * @param parentFrame Enclosing ScopeFrame
 * @returns {ScopeFrame} Isolated child ScopeFrame
 */
function createChildFunctionFrame(funcNode: AstNode, file: FileSymbols, parentFrame: ScopeFrame): ScopeFrame {
  const fnName = funcNode.id?.name ?? 'anon'
  const line = funcNode.loc?.start?.line ?? 0
  const childFrame: ScopeFrame = {
    parent: parentFrame,
    isFunctionBoundary: true,
    routers: new Map(),
    apps: new Map(),
    sequences: new Map(),
    dicts: new Map(),
    shadowedVars: new Set(),
    funcs: file.localFuncsByScope.get(funcNode) ?? new Map(),
    classes: file.localClassesByScope.get(funcNode) ?? new Map(),
    activeFuncs: new Map(),
    activeClasses: new Map(),
    scopeId: `${parentFrame.scopeId}#${fnName}:${line}`,
  }
  const params = Array.isArray(funcNode.parameters) ? funcNode.parameters : []
  for (const param of params) {
    const name = getParamName(param)
    if (name) invalidateBinding(childFrame, name)
  }
  return childFrame
}

/**
 * Applies a single class-body statement to the independent class-body shadowing and DI dict snapshots.
 * @param member Class body statement AST node
 * @param bodyShadowed Mutable class-body shadowed import set (never aliases outer frame)
 * @param bodyDicts Mutable class-body DI dict map (never aliases outer frame)
 * @returns {void}
 */
function applyClassBodySnapshotStep(
  member: AstNode,
  bodyShadowed: Set<string>,
  bodyDicts: Map<string, StaticDictBinding>
): void {
  if (member.type === FUNC_DEF_TYPE || member.type === CLASS_DEF_TYPE) {
    if (typeof member.id?.name === 'string') {
      bodyShadowed.add(member.id.name)
      bodyDicts.delete(member.id.name)
    }
    return
  }
  if (member.type !== ASSIGN_EXPR_TYPE && member.type !== VAR_DECL_TYPE) return
  const name = getAssignmentTargetName(member)
  if (!name) return
  bodyShadowed.add(name)
  const rhs = member.type === ASSIGN_EXPR_TYPE ? member.right : member.init
  const literalDict = rhs ? extractLiteralDictKeys(rhs) : null
  if (literalDict && literalDict.size > 0) {
    bodyDicts.set(name, { keys: new Set(literalDict) })
  } else if (isNamedIdentifier(rhs) && bodyDicts.has(rhs!.name)) {
    bodyDicts.set(name, { keys: new Set(bodyDicts.get(rhs!.name)!.keys) })
  } else {
    bodyDicts.delete(name)
  }
}

/**
 * Records definition-time import shadowing and DI dict snapshots for a class and its direct methods.
 * Walks class-body statements in order using independent copies so class bindings never leak outward.
 * @param classNode ClassDefinition AST node
 * @param file Owning FileSymbols
 * @param snap Shadowed import names snapshot captured before class definition
 * @param dictSnap DI dict bindings snapshot captured before class definition
 * @param state Collector state
 * @returns {void}
 */
function snapshotClassDefAndMethods(
  classNode: AstNode,
  file: FileSymbols,
  snap: Set<string>,
  dictSnap: Map<string, StaticDictBinding>,
  state: CollectorState
): void {
  state.classDefShadowedImports.set(classNode, snap)
  state.classDefDicts.set(classNode, dictSnap)
  const modRec =
    typeof classNode.id?.name === 'string'
      ? state.classByFileAndName.get(`${file.filename}::${classNode.id.name}`)
      : undefined
  if (modRec && modRec.node === classNode) modRec.shadowedImports = snap

  const bodyShadowed = new Set<string>(snap)
  const bodyDicts = new Map<string, StaticDictBinding>()
  for (const [k, v] of dictSnap.entries()) bodyDicts.set(k, { keys: new Set(v.keys) })

  const members = Array.isArray(classNode.body) ? classNode.body : []
  for (const member of members) {
    if (!member || typeof member !== 'object') continue
    if (member.type === FUNC_DEF_TYPE) {
      state.funcDefShadowedImports.set(member, new Set(bodyShadowed))
      const methodDicts = new Map<string, StaticDictBinding>()
      for (const [k, v] of bodyDicts.entries()) methodDicts.set(k, { keys: new Set(v.keys) })
      state.funcDefDicts.set(member, methodDicts)
    }
    applyClassBodySnapshotStep(member, bodyShadowed, bodyDicts)
  }
}

/**
 * Records definition-time import shadowing snapshots for a FunctionDefinition or ClassDefinition.
 * @param stmt FunctionDefinition or ClassDefinition AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param depth Current recursion depth
 * @param recurse Recursive statement-list walker
 * @returns {void}
 */
function handleDefStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  depth: number,
  recurse: (stmts: AstNode[], nextFrame: ScopeFrame, nextDepth: number) => void
): void {
  const snap = snapshotShadowedImports(file, frame)
  const dictSnap = snapshotDictBindings(frame)
  if (stmt.type === FUNC_DEF_TYPE) {
    state.funcDefShadowedImports.set(stmt, snap)
    state.funcDefDicts.set(stmt, dictSnap)
  } else {
    snapshotClassDefAndMethods(stmt, file, snap, dictSnap, state)
  }

  if (typeof stmt.id?.name === 'string') {
    frame.routers.delete(stmt.id.name)
    frame.apps.delete(stmt.id.name)
    frame.sequences.delete(stmt.id.name)
    frame.dicts.delete(stmt.id.name)
    if (stmt.type === FUNC_DEF_TYPE) {
      frame.activeFuncs.set(stmt.id.name, stmt)
      frame.activeClasses.delete(stmt.id.name)
    } else {
      frame.activeClasses.set(stmt.id.name, stmt)
      frame.activeFuncs.delete(stmt.id.name)
    }
  }
  if (stmt.type === FUNC_DEF_TYPE) {
    recurse(getChildStatements(stmt), createChildFunctionFrame(stmt, file, frame), depth + 1)
  }
}

/**
 * Handles a single statement node during lexical scope traversal using a recurse callback.
 * @param stmt Statement AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param recordGlobal Whether to record app/router definitions and register calls
 * @param depth Current recursion depth
 * @param recurse Recursive statement-list walker
 * @returns {void}
 */
function handleScopeStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  recordGlobal: boolean,
  depth: number,
  recurse: (stmts: AstNode[], nextFrame: ScopeFrame, nextDepth: number) => void
): void {
  if (stmt.type === ASSIGN_EXPR_TYPE || stmt.type === VAR_DECL_TYPE) {
    handleBindingAssignment(stmt, file, frame, state, recordGlobal)
    const rhs = stmt.type === ASSIGN_EXPR_TYPE ? stmt.right : stmt.init
    if (recordGlobal && rhs?.type === CALL_EXPR_TYPE) handleRegisterCall(rhs, file, frame, state)
    return
  }
  if (stmt.type === CALL_EXPR_TYPE) {
    if (recordGlobal) handleRegisterCall(stmt, file, frame, state)
    return
  }
  if (stmt.type === 'ExpressionStatement' && stmt.expression) {
    recurse([stmt.expression], frame, depth + 1)
    return
  }
  if (stmt.type === FUNC_DEF_TYPE || stmt.type === CLASS_DEF_TYPE) {
    handleDefStatement(stmt, file, frame, state, depth, recurse)
    return
  }
  const children = getChildStatements(stmt)
  if (children.length > 0) recurse(children, frame, depth + 1)
}

/**
 * Walks statements in a lexical scope to collect Litestar app, Router, sequence, and dict bindings.
 * @param stmts Statement array
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param recordGlobal Whether to record app/router definitions and register calls
 * @param depth Current recursion depth
 * @returns {void}
 */
function walkScopeStatements(
  stmts: AstNode[],
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  recordGlobal: boolean,
  depth: number
): void {
  if (depth > MAX_AST_TRAVERSAL_DEPTH) return
  const recurse = (nextStmts: AstNode[], nextFrame: ScopeFrame, nextDepth: number): void => {
    walkScopeStatements(nextStmts, file, nextFrame, state, recordGlobal, nextDepth)
  }
  for (const stmt of stmts) {
    if (!stmt || typeof stmt !== 'object') continue
    handleScopeStatement(stmt, file, frame, state, recordGlobal, depth, recurse)
  }
}

/**
 * Queues resolved before_request hook targets with inherited dependency names.
 * @param targets Frozen ResolvedHandlerTarget list
 * @param dependencyNames Inherited DI parameter names
 * @param state Collector state
 * @returns {void}
 */
function enqueueBeforeRequestTargets(
  targets: ResolvedHandlerTarget[],
  dependencyNames: Set<string>,
  state: CollectorState
): void {
  for (const target of targets) {
    state.pendingHandlers.push({
      file: target.file,
      funcNode: target.funcNode,
      role: 'before_request',
      pathParams: new Set(),
      dependencyNames: new Set(dependencyNames),
      shadowedImports: target.shadowedImports,
    })
  }
}

/**
 * Adds all elements of source into target.
 * @param target Destination set
 * @param source Source set
 * @returns {Set<string>} Unioned new set containing both sets
 */
function unionSets(target: Set<string>, source: Set<string>): Set<string> {
  const result = new Set<string>(target)
  for (const item of source) result.add(item)
  return result
}

/**
 * Applies a single Controller class attribute assignment to the metadata accumulator.
 * @param member Class body statement node
 * @param ownerFile Owning FileSymbols
 * @param ownerFrame Module ScopeFrame
 * @param state Collector state
 * @param meta Metadata accumulator to mutate
 * @param meta.pathParams Accumulated Controller path parameter names
 * @param meta.dependencyNames Accumulated Controller dependency injection names
 * @param meta.beforeRequestTargets Accumulated before_request hook targets
 * @returns {void}
 */
function applyControllerMetaMember(
  member: AstNode,
  ownerFile: FileSymbols,
  ownerFrame: ScopeFrame,
  state: CollectorState,
  meta: { pathParams: Set<string>; dependencyNames: Set<string>; beforeRequestTargets: ResolvedHandlerTarget[] }
): void {
  if (member?.type !== ASSIGN_EXPR_TYPE && member?.type !== VAR_DECL_TYPE) return
  const name = getAssignmentTargetName(member)
  const rhs = member.type === ASSIGN_EXPR_TYPE ? member.right : member.init
  if (!rhs) return
  if (name === 'path') {
    for (const p of extractPathParamsFromNode(rhs)) meta.pathParams.add(p)
    return
  }
  if (name === 'dependencies') {
    for (const d of extractDependencyNames(rhs, ownerFile, ownerFrame, state)) meta.dependencyNames.add(d)
    return
  }
  if (name === 'before_request') {
    const target = resolveHandlerTarget(rhs, ownerFile, ownerFrame, state)
    if (target) meta.beforeRequestTargets.push(target)
  }
}

/**
 * Collects class-level path params, dependencies keys, and before_request hook targets from a Controller.
 * @param record Controller ClassRecord
 * @param ownerFile Owning FileSymbols
 * @param state Collector state
 * @returns {{ pathParams: Set<string>; dependencyNames: Set<string>; beforeRequestTargets: ResolvedHandlerTarget[] }} Metadata
 */
function extractControllerClassMeta(
  record: ClassRecord,
  ownerFile: FileSymbols,
  state: CollectorState
): { pathParams: Set<string>; dependencyNames: Set<string>; beforeRequestTargets: ResolvedHandlerTarget[] } {
  const meta = {
    pathParams: new Set<string>(),
    dependencyNames: new Set<string>(),
    beforeRequestTargets: [] as ResolvedHandlerTarget[],
  }
  const ownerFrame = createFrameWithDicts(ownerFile, state.classDefDicts.get(record.node))
  const body = Array.isArray(record.node.body) ? record.node.body : []
  for (const member of body) {
    applyControllerMetaMember(member, ownerFile, ownerFrame, state, meta)
  }
  return meta
}

/**
 * Builds the subclass-first inheritance chain for a Litestar Controller class.
 * @param rootRecord Concrete Controller ClassRecord
 * @param state Collector state
 * @returns {ClassRecord[]} Inheritance chain ordered from subclass to base class
 */
function collectControllerChain(rootRecord: ClassRecord, state: CollectorState): ClassRecord[] {
  const chain: ClassRecord[] = []
  const visited = new Set<string>()
  const stack: Array<{ rec: ClassRecord; depth: number }> = [{ rec: rootRecord, depth: 0 }]
  while (stack.length > 0) {
    const { rec, depth } = stack.shift()!
    if (depth > MAX_INHERITANCE_DEPTH || visited.has(rec.key)) continue
    visited.add(rec.key)
    chain.push(rec)
    const ownerFile = state.filesByName.get(rec.filename)
    if (!ownerFile) continue
    const shadowed = getClassShadowedImports(rec, state)
    for (const superNode of rec.superNodes) {
      const canonical = resolveCanonicalLitestarName(superNode, rec.importInfo.litestarMap, shadowed)
      if (isLitestarControllerCanonical(canonical)) continue
      const parent = resolveClassNode(superNode, ownerFile, createModuleFrame(ownerFile), state)
      if (parent && isControllerSubclass(parent, state)) stack.push({ rec: parent, depth: depth + 1 })
    }
  }
  return chain
}

/**
 * Queues decorated methods from a single Controller class in the inheritance chain.
 * @param cls ClassRecord currently visited
 * @param concreteClassName Concrete subclass receiverType name
 * @param basePathParams Merged path params across chain
 * @param baseDeps Merged DI names across chain
 * @param seenMethodNames Method names already overridden by subclasses
 * @param state Collector state
 * @returns {void}
 */
function enqueueClassBodyHandlers(
  cls: ClassRecord,
  concreteClassName: string,
  basePathParams: Set<string>,
  baseDeps: Set<string>,
  seenMethodNames: Set<string>,
  state: CollectorState
): void {
  const ownerFile = state.filesByName.get(cls.filename)
  if (!ownerFile) return
  const body = Array.isArray(cls.node.body) ? cls.node.body : []
  for (const member of body) {
    if (member?.type !== FUNC_DEF_TYPE || typeof member.id?.name !== 'string') continue
    if (seenMethodNames.has(member.id.name)) continue
    seenMethodNames.add(member.id.name)
    const funcShadowed = state.funcDefShadowedImports.get(member) ?? new Set<string>()
    const methodDicts = state.funcDefDicts.get(member) ?? state.classDefDicts.get(cls.node)
    const methodFrame = createFrameWithDicts(ownerFile, methodDicts)
    const decInfo = inspectFunctionLitestarDecorators(member, ownerFile, methodFrame, state, funcShadowed)
    if (!decInfo) continue
    const combinedDeps = unionSets(baseDeps, decInfo.dependencyNames)
    enqueueBeforeRequestTargets(decInfo.beforeRequestTargets, combinedDeps, state)
    state.pendingHandlers.push({
      file: ownerFile,
      funcNode: member,
      role: decInfo.role,
      pathParams: unionSets(basePathParams, decInfo.pathParams),
      dependencyNames: combinedDeps,
      shadowedImports: funcShadowed,
      receiverType: concreteClassName,
    })
  }
}

/**
 * Queues all verified decorated methods (including inherited ones, subclass override wins) on a Controller.
 * @param record Controller ClassRecord
 * @param inheritedPathParams Path params propagated from enclosing Routers
 * @param inheritedDeps DI parameter names propagated from enclosing App/Routers
 * @param state Collector state
 * @returns {void}
 */
function enqueueControllerHandlers(
  record: ClassRecord,
  inheritedPathParams: Set<string>,
  inheritedDeps: Set<string>,
  state: CollectorState
): void {
  if (!isControllerSubclass(record, state)) return
  const chain = collectControllerChain(record, state)
  let basePathParams = new Set<string>(inheritedPathParams)
  let baseDeps = new Set<string>(inheritedDeps)
  const beforeTargets: ResolvedHandlerTarget[] = []

  for (const cls of chain) {
    const ownerFile = state.filesByName.get(cls.filename)
    if (!ownerFile) continue
    const meta = extractControllerClassMeta(cls, ownerFile, state)
    basePathParams = unionSets(basePathParams, meta.pathParams)
    baseDeps = unionSets(baseDeps, meta.dependencyNames)
    beforeTargets.push(...meta.beforeRequestTargets)
  }
  enqueueBeforeRequestTargets(beforeTargets, baseDeps, state)

  const seenMethodNames = new Set<string>()
  for (const cls of chain) {
    enqueueClassBodyHandlers(cls, record.className, basePathParams, baseDeps, seenMethodNames, state)
  }
}

/**
 * Queues a single frozen handler entry with merged pathParams and dependencyNames.
 * @param entry FrozenHandlerEntry snapshot
 * @param pathParams Inherited path parameter names
 * @param dependencyNames Inherited DI parameter names
 * @param state Collector state
 * @returns {void}
 */
function enqueueFrozenHandlerEntry(
  entry: FrozenHandlerEntry,
  pathParams: Set<string>,
  dependencyNames: Set<string>,
  state: CollectorState
): void {
  const combinedDeps = unionSets(dependencyNames, entry.decInfo.dependencyNames)
  enqueueBeforeRequestTargets(entry.decInfo.beforeRequestTargets, combinedDeps, state)
  state.pendingHandlers.push({
    file: entry.target.file,
    funcNode: entry.target.funcNode,
    role: entry.decInfo.role,
    pathParams: unionSets(pathParams, entry.decInfo.pathParams),
    dependencyNames: combinedDeps,
    shadowedImports: entry.target.shadowedImports,
  })
}

/**
 * Traverses a frozen ResolvedRouteEntry list, propagating pathParams and dependencyNames.
 * @param entries Frozen route entries
 * @param pathParams Inherited path parameter names
 * @param dependencyNames Inherited DI parameter names
 * @param state Collector state
 * @param visitedRouters Cycle guard set for nested routers
 * @param depth Current router nesting depth
 * @returns {void}
 */
function traverseResolvedEntries(
  entries: ResolvedRouteEntry[],
  pathParams: Set<string>,
  dependencyNames: Set<string>,
  state: CollectorState,
  visitedRouters: Set<string>,
  depth: number
): void {
  if (depth > MAX_ROUTER_DEPTH) return
  for (const entry of entries) {
    if (entry.kind === 'router') {
      if (visitedRouters.has(entry.router.identity)) continue
      visitedRouters.add(entry.router.identity)
      const nextDeps = unionSets(dependencyNames, entry.router.dependencyNames)
      enqueueBeforeRequestTargets(entry.router.beforeRequestTargets, nextDeps, state)
      traverseResolvedEntries(
        entry.router.resolvedEntries,
        unionSets(pathParams, entry.router.pathParams),
        nextDeps,
        state,
        visitedRouters,
        depth + 1
      )
      continue
    }
    if (entry.kind === 'controller') {
      enqueueControllerHandlers(entry.record, pathParams, dependencyNames, state)
      continue
    }
    enqueueFrozenHandlerEntry(entry, pathParams, dependencyNames, state)
  }
}

/**
 * Collects standalone Litestar-decorated top-level functions inside a single file.
 * @param file Owning FileSymbols
 * @param state Collector state
 * @returns {void}
 */
function collectStandaloneFileFunctions(file: FileSymbols, state: CollectorState): void {
  for (const defList of file.topLevelFuncs.values()) {
    for (const funcNode of defList) {
      const shadowed = state.funcDefShadowedImports.get(funcNode) ?? new Set<string>()
      const fnFrame = createFrameWithDicts(file, state.funcDefDicts.get(funcNode))
      const decInfo = inspectFunctionLitestarDecorators(funcNode, file, fnFrame, state, shadowed)
      if (!decInfo) continue
      enqueueBeforeRequestTargets(decInfo.beforeRequestTargets, decInfo.dependencyNames, state)
      state.pendingHandlers.push({
        file,
        funcNode,
        role: decInfo.role,
        pathParams: new Set(decInfo.pathParams),
        dependencyNames: new Set(decInfo.dependencyNames),
        shadowedImports: shadowed,
      })
    }
  }
}

/**
 * Collects standalone Litestar-decorated handlers, routers, and controllers when no Litestar() app exists.
 * @param allFiles All indexed FileSymbols
 * @param state Collector state
 * @returns {void}
 */
function collectStandaloneHandlers(allFiles: FileSymbols[], state: CollectorState): void {
  const visitedRouters = new Set<string>()
  for (const router of state.allRouters) {
    traverseResolvedEntries([{ kind: 'router', router }], new Set(), new Set(), state, visitedRouters, 0)
  }
  for (const file of allFiles) {
    collectStandaloneFileFunctions(file, state)
    for (const clsRec of file.classes) {
      if (isControllerSubclass(clsRec, state)) enqueueControllerHandlers(clsRec, new Set(), new Set(), state)
    }
  }
}

/**
 * Merges duplicate registrations per handler (unioning pathParams and dependencyNames) and emits them.
 * @param state Collector state containing pendingHandlers
 * @returns {void}
 */
function finalizeEmittedHandlers(state: CollectorState): void {
  const mergedByKey = new Map<string, PendingHandlerReg>()
  for (const reg of state.pendingHandlers) {
    const funcName = reg.funcNode.id?.name
    if (typeof funcName !== 'string' || !funcName) continue
    const key = `${buildEntryPointKey(reg.file.shortFileName, funcName, reg.funcNode)}::${reg.role}`
    const existing = mergedByKey.get(key)
    if (!existing) {
      mergedByKey.set(key, {
        ...reg,
        pathParams: new Set(reg.pathParams),
        dependencyNames: new Set(reg.dependencyNames),
      })
      continue
    }
    for (const p of reg.pathParams) existing.pathParams.add(p)
    for (const d of reg.dependencyNames) existing.dependencyNames.add(d)
    if (!existing.receiverType && reg.receiverType) existing.receiverType = reg.receiverType
  }
  for (const reg of mergedByKey.values()) {
    emitHandler(state, reg)
  }
}

/**
 * Builds FileSymbols and class registry entries for a single parsed Python file.
 * @param filename Absolute file path
 * @param ast Compiled AST node
 * @param dir Project root directory
 * @param state Collector state to populate
 * @returns {FileSymbols} Indexed FileSymbols
 */
function indexFile(filename: string, ast: AstNode, dir: string, state: CollectorState): FileSymbols {
  const body = Array.isArray(ast?.body) ? ast.body : []
  const shortFileName = toRelativePosixPath(filename, dir)
  const importInfo = analyzeImports(body)
  const topLevelFuncs = new Map<string, AstNode[]>()
  const topLevelClasses = new Map<string, AstNode[]>()
  const localFuncsByScope = new WeakMap<AstNode, Map<string, AstNode[]>>()
  const localClassesByScope = new WeakMap<AstNode, Map<string, AstNode[]>>()

  collectDirectScopeDefs(body, topLevelFuncs, topLevelClasses, 0)
  indexNestedScopes(topLevelFuncs, localFuncsByScope, localClassesByScope, 0)

  const classes: ClassRecord[] = []
  for (const [className, nodes] of topLevelClasses.entries()) {
    for (const node of nodes) {
      const record: ClassRecord = {
        key: `${filename}::${className}`,
        filename,
        shortFileName,
        className,
        node,
        superNodes: Array.isArray(node.supers) ? node.supers : [],
        importInfo,
        shadowedImports: new Set(),
      }
      classes.push(record)
      state.classByFileAndName.set(record.key, record)
    }
  }

  const fileSymbols: FileSymbols = {
    filename,
    shortFileName,
    body,
    importInfo,
    topLevelFuncs,
    topLevelClasses,
    localFuncsByScope,
    localClassesByScope,
    classes,
    exportedRouters: new Map(),
    exportedApps: new Map(),
    exportedSequences: new Map(),
    exportedDicts: new Map(),
  }
  state.filesByName.set(filename, fileSymbols)

  const modName = normalizeModulePath(shortFileName)
  const list = state.filesByModule.get(modName)
  if (list) list.push(fileSymbols)
  else state.filesByModule.set(modName, [fileSymbols])

  return fileSymbols
}

/**
 * Formats a shallow target key for a single ResolvedRouteEntry without recursive traversal.
 * @param entry Frozen route entry
 * @returns {string} Compact stable identity key
 */
function formatEntryTargetKey(entry: ResolvedRouteEntry): string {
  if (entry.kind === 'router') return `R:${entry.router.identity}`
  if (entry.kind === 'controller') return `C:${entry.record.key}`
  return `H:${buildEntryPointKey(entry.target.file.shortFileName, entry.target.funcNode.id?.name ?? '', entry.target.funcNode)}`
}

/**
 * Computes a content-sensitive signature of all exported bindings for fixed-point convergence.
 * Includes direct referenced entry identities without recursively serializing router graphs.
 * @param files Indexed FileSymbols list
 * @returns {string} Serialized binding identity signature
 */
function buildExportSignature(files: FileSymbols[]): string {
  const parts: string[] = []
  for (const f of files) {
    for (const [k, v] of f.exportedApps.entries()) {
      const targets = v.resolvedEntries.map(formatEntryTargetKey).join(',')
      parts.push(`${f.shortFileName}:A:${k}=${v.identity}[${targets}]`)
    }
    for (const [k, v] of f.exportedRouters.entries()) {
      const targets = v.resolvedEntries.map(formatEntryTargetKey).join(',')
      parts.push(`${f.shortFileName}:R:${k}=${v.identity}[${targets}]`)
    }
    for (const [k, v] of f.exportedSequences.entries()) {
      const targets = v.frozenEntries.map(formatEntryTargetKey).join(',')
      parts.push(`${f.shortFileName}:S:${k}=[${targets}]`)
    }
    for (const [k, v] of f.exportedDicts.entries()) {
      parts.push(`${f.shortFileName}:D:${k}=${[...v.keys].sort().join(',')}`)
    }
  }
  return parts.sort().join('|')
}

/**
 * Finds Litestar entrypoints and scoped request/param/websocket taint sources across Python files.
 * @param filenameAstObj Map of absolute Python file paths to CompileUnit AST nodes
 * @param dir Project root directory
 * @returns {LitestarEntryPointResult} Collected Litestar entrypoints, sources, and router IDs
 */
export function findLitestarEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string): LitestarEntryPointResult {
  const state: CollectorState = {
    entryPoints: [],
    entryPointSources: [],
    seenEntryPoints: new Set(),
    seenSources: new Set(),
    filesByName: new Map(),
    filesByModule: new Map(),
    classByFileAndName: new Map(),
    classDefShadowedImports: new WeakMap(),
    funcDefShadowedImports: new WeakMap(),
    classDefDicts: new WeakMap(),
    funcDefDicts: new WeakMap(),
    isControllerCache: new Map(),
    allApps: [],
    allRouters: [],
    pendingHandlers: [],
  }

  for (const [filename, ast] of Object.entries(filenameAstObj)) {
    if (!ast || typeof ast !== 'object') continue
    indexFile(filename, ast, dir, state)
  }

  const allFiles = [...state.filesByName.values()]
  for (let pass = 0; pass < MAX_FIXED_POINT_PASSES; pass++) {
    const beforeSig = buildExportSignature(allFiles)
    state.isControllerCache.clear()
    for (const file of allFiles) {
      walkScopeStatements(file.body, file, createModuleFrame(file), state, false, 0)
    }
    if (buildExportSignature(allFiles) === beforeSig) break
  }

  state.isControllerCache.clear()
  for (const file of allFiles) {
    walkScopeStatements(file.body, file, createModuleFrame(file), state, true, 0)
  }

  const visitedRouters = new Set<string>()
  if (state.allApps.length > 0) {
    for (const appRec of state.allApps) {
      enqueueBeforeRequestTargets(appRec.beforeRequestTargets, appRec.dependencyNames, state)
      traverseResolvedEntries(appRec.resolvedEntries, new Set(), appRec.dependencyNames, state, visitedRouters, 0)
    }
  } else {
    collectStandaloneHandlers(allFiles, state)
  }

  finalizeEmittedHandlers(state)

  return {
    litestarEntryPointArray: state.entryPoints,
    litestarEntryPointSourceArray: state.entryPointSources,
    litestarRouterRegistrations: [...visitedRouters],
  }
}
