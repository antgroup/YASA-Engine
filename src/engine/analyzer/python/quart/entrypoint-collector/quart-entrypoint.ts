import * as Constant from '../../../../../util/constant'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'
import {
  QUART_BEFORE_REQUEST_DECORATOR,
  QUART_BEFORE_WEBSOCKET_DECORATOR,
  QUART_HTTP_METHOD_SET,
  QUART_PATH_PARAM_SOURCE_ATTR,
  QUART_REQUEST_SOURCE_ATTR,
  QUART_ROUTE_DECORATORS,
  QUART_TAINT_TAG,
  QUART_WEBSOCKET_DECORATOR,
  QUART_WEBSOCKET_SOURCE_ATTR,
  extractQuartUriPathParams,
  getParamName,
  isQuartAppCanonical,
  isQuartBlueprintCanonical,
  isQuartMethodViewCanonical,
  isQuartModuleName,
  isQuartRequestCanonical,
  isQuartWebsocketCanonical,
  toRelativePosixPath,
  type QuartSourceScopeEntry,
} from '../../../../../checker/taint/python/quart-util'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const EntryPointClass = require('../../../common/entrypoint/entrypoint')

const MAX_AST_TRAVERSAL_DEPTH = 64
const MAX_INHERITANCE_DEPTH = 10
const MIN_FIXED_POINT_PASSES = 8
const MAX_BLUEPRINT_DEPTH = 16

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
  quartMap: Map<string, string>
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

type BindingKind = 'app' | 'blueprint'
type HandlerRole = 'http' | 'websocket' | 'before_request' | 'before_websocket' | 'cbv'

interface ResolvedBinding {
  kind: BindingKind
  identity: string
  urlPrefixParams: Set<string>
}

interface PendingHandlerReg {
  file: FileSymbols
  funcNode: AstNode
  role: HandlerRole
  pathParams: Set<string>
  shadowedImports: Set<string>
  receiverType?: string
  ownerKind: BindingKind
  ownerIdentity: string
}

interface MountedBlueprintMount {
  blueprintId: string
  overrideParams: Set<string> | null
}

interface MountedBlueprintEdge {
  parentBpId: string
  childBpId: string
  overrideParams: Set<string> | null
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
  exportedBindings: Map<string, ResolvedBinding>
}

interface ScopeFrame {
  parent: ScopeFrame | null
  isFunctionBoundary: boolean
  bindings: Map<string, ResolvedBinding>
  shadowedVars: Set<string>
  funcs: Map<string, AstNode[]>
  classes: Map<string, AstNode[]>
  activeFuncs: Map<string, AstNode>
  activeClasses: Map<string, AstNode>
  scopeId: string
}

interface CollectorState {
  entryPoints: EntryPoint[]
  entryPointSources: QuartSourceScopeEntry[]
  seenEntryPoints: Set<string>
  seenSources: Set<string>
  filesByName: Map<string, FileSymbols>
  filesByModule: Map<string, FileSymbols[]>
  classByFileAndName: Map<string, ClassRecord>
  classDefShadowedImports: WeakMap<AstNode, Set<string>>
  funcDefShadowedImports: WeakMap<AstNode, Set<string>>
  isMethodViewCache: Map<string, boolean>
  hasQuartAppInstance: boolean
  blueprintPrefixById: Map<string, Set<string>>
  mountedBlueprints: MountedBlueprintMount[]
  blueprintEdges: MountedBlueprintEdge[]
  pendingHandlers: PendingHandlerReg[]
}

export interface QuartEntryPointResult {
  quartEntryPointArray: EntryPoint[]
  quartEntryPointSourceArray: QuartSourceScopeEntry[]
  quartBlueprintRegistrations: string[]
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
  return (
    node?.type === MEMBER_ACCESS_TYPE &&
    !node.computed &&
    isNamedIdentifier(node.object) &&
    typeof node.property?.name === 'string'
  )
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
 * Extracts a literal string URI value (rejecting Identifiers and dynamic expressions).
 * @param node AST argument node
 * @returns {string | null} Literal string value or null
 */
function extractLiteralString(node: any): string | null {
  if (node?.type === 'Literal' && typeof node.value === 'string') return node.value
  return null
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
    if (isQuartModuleName(fromValue)) {
      info.quartMap.set(localName, `${fromValue}.${importedName}`)
    } else {
      info.localImports.set(localName, { fromModule: fromValue, importedName })
    }
    return
  }

  if (isQuartModuleName(importedName)) {
    info.quartMap.set(localName, importedName)
    if (localName === importedName && importedName.startsWith('quart.')) {
      info.quartMap.set('quart', 'quart')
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
    quartMap: new Map(),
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
 * Resolves an Identifier or MemberAccess chain to a canonical quart.* symbol.
 * Rejects any reference whose root identifier is in shadowedImports.
 * @param node AST expression node
 * @param quartMap File quart import map
 * @param shadowedImports Optional set of import names shadowed at the definition/use site
 * @returns {string | null} Canonical quart symbol path or null
 */
function resolveCanonicalQuartName(
  node: any,
  quartMap: Map<string, string>,
  shadowedImports?: Set<string>
): string | null {
  if (!node || typeof node !== 'object') return null
  if (shadowedImports) {
    const rootName = getRootIdentifierName(node)
    if (rootName && shadowedImports.has(rootName)) return null
  }
  if (isNamedIdentifier(node)) {
    return quartMap.get(node.name) || null
  }
  if (node.type === MEMBER_ACCESS_TYPE && !node.computed) {
    const objCanonical = resolveCanonicalQuartName(node.object, quartMap)
    const propName = node.property?.name
    if (objCanonical && typeof propName === 'string') {
      return `${objCanonical}.${propName}`
    }
  }
  return null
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
    bindings: new Map(),
    shadowedVars: new Set(),
    funcs: file.topLevelFuncs,
    classes: file.topLevelClasses,
    activeFuncs: new Map(),
    activeClasses: new Map(),
    scopeId: file.shortFileName,
  }
}

/**
 * Checks whether an imported symbol or variable name is shadowed in any enclosing frame.
 * @param frame Active ScopeFrame
 * @param name Symbol identifier name
 * @returns {boolean} True when shadowed
 */
function isImportShadowed(frame: ScopeFrame, name: string): boolean {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (
      cur.shadowedVars.has(name) ||
      cur.bindings.has(name) ||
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
 * Snapshots all Quart import names currently shadowed in frame.
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame at definition site
 * @returns {Set<string>} Set of shadowed import names
 */
function snapshotShadowedImports(file: FileSymbols, frame: ScopeFrame): Set<string> {
  const shadowed = new Set<string>()
  for (const name of file.importInfo.quartMap.keys()) {
    if (isImportShadowed(frame, name)) shadowed.add(name)
  }
  return shadowed
}

/**
 * Looks up a binding respecting shadowing across ScopeFrames.
 * @param frame Starting ScopeFrame
 * @param name Variable name
 * @returns {ResolvedBinding | null} Binding or null if shadowed or unknown
 */
function lookupBinding(frame: ScopeFrame, name: string): ResolvedBinding | null {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.bindings.has(name)) return cur.bindings.get(name) ?? null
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
    if (cur.shadowedVars.has(name) || cur.bindings.has(name) || cur.activeClasses.has(name)) {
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
    if (cur.shadowedVars.has(name) || cur.bindings.has(name) || cur.activeFuncs.has(name)) {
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
  frame.bindings.delete(name)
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
  if (isNamedIdentifier(node)) {
    const lookup = lookupClassWithShadow(frame, node.name)
    if (lookup.shadowed) return null
    if (!lookup.node) return resolveClassRecordByName(file, node.name, state)
    const moduleRecord = state.classByFileAndName.get(`${file.filename}::${node.name}`)
    if (moduleRecord && moduleRecord.node === lookup.node) return moduleRecord
    const snap = state.classDefShadowedImports.get(lookup.node) ?? new Set<string>()
    return buildLocalClassRecord(file, node.name, lookup.node, snap)
  }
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
 * Determines whether a ClassRecord transitively inherits from quart.views.MethodView.
 * Respects class definition-time import shadowing snapshots.
 * @param record ClassRecord to classify
 * @param state Collector state
 * @param depth Current inheritance traversal depth
 * @param visited Cycle guard set
 * @returns {boolean} True when record subclasses MethodView
 */
function isMethodViewSubclass(
  record: ClassRecord,
  state: CollectorState,
  depth: number = 0,
  visited: Set<string> = new Set()
): boolean {
  const cached = state.isMethodViewCache.get(record.key)
  if (typeof cached === 'boolean') return cached
  if (depth > MAX_INHERITANCE_DEPTH || visited.has(record.key)) return false
  visited.add(record.key)

  const shadowedImports = getClassShadowedImports(record, state)
  const ownerFile = state.filesByName.get(record.filename)
  for (const superNode of record.superNodes) {
    const canonical = resolveCanonicalQuartName(superNode, record.importInfo.quartMap, shadowedImports)
    if (isQuartMethodViewCanonical(canonical)) {
      state.isMethodViewCache.set(record.key, true)
      return true
    }
    if (!ownerFile) continue
    const parentRecord = resolveClassNode(superNode, ownerFile, createModuleFrame(ownerFile), state)
    if (parentRecord && isMethodViewSubclass(parentRecord, state, depth + 1, visited)) {
      state.isMethodViewCache.set(record.key, true)
      return true
    }
  }
  state.isMethodViewCache.set(record.key, false)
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
 * Adds all elements of source into target and returns a new union set.
 * @param target Base set
 * @param source Set to merge in
 * @returns {Set<string>} Unioned new set
 */
function unionSets(target: Set<string>, source: Set<string>): Set<string> {
  const result = new Set<string>(target)
  for (const item of source) result.add(item)
  return result
}

/**
 * Resolves whether an Identifier or MemberAccess refers to a tracked Quart app or Blueprint.
 * @param node Receiver expression node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ResolvedBinding | null} Binding kind, identity, and url_prefix params or null
 */
function resolveRefBinding(
  node: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ResolvedBinding | null {
  if (!node || typeof node !== 'object') return null
  if (isNamedIdentifier(node)) {
    const localBinding = lookupBinding(frame, node.name)
    if (localBinding) return localBinding
    if (isImportShadowed(frame, node.name)) return null
    const imported = file.importInfo.localImports.get(node.name)
    if (!imported) return null
    const target = resolveImportedModule(imported.fromModule, file, state)
    return target?.exportedBindings.get(imported.importedName) ?? null
  }
  if (!isSimpleMemberAccess(node) || isImportShadowed(frame, node.object.name)) return null
  const modName = file.importInfo.moduleImports.get(node.object.name)
  if (!modName) return null
  const target = resolveImportedModule(modName, file, state)
  return target?.exportedBindings.get(node.property.name) ?? null
}

/**
 * Evaluates whether a CallExpression constructs a Quart app or Blueprint.
 * Respects lexical shadowing on the callee root identifier.
 * @param expr CallExpression AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @returns {{ kind: BindingKind; urlPrefixParams: Set<string> } | null} Binding info or null
 */
function classifyQuartCall(
  expr: AstNode,
  file: FileSymbols,
  frame: ScopeFrame
): { kind: BindingKind; urlPrefixParams: Set<string> } | null {
  const rootName = getRootIdentifierName(expr.callee)
  if (rootName && isImportShadowed(frame, rootName)) {
    return null
  }
  const canonical = resolveCanonicalQuartName(expr.callee, file.importInfo.quartMap)
  if (isQuartAppCanonical(canonical)) {
    return { kind: 'app', urlPrefixParams: new Set() }
  }
  if (isQuartBlueprintCanonical(canonical)) {
    const prefixNode = extractCallArg(expr, 5, 'url_prefix')
    return {
      kind: 'blueprint',
      urlPrefixParams: extractQuartUriPathParams(extractLiteralString(prefixNode)),
    }
  }
  return null
}

/**
 * Evaluates whether an expression yields a Quart app or Blueprint binding.
 * @param expr RHS expression AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param targetIdentity Canonical identity for the newly bound variable
 * @returns {ResolvedBinding | null} Resolved binding or null
 */
function classifyQuartExpression(
  expr: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  targetIdentity: string
): ResolvedBinding | null {
  if (!expr || typeof expr !== 'object') return null
  if (expr.type === CALL_EXPR_TYPE && expr.callee) {
    const classified = classifyQuartCall(expr, file, frame)
    if (!classified) return null
    return {
      kind: classified.kind,
      identity: targetIdentity,
      urlPrefixParams: classified.urlPrefixParams,
    }
  }
  if (isNamedIdentifier(expr) || isSimpleMemberAccess(expr)) {
    return resolveRefBinding(expr, file, frame, state)
  }
  return null
}

/**
 * Builds a stable AST location suffix for distinguishing distinct sites.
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
 * Collects non-shadowed request or websocket proxy receiver paths imported by a file.
 * @param importInfo FileImportInfo for the handler's owning file
 * @param shadowedImports Import names shadowed at the handler's definition site
 * @param targetKind Either 'request' or 'websocket'
 * @returns {string[]} Proxy receiver paths (e.g. ["request", "req", "quart.request"])
 */
function collectProxyReceiverPaths(
  importInfo: FileImportInfo,
  shadowedImports: Set<string>,
  targetKind: 'request' | 'websocket'
): string[] {
  const paths = new Set<string>()
  const matcher = targetKind === 'request' ? isQuartRequestCanonical : isQuartWebsocketCanonical
  for (const [localName, canonical] of importInfo.quartMap.entries()) {
    if (shadowedImports.has(localName)) continue
    if (matcher(canonical)) {
      paths.add(localName)
      continue
    }
    if (canonical === 'quart' || canonical === 'quart.globals') {
      paths.add(`${localName}.${targetKind}`)
    }
  }
  return [...paths]
}

/**
 * Emits a scoped source entry with exact 4-coordinate FunctionDefinition span metadata.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param sourcePath Identifier or dotted receiver path
 * @param attribute Quart source attribute tag
 * @returns {void}
 */
function addScopedSource(
  state: CollectorState,
  file: FileSymbols,
  funcNode: AstNode,
  sourcePath: string,
  attribute: string
): void {
  const funcName = funcNode.id?.name
  const locStart = funcNode.loc?.start?.line
  const locEnd = funcNode.loc?.end?.line
  const locColumnStart = funcNode.loc?.start?.column
  const locColumnEnd = funcNode.loc?.end?.column
  if (
    typeof funcName !== 'string' ||
    typeof locStart !== 'number' ||
    typeof locEnd !== 'number' ||
    typeof locColumnStart !== 'number' ||
    typeof locColumnEnd !== 'number'
  ) {
    return
  }
  const key = `${file.shortFileName}::${funcName}::${sourcePath}::${attribute}::${locStart}:${locColumnStart}-${locEnd}:${locColumnEnd}`
  if (state.seenSources.has(key)) return
  state.seenSources.add(key)
  state.entryPointSources.push({
    introPoint: 4,
    kind: QUART_TAINT_TAG,
    path: sourcePath,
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
 * Emits scoped path parameter source entries for parameters declared in a handler signature.
 * @param state Collector state
 * @param reg Merged PendingHandlerReg
 * @returns {void}
 */
function registerPathParamSources(state: CollectorState, reg: PendingHandlerReg): void {
  const params = Array.isArray(reg.funcNode.parameters) ? reg.funcNode.parameters : []
  const firstParam = params.length > 0 ? getParamName(params[0]) : null
  const startIndex = reg.role === 'cbv' && (firstParam === 'self' || firstParam === 'cls') ? 1 : 0
  for (let i = startIndex; i < params.length; i++) {
    const paramName = getParamName(params[i])
    if (paramName && reg.pathParams.has(paramName)) {
      addScopedSource(state, reg.file, reg.funcNode, paramName, QUART_PATH_PARAM_SOURCE_ATTR)
    }
  }
}

/**
 * Registers scoped request/websocket proxy and URI path parameter sources for a handler.
 * @param state Collector state
 * @param reg Merged PendingHandlerReg
 * @returns {void}
 */
function registerHandlerSources(state: CollectorState, reg: PendingHandlerReg): void {
  const isWs = reg.role === 'websocket' || reg.role === 'before_websocket'
  const proxyKind = isWs ? 'websocket' : 'request'
  const proxyAttr = isWs ? QUART_WEBSOCKET_SOURCE_ATTR : QUART_REQUEST_SOURCE_ATTR
  for (const receiverPath of collectProxyReceiverPaths(reg.file.importInfo, reg.shadowedImports, proxyKind)) {
    addScopedSource(state, reg.file, reg.funcNode, receiverPath, proxyAttr)
  }
  if (reg.role === 'before_request' || reg.role === 'before_websocket' || reg.pathParams.size === 0) {
    return
  }
  registerPathParamSources(state, reg)
}

/**
 * Emits a deduplicated Quart EntryPoint and its scoped taint sources.
 * @param state Collector state
 * @param reg Merged PendingHandlerReg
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
    ep.attribute = 'HTTP'
    ep.funcLocStart = reg.funcNode.loc?.start?.line
    ep.funcLocEnd = reg.funcNode.loc?.end?.line
    ep.funcColStart = reg.funcNode.loc?.start?.column
    ep.funcColEnd = reg.funcNode.loc?.end?.column
    if (reg.receiverType) ep.funcReceiverType = reg.receiverType
    state.entryPoints.push(ep)
  }
  registerHandlerSources(state, reg)
}

/**
 * Maps a decorator method name on a valid Quart app or Blueprint to its handler role.
 * @param methodName Decorator property name
 * @returns {HandlerRole | null} Handler role or null
 */
function mapDecoratorMethodToRole(methodName: string): HandlerRole | null {
  if (QUART_ROUTE_DECORATORS.has(methodName)) return 'http'
  if (methodName === QUART_WEBSOCKET_DECORATOR) return 'websocket'
  return null
}

/**
 * Maps a bare lifecycle hook decorator name on a valid Quart app or Blueprint to its handler role.
 * @param propName Decorator MemberAccess property name
 * @returns {HandlerRole | null} Lifecycle hook role or null
 */
function mapLifecycleDecoratorToRole(propName: string): HandlerRole | null {
  if (propName === QUART_BEFORE_REQUEST_DECORATOR) return 'before_request'
  if (propName === QUART_BEFORE_WEBSOCKET_DECORATOR) return 'before_websocket'
  return null
}

interface MatchedDecorator {
  role: HandlerRole
  pathParams: Set<string>
  ownerKind: BindingKind
  ownerIdentity: string
}

/**
 * Checks whether a decorator node targets a valid Quart app or Blueprint instance.
 * @param decorator Decorator AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {MatchedDecorator | null} Matched decorator descriptor or null
 */
function matchQuartDecorator(
  decorator: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): MatchedDecorator | null {
  if (!decorator || typeof decorator !== 'object') return null
  if (decorator.type === MEMBER_ACCESS_TYPE && !decorator.computed && typeof decorator.property?.name === 'string') {
    const role = mapLifecycleDecoratorToRole(decorator.property.name)
    if (!role) return null
    const binding = resolveRefBinding(decorator.object, file, frame, state)
    if (!binding) return null
    return { role, pathParams: new Set(), ownerKind: binding.kind, ownerIdentity: binding.identity }
  }
  if (decorator.type !== CALL_EXPR_TYPE || decorator.callee?.type !== MEMBER_ACCESS_TYPE || decorator.callee.computed) {
    return null
  }
  const methodName = decorator.callee.property?.name
  if (typeof methodName !== 'string') return null
  const role = mapDecoratorMethodToRole(methodName)
  if (!role) return null
  const binding = resolveRefBinding(decorator.callee.object, file, frame, state)
  if (!binding) return null
  const uriNode = extractCallArg(decorator, 0, 'rule')
  return {
    role,
    pathParams: extractQuartUriPathParams(extractLiteralString(uriNode)),
    ownerKind: binding.kind,
    ownerIdentity: binding.identity,
  }
}

/**
 * Inspects a FunctionDefinition decorators list and queues matching Quart handlers.
 * @param funcNode FunctionDefinition AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param shadowedImports Shadowed import snapshot captured at function definition time
 * @returns {void}
 */
function checkFunctionDecorators(
  funcNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  shadowedImports: Set<string>
): void {
  const decorators = funcNode._meta?.decorators
  if (!Array.isArray(decorators) || decorators.length === 0) return
  for (const decorator of decorators) {
    const matched = matchQuartDecorator(decorator, file, frame, state)
    if (!matched) continue
    state.pendingHandlers.push({
      file,
      funcNode,
      role: matched.role,
      pathParams: matched.pathParams,
      shadowedImports,
      ownerKind: matched.ownerKind,
      ownerIdentity: matched.ownerIdentity,
    })
  }
}

/**
 * Looks up the latest top-level handler definition inside an imported module.
 * @param fromModule Imported module path
 * @param importedName Exported function name
 * @param file Importing FileSymbols
 * @param state Collector state
 * @returns {{ file: FileSymbols; funcNode: AstNode; shadowedImports: Set<string> } | null} Resolved target or null
 */
function resolveImportedHandler(
  fromModule: string,
  importedName: string,
  file: FileSymbols,
  state: CollectorState
): { file: FileSymbols; funcNode: AstNode; shadowedImports: Set<string> } | null {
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
 * @returns {{ file: FileSymbols; funcNode: AstNode; shadowedImports: Set<string> } | null} Resolved handler or null
 */
function resolveHandlerTarget(
  node: AstNode | null,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): { file: FileSymbols; funcNode: AstNode; shadowedImports: Set<string> } | null {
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
 * Builds the subclass-first inheritance chain for a Quart MethodView class.
 * @param rootRecord Concrete MethodView ClassRecord
 * @param state Collector state
 * @returns {ClassRecord[]} Inheritance chain ordered from subclass to base class
 */
function collectMethodViewChain(rootRecord: ClassRecord, state: CollectorState): ClassRecord[] {
  const chain: ClassRecord[] = []
  const visited = new Set<string>()
  const queue: Array<{ rec: ClassRecord; depth: number }> = [{ rec: rootRecord, depth: 0 }]
  while (queue.length > 0) {
    const { rec, depth } = queue.shift()!
    if (depth > MAX_INHERITANCE_DEPTH || visited.has(rec.key)) continue
    visited.add(rec.key)
    chain.push(rec)
    const ownerFile = state.filesByName.get(rec.filename)
    if (!ownerFile) continue
    const shadowed = getClassShadowedImports(rec, state)
    for (const superNode of rec.superNodes) {
      const canonical = resolveCanonicalQuartName(superNode, rec.importInfo.quartMap, shadowed)
      if (isQuartMethodViewCanonical(canonical)) continue
      const parent = resolveClassNode(superNode, ownerFile, createModuleFrame(ownerFile), state)
      if (parent && isMethodViewSubclass(parent, state)) queue.push({ rec: parent, depth: depth + 1 })
    }
  }
  return chain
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
 * Parses a static methods=["GET", "POST"] argument into a lowercased HTTP method set.
 * Returns null when methods is absent or non-literal (preserving default dispatch).
 * @param callNode CallExpression for add_url_rule(...)
 * @returns {Set<string> | null} Lowercased allowed HTTP method names, or null
 */
function extractStaticMethodsArg(callNode: AstNode): Set<string> | null {
  const methodsNode = extractCallArg(callNode, -1, 'methods')
  if (!methodsNode) return null
  const elems = extractLiteralSequence(methodsNode)
  if (!elems || elems.length === 0) return null
  const allowed = new Set<string>()
  for (const elem of elems) {
    const val = extractLiteralString(elem)
    if (!val) return null
    allowed.add(val.toLowerCase())
  }
  return allowed
}

/**
 * Queues unoverridden HTTP method definitions from a single class in a MethodView chain.
 * @param cls ClassRecord currently visited
 * @param concreteClassName Concrete subclass name used as receiverType
 * @param pathParams Extracted URI path parameters
 * @param ownerBinding Owning app or blueprint binding
 * @param allowedMethods Optional explicit HTTP methods filter from add_url_rule(methods=...)
 * @param seenMethods Set of method names already overridden by a subclass
 * @param state Collector state
 * @returns {void}
 */
function enqueueViewClassMethods(
  cls: ClassRecord,
  concreteClassName: string,
  pathParams: Set<string>,
  ownerBinding: ResolvedBinding,
  allowedMethods: Set<string> | null,
  seenMethods: Set<string>,
  state: CollectorState
): void {
  const ownerFile = state.filesByName.get(cls.filename)
  if (!ownerFile) return
  const classBody = Array.isArray(cls.node.body) ? cls.node.body : []
  for (const member of classBody) {
    if (member?.type !== FUNC_DEF_TYPE || typeof member.id?.name !== 'string') continue
    const methodName = member.id.name
    if (!QUART_HTTP_METHOD_SET.has(methodName) || seenMethods.has(methodName)) continue
    seenMethods.add(methodName)
    if (allowedMethods && !allowedMethods.has(methodName)) continue
    state.pendingHandlers.push({
      file: ownerFile,
      funcNode: member,
      role: 'cbv',
      pathParams,
      shadowedImports: state.funcDefShadowedImports.get(member) ?? new Set<string>(),
      receiverType: concreteClassName,
      ownerKind: ownerBinding.kind,
      ownerIdentity: ownerBinding.identity,
    })
  }
}

/**
 * Queues HTTP method handlers from a verified Quart MethodView subclass (subclass override wins).
 * @param viewRecord ClassRecord for the view class
 * @param pathParams Extracted URI path parameters
 * @param ownerBinding Owning app or blueprint binding
 * @param allowedMethods Optional explicit HTTP methods filter from add_url_rule(methods=...)
 * @param state Collector state
 * @returns {void}
 */
function registerMethodViewHandlers(
  viewRecord: ClassRecord,
  pathParams: Set<string>,
  ownerBinding: ResolvedBinding,
  allowedMethods: Set<string> | null,
  state: CollectorState
): void {
  if (!isMethodViewSubclass(viewRecord, state)) return
  const seenMethods = new Set<string>()
  for (const cls of collectMethodViewChain(viewRecord, state)) {
    enqueueViewClassMethods(cls, viewRecord.className, pathParams, ownerBinding, allowedMethods, seenMethods, state)
  }
}

/**
 * Checks whether an AST expression matches MyView.as_view(...).
 * @param node Candidate view_func AST node
 * @returns {AstNode | null} Class expression node before .as_view, or null
 */
function extractAsViewTarget(node: AstNode): AstNode | null {
  if (
    node?.type === CALL_EXPR_TYPE &&
    node.callee?.type === MEMBER_ACCESS_TYPE &&
    !node.callee.computed &&
    node.callee.property?.name === 'as_view'
  ) {
    return node.callee.object ?? null
  }
  return null
}

/**
 * Handles app/bp.add_url_rule(...) and app/bp.add_websocket(...) calls.
 * @param methodName Either add_url_rule or add_websocket
 * @param callNode CallExpression AST node
 * @param ownerBinding Resolved app or blueprint receiver binding
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleAddRuleCall(
  methodName: string,
  callNode: AstNode,
  ownerBinding: ResolvedBinding,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): void {
  const uriNode = extractCallArg(callNode, 0, 'rule')
  const viewFuncArg = extractCallArg(callNode, 2, 'view_func')
  if (!viewFuncArg) return
  const pathParams = extractQuartUriPathParams(extractLiteralString(uriNode))
  if (methodName === 'add_url_rule') {
    const asViewClassNode = extractAsViewTarget(viewFuncArg)
    if (asViewClassNode) {
      const viewRecord = resolveClassNode(asViewClassNode, file, frame, state)
      if (viewRecord) {
        const allowedMethods = extractStaticMethodsArg(callNode)
        registerMethodViewHandlers(viewRecord, pathParams, ownerBinding, allowedMethods, state)
      }
      return
    }
  }
  const role: HandlerRole = methodName === 'add_websocket' ? 'websocket' : 'http'
  const target = resolveHandlerTarget(viewFuncArg, file, frame, state)
  if (!target) return
  state.pendingHandlers.push({
    file: target.file,
    funcNode: target.funcNode,
    role,
    pathParams,
    shadowedImports: target.shadowedImports,
    ownerKind: ownerBinding.kind,
    ownerIdentity: ownerBinding.identity,
  })
}

/**
 * Records a Blueprint registration on an app or parent Blueprint, freezing binding identity.
 * @param callNode CallExpression for register_blueprint(...)
 * @param receiverBinding Resolved app or parent Blueprint binding
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleRegisterBlueprintCall(
  callNode: AstNode,
  receiverBinding: ResolvedBinding,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): void {
  const bpArg = extractCallArg(callNode, 0, 'blueprint')
  if (!bpArg) return
  const bpBinding = resolveRefBinding(bpArg, file, frame, state)
  if (bpBinding?.kind !== 'blueprint') return
  const prefixArg = extractCallArg(callNode, -1, 'url_prefix')
  const overrideParams = prefixArg ? extractQuartUriPathParams(extractLiteralString(prefixArg)) : null
  if (receiverBinding.kind === 'app') {
    state.mountedBlueprints.push({
      blueprintId: bpBinding.identity,
      overrideParams,
    })
    return
  }
  state.blueprintEdges.push({
    parentBpId: receiverBinding.identity,
    childBpId: bpBinding.identity,
    overrideParams,
  })
}

/**
 * Queues handlers passed to chained decorator factory calls like app.route("/p")(handler).
 * @param callNode Outer CallExpression node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleChainedFactoryCall(
  callNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): void {
  const matched = matchQuartDecorator(callNode.callee as AstNode, file, frame, state)
  if (!matched) return
  const handlerArg = extractCallArg(callNode, 0, 'func')
  const target = resolveHandlerTarget(handlerArg, file, frame, state)
  if (!target) return
  state.pendingHandlers.push({
    file: target.file,
    funcNode: target.funcNode,
    role: matched.role,
    pathParams: matched.pathParams,
    shadowedImports: target.shadowedImports,
    ownerKind: matched.ownerKind,
    ownerIdentity: matched.ownerIdentity,
  })
}

/**
 * Handles imperative Quart route, websocket, and blueprint registration calls.
 * @param callNode CallExpression AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleImperativeCall(callNode: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  if (!callNode.callee) return
  if (callNode.callee.type === CALL_EXPR_TYPE) {
    handleChainedFactoryCall(callNode, file, frame, state)
    return
  }
  if (callNode.callee.type !== MEMBER_ACCESS_TYPE || callNode.callee.computed) return
  const methodName = callNode.callee.property?.name
  if (typeof methodName !== 'string') return
  const receiverBinding = resolveRefBinding(callNode.callee.object, file, frame, state)
  if (!receiverBinding) return

  if (methodName === 'register_blueprint') {
    handleRegisterBlueprintCall(callNode, receiverBinding, file, frame, state)
    return
  }
  if (methodName === 'add_url_rule' || methodName === 'add_websocket') {
    handleAddRuleCall(methodName, callNode, receiverBinding, file, frame, state)
  }
}

/**
 * Extracts the simple left-hand-side identifier name from an assignment or declaration.
 * @param node AssignmentExpression or VariableDeclaration node
 * @returns {string | null} Assigned variable name or null
 */
function getAssignmentTargetName(node: AstNode): string | null {
  if (node.type === ASSIGN_EXPR_TYPE) {
    return isNamedIdentifier(node.left) ? node.left.name : null
  }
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
 * Propagates a module-level imported Quart app or Blueprint binding into exportedBindings
 * so multi-hop cross-file re-exports (b0 -> b1 -> b2 -> app) converge via fixed-point iteration.
 * @param lhsName Local imported identifier name
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function propagateImportedExport(lhsName: string, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  if (frame.parent) return
  const imported = file.importInfo.localImports.get(lhsName)
  if (!imported) return
  const target = resolveImportedModule(imported.fromModule, file, state)
  const targetBinding = target?.exportedBindings.get(imported.importedName)
  if (!targetBinding) return
  frame.shadowedVars.delete(lhsName)
  frame.bindings.set(lhsName, targetBinding)
  file.exportedBindings.set(lhsName, targetBinding)
}

/**
 * Processes an assignment or variable declaration to update lexical bindings.
 * @param node AssignmentExpression or VariableDeclaration node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param collectHandlers Whether we are in the final handler collection pass
 * @returns {void}
 */
function handleBindingAssignment(
  node: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  collectHandlers: boolean
): void {
  const lhsName = getAssignmentTargetName(node)
  const rhs = node.type === ASSIGN_EXPR_TYPE ? node.right : node.init
  if (!lhsName) return
  if (rhs?.type === 'ImportExpression') {
    propagateImportedExport(lhsName, file, frame, state)
    return
  }

  const targetIdentity = `${frame.scopeId}::${lhsName}@${buildNodeLocKey(rhs ?? node)}`
  const resolved = classifyQuartExpression(rhs, file, frame, state, targetIdentity)
  if (!resolved) {
    invalidateBinding(frame, lhsName)
    tryBindFuncOrClassAlias(lhsName, rhs, frame)
    if (!frame.parent) file.exportedBindings.delete(lhsName)
    return
  }
  if (collectHandlers && resolved.kind === 'app') {
    state.hasQuartAppInstance = true
  }
  if (resolved.kind === 'blueprint') {
    const existing = state.blueprintPrefixById.get(resolved.identity) ?? new Set<string>()
    state.blueprintPrefixById.set(resolved.identity, unionSets(existing, resolved.urlPrefixParams))
  }
  frame.shadowedVars.delete(lhsName)
  frame.activeFuncs.delete(lhsName)
  frame.activeClasses.delete(lhsName)
  frame.bindings.set(lhsName, resolved)
  if (!frame.parent) file.exportedBindings.set(lhsName, resolved)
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
    bindings: new Map(),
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
 * Snapshots shadowed Quart import names for a function or method, including its own parameters.
 * @param funcNode FunctionDefinition AST node
 * @param file Current FileSymbols
 * @param baseShadowed Shadowed import names inherited from the enclosing scope
 * @returns {Set<string>} Combined shadowed import names for the function body
 */
function snapshotFuncShadowedImports(funcNode: AstNode, file: FileSymbols, baseShadowed: Set<string>): Set<string> {
  const shadowed = new Set<string>(baseShadowed)
  const params = Array.isArray(funcNode.parameters) ? funcNode.parameters : []
  for (const param of params) {
    const name = getParamName(param)
    if (name && file.importInfo.quartMap.has(name)) {
      shadowed.add(name)
    }
  }
  return shadowed
}

/**
 * Snapshots shadowed imports for methods directly inside a ClassDefinition body.
 * @param classNode ClassDefinition AST node
 * @param file Current FileSymbols
 * @param frame Enclosing ScopeFrame at class definition time
 * @param state Collector state
 * @returns {void}
 */
function snapshotClassMethodImports(
  classNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): void {
  const classBody = Array.isArray(classNode.body) ? classNode.body : []
  const baseShadowed = snapshotShadowedImports(file, frame)
  for (const member of classBody) {
    if (member?.type !== FUNC_DEF_TYPE) continue
    state.funcDefShadowedImports.set(member, snapshotFuncShadowedImports(member, file, baseShadowed))
  }
}

/**
 * Handles FunctionDefinition and ClassDefinition statements with definition-time snapshots.
 * @param stmt FunctionDefinition or ClassDefinition AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param collectHandlers Whether to emit handlers in this pass
 * @param depth Current recursion depth
 * @param recurse Recursive statement-list walker
 * @returns {void}
 */
function handleDefStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  collectHandlers: boolean,
  depth: number,
  recurse: (stmts: AstNode[], nextFrame: ScopeFrame, nextDepth: number) => void
): void {
  const defShadowed = snapshotShadowedImports(file, frame)
  if (stmt.type === CLASS_DEF_TYPE) {
    state.classDefShadowedImports.set(stmt, defShadowed)
    snapshotClassMethodImports(stmt, file, frame, state)
  } else {
    const fnBodyShadowed = snapshotFuncShadowedImports(stmt, file, defShadowed)
    state.funcDefShadowedImports.set(stmt, fnBodyShadowed)
    if (collectHandlers) {
      checkFunctionDecorators(stmt, file, frame, state, fnBodyShadowed)
    }
  }
  if (typeof stmt.id?.name === 'string') {
    frame.shadowedVars.delete(stmt.id.name)
    frame.bindings.delete(stmt.id.name)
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
 * Processes a single statement node during lexical scope traversal.
 * @param stmt Statement AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param collectHandlers Whether to emit entrypoints on this pass
 * @param depth Current recursion depth
 * @param recurse Recursive statement-list walker
 * @returns {void}
 */
function handleScopeStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  collectHandlers: boolean,
  depth: number,
  recurse: (stmts: AstNode[], nextFrame: ScopeFrame, nextDepth: number) => void
): void {
  if (stmt.type === ASSIGN_EXPR_TYPE || stmt.type === VAR_DECL_TYPE) {
    handleBindingAssignment(stmt, file, frame, state, collectHandlers)
    const rhs = stmt.type === ASSIGN_EXPR_TYPE ? stmt.right : stmt.init
    if (collectHandlers && rhs?.type === CALL_EXPR_TYPE) {
      handleImperativeCall(rhs, file, frame, state)
    }
    return
  }
  if (stmt.type === CALL_EXPR_TYPE) {
    if (collectHandlers) handleImperativeCall(stmt, file, frame, state)
    return
  }
  if (stmt.type === 'ExpressionStatement' && stmt.expression) {
    recurse([stmt.expression], frame, depth + 1)
    return
  }
  if (stmt.type === FUNC_DEF_TYPE || stmt.type === CLASS_DEF_TYPE) {
    handleDefStatement(stmt, file, frame, state, collectHandlers, depth, recurse)
    return
  }
  const children = getChildStatements(stmt)
  if (children.length > 0) recurse(children, frame, depth + 1)
}

/**
 * Walks statements in a lexical scope to track bindings, decorators, and calls.
 * @param stmts Statement array
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param collectHandlers Whether to emit entrypoints on this pass
 * @param depth Current recursion depth
 * @returns {void}
 */
function walkScopeStatements(
  stmts: AstNode[],
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  collectHandlers: boolean,
  depth: number
): void {
  if (depth > MAX_AST_TRAVERSAL_DEPTH) return
  const recurse = (nextStmts: AstNode[], nextFrame: ScopeFrame, nextDepth: number): void => {
    walkScopeStatements(nextStmts, file, nextFrame, state, collectHandlers, nextDepth)
  }
  for (const stmt of stmts) {
    if (!stmt || typeof stmt !== 'object') continue
    handleScopeStatement(stmt, file, frame, state, collectHandlers, depth, recurse)
  }
}

/**
 * Merges incoming path params into the resolved blueprint map, returning true if anything changed.
 * @param resolved Accumulated blueprint params map
 * @param id Blueprint identity
 * @param params Newly discovered url_prefix path params
 * @returns {boolean} True when the map grew with new identity or params
 */
function mergeBlueprintParams(resolved: Map<string, Set<string>>, id: string, params: Set<string>): boolean {
  const prev = resolved.get(id)
  if (!prev) {
    resolved.set(id, new Set(params))
    return true
  }
  const beforeSize = prev.size
  for (const p of params) prev.add(p)
  return prev.size !== beforeSize
}

/**
 * Enqueues direct child Blueprint registrations from a parent Blueprint into the BFS queue.
 * @param state Collector state holding blueprintEdges and blueprintPrefixById
 * @param parentId Parent blueprint identity
 * @param parentParams Accumulated path params for parentId
 * @param depth Depth of the parent blueprint
 * @param queue BFS queue receiving child entries
 * @returns {void}
 */
function enqueueChildBlueprints(
  state: CollectorState,
  parentId: string,
  parentParams: Set<string>,
  depth: number,
  queue: Array<{ id: string; params: Set<string>; depth: number }>
): void {
  for (const edge of state.blueprintEdges) {
    if (edge.parentBpId !== parentId) continue
    const childEffective =
      edge.overrideParams !== null
        ? edge.overrideParams
        : (state.blueprintPrefixById.get(edge.childBpId) ?? new Set<string>())
    queue.push({
      id: edge.childBpId,
      params: unionSets(parentParams, childEffective),
      depth: depth + 1,
    })
  }
}

/**
 * Computes transitively mounted Blueprint identities and their accumulated url_prefix path params.
 * @param state Collector state holding mountedBlueprints and blueprintEdges
 * @returns {Map<string, Set<string>>} Map of mounted blueprint identity to accumulated path params
 */
function resolveMountedBlueprints(state: CollectorState): Map<string, Set<string>> {
  const resolved = new Map<string, Set<string>>()
  const queue: Array<{ id: string; params: Set<string>; depth: number }> = []
  for (const mount of state.mountedBlueprints) {
    const effective =
      mount.overrideParams !== null
        ? mount.overrideParams
        : (state.blueprintPrefixById.get(mount.blueprintId) ?? new Set<string>())
    queue.push({ id: mount.blueprintId, params: new Set(effective), depth: 0 })
  }
  while (queue.length > 0) {
    const { id, params, depth } = queue.shift()!
    if (depth > MAX_BLUEPRINT_DEPTH) continue
    if (!mergeBlueprintParams(resolved, id, params)) continue
    enqueueChildBlueprints(state, id, resolved.get(id)!, depth, queue)
  }
  return resolved
}

/**
 * Selects active handler registrations (filtering unmounted Blueprints when a Quart app exists).
 * @param state Collector state
 * @param mountedMap Reachable mounted blueprints and their accumulated prefix params
 * @returns {PendingHandlerReg[]} Active registrations with accumulated prefix path params
 */
function selectActiveHandlers(state: CollectorState, mountedMap: Map<string, Set<string>>): PendingHandlerReg[] {
  const active: PendingHandlerReg[] = []
  for (const reg of state.pendingHandlers) {
    if (reg.ownerKind === 'app') {
      active.push(reg)
      continue
    }
    if (!state.hasQuartAppInstance) {
      const ownParams = state.blueprintPrefixById.get(reg.ownerIdentity) ?? new Set<string>()
      active.push({ ...reg, pathParams: unionSets(reg.pathParams, ownParams) })
      continue
    }
    const mountedParams = mountedMap.get(reg.ownerIdentity)
    if (mountedParams) {
      active.push({ ...reg, pathParams: unionSets(reg.pathParams, mountedParams) })
    }
  }
  return active
}

/**
 * Merges duplicate registrations per handler and emits final EntryPoints and scoped sources.
 * @param state Collector state
 * @param mountedMap Reachable mounted blueprints and their accumulated prefix params
 * @returns {void}
 */
function finalizeEmittedHandlers(state: CollectorState, mountedMap: Map<string, Set<string>>): void {
  const activeRegs = selectActiveHandlers(state, mountedMap)
  const mergedByKey = new Map<string, PendingHandlerReg>()
  for (const reg of activeRegs) {
    const funcName = reg.funcNode.id?.name
    if (typeof funcName !== 'string' || !funcName) continue
    const key = `${buildEntryPointKey(reg.file.shortFileName, funcName, reg.funcNode)}::${reg.role}`
    const existing = mergedByKey.get(key)
    if (!existing) {
      mergedByKey.set(key, { ...reg, pathParams: new Set(reg.pathParams) })
      continue
    }
    for (const p of reg.pathParams) existing.pathParams.add(p)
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
    exportedBindings: new Map(),
  }
  state.filesByName.set(filename, fileSymbols)

  const modName = normalizeModulePath(shortFileName)
  const list = state.filesByModule.get(modName)
  if (list) list.push(fileSymbols)
  else state.filesByModule.set(modName, [fileSymbols])

  return fileSymbols
}

/**
 * Computes a stable signature of all exported bindings for fixed-point convergence.
 * @param files Indexed FileSymbols list
 * @returns {string} Serialized binding signature
 */
function buildExportSignature(files: FileSymbols[]): string {
  const parts: string[] = []
  for (const f of files) {
    for (const [k, v] of f.exportedBindings.entries()) {
      parts.push(`${f.shortFileName}:${k}=${v.kind}:${v.identity}`)
    }
  }
  return parts.sort().join('|')
}

/**
 * Finds Quart entrypoints and scoped request/websocket/path-param taint sources across Python files.
 * @param filenameAstObj Map of absolute Python file paths to CompileUnit AST nodes
 * @param dir Project root directory
 * @returns {QuartEntryPointResult} Collected Quart entrypoints, sources, and mounted blueprint IDs
 */
export function findQuartEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string): QuartEntryPointResult {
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
    isMethodViewCache: new Map(),
    hasQuartAppInstance: false,
    blueprintPrefixById: new Map(),
    mountedBlueprints: [],
    blueprintEdges: [],
    pendingHandlers: [],
  }

  for (const [filename, ast] of Object.entries(filenameAstObj)) {
    if (!ast || typeof ast !== 'object') continue
    indexFile(filename, ast, dir, state)
  }

  const allFiles = [...state.filesByName.values()]
  const maxPasses = Math.max(allFiles.length + 2, MIN_FIXED_POINT_PASSES)
  const seenSignatures = new Set<string>()
  for (let pass = 0; pass < maxPasses; pass++) {
    const beforeSig = buildExportSignature(allFiles)
    seenSignatures.add(beforeSig)
    state.isMethodViewCache.clear()
    for (const file of allFiles) {
      walkScopeStatements(file.body, file, createModuleFrame(file), state, false, 0)
    }
    const afterSig = buildExportSignature(allFiles)
    if (afterSig === beforeSig || seenSignatures.has(afterSig)) break
  }

  state.isMethodViewCache.clear()
  state.hasQuartAppInstance = false
  state.mountedBlueprints = []
  state.blueprintEdges = []
  state.pendingHandlers = []
  for (const file of allFiles) {
    walkScopeStatements(file.body, file, createModuleFrame(file), state, true, 0)
  }

  const mountedMap = resolveMountedBlueprints(state)
  finalizeEmittedHandlers(state, mountedMap)

  return {
    quartEntryPointArray: state.entryPoints,
    quartEntryPointSourceArray: state.entryPointSources,
    quartBlueprintRegistrations: [...mountedMap.keys()],
  }
}
