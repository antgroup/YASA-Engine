import * as Constant from '../../../../../util/constant'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'
import {
  SANIC_HTTP_METHOD_SET,
  SANIC_MIDDLEWARE_DECORATOR,
  SANIC_ON_REQUEST_DECORATOR,
  SANIC_PATH_PARAM_SOURCE_ATTR,
  SANIC_REQUEST_SOURCE_ATTR,
  SANIC_ROUTE_DECORATORS,
  SANIC_TAINT_TAG,
  SANIC_WEBSOCKET_DECORATOR,
  SANIC_WEBSOCKET_SOURCE_ATTR,
  extractUriPathParams,
  getParamName,
  isRequestPhaseMiddlewareCall,
  isSanicAppCanonical,
  isSanicBlueprintCanonical,
  isSanicBlueprintGroupCanonical,
  isSanicHttpMethodViewCanonical,
  isSanicModuleName,
  toRelativePosixPath,
  type SanicSourceScopeEntry,
} from '../../../../../checker/taint/python/sanic-util'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const EntryPointClass = require('../../../common/entrypoint/entrypoint')

const MAX_AST_TRAVERSAL_DEPTH = 64
const MAX_INHERITANCE_DEPTH = 10
const MAX_FIXED_POINT_PASSES = 3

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
  sanicMap: Map<string, string>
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
}

type BindingKind = 'app' | 'blueprint' | 'blueprint_group'
type ClassKind = 'app' | 'blueprint' | 'view' | 'none'
type HandlerRole = 'http' | 'websocket' | 'middleware' | 'cbv'

interface ResolvedBinding {
  kind: BindingKind
  identity: string
}

interface PendingHandlerReg {
  file: FileSymbols
  funcNode: AstNode
  role: HandlerRole
  pathParams: Set<string>
  receiverType?: string
  blueprintId?: string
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
  blueprintGroupMembers: Map<string, string[]>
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
  groupMembers: Map<string, string[]>
  scopeId: string
}

interface CollectorState {
  entryPoints: EntryPoint[]
  entryPointSources: SanicSourceScopeEntry[]
  seenEntryPoints: Set<string>
  seenSources: Set<string>
  filesByName: Map<string, FileSymbols>
  filesByModule: Map<string, FileSymbols[]>
  classByFileAndName: Map<string, ClassRecord>
  classKindCache: Map<string, ClassKind>
  hasSanicAppInstance: boolean
  mountedBlueprints: Set<string>
  appHandlers: PendingHandlerReg[]
  blueprintHandlers: PendingHandlerReg[]
}

export interface SanicEntryPointResult {
  sanicEntryPointArray: EntryPoint[]
  sanicEntryPointSourceArray: SanicSourceScopeEntry[]
  sanicBlueprintRegistrations: string[]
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
  if (node.type === 'Literal' && typeof node.value === 'string') {
    return node.value
  }
  if (isNamedIdentifier(node)) {
    return node.name
  }
  return null
}

/**
 * Extracts a literal string URI value (rejecting Identifiers and dynamic expressions).
 * @param node AST argument node
 * @returns {string | null} Literal string value or null
 */
function extractLiteralString(node: any): string | null {
  if (node?.type === 'Literal' && typeof node.value === 'string') {
    return node.value
  }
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
  if (stmt?.type !== VAR_DECL_TYPE || stmt.init?.type !== 'ImportExpression') {
    return
  }
  const localName = stmt.id?.name
  if (typeof localName !== 'string' || !localName) return

  const fromValue = extractStringValue(stmt.init.from)
  const importedName = extractStringValue(stmt.init.imported)
  if (!importedName || importedName === '*') return

  if (fromValue) {
    if (isSanicModuleName(fromValue)) {
      info.sanicMap.set(localName, `${fromValue}.${importedName}`)
    } else {
      info.localImports.set(localName, { fromModule: fromValue, importedName })
    }
    return
  }

  if (isSanicModuleName(importedName)) {
    info.sanicMap.set(localName, importedName)
    if (localName === importedName && importedName.startsWith('sanic.')) {
      info.sanicMap.set('sanic', 'sanic')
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
    sanicMap: new Map(),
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
 * Resolves an Identifier or MemberAccess chain to a canonical sanic.* symbol.
 * @param node AST expression node
 * @param sanicMap File sanic import map
 * @returns {string | null} Canonical sanic symbol path or null
 */
function resolveCanonicalSanicName(node: any, sanicMap: Map<string, string>): string | null {
  if (!node || typeof node !== 'object') return null
  if (isNamedIdentifier(node)) {
    return sanicMap.get(node.name) || null
  }
  if (node.type === MEMBER_ACCESS_TYPE) {
    const objCanonical = resolveCanonicalSanicName(node.object, sanicMap)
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
  else if (node.body && typeof node.body === 'object') {
    children.push(node.body as AstNode)
  }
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
    if (children.length > 0) {
      collectDirectScopeDefs(children, funcs, classes, depth + 1)
    }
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
  if (!currentFile.shortFileName.endsWith('__init__.py')) {
    dirParts.pop()
  }
  const leadingDots = moduleName.match(/^\.+/)?.[0]?.length ?? 0
  const upCount = Math.max(0, leadingDots - 1)
  const baseParts = dirParts.slice(0, Math.max(0, dirParts.length - upCount))
  return cleanName ? [...baseParts, cleanName].join('.') : baseParts.join('.')
}

/**
 * Resolves a local Python module import against indexed files.
 * Relative imports resolve strictly against the importing package directory.
 * Suffix fallback fails closed when multiple candidates match.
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
    if (modName.endsWith(`.${cleanName}`)) {
      suffixMatches.push(...files)
    }
  }
  return suffixMatches.length === 1 ? suffixMatches[0] : null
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
    if (cur.shadowedVars.has(name)) return null
    cur = cur.parent
  }
  return null
}

/**
 * Looks up Blueprint.group member identities recorded in lexical ScopeFrames.
 * @param frame Starting ScopeFrame
 * @param name Group variable name
 * @returns {string[] | null} Member blueprint identities or null
 */
function lookupGroupMembers(frame: ScopeFrame, name: string): string[] | null {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.groupMembers.has(name)) return cur.groupMembers.get(name) ?? null
    if (cur.shadowedVars.has(name)) return null
    cur = cur.parent
  }
  return null
}

/**
 * Checks whether a variable name has been shadowed in any frame up to root.
 * @param frame Active ScopeFrame
 * @param name Variable name
 * @returns {boolean} True when shadowed
 */
function isShadowedLocally(frame: ScopeFrame, name: string): boolean {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.shadowedVars.has(name)) return true
    if (cur.bindings.has(name)) return false
    cur = cur.parent
  }
  return false
}

/**
 * Looks up a function definition in lexical ScopeFrames, respecting active bindings and shadowing.
 * Checks statement-order activeFuncs first, then shadowedVars, then pre-indexed funcs.
 * @param frame Starting ScopeFrame
 * @param name Function name
 * @returns {{ node?: AstNode; shadowed: boolean }} Lookup result
 */
function lookupFuncWithShadow(frame: ScopeFrame, name: string): { node?: AstNode; shadowed: boolean } {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.activeFuncs.has(name)) return { node: cur.activeFuncs.get(name), shadowed: false }
    if (cur.shadowedVars.has(name)) return { shadowed: true }
    const found = cur.funcs.get(name)
    if (found && found.length > 0) return { node: found[found.length - 1], shadowed: false }
    cur = cur.parent
  }
  return { shadowed: false }
}

/**
 * Looks up a class definition in lexical ScopeFrames, respecting active bindings and shadowing.
 * Checks statement-order activeClasses first, then shadowedVars, then pre-indexed classes.
 * @param frame Starting ScopeFrame
 * @param name Class name
 * @returns {{ node?: AstNode; shadowed: boolean }} Lookup result
 */
function lookupClassWithShadow(frame: ScopeFrame, name: string): { node?: AstNode; shadowed: boolean } {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.activeClasses.has(name)) return { node: cur.activeClasses.get(name), shadowed: false }
    if (cur.shadowedVars.has(name)) return { shadowed: true }
    const found = cur.classes.get(name)
    if (found && found.length > 0) return { node: found[found.length - 1], shadowed: false }
    cur = cur.parent
  }
  return { shadowed: false }
}

/**
 * Records a binding into the active frame and clears any prior shadow mark.
 * @param frame Active ScopeFrame
 * @param name Variable name
 * @param binding Resolved binding record
 * @returns {void}
 */
function setBinding(frame: ScopeFrame, name: string, binding: ResolvedBinding): void {
  frame.shadowedVars.delete(name)
  frame.bindings.set(name, binding)
}

/**
 * Invalidates a binding name in the active frame due to reassignment or parameter shadowing.
 * @param frame Active ScopeFrame
 * @param name Variable name
 * @returns {void}
 */
function invalidateBinding(frame: ScopeFrame, name: string): void {
  frame.bindings.delete(name)
  frame.groupMembers.delete(name)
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
  if (!targetFile) return null
  return resolveClassRecordByName(targetFile, imported.importedName, state, visited)
}

/**
 * Builds a fallback ClassRecord for a class declared inside a function scope.
 * @param file Owning FileSymbols
 * @param className Class identifier name
 * @param classNode ClassDefinition AST node
 * @returns {ClassRecord} ClassRecord representing the local class
 */
function buildLocalClassRecord(file: FileSymbols, className: string, classNode: AstNode): ClassRecord {
  const line = classNode.loc?.start?.line ?? 0
  return {
    key: `${file.filename}::local::${className}::${line}`,
    filename: file.filename,
    shortFileName: file.shortFileName,
    className,
    node: classNode,
    superNodes: Array.isArray(classNode.supers) ? classNode.supers : [],
    importInfo: file.importInfo,
  }
}

/**
 * Resolves an AST node referencing a class (Identifier or module.Class) respecting shadowing.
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
    if (lookup.node) {
      const localKey = `${file.filename}::${node.name}`
      const moduleRecord = state.classByFileAndName.get(localKey)
      return moduleRecord && moduleRecord.node === lookup.node
        ? moduleRecord
        : buildLocalClassRecord(file, node.name, lookup.node)
    }
    return resolveClassRecordByName(file, node.name, state)
  }
  if (!isSimpleMemberAccess(node) || isShadowedLocally(frame, node.object.name)) return null
  const modName = file.importInfo.moduleImports.get(node.object.name)
  if (!modName) return null
  const targetFile = resolveImportedModule(modName, file, state)
  if (!targetFile) return null
  return resolveClassRecordByName(targetFile, node.property.name, state)
}

/**
 * Classifies a base node directly against Sanic canonical base classes.
 * @param superNode Base class AST node
 * @param importInfo Importing file import provenance
 * @returns {'app' | 'blueprint' | 'view' | null} Direct Sanic base kind or null
 */
function classifyDirectSanicBase(superNode: AstNode, importInfo: FileImportInfo): 'app' | 'blueprint' | 'view' | null {
  const canonical = resolveCanonicalSanicName(superNode, importInfo.sanicMap)
  if (isSanicAppCanonical(canonical)) return 'app'
  if (isSanicBlueprintCanonical(canonical)) return 'blueprint'
  if (isSanicHttpMethodViewCanonical(canonical)) return 'view'
  return null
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
    groupMembers: new Map(),
    scopeId: file.shortFileName,
  }
}

/**
 * Determines whether a ClassRecord transitively inherits from Sanic, Blueprint, or HTTPMethodView.
 * @param record ClassRecord to classify
 * @param state Collector state
 * @param depth Current inheritance traversal depth
 * @param visited Cycle guard set
 * @returns {ClassKind} Sanic class kind
 */
function getSanicClassKind(
  record: ClassRecord,
  state: CollectorState,
  depth: number = 0,
  visited: Set<string> = new Set()
): ClassKind {
  const cached = state.classKindCache.get(record.key)
  if (cached) return cached
  if (depth > MAX_INHERITANCE_DEPTH || visited.has(record.key)) return 'none'
  visited.add(record.key)

  const ownerFile = state.filesByName.get(record.filename)
  for (const superNode of record.superNodes) {
    const direct = classifyDirectSanicBase(superNode, record.importInfo)
    if (direct) {
      state.classKindCache.set(record.key, direct)
      return direct
    }
    if (!ownerFile) continue
    const parentRecord = resolveClassNode(superNode, ownerFile, createModuleFrame(ownerFile), state)
    if (!parentRecord) continue
    const parentKind = getSanicClassKind(parentRecord, state, depth + 1, visited)
    if (parentKind !== 'none') {
      state.classKindCache.set(record.key, parentKind)
      return parentKind
    }
  }
  state.classKindCache.set(record.key, 'none')
  return 'none'
}

/**
 * Resolves whether an Identifier or MemberAccess refers to a tracked app, Blueprint, or group.
 * @param node Receiver expression node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ResolvedBinding | null} Binding kind and canonical identity or null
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
    if (isShadowedLocally(frame, node.name)) return null
    const imported = file.importInfo.localImports.get(node.name)
    if (!imported) return null
    const target = resolveImportedModule(imported.fromModule, file, state)
    return target?.exportedBindings.get(imported.importedName) ?? null
  }
  if (!isSimpleMemberAccess(node) || isShadowedLocally(frame, node.object.name)) return null
  const modName = file.importInfo.moduleImports.get(node.object.name)
  if (!modName) return null
  const target = resolveImportedModule(modName, file, state)
  return target?.exportedBindings.get(node.property.name) ?? null
}

/**
 * Evaluates whether a CallExpression constructs a Sanic app, Blueprint, or group.
 * Respects lexical shadowing on the callee root identifier.
 * @param expr CallExpression AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {BindingKind | null} Binding kind or null
 */
function classifySanicCall(
  expr: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): BindingKind | null {
  const rootName = getRootIdentifierName(expr.callee)
  if (rootName && isShadowedLocally(frame, rootName)) {
    return null
  }
  const canonical = resolveCanonicalSanicName(expr.callee, file.importInfo.sanicMap)
  if (isSanicAppCanonical(canonical)) return 'app'
  if (isSanicBlueprintCanonical(canonical)) return 'blueprint'
  if (isSanicBlueprintGroupCanonical(canonical)) return 'blueprint_group'

  const clsRecord = resolveClassNode(expr.callee, file, frame, state)
  if (!clsRecord) return null
  const clsKind = getSanicClassKind(clsRecord, state)
  return clsKind === 'app' || clsKind === 'blueprint' ? clsKind : null
}

/**
 * Evaluates whether an expression yields a Sanic app, Blueprint, or Blueprint group.
 * @param expr RHS expression AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param targetIdentity Canonical identity for the newly bound variable
 * @returns {ResolvedBinding | null} Binding kind and identity or null
 */
function classifySanicExpression(
  expr: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  targetIdentity: string
): ResolvedBinding | null {
  if (!expr || typeof expr !== 'object') return null
  if (expr.type === CALL_EXPR_TYPE && expr.callee) {
    const kind = classifySanicCall(expr, file, frame, state)
    return kind ? { kind, identity: targetIdentity } : null
  }
  if (isNamedIdentifier(expr)) {
    return resolveRefBinding(expr, file, frame, state)
  }
  return null
}

/**
 * Builds a unique deduplication key for an EntryPoint.
 * @param filePath Relative file path
 * @param funcName Function name
 * @param funcNode FunctionDefinition AST node
 * @returns {string} Deduplication key
 */
function buildEntryPointKey(filePath: string, funcName: string, funcNode: AstNode): string {
  const sLine = funcNode.loc?.start?.line ?? -1
  const sCol = funcNode.loc?.start?.column ?? -1
  const eLine = funcNode.loc?.end?.line ?? -1
  const eCol = funcNode.loc?.end?.column ?? -1
  return `${filePath}::${funcName}::${sLine}:${sCol}-${eLine}:${eCol}`
}

/**
 * Emits a scoped source entry with exact FunctionDefinition span metadata.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param paramName Parameter identifier name
 * @param attribute Sanic source attribute tag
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
  if (typeof funcName !== 'string' || typeof locStart !== 'number' || typeof locEnd !== 'number') {
    return
  }
  const locColumnStart = funcNode.loc?.start?.column
  const locColumnEnd = funcNode.loc?.end?.column
  const key = `${file.shortFileName}::${funcName}::${paramName}::${attribute}::${locStart}:${locColumnStart ?? -1}-${locEnd}:${locColumnEnd ?? -1}`
  if (state.seenSources.has(key)) return
  state.seenSources.add(key)
  state.entryPointSources.push({
    introPoint: 4,
    kind: SANIC_TAINT_TAG,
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
 * Checks whether a parameter node is named self or cls.
 * @param param AST parameter node
 * @returns {boolean} True for self or cls
 */
function isSelfOrClsParam(param: AstNode): boolean {
  const name = getParamName(param)
  return name === 'self' || name === 'cls'
}

/**
 * Adds path parameter sources only for parameters present in URI path placeholders.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param effectiveParams Handler parameters after optional self/cls stripping
 * @param startIdx Index of the first candidate path parameter
 * @param pathParams Set of parameter names extracted from route URI literals
 * @returns {void}
 */
function addPathParamSources(
  state: CollectorState,
  file: FileSymbols,
  funcNode: AstNode,
  effectiveParams: AstNode[],
  startIdx: number,
  pathParams: Set<string>
): void {
  if (pathParams.size === 0) return
  for (let i = startIdx; i < effectiveParams.length; i++) {
    const pathParamName = getParamName(effectiveParams[i])
    if (pathParamName && pathParams.has(pathParamName)) {
      addScopedSource(state, file, funcNode, pathParamName, SANIC_PATH_PARAM_SOURCE_ATTR)
    }
  }
}

/**
 * Registers taint source entries for a handler's request, websocket, and URI path parameters.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param role Handler classification
 * @param pathParams Union of path parameter names extracted from mounted URIs
 * @returns {void}
 */
function registerHandlerParamSources(
  state: CollectorState,
  file: FileSymbols,
  funcNode: AstNode,
  role: HandlerRole,
  pathParams: Set<string>
): void {
  const params = Array.isArray(funcNode.parameters) ? funcNode.parameters : []
  if (params.length === 0) return
  const startIndex = role === 'cbv' && isSelfOrClsParam(params[0]) ? 1 : 0
  const effectiveParams = params.slice(startIndex)
  if (effectiveParams.length === 0) return

  const reqName = getParamName(effectiveParams[0])
  if (reqName) {
    addScopedSource(state, file, funcNode, reqName, SANIC_REQUEST_SOURCE_ATTR)
  }
  if (role === 'middleware') return

  if (role === 'websocket') {
    const wsName = getParamName(effectiveParams[1])
    if (wsName) {
      addScopedSource(state, file, funcNode, wsName, SANIC_WEBSOCKET_SOURCE_ATTR)
    }
    addPathParamSources(state, file, funcNode, effectiveParams, 2, pathParams)
    return
  }
  addPathParamSources(state, file, funcNode, effectiveParams, 1, pathParams)
}

/**
 * Emits a deduplicated Sanic EntryPoint and its scoped parameter taint sources.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param role Handler classification
 * @param pathParams Extracted URI path parameter names
 * @param receiverType Optional class name for CBV methods
 * @returns {void}
 */
function emitHandler(
  state: CollectorState,
  file: FileSymbols,
  funcNode: AstNode,
  role: HandlerRole,
  pathParams: Set<string>,
  receiverType?: string
): void {
  const funcName = funcNode.id?.name
  if (typeof funcName !== 'string' || !funcName) return
  const epKey = buildEntryPointKey(file.shortFileName, funcName, funcNode)
  if (!state.seenEntryPoints.has(epKey)) {
    state.seenEntryPoints.add(epKey)
    const ep = new EntryPointClass(Constant.ENGIN_START_FUNCALL)
    ep.filePath = file.shortFileName
    ep.functionName = funcName
    ep.attribute = 'HTTP'
    ep.funcLocStart = funcNode.loc?.start?.line
    ep.funcLocEnd = funcNode.loc?.end?.line
    ep.funcColStart = funcNode.loc?.start?.column
    ep.funcColEnd = funcNode.loc?.end?.column
    if (receiverType) ep.funcReceiverType = receiverType
    state.entryPoints.push(ep)
  }
  registerHandlerParamSources(state, file, funcNode, role, pathParams)
}

/**
 * Queues a handler registration under either direct app handlers or a blueprint identity.
 * @param state Collector state
 * @param reg Pending registration record
 * @returns {void}
 */
function recordPendingHandler(state: CollectorState, reg: PendingHandlerReg): void {
  if (reg.blueprintId) {
    state.blueprintHandlers.push(reg)
    return
  }
  state.appHandlers.push(reg)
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
 * Maps a decorator method name on a valid Sanic app/Blueprint to its handler role.
 * @param methodName Decorator property name
 * @param decorator Decorator CallExpression node
 * @returns {HandlerRole | null} Handler role or null
 */
function mapDecoratorMethodToRole(methodName: string, decorator: AstNode): HandlerRole | null {
  if (SANIC_ROUTE_DECORATORS.has(methodName)) return 'http'
  if (methodName === SANIC_WEBSOCKET_DECORATOR) return 'websocket'
  if (methodName === SANIC_ON_REQUEST_DECORATOR) return 'middleware'
  if (methodName === SANIC_MIDDLEWARE_DECORATOR && isRequestPhaseMiddlewareCall(decorator)) {
    return 'middleware'
  }
  return null
}

interface MatchedDecorator {
  role: HandlerRole
  pathParams: Set<string>
  blueprintId?: string
}

/**
 * Builds a MatchedDecorator result from a resolved receiver binding and role.
 * @param binding Resolved app or blueprint binding
 * @param role Classified handler role
 * @param decorator Decorator CallExpression node (or null for bare decorator)
 * @returns {MatchedDecorator} Matched decorator descriptor
 */
function buildMatchedDecorator(
  binding: ResolvedBinding,
  role: HandlerRole,
  decorator: AstNode | null
): MatchedDecorator {
  const uriNode = role === 'middleware' || !decorator ? null : extractCallArg(decorator, 0, 'uri')
  return {
    role,
    pathParams: extractUriPathParams(extractLiteralString(uriNode)),
    blueprintId: binding.kind === 'blueprint' ? binding.identity : undefined,
  }
}

/**
 * Checks whether a decorator node targets a valid Sanic app or Blueprint instance.
 * @param decorator Decorator AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {MatchedDecorator | null} Role, URI path params, and optional blueprint identity
 */
function matchSanicDecorator(
  decorator: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): MatchedDecorator | null {
  if (!decorator || typeof decorator !== 'object') return null
  if (decorator.type === MEMBER_ACCESS_TYPE && decorator.property?.name === SANIC_ON_REQUEST_DECORATOR) {
    const binding = resolveRefBinding(decorator.object, file, frame, state)
    if (binding?.kind !== 'app' && binding?.kind !== 'blueprint') return null
    return buildMatchedDecorator(binding, 'middleware', null)
  }
  if (decorator.type !== CALL_EXPR_TYPE || decorator.callee?.type !== MEMBER_ACCESS_TYPE) {
    return null
  }
  const methodName = decorator.callee.property?.name
  if (typeof methodName !== 'string') return null
  const binding = resolveRefBinding(decorator.callee.object, file, frame, state)
  if (binding?.kind !== 'app' && binding?.kind !== 'blueprint') return null
  const role = mapDecoratorMethodToRole(methodName, decorator)
  return role ? buildMatchedDecorator(binding, role, decorator) : null
}

/**
 * Inspects a FunctionDefinition decorators list and queues matching Sanic handlers.
 * @param funcNode FunctionDefinition AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function checkFunctionDecorators(funcNode: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  const decorators = funcNode._meta?.decorators
  if (!Array.isArray(decorators) || decorators.length === 0) return
  for (const decorator of decorators) {
    const matched = matchSanicDecorator(decorator, file, frame, state)
    if (matched) {
      recordPendingHandler(state, {
        file,
        funcNode,
        role: matched.role,
        pathParams: matched.pathParams,
        blueprintId: matched.blueprintId,
      })
    }
  }
}

/**
 * Looks up the latest top-level handler definition inside an imported module.
 * @param fromModule Imported module path
 * @param importedName Exported function name
 * @param file Importing FileSymbols
 * @param state Collector state
 * @returns {{ file: FileSymbols; funcNode: AstNode } | null} Resolved target or null
 */
function resolveImportedHandler(
  fromModule: string,
  importedName: string,
  file: FileSymbols,
  state: CollectorState
): { file: FileSymbols; funcNode: AstNode } | null {
  const targetFile = resolveImportedModule(fromModule, file, state)
  const targetFuncs = targetFile?.topLevelFuncs.get(importedName)
  return targetFile && targetFuncs && targetFuncs.length > 0
    ? { file: targetFile, funcNode: targetFuncs[targetFuncs.length - 1] }
    : null
}

/**
 * Resolves a handler reference (Identifier or module.func) respecting lexical shadowing.
 * @param node Handler reference AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {{ file: FileSymbols; funcNode: AstNode } | null} Unique resolved handler or null
 */
function resolveHandlerTarget(
  node: AstNode | null,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): { file: FileSymbols; funcNode: AstNode } | null {
  if (!node || typeof node !== 'object') return null
  if (isNamedIdentifier(node)) {
    const lookup = lookupFuncWithShadow(frame, node.name)
    if (lookup.shadowed) return null
    if (lookup.node) return { file, funcNode: lookup.node }
    const imported = file.importInfo.localImports.get(node.name)
    return imported ? resolveImportedHandler(imported.fromModule, imported.importedName, file, state) : null
  }
  if (!isSimpleMemberAccess(node) || isShadowedLocally(frame, node.object.name)) return null
  const modName = file.importInfo.moduleImports.get(node.object.name)
  return modName ? resolveImportedHandler(modName, node.property.name, file, state) : null
}

/**
 * Queues HTTP method handlers from a verified Sanic HTTPMethodView subclass.
 * @param viewRecord ClassRecord for the view class
 * @param pathParams Extracted URI path parameters
 * @param state Collector state
 * @param blueprintId Optional blueprint identity when mounted on a Blueprint
 * @returns {void}
 */
function registerHttpMethodView(
  viewRecord: ClassRecord,
  pathParams: Set<string>,
  state: CollectorState,
  blueprintId?: string
): void {
  const ownerFile = state.filesByName.get(viewRecord.filename)
  if (!ownerFile || getSanicClassKind(viewRecord, state) !== 'view') return
  const classBody = Array.isArray(viewRecord.node.body) ? viewRecord.node.body : []
  for (const member of classBody) {
    if (
      member?.type === FUNC_DEF_TYPE &&
      typeof member.id?.name === 'string' &&
      SANIC_HTTP_METHOD_SET.has(member.id.name)
    ) {
      recordPendingHandler(state, {
        file: ownerFile,
        funcNode: member,
        role: 'cbv',
        pathParams,
        receiverType: viewRecord.className,
        blueprintId,
      })
    }
  }
}

/**
 * Resolves the canonical member blueprint identities for a blueprint or blueprint_group reference.
 * @param argNode Identifier or MemberAccess reference node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {string[]} Blueprint identity strings
 */
function resolveBlueprintRefIds(
  argNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): string[] {
  const binding = resolveRefBinding(argNode, file, frame, state)
  if (!binding || (binding.kind !== 'blueprint' && binding.kind !== 'blueprint_group')) {
    return []
  }
  if (binding.kind === 'blueprint') {
    return [binding.identity]
  }
  if (isNamedIdentifier(argNode)) {
    const members = lookupGroupMembers(frame, argNode.name)
    if (members && members.length > 0) return members
    const imported = file.importInfo.localImports.get(argNode.name)
    if (imported) {
      const target = resolveImportedModule(imported.fromModule, file, state)
      const exportedMembers = target?.blueprintGroupMembers.get(imported.importedName)
      if (exportedMembers && exportedMembers.length > 0) return exportedMembers
    }
  }
  return [binding.identity]
}

/**
 * Extracts flattened blueprint identity strings from a blueprint, group, list, tuple, or Blueprint.group call.
 * @param argNode Argument AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {string[]} Canonical blueprint identities
 */
function extractBlueprintIds(
  argNode: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): string[] {
  if (!argNode || typeof argNode !== 'object') return []
  if (argNode.type === 'TupleExpression' || argNode.type === 'ArrayExpression') {
    const elems = Array.isArray(argNode.elements) ? argNode.elements : []
    return elems.flatMap((e) => extractBlueprintIds(e, file, frame, state))
  }
  if (argNode.type === 'ObjectExpression' && Array.isArray(argNode.properties)) {
    return argNode.properties.flatMap((p) => extractBlueprintIds(p?.value, file, frame, state))
  }
  if (argNode.type === CALL_EXPR_TYPE && argNode.callee) {
    const canonical = resolveCanonicalSanicName(argNode.callee, file.importInfo.sanicMap)
    if (!isSanicBlueprintGroupCanonical(canonical)) return []
    const args = Array.isArray(argNode.arguments) ? argNode.arguments : []
    return args.filter((a) => a?.type !== VAR_DECL_TYPE).flatMap((a) => extractBlueprintIds(a, file, frame, state))
  }
  return resolveBlueprintRefIds(argNode, file, frame, state)
}

/**
 * Handles app.add_route(...) and app.add_websocket_route(...) calls.
 * @param methodName Either add_route or add_websocket_route
 * @param callNode CallExpression node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param blueprintId Optional blueprint identity
 * @returns {void}
 */
function handleAddRouteCall(
  methodName: string,
  callNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  blueprintId?: string
): void {
  const handlerArg = extractCallArg(callNode, 0, 'handler')
  if (!handlerArg) return
  const uriNode = extractCallArg(callNode, 1, 'uri')
  const pathParams = extractUriPathParams(extractLiteralString(uriNode))
  if (
    methodName === 'add_route' &&
    handlerArg.type === CALL_EXPR_TYPE &&
    handlerArg.callee?.type === MEMBER_ACCESS_TYPE &&
    handlerArg.callee.property?.name === 'as_view'
  ) {
    const viewRecord = resolveClassNode(handlerArg.callee.object, file, frame, state)
    if (viewRecord) registerHttpMethodView(viewRecord, pathParams, state, blueprintId)
    return
  }
  const role: HandlerRole = methodName === 'add_websocket_route' ? 'websocket' : 'http'
  const target = resolveHandlerTarget(handlerArg, file, frame, state)
  if (target) {
    recordPendingHandler(state, {
      file: target.file,
      funcNode: target.funcNode,
      role,
      pathParams,
      blueprintId,
    })
  }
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
  const matched = matchSanicDecorator(callNode.callee as AstNode, file, frame, state)
  if (!matched) return
  const handlerArg = extractCallArg(callNode, 0, 'handler')
  const target = resolveHandlerTarget(handlerArg, file, frame, state)
  if (target) {
    recordPendingHandler(state, {
      file: target.file,
      funcNode: target.funcNode,
      role: matched.role,
      pathParams: matched.pathParams,
      blueprintId: matched.blueprintId,
    })
  }
}

/**
 * Records all blueprints mounted via app.blueprint(...).
 * @param callNode CallExpression for app.blueprint(...)
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleBlueprintRegistrationCall(
  callNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): void {
  const args = Array.isArray(callNode.arguments) ? callNode.arguments : []
  for (const arg of args) {
    for (const bpId of extractBlueprintIds(arg, file, frame, state)) {
      state.mountedBlueprints.add(bpId)
    }
  }
}

/**
 * Handles imperative Sanic route, websocket, and blueprint registration calls.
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
  if (callNode.callee.type !== MEMBER_ACCESS_TYPE) return
  const methodName = callNode.callee.property?.name
  if (typeof methodName !== 'string') return
  const receiverBinding = resolveRefBinding(callNode.callee.object, file, frame, state)
  if (receiverBinding?.kind !== 'app' && receiverBinding?.kind !== 'blueprint') return

  if (methodName === 'blueprint' && receiverBinding.kind === 'app') {
    handleBlueprintRegistrationCall(callNode, file, frame, state)
    return
  }
  if (methodName === 'add_route' || methodName === 'add_websocket_route') {
    const bpId = receiverBinding.kind === 'blueprint' ? receiverBinding.identity : undefined
    handleAddRouteCall(methodName, callNode, file, frame, state, bpId)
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
 * Processes an assignment or variable declaration to update lexical bindings.
 * @param node AssignmentExpression or VariableDeclaration node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleBindingAssignment(node: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  const lhsName = getAssignmentTargetName(node)
  const rhs = node.type === ASSIGN_EXPR_TYPE ? node.right : node.init
  if (!lhsName || rhs?.type === 'ImportExpression') return

  const targetIdentity = `${frame.scopeId}::${lhsName}@${buildNodeLocKey(rhs ?? node)}`
  const resolved = classifySanicExpression(rhs, file, frame, state, targetIdentity)
  if (!resolved) {
    invalidateBinding(frame, lhsName)
    tryBindFuncOrClassAlias(lhsName, rhs, frame)
    if (!frame.parent) {
      file.exportedBindings.delete(lhsName)
      file.blueprintGroupMembers.delete(lhsName)
    }
    return
  }
  if (resolved.kind === 'app') state.hasSanicAppInstance = true
  frame.activeFuncs.delete(lhsName)
  frame.activeClasses.delete(lhsName)
  setBinding(frame, lhsName, resolved)
  if (!frame.parent) file.exportedBindings.set(lhsName, resolved)
  if (resolved.kind === 'blueprint_group' && rhs?.type === CALL_EXPR_TYPE) {
    const members = extractBlueprintIds(rhs, file, frame, state)
    frame.groupMembers.set(lhsName, members)
    if (!frame.parent) file.blueprintGroupMembers.set(lhsName, members)
  }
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
    groupMembers: new Map(),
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
 * Handles assignment or variable declaration statements during scope traversal.
 * @param stmt AssignmentExpression or VariableDeclaration node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param collectHandlers Whether to emit handlers in this pass
 * @returns {void}
 */
function handleAssignmentStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  collectHandlers: boolean
): void {
  handleBindingAssignment(stmt, file, frame, state)
  const rhs = stmt.type === ASSIGN_EXPR_TYPE ? stmt.right : stmt.init
  if (collectHandlers && rhs?.type === CALL_EXPR_TYPE) {
    handleImperativeCall(rhs, file, frame, state)
  }
}

/**
 * Clears shadow state for a function or class definition and traverses function bodies.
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
  if (stmt.type === FUNC_DEF_TYPE && collectHandlers) {
    checkFunctionDecorators(stmt, file, frame, state)
  }
  if (typeof stmt.id?.name === 'string') {
    frame.shadowedVars.delete(stmt.id.name)
    frame.bindings.delete(stmt.id.name)
    frame.groupMembers.delete(stmt.id.name)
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
 * Processes a single statement node during lexical scope traversal using a recurse callback.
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
    handleAssignmentStatement(stmt, file, frame, state, collectHandlers)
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
 * Emits active app and mounted (or standalone) blueprint handlers, unioning URI path params per handler.
 * @param state Collector state containing collected registrations
 * @returns {void}
 */
function finalizeEmittedHandlers(state: CollectorState): void {
  const activeRegs = state.hasSanicAppInstance
    ? [
        ...state.appHandlers,
        ...state.blueprintHandlers.filter((r) => Boolean(r.blueprintId && state.mountedBlueprints.has(r.blueprintId))),
      ]
    : [...state.appHandlers, ...state.blueprintHandlers]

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
    emitHandler(state, reg.file, reg.funcNode, reg.role, reg.pathParams, reg.receiverType)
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
    blueprintGroupMembers: new Map(),
  }
  state.filesByName.set(filename, fileSymbols)

  const modName = normalizeModulePath(shortFileName)
  const list = state.filesByModule.get(modName)
  if (list) list.push(fileSymbols)
  else state.filesByModule.set(modName, [fileSymbols])

  return fileSymbols
}

/**
 * Counts total exported module-level Sanic bindings across all files.
 * @param files Indexed FileSymbols list
 * @returns {number} Sum of exported bindings
 */
function countExportedBindings(files: FileSymbols[]): number {
  return files.reduce((sum, f) => sum + f.exportedBindings.size, 0)
}

/**
 * Finds Sanic entrypoints and scoped request/path/websocket taint sources across parsed Python files.
 * @param filenameAstObj Map of absolute Python file paths to CompileUnit AST nodes
 * @param dir Project root directory
 * @returns {SanicEntryPointResult} Collected Sanic entrypoints, sources, and mounted blueprint registrations
 */
export function findSanicEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string): SanicEntryPointResult {
  const state: CollectorState = {
    entryPoints: [],
    entryPointSources: [],
    seenEntryPoints: new Set(),
    seenSources: new Set(),
    filesByName: new Map(),
    filesByModule: new Map(),
    classByFileAndName: new Map(),
    classKindCache: new Map(),
    hasSanicAppInstance: false,
    mountedBlueprints: new Set(),
    appHandlers: [],
    blueprintHandlers: [],
  }

  for (const [filename, ast] of Object.entries(filenameAstObj)) {
    if (!ast || typeof ast !== 'object') continue
    indexFile(filename, ast, dir, state)
  }

  const allFiles = [...state.filesByName.values()]
  for (let pass = 0; pass < MAX_FIXED_POINT_PASSES; pass++) {
    const beforeCount = countExportedBindings(allFiles)
    for (const file of allFiles) {
      walkScopeStatements(file.body, file, createModuleFrame(file), state, false, 0)
    }
    if (countExportedBindings(allFiles) === beforeCount) break
  }

  for (const file of allFiles) {
    walkScopeStatements(file.body, file, createModuleFrame(file), state, true, 0)
  }

  finalizeEmittedHandlers(state)

  return {
    sanicEntryPointArray: state.entryPoints,
    sanicEntryPointSourceArray: state.entryPointSources,
    sanicBlueprintRegistrations: [...state.mountedBlueprints],
  }
}
