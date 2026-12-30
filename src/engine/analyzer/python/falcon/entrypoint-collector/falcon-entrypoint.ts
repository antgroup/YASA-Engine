import * as Constant from '../../../../../util/constant'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'
import {
  FALCON_MIDDLEWARE_METHODS,
  FALCON_PATH_PARAM_SOURCE_ATTR,
  FALCON_REQUEST_SOURCE_ATTR,
  FALCON_TAINT_TAG,
  extractUriPathParams,
  getParamName,
  isFalconAppCanonical,
  isFalconModuleName,
  matchesFalconResponderMethod,
  toRelativePosixPath,
  type FalconSourceScopeEntry,
} from '../../../../../checker/taint/python/falcon-util'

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
  falconMap: Map<string, string>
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

type BindingKind = 'app' | 'instance'
type ClassKind = 'app' | 'none'
type HandlerRole = 'responder' | 'middleware' | 'sink'

interface ResolvedBinding {
  kind: BindingKind
  classRecord?: ClassRecord
}

interface PendingHandlerReg {
  file: FileSymbols
  funcNode: AstNode
  role: HandlerRole
  pathParams: Set<string>
  receiverType?: string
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
  bindings: Map<string, ResolvedBinding>
  shadowedVars: Set<string>
  funcs: Map<string, AstNode[]>
  classes: Map<string, AstNode[]>
  activeFuncs: Map<string, AstNode>
  activeClasses: Map<string, AstNode>
}

interface CollectorState {
  entryPoints: EntryPoint[]
  entryPointSources: FalconSourceScopeEntry[]
  seenEntryPoints: Set<string>
  seenSources: Set<string>
  filesByName: Map<string, FileSymbols>
  filesByModule: Map<string, FileSymbols[]>
  classByFileAndName: Map<string, ClassRecord>
  classKindCache: Map<string, ClassKind>
  classDefShadowedImports: WeakMap<AstNode, Set<string>>
  pendingHandlers: PendingHandlerReg[]
}

export interface FalconEntryPointResult {
  falconEntryPointArray: EntryPoint[]
  falconEntryPointSourceArray: FalconSourceScopeEntry[]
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
 * Extracts a literal string value, rejecting Identifiers and dynamic expressions.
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
    if (isFalconModuleName(fromValue)) {
      info.falconMap.set(localName, `${fromValue}.${importedName}`)
    } else {
      info.localImports.set(localName, { fromModule: fromValue, importedName })
    }
    return
  }

  if (isFalconModuleName(importedName)) {
    info.falconMap.set(localName, importedName)
    if (localName === importedName && importedName.startsWith('falcon.')) {
      info.falconMap.set('falcon', 'falcon')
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
    falconMap: new Map(),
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
 * Resolves an Identifier or MemberAccess chain to a canonical falcon.* symbol.
 * @param node AST expression node
 * @param falconMap File falcon import map
 * @returns {string | null} Canonical falcon symbol path or null
 */
function resolveCanonicalFalconName(node: any, falconMap: Map<string, string>): string | null {
  if (!node || typeof node !== 'object') return null
  if (isNamedIdentifier(node)) {
    return falconMap.get(node.name) || null
  }
  if (node.type === MEMBER_ACCESS_TYPE) {
    const objCanonical = resolveCanonicalFalconName(node.object, falconMap)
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
 * Indexes nested function scopes so factory-local handlers and classes resolve lexically.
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
 * Checks whether a variable or imported symbol has been shadowed by any local binding, class, or function.
 * @param frame Active ScopeFrame
 * @param name Symbol or variable name
 * @returns {boolean} True when shadowed in any enclosing frame
 */
function isImportShadowed(frame: ScopeFrame, name: string): boolean {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (
      cur.shadowedVars.has(name) ||
      cur.activeClasses.has(name) ||
      cur.activeFuncs.has(name) ||
      cur.bindings.has(name)
    ) {
      return true
    }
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
  if (!isSimpleMemberAccess(node) || isImportShadowed(frame, node.object.name)) return null
  const modName = file.importInfo.moduleImports.get(node.object.name)
  if (!modName) return null
  const targetFile = resolveImportedModule(modName, file, state)
  if (!targetFile) return null
  return resolveClassRecordByName(targetFile, node.property.name, state)
}

/**
 * Creates a module-level ScopeFrame for a FileSymbols instance.
 * @param file Target FileSymbols
 * @returns {ScopeFrame} Fresh module ScopeFrame
 */
function createModuleFrame(file: FileSymbols): ScopeFrame {
  return {
    parent: null,
    bindings: new Map(),
    shadowedVars: new Set(),
    funcs: file.topLevelFuncs,
    classes: file.topLevelClasses,
    activeFuncs: new Map(),
    activeClasses: new Map(),
  }
}

/**
 * Collects all symbol names currently shadowed in the lexical frame chain (vars, bindings, classes, funcs).
 * @param frame Active ScopeFrame
 * @returns {Set<string>} Set of shadowed symbol names at this program point
 */
function collectShadowedNames(frame: ScopeFrame): Set<string> {
  const names = new Set<string>()
  let cur: ScopeFrame | null = frame
  while (cur) {
    for (const k of cur.shadowedVars) names.add(k)
    for (const k of cur.bindings.keys()) names.add(k)
    for (const k of cur.activeClasses.keys()) names.add(k)
    for (const k of cur.activeFuncs.keys()) names.add(k)
    cur = cur.parent
  }
  return names
}

/**
 * Checks whether a superclass node directly references an unshadowed Falcon App/API import.
 * @param superNode Base class AST node
 * @param record Subclass ClassRecord
 * @param shadowedAtDef Names shadowed at class-definition time
 * @returns {boolean} True when superNode resolves to a Falcon App/API class without local shadowing
 */
function isUnshadowedFalconAppSuper(
  superNode: AstNode,
  record: ClassRecord,
  shadowedAtDef: Set<string> | undefined
): boolean {
  const rootName = getRootIdentifierName(superNode)
  if (rootName && shadowedAtDef?.has(rootName)) {
    return false
  }
  return isFalconAppCanonical(resolveCanonicalFalconName(superNode, record.importInfo.falconMap))
}

/**
 * Determines whether a ClassRecord transitively inherits from Falcon App/API.
 * Respects shadowing recorded at class-definition time before resolving Falcon import provenance.
 * @param record ClassRecord to classify
 * @param state Collector state
 * @param depth Current inheritance traversal depth
 * @param visited Cycle guard set
 * @returns {ClassKind} Falcon class kind
 */
function getFalconClassKind(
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
  const shadowedAtDef = state.classDefShadowedImports.get(record.node)
  for (const superNode of record.superNodes) {
    if (isUnshadowedFalconAppSuper(superNode, record, shadowedAtDef)) {
      state.classKindCache.set(record.key, 'app')
      return 'app'
    }
    if (!ownerFile) continue
    const parentRecord = resolveClassNode(superNode, ownerFile, createModuleFrame(ownerFile), state)
    if (parentRecord && getFalconClassKind(parentRecord, state, depth + 1, visited) === 'app') {
      state.classKindCache.set(record.key, 'app')
      return 'app'
    }
  }
  state.classKindCache.set(record.key, 'none')
  return 'none'
}

/**
 * Resolves whether an Identifier or MemberAccess refers to a tracked app or class instance.
 * @param node Receiver expression node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ResolvedBinding | null} Binding kind and optional ClassRecord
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
 * Evaluates whether a CallExpression constructs a Falcon app or a local class instance.
 * Checks local shadowing (vars, bindings, classes, functions) before Falcon import provenance.
 * @param expr CallExpression AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ResolvedBinding | null} Resolved binding or null
 */
function classifyFalconCall(
  expr: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ResolvedBinding | null {
  const rootName = getRootIdentifierName(expr.callee)
  if (!rootName || !isImportShadowed(frame, rootName)) {
    const canonical = resolveCanonicalFalconName(expr.callee, file.importInfo.falconMap)
    if (isFalconAppCanonical(canonical)) {
      return { kind: 'app' }
    }
  }
  const clsRecord = resolveClassNode(expr.callee, file, frame, state)
  if (!clsRecord) return null
  if (getFalconClassKind(clsRecord, state) === 'app') {
    return { kind: 'app' }
  }
  return { kind: 'instance', classRecord: clsRecord }
}

/**
 * Evaluates whether an expression yields a Falcon app or tracked class instance.
 * @param expr RHS expression AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ResolvedBinding | null} Resolved binding or null
 */
function classifyFalconExpression(
  expr: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ResolvedBinding | null {
  if (!expr || typeof expr !== 'object') return null
  if (expr.type === CALL_EXPR_TYPE && expr.callee) {
    return classifyFalconCall(expr, file, frame, state)
  }
  if (isNamedIdentifier(expr) || isSimpleMemberAccess(expr)) {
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
 * @param attribute Falcon source attribute tag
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
    kind: FALCON_TAINT_TAG,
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
 * Registers taint source entries for a Falcon responder, middleware, or sink handler.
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
  const startIndex = role !== 'sink' && isSelfOrClsParam(params[0]) ? 1 : 0
  const effectiveParams = params.slice(startIndex)
  if (effectiveParams.length === 0) return

  const reqName = getParamName(effectiveParams[0])
  if (reqName) {
    addScopedSource(state, file, funcNode, reqName, FALCON_REQUEST_SOURCE_ATTR)
  }
  if (role !== 'responder' || pathParams.size === 0) return

  for (let i = 2; i < effectiveParams.length; i++) {
    const paramName = getParamName(effectiveParams[i])
    if (paramName && pathParams.has(paramName)) {
      addScopedSource(state, file, funcNode, paramName, FALCON_PATH_PARAM_SOURCE_ATTR)
    }
  }
}

/**
 * Emits a deduplicated Falcon EntryPoint and its scoped parameter taint sources.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param role Handler classification
 * @param pathParams Extracted URI path parameter names
 * @param receiverType Optional class name for class method handlers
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
 * Extracts a keyword-only argument from a CallExpression.
 * @param callNode CallExpression AST node
 * @param keywordName Keyword argument name
 * @returns {AstNode | undefined} Matched keyword value AST node, or undefined when omitted
 */
function extractKeywordArg(callNode: AstNode, keywordName: string): AstNode | undefined {
  const args = Array.isArray(callNode.arguments) ? callNode.arguments : []
  for (const arg of args) {
    if (arg?.type === VAR_DECL_TYPE && arg.id?.name === keywordName) {
      return arg.init ?? undefined
    }
  }
  return undefined
}

/**
 * Resolves the optional suffix parameter of app.add_route(..., suffix=...).
 * Fails closed when suffix is a dynamic non-literal expression.
 * @param callNode CallExpression for app.add_route
 * @returns {{ valid: boolean; suffix: string | null }} Parsed suffix descriptor
 */
function extractSuffixOption(callNode: AstNode): { valid: boolean; suffix: string | null } {
  const suffixArg = extractKeywordArg(callNode, 'suffix')
  if (!suffixArg) return { valid: true, suffix: null }
  if (
    suffixArg.type === 'Literal' &&
    (suffixArg.value === null || (suffixArg.value === '...' && suffixArg.literalType === null))
  ) {
    return { valid: true, suffix: null }
  }
  if (isNamedIdentifier(suffixArg) && suffixArg.name === 'None') return { valid: true, suffix: null }
  const lit = extractLiteralString(suffixArg)
  if (lit !== null) return { valid: true, suffix: lit.length > 0 ? lit : null }
  return { valid: false, suffix: null }
}

/**
 * Resolves a class instance expression (inline call or tracked variable/import) to its ClassRecord.
 * @param argNode Argument expression AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ClassRecord | null} Resolved ClassRecord or null
 */
function resolveInstanceClassRecord(
  argNode: AstNode | null | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ClassRecord | null {
  if (!argNode || typeof argNode !== 'object') return null
  if (argNode.type === CALL_EXPR_TYPE && argNode.callee) {
    const clsRecord = resolveClassNode(argNode.callee, file, frame, state)
    if (!clsRecord || getFalconClassKind(clsRecord, state) === 'app') return null
    return clsRecord
  }
  const binding = resolveRefBinding(argNode, file, frame, state)
  return binding?.kind === 'instance' && binding.classRecord ? binding.classRecord : null
}

/**
 * Extracts ClassRecord values from a single middleware object or a list/tuple of middleware objects.
 * @param argNode Middleware argument AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ClassRecord[]} Resolved middleware ClassRecords
 */
function extractMiddlewareClassRecords(
  argNode: AstNode | null | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ClassRecord[] {
  if (!argNode || typeof argNode !== 'object') return []
  if (argNode.type === 'TupleExpression' || argNode.type === 'ArrayExpression') {
    const elems = Array.isArray(argNode.elements) ? argNode.elements : []
    return elems.flatMap((elem) => extractMiddlewareClassRecords(elem, file, frame, state))
  }
  if (argNode.type === 'ObjectExpression' && Array.isArray(argNode.properties)) {
    return argNode.properties.flatMap((prop) => extractMiddlewareClassRecords(prop?.value, file, frame, state))
  }
  const single = resolveInstanceClassRecord(argNode, file, frame, state)
  return single ? [single] : []
}

/**
 * Walks a class and its resolvable base classes to queue matching methods, honoring subclass overrides.
 * Uses the actual defining class file and AST location for cross-file inherited methods.
 * @param rootRecord Instantiated subclass ClassRecord
 * @param matcher Predicate selecting responder or middleware method names
 * @param role Handler classification
 * @param pathParams Extracted URI template path parameters
 * @param state Collector state
 * @returns {void}
 */
function collectClassMethodsWithInheritance(
  rootRecord: ClassRecord,
  matcher: (methodName: string) => boolean,
  role: HandlerRole,
  pathParams: Set<string>,
  state: CollectorState
): void {
  const visited = new Set<string>()
  const seenMethods = new Set<string>()

  const visit = (record: ClassRecord, depth: number): void => {
    if (depth > MAX_INHERITANCE_DEPTH || visited.has(record.key)) return
    visited.add(record.key)
    const ownerFile = state.filesByName.get(record.filename)
    if (!ownerFile) return
    const classBody = Array.isArray(record.node.body) ? record.node.body : []
    for (const member of classBody) {
      const name = member?.id?.name
      if (member?.type === FUNC_DEF_TYPE && typeof name === 'string' && matcher(name) && !seenMethods.has(name)) {
        seenMethods.add(name)
        state.pendingHandlers.push({
          file: ownerFile,
          funcNode: member,
          role,
          pathParams,
          receiverType: rootRecord.className,
        })
      }
    }
    for (const superNode of record.superNodes) {
      const parentRecord = resolveClassNode(superNode, ownerFile, createModuleFrame(ownerFile), state)
      if (parentRecord) visit(parentRecord, depth + 1)
    }
  }

  visit(rootRecord, 0)
}

/**
 * Queues responder methods on a Falcon resource class (including inherited methods) matching the optional suffix.
 * @param record ClassRecord for the resource class
 * @param pathParams Extracted URI template path parameters
 * @param suffix Optional literal route suffix
 * @param state Collector state
 * @returns {void}
 */
function registerResourceMethods(
  record: ClassRecord,
  pathParams: Set<string>,
  suffix: string | null,
  state: CollectorState
): void {
  collectClassMethodsWithInheritance(
    record,
    (name) => matchesFalconResponderMethod(name, suffix),
    'responder',
    pathParams,
    state
  )
}

/**
 * Queues inbound middleware methods (process_request, process_resource) including inherited methods.
 * Excludes process_response because it handles outbound response state.
 * @param record ClassRecord for the middleware class
 * @param state Collector state
 * @returns {void}
 */
function registerMiddlewareMethods(record: ClassRecord, state: CollectorState): void {
  collectClassMethodsWithInheritance(
    record,
    (name) => FALCON_MIDDLEWARE_METHODS.has(name),
    'middleware',
    new Set(),
    state
  )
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
 * Resolves a sink function reference (Identifier or module.func) respecting lexical shadowing.
 * @param node Sink function reference AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {{ file: FileSymbols; funcNode: AstNode } | null} Unique resolved function or null
 */
function resolveSinkTarget(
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
  if (!isSimpleMemberAccess(node) || isImportShadowed(frame, node.object.name)) return null
  const modName = file.importInfo.moduleImports.get(node.object.name)
  return modName ? resolveImportedHandler(modName, node.property.name, file, state) : null
}

/**
 * Handles middleware=[...] arguments passed to falcon.App(...) / falcon.asgi.App(...) constructors.
 * @param callNode Constructor CallExpression AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleAppConstructorMiddleware(
  callNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): void {
  const mwArg = extractKeywordArg(callNode, 'middleware')
  if (!mwArg) return
  for (const record of extractMiddlewareClassRecords(mwArg, file, frame, state)) {
    registerMiddlewareMethods(record, state)
  }
}

/**
 * Handles app.add_route(uri_template, resource, suffix=...) calls.
 * @param callNode CallExpression AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleAddRouteCall(callNode: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  const uriNode = extractCallArg(callNode, 0, 'uri_template')
  const resourceNode = extractCallArg(callNode, 1, 'resource')
  if (!resourceNode) return
  const suffixOption = extractSuffixOption(callNode)
  if (!suffixOption.valid) return
  const resRecord = resolveInstanceClassRecord(resourceNode, file, frame, state)
  if (!resRecord) return
  const pathParams = extractUriPathParams(extractLiteralString(uriNode))
  registerResourceMethods(resRecord, pathParams, suffixOption.suffix, state)
}

/**
 * Handles app.add_sink(sink_fn, prefix=...) calls.
 * @param callNode CallExpression AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleAddSinkCall(callNode: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  const sinkArg = extractCallArg(callNode, 0, 'sink')
  const target = resolveSinkTarget(sinkArg, file, frame, state)
  if (!target) return
  state.pendingHandlers.push({
    file: target.file,
    funcNode: target.funcNode,
    role: 'sink',
    pathParams: new Set(),
  })
}

/**
 * Handles app.add_middleware(middleware) calls.
 * @param callNode CallExpression AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleAddMiddlewareCall(callNode: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  const mwArg = extractCallArg(callNode, 0, 'middleware')
  if (!mwArg) return
  for (const record of extractMiddlewareClassRecords(mwArg, file, frame, state)) {
    registerMiddlewareMethods(record, state)
  }
}

/**
 * Handles imperative Falcon app registration calls (add_route, add_sink, add_middleware).
 * @param callNode CallExpression AST node
 * @param file Current FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleImperativeCall(callNode: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  if (callNode.callee?.type !== MEMBER_ACCESS_TYPE) return
  const methodName = callNode.callee.property?.name
  if (typeof methodName !== 'string') return
  const receiverBinding = resolveRefBinding(callNode.callee.object, file, frame, state)
  if (receiverBinding?.kind !== 'app') return

  if (methodName === 'add_route') {
    handleAddRouteCall(callNode, file, frame, state)
  } else if (methodName === 'add_sink') {
    handleAddSinkCall(callNode, file, frame, state)
  } else if (methodName === 'add_middleware') {
    handleAddMiddlewareCall(callNode, file, frame, state)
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

  const resolved = classifyFalconExpression(rhs, file, frame, state)
  if (!resolved) {
    invalidateBinding(frame, lhsName)
    tryBindFuncOrClassAlias(lhsName, rhs, frame)
    if (!frame.parent) {
      file.exportedBindings.delete(lhsName)
    }
    return
  }
  frame.activeFuncs.delete(lhsName)
  frame.activeClasses.delete(lhsName)
  setBinding(frame, lhsName, resolved)
  if (!frame.parent) {
    file.exportedBindings.set(lhsName, resolved)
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
  const childFrame: ScopeFrame = {
    parent: parentFrame,
    bindings: new Map(),
    shadowedVars: new Set(),
    funcs: file.localFuncsByScope.get(funcNode) ?? new Map(),
    classes: file.localClassesByScope.get(funcNode) ?? new Map(),
    activeFuncs: new Map(),
    activeClasses: new Map(),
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
  const rhs = stmt.type === ASSIGN_EXPR_TYPE ? stmt.right : stmt.init
  const isNewApp =
    collectHandlers && rhs?.type === CALL_EXPR_TYPE && classifyFalconCall(rhs, file, frame, state)?.kind === 'app'
  if (isNewApp) {
    handleAppConstructorMiddleware(rhs, file, frame, state)
  }
  handleBindingAssignment(stmt, file, frame, state)
  if (collectHandlers && rhs?.type === CALL_EXPR_TYPE && !isNewApp) {
    handleImperativeCall(rhs, file, frame, state)
  }
}

/**
 * Updates active lexical definitions for a function or class declaration and walks function bodies.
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
  if (stmt.type === CLASS_DEF_TYPE) {
    state.classDefShadowedImports.set(stmt, collectShadowedNames(frame))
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
    handleDefStatement(stmt, file, frame, state, depth, recurse)
    return
  }
  const children = getChildStatements(stmt)
  if (children.length > 0) recurse(children, frame, depth + 1)
}

/**
 * Walks statements in a lexical scope to track bindings and Falcon registrations.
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
 * Merges duplicate pending registrations per handler and unions extracted URI path params.
 * @param state Collector state containing pending handler registrations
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
  }
  state.filesByName.set(filename, fileSymbols)

  const modName = normalizeModulePath(shortFileName)
  const list = state.filesByModule.get(modName)
  if (list) list.push(fileSymbols)
  else state.filesByModule.set(modName, [fileSymbols])

  return fileSymbols
}

/**
 * Counts total exported module-level bindings across all indexed files.
 * @param files Indexed FileSymbols list
 * @returns {number} Sum of exported bindings
 */
function countExportedBindings(files: FileSymbols[]): number {
  return files.reduce((sum, f) => sum + f.exportedBindings.size, 0)
}

/**
 * Finds Falcon WSGI/ASGI entrypoints and scoped request/path taint sources across parsed Python files.
 * @param filenameAstObj Map of absolute Python file paths to CompileUnit AST nodes
 * @param dir Project root directory
 * @returns {FalconEntryPointResult} Collected Falcon entrypoints and scoped sources
 */
export function findFalconEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string): FalconEntryPointResult {
  const state: CollectorState = {
    entryPoints: [],
    entryPointSources: [],
    seenEntryPoints: new Set(),
    seenSources: new Set(),
    filesByName: new Map(),
    filesByModule: new Map(),
    classByFileAndName: new Map(),
    classKindCache: new Map(),
    classDefShadowedImports: new WeakMap(),
    pendingHandlers: [],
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
    falconEntryPointArray: state.entryPoints,
    falconEntryPointSourceArray: state.entryPointSources,
  }
}
