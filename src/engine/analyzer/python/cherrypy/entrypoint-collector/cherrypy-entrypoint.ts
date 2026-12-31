import * as Constant from '../../../../../util/constant'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'
import {
  CHERRYPY_HTTP_VERB_METHODS,
  CHERRYPY_IGNORED_PARAMS,
  CHERRYPY_PARAM_SOURCE_ATTR,
  CHERRYPY_REQUEST_SOURCE_ATTR,
  CHERRYPY_TAINT_TAG,
  getParamName,
  isCherryPyExposeCanonical,
  isCherryPyMethodDispatcherCanonical,
  isCherryPyModuleName,
  isCherryPyQuickstartCanonical,
  isCherryPyRequestCanonical,
  isCherryPyTreeMountCanonical,
  isValidCoordSpan,
  toRelativePosixPath,
  type CherryPySourceScopeEntry,
} from '../../../../../checker/taint/python/cherrypy-util'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const EntryPointClass = require('../../../common/entrypoint/entrypoint')

const MAX_AST_TRAVERSAL_DEPTH = 64
const MAX_INHERITANCE_DEPTH = 10
const MAX_CANONICAL_DEPTH = 16
const MIN_EXPORT_PASSES = 8

const FUNC_DEF_TYPE = 'FunctionDefinition'
const CLASS_DEF_TYPE = 'ClassDefinition'
const IDENTIFIER_TYPE = 'Identifier'
const MEMBER_ACCESS_TYPE = 'MemberAccess'
const CALL_EXPR_TYPE = 'CallExpression'
const VAR_DECL_TYPE = 'VariableDeclaration'
const ASSIGN_EXPR_TYPE = 'AssignmentExpression'
const IMPORT_EXPR_TYPE = 'ImportExpression'
const OBJECT_EXPR_TYPE = 'ObjectExpression'
const IF_STMT_TYPE = 'IfStatement'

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

interface FuncBinding {
  file: FileSymbols
  funcNode: AstNode
}

interface ClassFuncMember {
  kind: 'func'
  file: FileSymbols
  funcNode: AstNode
  decoratedExposed: boolean
}

type ClassFinalMember = ClassFuncMember | { kind: 'other' }

interface ClassRecord {
  key: string
  file: FileSymbols
  className: string
  node: AstNode
  superNodes: AstNode[]
  resolvedSupers: ClassRecord[]
  finalMembers: Map<string, ClassFinalMember>
}

interface FuncExposedRecord {
  file: FileSymbols
  funcNode: AstNode
  exposed: boolean
  decoratedExposed: boolean
}

interface FileSymbols {
  filename: string
  shortFileName: string
  body: AstNode[]
  topLevelFuncs: Map<string, AstNode[]>
  topLevelClasses: Map<string, AstNode[]>
  localFuncsByScope: WeakMap<AstNode, Map<string, AstNode[]>>
  localClassesByScope: WeakMap<AstNode, Map<string, AstNode[]>>
  exportedCherryPy: Map<string, string>
  exportedLocalImports: Map<string, LocalImportOrigin>
  exportedModuleImports: Map<string, string>
  exportedFuncs: Map<string, FuncBinding>
  exportedClasses: Map<string, ClassRecord>
  exportedInstances: Map<string, ClassRecord>
  exportedConfigDispatchers: Map<string, boolean>
}

interface ScopeFrame {
  parent: ScopeFrame | null
  cherryPyBindings: Map<string, string>
  localImportBindings: Map<string, LocalImportOrigin>
  moduleImportBindings: Map<string, string>
  funcBindings: Map<string, FuncBinding>
  classBindings: Map<string, ClassRecord>
  instanceBindings: Map<string, ClassRecord>
  configDispatcherBindings: Map<string, boolean>
  shadowedVars: Set<string>
  funcs: Map<string, AstNode[]>
  classes: Map<string, AstNode[]>
}

interface DeferredModuleFunc {
  file: FileSymbols
  funcNode: AstNode
  childFrame: ScopeFrame
}

interface ClassExposedDirective {
  kind: 'class' | 'method'
  value: boolean
  methodName?: string
}

interface CollectorState {
  entryPoints: EntryPoint[]
  entryPointSources: CherryPySourceScopeEntry[]
  cherryPyMounts: Set<string>
  seenEntryPoints: Set<string>
  seenSources: Set<string>
  filesByName: Map<string, FileSymbols>
  filesByModule: Map<string, FileSymbols[]>
  classRecordByNode: WeakMap<AstNode, ClassRecord>
  trackedClasses: Map<string, ClassRecord>
  mountedClassKeys: Set<string>
  methodDispatcherClassKeys: Set<string>
  mountedFuncKeys: Set<string>
  attachedToMountedFuncKeys: Set<string>
  classExposedOverrides: Map<string, boolean>
  methodExposedOverrides: Map<string, boolean>
  funcExposedRecords: Map<string, FuncExposedRecord>
  deferredModuleFuncs: DeferredModuleFunc[]
}

export interface CherryPyEntryPointResult {
  cherryPyEntryPointArray: EntryPoint[]
  cherryPyEntryPointSourceArray: CherryPySourceScopeEntry[]
  cherryPyMounts: string[]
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
 * Extracts a literal string value (rejecting Identifiers and dynamic expressions).
 * @param node AST argument node
 * @returns {string | null} Literal string value or null
 */
function extractLiteralString(node: any): string | null {
  if (node?.type === 'Literal' && typeof node.value === 'string') return node.value
  return null
}

/**
 * Extracts a Python boolean literal value (True -> true, False -> false, else null).
 * @param node AST expression node
 * @returns {boolean | null} Boolean value or null
 */
function extractBoolLiteral(node: any): boolean | null {
  if (node?.type === 'Literal' && typeof node.value === 'boolean') return node.value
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
 * Returns decorators attached to a FunctionDefinition or ClassDefinition node.
 * Checks both uast4py's _meta.decorators and top-level decorators.
 * @param node AST definition node
 * @returns {AstNode[]} Array of decorator AST nodes
 */
function getNodeDecorators(node: AstNode): AstNode[] {
  if (Array.isArray(node?._meta?.decorators) && node._meta.decorators.length > 0) {
    return node._meta.decorators
  }
  if (Array.isArray(node?.decorators) && node.decorators.length > 0) {
    return node.decorators
  }
  return []
}

/**
 * Extracts direct child statements for compound AST nodes.
 * Supports both uast4py's `alternative` and legacy `alternate` fields.
 * @param node Compound AST node
 * @returns {AstNode[]} Child statement or expression nodes
 */
function getChildStatements(node: AstNode): AstNode[] {
  if (!node || typeof node !== 'object') return []
  const children: AstNode[] = []
  if (Array.isArray(node.body)) children.push(...node.body)
  else if (node.body && typeof node.body === 'object') children.push(node.body as AstNode)
  if (node.consequent) children.push(node.consequent)
  const alt = node.alternative ?? node.alternate
  if (alt) children.push(alt)
  if (node.block) children.push(node.block)
  if (node.handler) children.push(node.handler)
  if (Array.isArray(node.handlers)) children.push(...node.handlers)
  if (node.finalizer) children.push(node.finalizer)
  if (Array.isArray(node.expressions)) children.push(...node.expressions)
  if (node.expression) children.push(node.expression)
  return children
}

/**
 * Returns direct statements inside a FunctionDefinition body, unwrapping uast4py's ScopedStatement.
 * @param funcNode FunctionDefinition AST node
 * @returns {AstNode[]} Statement list inside the function body
 */
function getFunctionBodyStatements(funcNode: AstNode): AstNode[] {
  const { body } = funcNode
  if (Array.isArray(body)) return body
  if (body && typeof body === 'object' && Array.isArray((body as AstNode).body)) {
    return (body as AstNode).body as AstNode[]
  }
  return getChildStatements(funcNode)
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
 * Creates an empty ScopeFrame with optional parent and hoisted definition maps.
 * @param parent Enclosing ScopeFrame or null for module root
 * @param funcs Hoisted FunctionDefinition map for this scope
 * @param classes Hoisted ClassDefinition map for this scope
 * @returns {ScopeFrame} Fresh ScopeFrame
 */
function createScopeFrame(
  parent: ScopeFrame | null,
  funcs: Map<string, AstNode[]> = new Map(),
  classes: Map<string, AstNode[]> = new Map()
): ScopeFrame {
  return {
    parent,
    cherryPyBindings: new Map(),
    localImportBindings: new Map(),
    moduleImportBindings: new Map(),
    funcBindings: new Map(),
    classBindings: new Map(),
    instanceBindings: new Map(),
    configDispatcherBindings: new Map(),
    shadowedVars: new Set(),
    funcs,
    classes,
  }
}

/**
 * Creates a shallow clone of a ScopeFrame so mutually exclusive branches stay isolated.
 * @param frame Base ScopeFrame to clone
 * @returns {ScopeFrame} Cloned ScopeFrame sharing parent link
 */
function cloneScopeFrame(frame: ScopeFrame): ScopeFrame {
  return {
    parent: frame.parent,
    cherryPyBindings: new Map(frame.cherryPyBindings),
    localImportBindings: new Map(frame.localImportBindings),
    moduleImportBindings: new Map(frame.moduleImportBindings),
    funcBindings: new Map(frame.funcBindings),
    classBindings: new Map(frame.classBindings),
    instanceBindings: new Map(frame.instanceBindings),
    configDispatcherBindings: new Map(frame.configDispatcherBindings),
    shadowedVars: new Set(frame.shadowedVars),
    funcs: frame.funcs,
    classes: frame.classes,
  }
}

/**
 * Clears all binding slots for a symbol name in the given frame.
 * @param frame Active ScopeFrame
 * @param name Identifier name
 * @returns {void}
 */
function clearFrameName(frame: ScopeFrame, name: string): void {
  frame.cherryPyBindings.delete(name)
  frame.localImportBindings.delete(name)
  frame.moduleImportBindings.delete(name)
  frame.funcBindings.delete(name)
  frame.classBindings.delete(name)
  frame.instanceBindings.delete(name)
  frame.configDispatcherBindings.delete(name)
  frame.shadowedVars.delete(name)
}

/**
 * Invalidates a binding name in the active frame so outer frames cannot leak through.
 * @param frame Active ScopeFrame
 * @param name Identifier name
 * @returns {void}
 */
function invalidateName(frame: ScopeFrame, name: string): void {
  clearFrameName(frame, name)
  frame.shadowedVars.add(name)
}

/**
 * Checks whether a single ScopeFrame owns any explicit binding or shadow for name.
 * @param frame ScopeFrame to inspect
 * @param name Identifier name
 * @returns {boolean} True when frame defines or invalidates name
 */
function frameOwnsName(frame: ScopeFrame, name: string): boolean {
  return (
    frame.cherryPyBindings.has(name) ||
    frame.localImportBindings.has(name) ||
    frame.moduleImportBindings.has(name) ||
    frame.funcBindings.has(name) ||
    frame.classBindings.has(name) ||
    frame.instanceBindings.has(name) ||
    frame.configDispatcherBindings.has(name) ||
    frame.shadowedVars.has(name)
  )
}

/**
 * Finds the innermost ScopeFrame that explicitly binds or invalidates name.
 * @param frame Starting ScopeFrame
 * @param name Identifier name
 * @returns {ScopeFrame | null} Owning frame or null
 */
function findOwningFrame(frame: ScopeFrame, name: string): ScopeFrame | null {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (frameOwnsName(cur, name)) return cur
    cur = cur.parent
  }
  return null
}

/**
 * Checks whether a `cherrypy` or `cherrypy.*` import is shadowed by a project-local file.
 * @param moduleName Imported module name
 * @param state Collector state containing filesByModule
 * @returns {boolean} True when a local module named `cherrypy` or matching submodule exists
 */
function isShadowedByLocalCherryPy(moduleName: string, state: CollectorState): boolean {
  if (state.filesByModule.has('cherrypy')) return true
  return moduleName.startsWith('cherrypy.') && state.filesByModule.has(moduleName)
}

/**
 * Records a sequential Python import declaration into the active ScopeFrame.
 * Refuses to classify project-local `cherrypy.py` or `cherrypy/` modules as the official package.
 * @param stmt Import VariableDeclaration AST node
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function recordFrameImport(stmt: AstNode, frame: ScopeFrame, state: CollectorState): void {
  const localName = stmt.id?.name
  if (typeof localName !== 'string' || !localName) return
  const fromValue = extractStringValue(stmt.init?.from)
  const importedName = extractStringValue(stmt.init?.imported)
  if (!importedName || importedName === '*') return

  clearFrameName(frame, localName)
  if (fromValue) {
    if (isCherryPyModuleName(fromValue) && !isShadowedByLocalCherryPy(fromValue, state)) {
      frame.cherryPyBindings.set(localName, `${fromValue}.${importedName}`)
    } else {
      frame.localImportBindings.set(localName, { fromModule: fromValue, importedName })
    }
    return
  }
  if (isCherryPyModuleName(importedName) && !isShadowedByLocalCherryPy(importedName, state)) {
    frame.cherryPyBindings.set(localName, importedName)
    if (localName === importedName && importedName.startsWith('cherrypy.')) {
      frame.cherryPyBindings.set('cherrypy', 'cherrypy')
    }
  } else {
    frame.moduleImportBindings.set(localName, importedName)
  }
}

/**
 * Resolves an Identifier or MemberAccess chain to a canonical cherrypy.* symbol using lexical frames.
 * Respects sequential re-imports, local shadowing, and enforces a strict depth limit.
 * @param node AST expression node
 * @param frame Active ScopeFrame
 * @param depth Current recursion depth
 * @returns {string | null} Canonical cherrypy symbol path or null
 */
function resolveCanonicalCherryPyName(node: any, frame: ScopeFrame, depth: number = 0): string | null {
  if (!node || typeof node !== 'object' || depth > MAX_CANONICAL_DEPTH) return null
  if (isNamedIdentifier(node)) {
    const owner = findOwningFrame(frame, node.name)
    return owner ? (owner.cherryPyBindings.get(node.name) ?? null) : null
  }
  if (node.type === MEMBER_ACCESS_TYPE && !node.computed) {
    const objCanonical = resolveCanonicalCherryPyName(node.object, frame, depth + 1)
    const propName = node.property?.name
    if (objCanonical && typeof propName === 'string') {
      return `${objCanonical}.${propName}`
    }
  }
  return null
}

/**
 * Adds CherryPy request receiver aliases derived from a name->canonical map.
 * @param bindings Map of local identifier name to canonical cherrypy symbol
 * @param receivers Output receiver path set
 * @returns {void}
 */
function addReceiversFromBindingMap(bindings: Map<string, string>, receivers: Set<string>): void {
  for (const [name, canonical] of bindings.entries()) {
    if (canonical === 'cherrypy') {
      receivers.add(`${name}.request`)
    } else if (isCherryPyRequestCanonical(canonical)) {
      receivers.add(name)
    }
  }
}

/**
 * Scans statements inside a function body for local CherryPy proxy imports.
 * Stops at nested function/class definitions so inner scopes stay isolated.
 * @param stmts Statement list inside a function body
 * @param state Collector state
 * @param receivers Output receiver path set
 * @param depth Current recursion depth
 * @returns {void}
 */
function collectLocalFuncRequestReceivers(
  stmts: AstNode[],
  state: CollectorState,
  receivers: Set<string>,
  depth: number = 0
): void {
  if (depth > MAX_AST_TRAVERSAL_DEPTH) return
  for (const stmt of stmts) {
    if (!stmt || typeof stmt !== 'object') continue
    if (stmt.type === FUNC_DEF_TYPE || stmt.type === CLASS_DEF_TYPE) continue
    const expr = stmt.type === 'ExpressionStatement' ? stmt.expression : stmt
    if (expr?.type === VAR_DECL_TYPE && expr.init?.type === IMPORT_EXPR_TYPE) {
      const tmpFrame = createScopeFrame(null)
      recordFrameImport(expr, tmpFrame, state)
      addReceiversFromBindingMap(tmpFrame.cherryPyBindings, receivers)
      continue
    }
    const children = getChildStatements(stmt)
    if (children.length > 0) collectLocalFuncRequestReceivers(children, state, receivers, depth + 1)
  }
}

/**
 * Collects effective request receiver paths for an exposed handler.
 * Uses call-time final module-level exports (skipping ordinary class namespaces)
 * plus any local CherryPy proxy imports inside the handler body.
 * @param file FileSymbols defining the handler
 * @param funcNode Handler FunctionDefinition AST node
 * @param state Collector state
 * @returns {string[]} Distinct dotted receiver paths (e.g. "cherrypy.request", "cp.request", "req")
 */
function collectHandlerRequestReceivers(file: FileSymbols, funcNode: AstNode, state: CollectorState): string[] {
  const receivers = new Set<string>()
  addReceiversFromBindingMap(file.exportedCherryPy, receivers)
  collectLocalFuncRequestReceivers(getFunctionBodyStatements(funcNode), state, receivers)
  return [...receivers]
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
      collectDirectScopeDefs(getFunctionBodyStatements(funcNode), innerFuncs, innerClasses, depth + 1)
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
 * Resolves a local module FileSymbols referenced by a module alias or `from pkg import mod` binding.
 * @param localName Local identifier name representing a module
 * @param frame Active ScopeFrame
 * @param file Owning FileSymbols
 * @param state Collector state
 * @returns {FileSymbols | null} Resolved target FileSymbols or null
 */
function resolveModuleBinding(
  localName: string,
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState
): FileSymbols | null {
  const owner = findOwningFrame(frame, localName)
  if (!owner) return null
  const modName = owner.moduleImportBindings.get(localName)
  if (modName) return resolveImportedModule(modName, file, state)
  const localImp = owner.localImportBindings.get(localName)
  if (!localImp) return null
  const combined = localImp.fromModule.endsWith('.')
    ? `${localImp.fromModule}${localImp.importedName}`
    : `${localImp.fromModule}.${localImp.importedName}`
  return resolveImportedModule(combined, file, state)
}

/**
 * Looks up a hoisted function definition across lexical frames when not explicitly bound/shadowed.
 * @param frame Starting ScopeFrame
 * @param name Function name
 * @returns {AstNode | null} Hoisted FunctionDefinition or null
 */
function lookupHoistedFunc(frame: ScopeFrame, name: string): AstNode | null {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (frameOwnsName(cur, name)) return null
    const found = cur.funcs.get(name)
    if (found && found.length > 0) return found[found.length - 1]
    cur = cur.parent
  }
  return null
}

/**
 * Looks up a hoisted class definition across lexical frames when not explicitly bound/shadowed.
 * @param frame Starting ScopeFrame
 * @param name Class name
 * @returns {AstNode | null} Hoisted ClassDefinition or null
 */
function lookupHoistedClass(frame: ScopeFrame, name: string): AstNode | null {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (frameOwnsName(cur, name)) return null
    const found = cur.classes.get(name)
    if (found && found.length > 0) return found[found.length - 1]
    cur = cur.parent
  }
  return null
}

/**
 * Creates a child ScopeFrame when entering a function body, marking parameters as local shadows.
 * @param parent Enclosing ScopeFrame
 * @param file Owning FileSymbols
 * @param funcNode FunctionDefinition AST node
 * @returns {ScopeFrame} Child function ScopeFrame
 */
function createFunctionFrame(parent: ScopeFrame, file: FileSymbols, funcNode: AstNode): ScopeFrame {
  const frame = createScopeFrame(
    parent,
    file.localFuncsByScope.get(funcNode) ?? new Map(),
    file.localClassesByScope.get(funcNode) ?? new Map()
  )
  const params = Array.isArray(funcNode.parameters) ? funcNode.parameters : []
  for (const param of params) {
    const paramName = getParamName(param)
    if (paramName) frame.shadowedVars.add(paramName)
  }
  return frame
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
 * Builds a unique key identifying a FunctionDefinition across files.
 * @param file Owning FileSymbols
 * @param funcNode FunctionDefinition AST node
 * @returns {string} Deterministic function key
 */
function buildFuncKey(file: FileSymbols, funcNode: AstNode): string {
  return `${file.shortFileName}::${funcNode.id?.name ?? ''}::${buildNodeLocKey(funcNode)}`
}

/**
 * Emits a CherryPy EntryPoint for a verified exposed handler function or method.
 * Fails closed when location coordinates are missing, non-finite, negative, or inverted.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param receiverType Optional class name for controller methods
 * @returns {void}
 */
function addCherryPyEntryPoint(
  state: CollectorState,
  file: FileSymbols,
  funcNode: AstNode,
  receiverType?: string
): void {
  const funcName = funcNode.id?.name
  const { loc } = funcNode
  if (
    typeof funcName !== 'string' ||
    !funcName ||
    !isValidCoordSpan(loc?.start?.line, loc?.start?.column, loc?.end?.line, loc?.end?.column)
  ) {
    return
  }
  const epKey = buildFuncKey(file, funcNode)
  if (state.seenEntryPoints.has(epKey)) return
  state.seenEntryPoints.add(epKey)

  const ep = new EntryPointClass(Constant.ENGIN_START_FUNCALL) as EntryPoint & {
    funcLocStart?: number
    funcLocEnd?: number
    funcColStart?: number
    funcColEnd?: number
  }
  ep.filePath = file.shortFileName
  ep.functionName = funcName
  ep.attribute = 'HTTP'
  ep.funcLocStart = loc.start.line
  ep.funcLocEnd = loc.end.line
  ep.funcColStart = loc.start.column
  ep.funcColEnd = loc.end.column
  if (receiverType) {
    ep.funcReceiverType = receiverType
  }
  state.entryPoints.push(ep)
}

/**
 * Emits a scoped CherryPy source rule with exact validated 4-coordinate FunctionDefinition span.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param sourcePath Parameter name or request receiver path
 * @param attribute Source attribute tag (cherrypy_param or cherrypy_request)
 * @returns {void}
 */
function addScopedCherryPySource(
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
    !funcName ||
    !sourcePath ||
    !isValidCoordSpan(locStart, locColumnStart, locEnd, locColumnEnd)
  ) {
    return
  }
  const srcKey = `${file.shortFileName}::${funcName}::${attribute}::${sourcePath}::${buildNodeLocKey(funcNode)}`
  if (state.seenSources.has(srcKey)) return
  state.seenSources.add(srcKey)

  state.entryPointSources.push({
    introPoint: Constant.ENGIN_START_FUNCALL,
    kind: CHERRYPY_TAINT_TAG,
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
 * Registers all non-self/cls handler parameters (including *args/**kwargs) and
 * call-time plus local cherrypy.request aliases for a verified entrypoint.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param receiverType Optional controller class name
 * @returns {void}
 */
function registerExposedHandler(
  state: CollectorState,
  file: FileSymbols,
  funcNode: AstNode,
  receiverType?: string
): void {
  addCherryPyEntryPoint(state, file, funcNode, receiverType)
  const params = Array.isArray(funcNode.parameters) ? funcNode.parameters : []
  for (const param of params) {
    const paramName = getParamName(param)
    if (!paramName || CHERRYPY_IGNORED_PARAMS.has(paramName)) continue
    addScopedCherryPySource(state, file, funcNode, paramName, CHERRYPY_PARAM_SOURCE_ATTR)
  }
  for (const receiver of collectHandlerRequestReceivers(file, funcNode, state)) {
    addScopedCherryPySource(state, file, funcNode, receiver, CHERRYPY_REQUEST_SOURCE_ATTR)
  }
}

/**
 * Detects whether a decorator node invokes cherrypy.expose (bare or called) in the active ScopeFrame.
 * @param decorator Decorator AST node
 * @param frame Active ScopeFrame at the decorated definition site
 * @returns {boolean} True when decorator resolves to cherrypy.expose
 */
function isExposeDecorator(decorator: AstNode, frame: ScopeFrame): boolean {
  if (!decorator || typeof decorator !== 'object') return false
  const target = decorator.type === CALL_EXPR_TYPE ? decorator.callee : decorator
  return isCherryPyExposeCanonical(resolveCanonicalCherryPyName(target, frame))
}

/**
 * Checks whether a class has effective `exposed = True` via direct override or frozen superclass chain.
 * An explicit `exposed = False` on a subclass stops inheritance from a base class.
 * @param record Starting ClassRecord
 * @param state Collector state
 * @param depth Current inheritance depth
 * @param visited Cycle guard set
 * @returns {boolean} True when class is effectively exposed
 */
function isClassEffectivelyExposed(
  record: ClassRecord,
  state: CollectorState,
  depth: number = 0,
  visited: Set<string> = new Set()
): boolean {
  if (depth > MAX_INHERITANCE_DEPTH || visited.has(record.key)) return false
  visited.add(record.key)
  const direct = state.classExposedOverrides.get(record.key)
  if (direct !== undefined) return direct
  return record.resolvedSupers.some((parent) => isClassEffectivelyExposed(parent, state, depth + 1, visited))
}

/**
 * Resolves the final effective member binding for a method name on a ClassRecord or its frozen supers.
 * Stops if a subclass explicitly overwrote the name with a non-function value.
 * @param record Starting ClassRecord
 * @param methodName Method name to search
 * @param depth Current inheritance depth
 * @param visited Cycle guard set
 * @returns {ClassFuncMember | null} Final effective method member or null
 */
function findEffectiveClassMethod(
  record: ClassRecord,
  methodName: string,
  depth: number = 0,
  visited: Set<string> = new Set()
): ClassFuncMember | null {
  if (depth > MAX_INHERITANCE_DEPTH || visited.has(record.key)) return null
  visited.add(record.key)
  const direct = record.finalMembers.get(methodName)
  if (direct) {
    return direct.kind === 'func' ? direct : null
  }
  for (const parent of record.resolvedSupers) {
    const found = findEffectiveClassMethod(parent, methodName, depth + 1, visited)
    if (found) return found
  }
  return null
}

/**
 * Resolves a class exported from a target file following local re-exports with cycle guards.
 * @param file Target FileSymbols
 * @param exportName Exported class name
 * @param state Collector state
 * @param visited Cycle guard set
 * @returns {ClassRecord | null} Resolved ClassRecord or null
 */
function resolveExportedClass(
  file: FileSymbols,
  exportName: string,
  state: CollectorState,
  visited: Set<string> = new Set()
): ClassRecord | null {
  const visitKey = `${file.filename}::cls::${exportName}`
  if (visited.has(visitKey)) return null
  visited.add(visitKey)
  const direct = file.exportedClasses.get(exportName)
  if (direct) return direct
  const localImp = file.exportedLocalImports.get(exportName)
  if (!localImp) return null
  const nextFile = resolveImportedModule(localImp.fromModule, file, state)
  return nextFile ? resolveExportedClass(nextFile, localImp.importedName, state, visited) : null
}

/**
 * Resolves a controller instance exported from a target file following local re-exports with cycle guards.
 * @param file Target FileSymbols
 * @param exportName Exported variable name
 * @param state Collector state
 * @param visited Cycle guard set
 * @returns {ClassRecord | null} Resolved ClassRecord of the instance or null
 */
function resolveExportedInstance(
  file: FileSymbols,
  exportName: string,
  state: CollectorState,
  visited: Set<string> = new Set()
): ClassRecord | null {
  const visitKey = `${file.filename}::inst::${exportName}`
  if (visited.has(visitKey)) return null
  visited.add(visitKey)
  const direct = file.exportedInstances.get(exportName)
  if (direct) return direct
  const localImp = file.exportedLocalImports.get(exportName)
  if (!localImp) return null
  const nextFile = resolveImportedModule(localImp.fromModule, file, state)
  return nextFile ? resolveExportedInstance(nextFile, localImp.importedName, state, visited) : null
}

/**
 * Resolves whether an exported config binding enables MethodDispatcher.
 * @param file Target FileSymbols
 * @param exportName Exported variable name
 * @param state Collector state
 * @param visited Cycle guard set
 * @returns {boolean} True when config binding enables MethodDispatcher
 */
function resolveExportedConfigDispatcher(
  file: FileSymbols,
  exportName: string,
  state: CollectorState,
  visited: Set<string> = new Set()
): boolean {
  const visitKey = `${file.filename}::cfg::${exportName}`
  if (visited.has(visitKey)) return false
  visited.add(visitKey)
  const direct = file.exportedConfigDispatchers.get(exportName)
  if (direct !== undefined) return direct
  const localImp = file.exportedLocalImports.get(exportName)
  if (!localImp) return false
  const nextFile = resolveImportedModule(localImp.fromModule, file, state)
  return nextFile ? resolveExportedConfigDispatcher(nextFile, localImp.importedName, state, visited) : false
}

/**
 * Resolves a function exported from a target file following local re-exports with cycle guards.
 * @param file Target FileSymbols
 * @param exportName Exported function name
 * @param state Collector state
 * @param visited Cycle guard set
 * @returns {FuncBinding | null} Resolved FuncBinding or null
 */
function resolveExportedFunc(
  file: FileSymbols,
  exportName: string,
  state: CollectorState,
  visited: Set<string> = new Set()
): FuncBinding | null {
  const visitKey = `${file.filename}::fn::${exportName}`
  if (visited.has(visitKey)) return null
  visited.add(visitKey)
  const direct = file.exportedFuncs.get(exportName)
  if (direct) return direct
  const localImp = file.exportedLocalImports.get(exportName)
  if (!localImp) return null
  const nextFile = resolveImportedModule(localImp.fromModule, file, state)
  return nextFile ? resolveExportedFunc(nextFile, localImp.importedName, state, visited) : null
}

/**
 * Resolves a class referenced by a single Identifier in the active ScopeFrame.
 * @param name Identifier name
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ClassRecord | null} Resolved ClassRecord or null
 */
function resolveClassByIdentifier(
  name: string,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ClassRecord | null {
  const owner = findOwningFrame(frame, name)
  if (!owner) {
    const hoisted = lookupHoistedClass(frame, name)
    return hoisted ? (state.classRecordByNode.get(hoisted) ?? null) : null
  }
  const bound = owner.classBindings.get(name)
  if (bound) return bound
  const localImp = owner.localImportBindings.get(name)
  const targetFile = localImp ? resolveImportedModule(localImp.fromModule, file, state) : null
  return targetFile ? resolveExportedClass(targetFile, localImp!.importedName, state) : null
}

/**
 * Resolves a ClassRecord referenced by an Identifier or simple MemberAccess in frame.
 * @param node AST expression node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ClassRecord | null} Resolved ClassRecord or null
 */
function resolveClassFromNode(
  node: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ClassRecord | null {
  if (!node || typeof node !== 'object') return null
  if (isNamedIdentifier(node)) return resolveClassByIdentifier(node.name, file, frame, state)
  if (!isSimpleMemberAccess(node)) return null
  const targetFile = resolveModuleBinding(node.object.name, frame, file, state)
  return targetFile ? resolveExportedClass(targetFile, node.property.name, state) : null
}

/**
 * Resolves a ClassRecord bound to a controller instance identifier.
 * @param name Local identifier name
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ClassRecord | null} Resolved controller ClassRecord or null
 */
function resolveInstanceByIdentifier(
  name: string,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ClassRecord | null {
  const owner = findOwningFrame(frame, name)
  if (!owner) return null
  const inst = owner.instanceBindings.get(name)
  if (inst) return inst
  const localImp = owner.localImportBindings.get(name)
  const targetFile = localImp ? resolveImportedModule(localImp.fromModule, file, state) : null
  return targetFile ? resolveExportedInstance(targetFile, localImp!.importedName, state) : null
}

/**
 * Resolves a ClassRecord represented by a controller instance or class expression.
 * Handles `root`, `mod.root`, `Root`, `Root()`, and `mod.Root()`.
 * @param node AST expression node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ClassRecord | null} Resolved controller ClassRecord or null
 */
function resolveControllerClass(
  node: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ClassRecord | null {
  if (!node || typeof node !== 'object') return null
  if (node.type === CALL_EXPR_TYPE && node.callee) {
    return resolveClassFromNode(node.callee, file, frame, state)
  }
  const directCls = resolveClassFromNode(node, file, frame, state)
  if (directCls) return directCls
  if (isNamedIdentifier(node)) return resolveInstanceByIdentifier(node.name, file, frame, state)
  if (!isSimpleMemberAccess(node)) return null
  const targetFile = resolveModuleBinding(node.object.name, frame, file, state)
  return targetFile ? resolveExportedInstance(targetFile, node.property.name, state) : null
}

/**
 * Resolves a function referenced by a single Identifier in the active ScopeFrame.
 * @param name Identifier name
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {FuncBinding | null} Resolved FuncBinding or null
 */
function resolveFuncByIdentifier(
  name: string,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): FuncBinding | null {
  const owner = findOwningFrame(frame, name)
  if (!owner) {
    const hoisted = lookupHoistedFunc(frame, name)
    return hoisted ? { file, funcNode: hoisted } : null
  }
  const bound = owner.funcBindings.get(name)
  if (bound) return bound
  const localImp = owner.localImportBindings.get(name)
  const targetFile = localImp ? resolveImportedModule(localImp.fromModule, file, state) : null
  return targetFile ? resolveExportedFunc(targetFile, localImp!.importedName, state) : null
}

/**
 * Resolves a FuncBinding referenced by an Identifier or simple MemberAccess in frame.
 * @param node AST expression node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {FuncBinding | null} Resolved FuncBinding or null
 */
function resolveFuncFromNode(
  node: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): FuncBinding | null {
  if (!node || typeof node !== 'object') return null
  if (isNamedIdentifier(node)) return resolveFuncByIdentifier(node.name, file, frame, state)
  if (!isSimpleMemberAccess(node)) return null
  const targetFile = resolveModuleBinding(node.object.name, frame, file, state)
  return targetFile ? resolveExportedFunc(targetFile, node.property.name, state) : null
}

/**
 * Checks strictly whether a single ObjectProperty represents `"request.dispatch": MethodDispatcher()`.
 * @param prop ObjectProperty AST node
 * @param frame Active ScopeFrame
 * @returns {boolean} True when key is literal `"request.dispatch"` and value instantiates MethodDispatcher
 */
function isMethodDispatcherProperty(prop: any, frame: ScopeFrame): boolean {
  if (!prop || typeof prop !== 'object') return false
  const key = extractLiteralString(prop.key)
  if (key !== 'request.dispatch') return false
  const val = prop.value
  return Boolean(
    val?.type === CALL_EXPR_TYPE &&
    val.callee &&
    isCherryPyMethodDispatcherCanonical(resolveCanonicalCherryPyName(val.callee, frame))
  )
}

/**
 * Resolves whether an Identifier or simple MemberAccess refers to a MethodDispatcher config.
 * @param node Identifier or MemberAccess AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {boolean} True when resolved config enables MethodDispatcher
 */
function resolveConfigDispatcherRef(node: any, file: FileSymbols, frame: ScopeFrame, state: CollectorState): boolean {
  if (isNamedIdentifier(node)) {
    const owner = findOwningFrame(frame, node.name)
    if (!owner) return false
    const localVal = owner.configDispatcherBindings.get(node.name)
    if (localVal !== undefined) return localVal
    const localImp = owner.localImportBindings.get(node.name)
    const targetFile = localImp ? resolveImportedModule(localImp.fromModule, file, state) : null
    return targetFile ? resolveExportedConfigDispatcher(targetFile, localImp!.importedName, state) : false
  }
  if (!isSimpleMemberAccess(node)) return false
  const targetFile = resolveModuleBinding(node.object.name, frame, file, state)
  return targetFile ? resolveExportedConfigDispatcher(targetFile, node.property.name, state) : false
}

/**
 * Checks whether a config AST expression (dict literal, variable, or alias) enables MethodDispatcher
 * strictly via the `"request.dispatch"` key.
 * @param node AST expression node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param depth Current recursion depth
 * @returns {boolean} True when MethodDispatcher is enabled under `request.dispatch`
 */
function configUsesMethodDispatcher(
  node: any,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  depth: number = 0
): boolean {
  if (!node || typeof node !== 'object' || depth > 16) return false
  if (isNamedIdentifier(node) || isSimpleMemberAccess(node)) {
    return resolveConfigDispatcherRef(node, file, frame, state)
  }
  if (node.type !== OBJECT_EXPR_TYPE || !Array.isArray(node.properties)) return false
  return node.properties.some(
    (prop: any) =>
      isMethodDispatcherProperty(prop, frame) ||
      (prop?.value?.type === OBJECT_EXPR_TYPE && configUsesMethodDispatcher(prop.value, file, frame, state, depth + 1))
  )
}

/**
 * Builds a ClassRecord with definition-time frozen resolvedSupers.
 * @param classNode ClassDefinition AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame at class definition site
 * @param state Collector state
 * @returns {ClassRecord | null} Created ClassRecord or null when unnamed
 */
function createFrozenClassRecord(
  classNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ClassRecord | null {
  const className = classNode.id?.name
  if (typeof className !== 'string' || !className) return null
  const superNodes = Array.isArray(classNode.supers) ? classNode.supers : []
  const resolvedSupers: ClassRecord[] = []
  for (const superNode of superNodes) {
    const resolved = resolveClassFromNode(superNode, file, frame, state)
    if (resolved) resolvedSupers.push(resolved)
  }
  const line = classNode.loc?.start?.line ?? 0
  const col = classNode.loc?.start?.column ?? 0
  const key = `${file.filename}::${className}::${line}:${col}`
  const existing = state.trackedClasses.get(key)
  if (existing) {
    existing.resolvedSupers = resolvedSupers
    state.classRecordByNode.set(classNode, existing)
    return existing
  }
  const record: ClassRecord = {
    key,
    file,
    className,
    node: classNode,
    superNodes,
    resolvedSupers,
    finalMembers: new Map(),
  }
  state.classRecordByNode.set(classNode, record)
  state.trackedClasses.set(key, record)
  return record
}

/**
 * Rebinds targetName to a class, instance, config dispatcher, or function alias derived from rhs.
 * @param targetName Assigned identifier name
 * @param rhs Identifier or simple MemberAccess RHS expression
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {boolean} True when rhs matched a tracked binding
 */
function assignAliasBinding(
  targetName: string,
  rhs: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): boolean {
  const classRec = resolveClassFromNode(rhs, file, frame, state)
  if (classRec) {
    clearFrameName(frame, targetName)
    frame.classBindings.set(targetName, classRec)
    return true
  }
  const instRec = resolveControllerClass(rhs, file, frame, state)
  if (instRec) {
    clearFrameName(frame, targetName)
    frame.instanceBindings.set(targetName, instRec)
    return true
  }
  const funcRec = resolveFuncFromNode(rhs, file, frame, state)
  if (funcRec) {
    clearFrameName(frame, targetName)
    frame.funcBindings.set(targetName, funcRec)
    return true
  }
  if (configUsesMethodDispatcher(rhs, file, frame, state)) {
    clearFrameName(frame, targetName)
    frame.configDispatcherBindings.set(targetName, true)
    return true
  }
  return false
}

/**
 * Updates frame bindings for a non-import VariableDeclaration or AssignmentExpression RHS.
 * @param targetName Assigned identifier name
 * @param rhs Assigned RHS AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function applyRhsBinding(
  targetName: string,
  rhs: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): void {
  if (rhs?.type === OBJECT_EXPR_TYPE) {
    clearFrameName(frame, targetName)
    frame.configDispatcherBindings.set(targetName, configUsesMethodDispatcher(rhs, file, frame, state))
    return
  }
  if (rhs?.type === CALL_EXPR_TYPE && rhs.callee) {
    const cls = resolveClassFromNode(rhs.callee, file, frame, state)
    if (cls) {
      clearFrameName(frame, targetName)
      frame.instanceBindings.set(targetName, cls)
    } else {
      invalidateName(frame, targetName)
    }
    return
  }
  const isAliasExpr = isNamedIdentifier(rhs) || isSimpleMemberAccess(rhs)
  if (isAliasExpr && assignAliasBinding(targetName, rhs!, file, frame, state)) return
  invalidateName(frame, targetName)
}

/**
 * Updates ScopeFrame bindings for an ImportExpression, VariableDeclaration, or AssignmentExpression.
 * Tracks class/instance/function/config aliases and invalidates reassigned names.
 * @param stmt Statement AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function processBindingAssignment(stmt: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  if (stmt.type === VAR_DECL_TYPE && stmt.init?.type === IMPORT_EXPR_TYPE) {
    recordFrameImport(stmt, frame, state)
    return
  }
  const isVarDecl = stmt.type === VAR_DECL_TYPE && isNamedIdentifier(stmt.id)
  if (!isVarDecl && !(stmt.type === ASSIGN_EXPR_TYPE && isNamedIdentifier(stmt.left))) return
  const targetName: string = isVarDecl ? stmt.id.name : stmt.left.name
  const rhs: AstNode | undefined = isVarDecl ? stmt.init : stmt.right
  applyRhsBinding(targetName, rhs, file, frame, state)
}

/**
 * Checks whether a mount/quickstart call matches `cherrypy.tree.mount` or `cherrypy.quickstart`.
 * @param callNode CallExpression AST node
 * @param frame Active ScopeFrame
 * @returns {boolean} True when callee is a CherryPy mount or quickstart call
 */
function isCherryPyMountCall(callNode: AstNode, frame: ScopeFrame): boolean {
  const canonical = resolveCanonicalCherryPyName(callNode.callee, frame)
  return isCherryPyTreeMountCanonical(canonical) || isCherryPyQuickstartCanonical(canonical)
}

/**
 * Handles `cherrypy.tree.mount(root, script_name, config)` and `cherrypy.quickstart(root, script_name, config)`.
 * Records mounted classes/functions, MethodDispatcher eligibility, and script names.
 * @param callNode CallExpression AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleMountCall(callNode: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  if (!isCherryPyMountCall(callNode, frame)) return
  const rootArg = extractCallArg(callNode, 0, 'root')
  if (!rootArg) return

  const scriptName = extractLiteralString(extractCallArg(callNode, 1, 'script_name'))
  const configArg = extractCallArg(callNode, 2, 'config')
  const usesMethodDispatcher = configArg ? configUsesMethodDispatcher(configArg, file, frame, state) : false

  const classRec = resolveControllerClass(rootArg, file, frame, state)
  if (classRec) {
    state.mountedClassKeys.add(classRec.key)
    if (usesMethodDispatcher) state.methodDispatcherClassKeys.add(classRec.key)
    if (scriptName) state.cherryPyMounts.add(scriptName)
    return
  }
  const funcMatch = resolveFuncFromNode(rootArg, file, frame, state)
  if (funcMatch) {
    state.mountedFuncKeys.add(buildFuncKey(funcMatch.file, funcMatch.funcNode))
    if (scriptName) state.cherryPyMounts.add(scriptName)
  }
}

/**
 * Applies an explicit `exposed = True/False` override to a target class, method, or function.
 * @param target LHS object expression before `.exposed`
 * @param boolVal Assigned boolean literal value
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function applyExposedOverride(
  target: AstNode,
  boolVal: boolean,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): void {
  if (target.type === MEMBER_ACCESS_TYPE && !target.computed && isNamedIdentifier(target.property)) {
    const ownerCls = resolveControllerClass(target.object, file, frame, state)
    if (ownerCls) state.methodExposedOverrides.set(`${ownerCls.key}::${target.property.name}`, boolVal)
    return
  }
  const targetCls = resolveControllerClass(target, file, frame, state)
  if (targetCls) {
    state.classExposedOverrides.set(targetCls.key, boolVal)
    return
  }
  const targetFunc = resolveFuncFromNode(target, file, frame, state)
  if (!targetFunc) return
  const fk = buildFuncKey(targetFunc.file, targetFunc.funcNode)
  const prev = state.funcExposedRecords.get(fk)
  state.funcExposedRecords.set(fk, {
    file: targetFunc.file,
    funcNode: targetFunc.funcNode,
    exposed: boolVal,
    decoratedExposed: prev?.decoratedExposed ?? false,
  })
}

/**
 * Updates exposed override state for a standalone function or class method.
 * Also tracks functions attached to a mounted controller object (e.g. `root.fn = fn_handler`).
 * @param expr AssignmentExpression AST node with MemberAccess LHS
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleMemberAssignment(expr: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  const { left, right } = expr
  if (left?.type !== MEMBER_ACCESS_TYPE || left.computed || !isNamedIdentifier(left.property)) return
  if (left.property.name !== 'exposed') {
    const ownerCls = resolveControllerClass(left.object, file, frame, state)
    const attachedFn = resolveFuncFromNode(right, file, frame, state)
    if (ownerCls && attachedFn && state.mountedClassKeys.has(ownerCls.key)) {
      state.attachedToMountedFuncKeys.add(buildFuncKey(attachedFn.file, attachedFn.funcNode))
    }
    return
  }
  const boolVal = extractBoolLiteral(right)
  if (boolVal === null || !left.object || typeof left.object !== 'object') return
  applyExposedOverride(left.object, boolVal, file, frame, state)
}

/**
 * Checks whether a class body member is `method.exposed = True/False` or bare `exposed = True/False`.
 * @param expr Candidate expression AST node
 * @returns {ClassExposedDirective | null} Parsed expose directive or null
 */
function parseClassBodyExposedDirective(expr: AstNode | undefined): ClassExposedDirective | null {
  if (!expr || expr.type !== ASSIGN_EXPR_TYPE) return null
  const boolVal = extractBoolLiteral(expr.right)
  if (boolVal === null) return null
  if (isNamedIdentifier(expr.left) && expr.left.name === 'exposed') {
    return { kind: 'class', value: boolVal }
  }
  if (
    expr.left?.type === MEMBER_ACCESS_TYPE &&
    !expr.left.computed &&
    expr.left.property?.type === IDENTIFIER_TYPE &&
    expr.left.property.name === 'exposed' &&
    isNamedIdentifier(expr.left.object)
  ) {
    return { kind: 'method', value: boolVal, methodName: expr.left.object.name }
  }
  return null
}

/**
 * Applies a class-body `exposed = True/False` or `method.exposed = True/False` directive to override maps.
 * @param directive Parsed class-body expose directive
 * @param classRecord Owning ClassRecord
 * @param state Collector state
 * @returns {void}
 */
function applyClassExposedDirective(
  directive: ClassExposedDirective,
  classRecord: ClassRecord,
  state: CollectorState
): void {
  if (directive.kind === 'class') {
    state.classExposedOverrides.set(classRecord.key, directive.value)
    return
  }
  if (directive.methodName) {
    state.methodExposedOverrides.set(`${classRecord.key}::${directive.methodName}`, directive.value)
  }
}

/**
 * Processes an expression or declaration member inside a class body.
 * Invalidates prior method bindings when reassigned to a non-function value.
 * @param member Class body statement AST node
 * @param classRecord Owning frozen ClassRecord
 * @param file Owning FileSymbols
 * @param classFrame Class-body ScopeFrame
 * @param state Collector state
 * @param recordState True when recording final members and exposed overrides
 * @returns {void}
 */
function visitClassBodyExprMember(
  member: AstNode,
  classRecord: ClassRecord,
  file: FileSymbols,
  classFrame: ScopeFrame,
  state: CollectorState,
  recordState: boolean
): void {
  const expr = member.type === 'ExpressionStatement' ? member.expression : member
  if (expr?.type !== VAR_DECL_TYPE && expr?.type !== ASSIGN_EXPR_TYPE) return
  const directive = parseClassBodyExposedDirective(expr)
  if (directive) {
    if (recordState) applyClassExposedDirective(directive, classRecord, state)
    return
  }
  if (recordState && expr.type === ASSIGN_EXPR_TYPE && isNamedIdentifier(expr.left)) {
    classRecord.finalMembers.set(expr.left.name, { kind: 'other' })
    state.methodExposedOverrides.delete(`${classRecord.key}::${expr.left.name}`)
  }
  processBindingAssignment(expr, file, classFrame, state)
}

/**
 * Processes a single member statement inside a class body with sequential shadowing semantics.
 * Last definition wins for same-name methods, invalidating earlier decorators.
 * @param member Class body statement AST node
 * @param classRecord Owning frozen ClassRecord
 * @param file Owning FileSymbols
 * @param classFrame Class-body ScopeFrame
 * @param state Collector state
 * @param recordState True when recording final members and exposed overrides
 * @returns {void}
 */
function visitClassBodyMember(
  member: AstNode,
  classRecord: ClassRecord,
  file: FileSymbols,
  classFrame: ScopeFrame,
  state: CollectorState,
  recordState: boolean
): void {
  if (member.type === FUNC_DEF_TYPE) {
    const decoratedExposed = getNodeDecorators(member).some((dec) => isExposeDecorator(dec, classFrame))
    const name = member.id?.name
    if (typeof name === 'string' && name) {
      if (recordState) {
        classRecord.finalMembers.set(name, { kind: 'func', file, funcNode: member, decoratedExposed })
        state.methodExposedOverrides.delete(`${classRecord.key}::${name}`)
      }
      clearFrameName(classFrame, name)
      classFrame.funcBindings.set(name, { file, funcNode: member })
    }
    return
  }
  if (member.type === CLASS_DEF_TYPE && typeof member.id?.name === 'string' && member.id.name) {
    const nestedRec = createFrozenClassRecord(member, file, classFrame, state)
    if (nestedRec) {
      if (recordState) classRecord.finalMembers.set(member.id.name, { kind: 'other' })
      clearFrameName(classFrame, member.id.name)
      classFrame.classBindings.set(member.id.name, nestedRec)
    }
    return
  }
  visitClassBodyExprMember(member, classRecord, file, classFrame, state, recordState)
}

/**
 * Walks class-body statements sequentially with an isolated classFrame.
 * @param classRecord Frozen ClassRecord
 * @param file Owning FileSymbols
 * @param outerFrame Enclosing ScopeFrame at class definition site
 * @param state Collector state
 * @param recordState True when recording final members and exposed overrides
 * @returns {void}
 */
function walkClassBody(
  classRecord: ClassRecord,
  file: FileSymbols,
  outerFrame: ScopeFrame,
  state: CollectorState,
  recordState: boolean
): void {
  if (recordState && getNodeDecorators(classRecord.node).some((dec) => isExposeDecorator(dec, outerFrame))) {
    state.classExposedOverrides.set(classRecord.key, true)
  }
  const classFrame = createScopeFrame(outerFrame)
  const members = Array.isArray(classRecord.node.body) ? classRecord.node.body : []
  for (const member of members) {
    if (member && typeof member === 'object') {
      visitClassBodyMember(member, classRecord, file, classFrame, state, recordState)
    }
  }
}

interface WalkOptions {
  recordState: boolean
  collectMounts: boolean
}

/**
 * Handles a FunctionDefinition statement during scope traversal.
 * @param stmt FunctionDefinition AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param depth Current recursion depth
 * @param options Walk mode flags
 * @param walkChild Recursive statement walker
 * @returns {void}
 */
function visitFunctionStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  depth: number,
  options: WalkOptions,
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => void
): void {
  if (options.recordState && getNodeDecorators(stmt).some((dec) => isExposeDecorator(dec, frame))) {
    state.funcExposedRecords.set(buildFuncKey(file, stmt), {
      file,
      funcNode: stmt,
      exposed: true,
      decoratedExposed: true,
    })
  }
  const name = stmt.id?.name
  if (typeof name === 'string' && name) {
    clearFrameName(frame, name)
    frame.funcBindings.set(name, { file, funcNode: stmt })
  }
  const childFrame = createFunctionFrame(frame, file, stmt)
  if ((options.recordState || options.collectMounts) && !frame.parent) {
    state.deferredModuleFuncs.push({ file, funcNode: stmt, childFrame })
    return
  }
  walkChild(getFunctionBodyStatements(stmt), childFrame, depth + 1)
}

/**
 * Handles a ClassDefinition statement during scope traversal.
 * @param stmt ClassDefinition AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param options Walk mode flags
 * @returns {void}
 */
function visitClassStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  options: WalkOptions
): void {
  const classRecord = createFrozenClassRecord(stmt, file, frame, state)
  if (!classRecord) return
  if (options.recordState) classRecord.finalMembers.clear()
  clearFrameName(frame, classRecord.className)
  frame.classBindings.set(classRecord.className, classRecord)
  walkClassBody(classRecord, file, frame, state, options.recordState)
}

/**
 * Dispatches binding updates, member exposed/attach assignments, and mount calls.
 * @param stmt Statement AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param options Walk mode flags
 * @returns {void}
 */
function visitNonDefStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  options: WalkOptions
): void {
  const expr = stmt.type === 'ExpressionStatement' ? stmt.expression : stmt
  if (expr?.type === VAR_DECL_TYPE || expr?.type === ASSIGN_EXPR_TYPE) {
    if (options.recordState && expr.type === ASSIGN_EXPR_TYPE && expr.left?.type === MEMBER_ACCESS_TYPE) {
      handleMemberAssignment(expr, file, frame, state)
      return
    }
    processBindingAssignment(expr, file, frame, state)
  } else if (options.collectMounts && expr?.type === CALL_EXPR_TYPE) {
    handleMountCall(expr, file, frame, state)
  }
}

/**
 * Conservatively merges `configDispatcherBindings` from two branches back into the parent frame.
 * Both true -> true; both false -> false; one true -> true (keep possible dispatcher path); else delete.
 * @param parentFrame Frame active before the IfStatement
 * @param thenFrame Resulting frame after consequent branch
 * @param elseFrame Resulting frame after alternative branch (or pre-branch parentFrame if no else)
 * @returns {void}
 */
function mergeIfConfigBindings(parentFrame: ScopeFrame, thenFrame: ScopeFrame, elseFrame: ScopeFrame): void {
  const keys = new Set<string>([
    ...parentFrame.configDispatcherBindings.keys(),
    ...thenFrame.configDispatcherBindings.keys(),
    ...elseFrame.configDispatcherBindings.keys(),
  ])
  for (const key of keys) {
    const thenVal = thenFrame.configDispatcherBindings.get(key)
    const elseVal = elseFrame.configDispatcherBindings.get(key)
    if (thenVal === true || elseVal === true) {
      parentFrame.configDispatcherBindings.set(key, true)
    } else if (thenVal === false && elseVal === false) {
      parentFrame.configDispatcherBindings.set(key, false)
    } else {
      parentFrame.configDispatcherBindings.delete(key)
    }
  }
}

/**
 * Walks an IfStatement with isolated cloned frames per branch so mutually exclusive
 * reassignments do not leak into each other, then merges dispatcher config bindings back.
 * @param stmt IfStatement AST node
 * @param walkChild Recursive statement walker
 * @param frame Pre-if ScopeFrame
 * @param depth Current recursion depth
 * @returns {void}
 */
function walkIfBranches(
  stmt: AstNode,
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => void,
  frame: ScopeFrame,
  depth: number
): void {
  const thenFrame = cloneScopeFrame(frame)
  if (stmt.consequent) {
    const consList = Array.isArray(stmt.consequent) ? stmt.consequent : [stmt.consequent]
    walkChild(consList, thenFrame, depth + 1)
  }
  const alt = stmt.alternative ?? stmt.alternate
  const elseFrame = alt ? cloneScopeFrame(frame) : frame
  if (alt) {
    const altList = Array.isArray(alt) ? alt : [alt]
    walkChild(altList, elseFrame, depth + 1)
  }
  mergeIfConfigBindings(frame, thenFrame, elseFrame)
}

/**
 * Recursively walks statements in a lexical scope to update bindings and collect CherryPy state.
 * @param stmts Statement list to walk
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param depth Current recursion depth
 * @param options Walk mode flags
 * @returns {void}
 */
function walkScopeStatements(
  stmts: AstNode[],
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  depth: number,
  options: WalkOptions
): void {
  if (depth > MAX_AST_TRAVERSAL_DEPTH) return
  const walkChild = (children: AstNode[], childFrame: ScopeFrame, nextDepth: number): void => {
    walkScopeStatements(children, file, childFrame, state, nextDepth, options)
  }
  for (const stmt of stmts) {
    if (!stmt || typeof stmt !== 'object') continue
    if (stmt.type === FUNC_DEF_TYPE) {
      visitFunctionStatement(stmt, file, frame, state, depth, options, walkChild)
      continue
    }
    if (stmt.type === CLASS_DEF_TYPE) {
      visitClassStatement(stmt, file, frame, state, options)
      continue
    }
    if (stmt.type === IF_STMT_TYPE) {
      walkIfBranches(stmt, walkChild, frame, depth)
      continue
    }
    visitNonDefStatement(stmt, file, frame, state, options)
    const children = getChildStatements(stmt)
    if (children.length > 0) walkChild(children, frame, depth + 1)
  }
}

/**
 * Drains deferred module-level function bodies after top-level initialization completes.
 * @param file Owning FileSymbols
 * @param state Collector state
 * @param options Walk mode flags
 * @returns {void}
 */
function runFilePassWithDeferred(file: FileSymbols, state: CollectorState, options: WalkOptions): void {
  state.deferredModuleFuncs = []
  const moduleFrame = createScopeFrame(null, file.topLevelFuncs, file.topLevelClasses)
  walkScopeStatements(file.body, file, moduleFrame, state, 0, options)
  for (const deferred of state.deferredModuleFuncs) {
    walkScopeStatements(
      getFunctionBodyStatements(deferred.funcNode),
      deferred.file,
      deferred.childFrame,
      state,
      1,
      options
    )
  }
}

/**
 * Checks whether a single method on a class is explicitly exposed (via decorator or `.exposed = True`)
 * and not revoked via `.exposed = False`.
 * @param classRecord Owning ClassRecord
 * @param methodName Method name
 * @param member Final resolved ClassFuncMember
 * @param state Collector state
 * @returns {boolean} True when exposed under default object dispatch
 */
function isObjectDispatchMethodExposed(
  classRecord: ClassRecord,
  methodName: string,
  member: ClassFuncMember,
  state: CollectorState
): boolean {
  const override = state.methodExposedOverrides.get(`${classRecord.key}::${methodName}`)
  if (override === false) return false
  if (override === true) {
    return state.mountedClassKeys.has(classRecord.key) || member.decoratedExposed
  }
  return member.decoratedExposed
}

/**
 * Emits object-dispatch exposed methods and jointly qualified MethodDispatcher HTTP verbs for one class.
 * HTTP verbs require BOTH effective class `exposed = True` AND `MethodDispatcher` mount config.
 * @param classRecord Tracked ClassRecord
 * @param state Collector state
 * @returns {void}
 */
function emitQualifiedClassMethods(classRecord: ClassRecord, state: CollectorState): void {
  for (const [methodName, member] of classRecord.finalMembers.entries()) {
    if (member.kind !== 'func') continue
    if (isObjectDispatchMethodExposed(classRecord, methodName, member, state)) {
      registerExposedHandler(state, member.file, member.funcNode, classRecord.className)
    }
  }
  if (!state.methodDispatcherClassKeys.has(classRecord.key)) return
  if (!isClassEffectivelyExposed(classRecord, state)) return
  // Per CherryPy MethodDispatcher semantics, dispatch checks `exposed` on the resource object,
  // not on individual uppercase HTTP verb methods. Callable check still excludes `GET = None`.
  for (const verb of CHERRYPY_HTTP_VERB_METHODS) {
    const member = findEffectiveClassMethod(classRecord, verb)
    if (member) {
      registerExposedHandler(state, member.file, member.funcNode, classRecord.className)
    }
  }
}

/**
 * Emits all qualified standalone functions, object-dispatch methods, and
 * jointly qualified MethodDispatcher HTTP verb handlers.
 * @param state Collector state
 * @returns {void}
 */
function emitAllQualifiedEntryPoints(state: CollectorState): void {
  for (const [fk, rec] of state.funcExposedRecords.entries()) {
    if (!rec.exposed) continue
    const isTrusted = state.mountedFuncKeys.has(fk) || state.attachedToMountedFuncKeys.has(fk) || rec.decoratedExposed
    if (isTrusted) registerExposedHandler(state, rec.file, rec.funcNode)
  }
  for (const classRecord of state.trackedClasses.values()) {
    emitQualifiedClassMethods(classRecord, state)
  }
}

/**
 * Serializes a ClassRecord's transitive superclass chain with cycle and depth guards.
 * @param supers Direct resolved superclass records
 * @param depth Current recursion depth
 * @param visited Cycle guard set of ClassRecord keys
 * @returns {string} Deterministic chain representation
 */
function serializeSuperChain(supers: ClassRecord[], depth: number = 0, visited: Set<string> = new Set()): string {
  if (depth > MAX_INHERITANCE_DEPTH || supers.length === 0) return ''
  return supers
    .map((sup) => {
      if (visited.has(sup.key)) return `${sup.key}:<cycle>`
      const nextVisited = new Set(visited)
      nextVisited.add(sup.key)
      const nested = serializeSuperChain(sup.resolvedSupers, depth + 1, nextVisited)
      return nested ? `${sup.key}(${nested})` : sup.key
    })
    .join(',')
}

/**
 * Computes a deterministic snapshot signature of a file's exported bindings for convergence checks.
 * @param file FileSymbols to summarize
 * @returns {string} Serialized signature string
 */
function buildExportSignature(file: FileSymbols): string {
  const cp = [...file.exportedCherryPy.entries()].sort().map(([k, v]) => `cp:${k}=${v}`)
  const loc = [...file.exportedLocalImports.entries()]
    .sort()
    .map(([k, v]) => `l:${k}=${v.fromModule}.${v.importedName}`)
  const mod = [...file.exportedModuleImports.entries()].sort().map(([k, v]) => `m:${k}=${v}`)
  const fn = [...file.exportedFuncs.entries()]
    .sort()
    .map(([k, v]) => `f:${k}=${v.file.shortFileName}:${buildNodeLocKey(v.funcNode)}`)
  const cls = [...file.exportedClasses.entries()]
    .sort()
    .map(([k, v]) => `k:${k}=${v.key}:${serializeSuperChain(v.resolvedSupers)}`)
  const inst = [...file.exportedInstances.entries()].sort().map(([k, v]) => `i:${k}=${v.key}`)
  const cfg = [...file.exportedConfigDispatchers.entries()].sort().map(([k, v]) => `d:${k}=${v}`)
  return [...cp, ...loc, ...mod, ...fn, ...cls, ...inst, ...cfg].join('|')
}

/**
 * Runs one convergence pass populating module-level exported bindings across all files.
 * @param files Indexed FileSymbols list
 * @param state Collector state
 * @returns {boolean} True when any file's export signature changed
 */
function runSingleExportPass(files: FileSymbols[], state: CollectorState): boolean {
  let changed = false
  for (const file of files) {
    const prevSig = buildExportSignature(file)
    const moduleFrame = createScopeFrame(null, file.topLevelFuncs, file.topLevelClasses)
    walkScopeStatements(file.body, file, moduleFrame, state, 0, { recordState: false, collectMounts: false })
    file.exportedCherryPy = moduleFrame.cherryPyBindings
    file.exportedLocalImports = moduleFrame.localImportBindings
    file.exportedModuleImports = moduleFrame.moduleImportBindings
    file.exportedFuncs = moduleFrame.funcBindings
    file.exportedClasses = moduleFrame.classBindings
    file.exportedInstances = moduleFrame.instanceBindings
    file.exportedConfigDispatchers = moduleFrame.configDispatcherBindings
    if (buildExportSignature(file) !== prevSig) changed = true
  }
  return changed
}

/**
 * Indexes a single Python file AST into FileSymbols.
 * @param filename Absolute or map key filename
 * @param ast Root CompileUnit AST node
 * @param baseDir Project root directory
 * @param state Collector state
 * @returns {FileSymbols} Indexed FileSymbols
 */
function indexFileSymbols(filename: string, ast: AstNode, baseDir: string, state: CollectorState): FileSymbols {
  const body = Array.isArray(ast?.body) ? ast.body : []
  const shortFileName = toRelativePosixPath(filename, baseDir)
  const topLevelFuncs = new Map<string, AstNode[]>()
  const topLevelClasses = new Map<string, AstNode[]>()
  collectDirectScopeDefs(body, topLevelFuncs, topLevelClasses, 0)

  const localFuncsByScope = new WeakMap<AstNode, Map<string, AstNode[]>>()
  const localClassesByScope = new WeakMap<AstNode, Map<string, AstNode[]>>()
  indexNestedScopes(topLevelFuncs, localFuncsByScope, localClassesByScope, 0)

  const file: FileSymbols = {
    filename,
    shortFileName,
    body,
    topLevelFuncs,
    topLevelClasses,
    localFuncsByScope,
    localClassesByScope,
    exportedCherryPy: new Map(),
    exportedLocalImports: new Map(),
    exportedModuleImports: new Map(),
    exportedFuncs: new Map(),
    exportedClasses: new Map(),
    exportedInstances: new Map(),
    exportedConfigDispatchers: new Map(),
  }

  const modName = normalizeModulePath(shortFileName)
  const modList = state.filesByModule.get(modName)
  if (modList) modList.push(file)
  else state.filesByModule.set(modName, [file])
  state.filesByName.set(filename, file)
  return file
}

/**
 * Collects CherryPy web framework entrypoints and scoped taint sources.
 * Uses bounded fixed-point export convergence, joint MethodDispatcher + exposed qualification,
 * and final effective method/override resolution.
 * @param filenameAstObj Map of filename to parsed Python UAST node
 * @param dir Project root directory
 * @returns {CherryPyEntryPointResult} Collected entrypoints, scoped source rules, and mount paths
 */
export function findCherryPyEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string): CherryPyEntryPointResult {
  const state: CollectorState = {
    entryPoints: [],
    entryPointSources: [],
    cherryPyMounts: new Set(),
    seenEntryPoints: new Set(),
    seenSources: new Set(),
    filesByName: new Map(),
    filesByModule: new Map(),
    classRecordByNode: new WeakMap(),
    trackedClasses: new Map(),
    mountedClassKeys: new Set(),
    methodDispatcherClassKeys: new Set(),
    mountedFuncKeys: new Set(),
    attachedToMountedFuncKeys: new Set(),
    classExposedOverrides: new Map(),
    methodExposedOverrides: new Map(),
    funcExposedRecords: new Map(),
    deferredModuleFuncs: [],
  }

  const files: FileSymbols[] = []
  for (const [filename, ast] of Object.entries(filenameAstObj || {})) {
    if (!ast || typeof ast !== 'object') continue
    files.push(indexFileSymbols(filename, ast, dir, state))
  }

  const maxExportPasses = Math.max(files.length + 2, MIN_EXPORT_PASSES)
  const seenSnapshots = new Set<string>()
  for (let pass = 0; pass < maxExportPasses; pass++) {
    const changed = runSingleExportPass(files, state)
    const snapshot = files.map((file) => `${file.shortFileName}#${buildExportSignature(file)}`).join(';;')
    if (!changed || seenSnapshots.has(snapshot)) break
    seenSnapshots.add(snapshot)
  }

  for (const file of files) {
    runFilePassWithDeferred(file, state, { recordState: false, collectMounts: true })
  }
  for (const file of files) {
    runFilePassWithDeferred(file, state, { recordState: true, collectMounts: false })
  }
  emitAllQualifiedEntryPoints(state)

  return {
    cherryPyEntryPointArray: state.entryPoints,
    cherryPyEntryPointSourceArray: state.entryPointSources,
    cherryPyMounts: [...state.cherryPyMounts],
  }
}
