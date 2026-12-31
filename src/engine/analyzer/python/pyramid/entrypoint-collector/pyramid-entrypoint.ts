import * as Constant from '../../../../../util/constant'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'
import {
  PYRAMID_REQUEST_SOURCE_ATTR,
  PYRAMID_TAINT_TAG,
  getParamName,
  isPyramidConfiguratorCanonical,
  isPyramidModuleName,
  isPyramidViewConfigCanonical,
  toRelativePosixPath,
  type PyramidSourceScopeEntry,
} from '../../../../../checker/taint/python/pyramid-util'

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

interface ClassRecord {
  key: string
  file: FileSymbols
  className: string
  node: AstNode
  superNodes: AstNode[]
  resolvedSupers: ClassRecord[]
}

interface FileSymbols {
  filename: string
  shortFileName: string
  body: AstNode[]
  topLevelFuncs: Map<string, AstNode[]>
  topLevelClasses: Map<string, AstNode[]>
  localFuncsByScope: WeakMap<AstNode, Map<string, AstNode[]>>
  localClassesByScope: WeakMap<AstNode, Map<string, AstNode[]>>
  exportedPyramid: Map<string, string>
  exportedLocalImports: Map<string, LocalImportOrigin>
  exportedModuleImports: Map<string, string>
  exportedConfigs: Set<string>
  exportedFuncs: Map<string, FuncBinding>
  exportedClasses: Map<string, ClassRecord>
}

interface ScopeFrame {
  parent: ScopeFrame | null
  pyramidBindings: Map<string, string>
  localImportBindings: Map<string, LocalImportOrigin>
  moduleImportBindings: Map<string, string>
  configBindings: Set<string>
  funcBindings: Map<string, FuncBinding>
  classBindings: Map<string, ClassRecord>
  shadowedVars: Set<string>
  funcs: Map<string, AstNode[]>
  classes: Map<string, AstNode[]>
}

interface DeferredModuleFunc {
  file: FileSymbols
  funcNode: AstNode
  childFrame: ScopeFrame
}

interface CollectorState {
  entryPoints: EntryPoint[]
  entryPointSources: PyramidSourceScopeEntry[]
  pyramidRoutes: Set<string>
  seenEntryPoints: Set<string>
  seenSources: Set<string>
  filesByName: Map<string, FileSymbols>
  filesByModule: Map<string, FileSymbols[]>
  classRecordByNode: WeakMap<AstNode, ClassRecord>
  deferredModuleFuncs: DeferredModuleFunc[]
}

export interface PyramidEntryPointResult {
  pyramidEntryPointArray: EntryPoint[]
  pyramidEntryPointSourceArray: PyramidSourceScopeEntry[]
  pyramidRoutes: string[]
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
 * @param node Compound AST node
 * @returns {AstNode[]} Child statement or expression nodes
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
    pyramidBindings: new Map(),
    localImportBindings: new Map(),
    moduleImportBindings: new Map(),
    configBindings: new Set(),
    funcBindings: new Map(),
    classBindings: new Map(),
    shadowedVars: new Set(),
    funcs,
    classes,
  }
}

/**
 * Clears all binding slots for a symbol name in the given frame.
 * @param frame Active ScopeFrame
 * @param name Identifier name
 * @returns {void}
 */
function clearFrameName(frame: ScopeFrame, name: string): void {
  frame.pyramidBindings.delete(name)
  frame.localImportBindings.delete(name)
  frame.moduleImportBindings.delete(name)
  frame.configBindings.delete(name)
  frame.funcBindings.delete(name)
  frame.classBindings.delete(name)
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
    frame.pyramidBindings.has(name) ||
    frame.localImportBindings.has(name) ||
    frame.moduleImportBindings.has(name) ||
    frame.configBindings.has(name) ||
    frame.funcBindings.has(name) ||
    frame.classBindings.has(name) ||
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
 * Records a sequential Python import declaration into the active ScopeFrame.
 * Replaces any previous binding or shadow with the exact new import origin.
 * @param stmt Import VariableDeclaration AST node
 * @param frame Active ScopeFrame
 * @returns {void}
 */
function recordFrameImport(stmt: AstNode, frame: ScopeFrame): void {
  const localName = stmt.id?.name
  if (typeof localName !== 'string' || !localName) return
  const fromValue = extractStringValue(stmt.init?.from)
  const importedName = extractStringValue(stmt.init?.imported)
  if (!importedName || importedName === '*') return

  clearFrameName(frame, localName)
  if (fromValue) {
    if (isPyramidModuleName(fromValue)) {
      frame.pyramidBindings.set(localName, `${fromValue}.${importedName}`)
    } else {
      frame.localImportBindings.set(localName, { fromModule: fromValue, importedName })
    }
    return
  }
  if (isPyramidModuleName(importedName)) {
    frame.pyramidBindings.set(localName, importedName)
    if (localName === importedName && importedName.startsWith('pyramid.')) {
      frame.pyramidBindings.set('pyramid', 'pyramid')
    }
  } else {
    frame.moduleImportBindings.set(localName, importedName)
  }
}

/**
 * Resolves an Identifier or MemberAccess chain to a canonical pyramid.* symbol using lexical frames.
 * Respects sequential re-imports, local shadowing, and enforces a strict depth limit.
 * @param node AST expression node
 * @param frame Active ScopeFrame
 * @param depth Current recursion depth
 * @returns {string | null} Canonical pyramid symbol path or null
 */
function resolveCanonicalPyramidName(node: any, frame: ScopeFrame, depth: number = 0): string | null {
  if (!node || typeof node !== 'object' || depth > MAX_CANONICAL_DEPTH) return null
  if (isNamedIdentifier(node)) {
    const owner = findOwningFrame(frame, node.name)
    return owner ? (owner.pyramidBindings.get(node.name) ?? null) : null
  }
  if (node.type === MEMBER_ACCESS_TYPE && !node.computed) {
    const objCanonical = resolveCanonicalPyramidName(node.object, frame, depth + 1)
    const propName = node.property?.name
    if (objCanonical && typeof propName === 'string') {
      return `${objCanonical}.${propName}`
    }
  }
  return null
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
 * Emits a Pyramid EntryPoint for a verified view function or class method.
 * Fails closed when location coordinates are missing.
 * @param state Collector state
 * @param file FileSymbols owning the view function
 * @param funcNode FunctionDefinition AST node
 * @param receiverType Optional class name for class-based views
 * @returns {void}
 */
function addPyramidEntryPoint(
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
    typeof loc?.start?.line !== 'number' ||
    typeof loc?.end?.line !== 'number' ||
    typeof loc?.start?.column !== 'number' ||
    typeof loc?.end?.column !== 'number'
  ) {
    return
  }
  const epKey = `${file.shortFileName}::${funcName}::${buildNodeLocKey(funcNode)}`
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
 * Emits a scoped Pyramid request source rule with exact 4-coordinate FunctionDefinition span.
 * @param state Collector state
 * @param file FileSymbols owning the view function
 * @param funcNode FunctionDefinition AST node
 * @param receiverPath Request receiver path (e.g. "request", "req", "self.request")
 * @returns {void}
 */
function addScopedRequestSource(
  state: CollectorState,
  file: FileSymbols,
  funcNode: AstNode,
  receiverPath: string
): void {
  const funcName = funcNode.id?.name
  const locStart = funcNode.loc?.start?.line
  const locEnd = funcNode.loc?.end?.line
  const locColumnStart = funcNode.loc?.start?.column
  const locColumnEnd = funcNode.loc?.end?.column
  if (
    typeof funcName !== 'string' ||
    !funcName ||
    !receiverPath ||
    typeof locStart !== 'number' ||
    typeof locEnd !== 'number' ||
    typeof locColumnStart !== 'number' ||
    typeof locColumnEnd !== 'number'
  ) {
    return
  }
  const srcKey = `${file.shortFileName}::${funcName}::${receiverPath}::${buildNodeLocKey(funcNode)}`
  if (state.seenSources.has(srcKey)) return
  state.seenSources.add(srcKey)

  state.entryPointSources.push({
    introPoint: Constant.ENGIN_START_FUNCALL,
    kind: PYRAMID_TAINT_TAG,
    path: receiverPath,
    scopeFunc: funcName,
    scopeFile: file.shortFileName,
    attribute: PYRAMID_REQUEST_SOURCE_ATTR,
    locStart,
    locEnd,
    locColumnStart,
    locColumnEnd,
  })
}

/**
 * Detects whether a decorator node invokes pyramid.view.view_config in the active ScopeFrame.
 * @param decorator Decorator AST node
 * @param frame Active ScopeFrame at the decorated definition site
 * @returns {AstNode | null} The decorator call/ref node when matched, else null
 */
function matchViewConfigDecorator(decorator: AstNode, frame: ScopeFrame): AstNode | null {
  if (!decorator || typeof decorator !== 'object') return null
  const target = decorator.type === CALL_EXPR_TYPE ? decorator.callee : decorator
  const canonical = resolveCanonicalPyramidName(target, frame)
  return isPyramidViewConfigCanonical(canonical) ? decorator : null
}

/**
 * Checks whether a FunctionDefinition carries a @staticmethod decorator.
 * @param node FunctionDefinition AST node
 * @returns {boolean} True when decorated with @staticmethod
 */
function isStaticMethod(node: AstNode): boolean {
  return getNodeDecorators(node).some((dec) => {
    const target = dec?.type === CALL_EXPR_TYPE ? dec.callee : dec
    return isNamedIdentifier(target) && target.name === 'staticmethod'
  })
}

/**
 * Extracts the synthetic self identifier name inserted by uast4py for instance methods.
 * @param methodNode Method FunctionDefinition AST node
 * @returns {string} Self identifier name (defaults to 'self')
 */
function getMethodSelfName(methodNode: AstNode): string {
  for (const stmt of getFunctionBodyStatements(methodNode)) {
    if (stmt?.type === VAR_DECL_TYPE && stmt.init?.type === 'ThisExpression' && isNamedIdentifier(stmt.id)) {
      return stmt.id.name
    }
  }
  return 'self'
}

/**
 * Resolves the request parameter name following Pyramid's request-only callable rule.
 * Filters out varargs, kwargs, and keyword-only parameters; handles optional default parameters.
 * @param params Parameter AST node array
 * @returns {string | null} Request parameter identifier name or null
 */
function resolveRequestParamName(params: AstNode[]): string | null {
  const positional = params.filter((param) => {
    if (!param || param.variableParam === true) return false
    const kind = param._meta?.parameterKind
    return kind !== 'keyword_only' && kind !== 'var_keyword' && kind !== 'var_positional'
  })
  if (positional.length === 0) return null
  const requiredCount = positional.filter((p) => p.init === null || p.init === undefined).length
  if (requiredCount === 1 || (requiredCount === 0 && positional.length === 1)) {
    return getParamName(positional[0])
  }
  return positional.length >= 2 ? getParamName(positional[1]) : getParamName(positional[0])
}

/**
 * Checks whether a target node is a static `self.<attr>` MemberAccess and returns its attr name.
 * @param target Assignment target AST node
 * @param selfName Synthetic self identifier name
 * @returns {string | null} Attribute name or null
 */
function getSelfAttrTargetName(target: AstNode | undefined, selfName: string): string | null {
  if (target?.type !== MEMBER_ACCESS_TYPE || target.computed) return null
  if (target.object?.type !== IDENTIFIER_TYPE || target.object.name !== selfName) return null
  return isNamedIdentifier(target.property) ? target.property.name : null
}

/**
 * Mutates a set membership flag based on whether the RHS still holds the request parameter.
 * @param targetSet Set of active request aliases or `self.<attr>` names
 * @param name Key to add or remove
 * @param isRequest True when RHS aliases the original request parameter
 * @returns {void}
 */
function setRequestMembership(targetSet: Set<string>, name: string, isRequest: boolean): void {
  if (isRequest) targetSet.add(name)
  else targetSet.delete(name)
}

/**
 * Applies a single statement inside `__init__` to sequential request-attribute tracking state.
 * @param stmt Statement AST node inside `__init__`
 * @param selfName Synthetic self identifier name
 * @param reqAliases Active identifiers currently holding the original request parameter
 * @param attrMap Set of self.<attr> names currently holding the request object
 * @returns {void}
 */
function stepInitRequestState(stmt: AstNode, selfName: string, reqAliases: Set<string>, attrMap: Set<string>): void {
  const expr = stmt?.type === 'ExpressionStatement' ? stmt.expression : stmt
  const isAssign = expr?.type === ASSIGN_EXPR_TYPE
  const isVarDecl = expr?.type === VAR_DECL_TYPE
  if (!isAssign && !isVarDecl) return
  const target = isAssign ? expr.left : expr.id
  const rhs = isAssign ? expr.right : expr.init
  if (isVarDecl && rhs?.type === 'ThisExpression') return

  const rhsIsReq = isNamedIdentifier(rhs) && reqAliases.has(rhs.name)
  if (isNamedIdentifier(target)) {
    setRequestMembership(reqAliases, target.name, rhsIsReq)
    return
  }
  const attrName = getSelfAttrTargetName(target, selfName)
  if (attrName) setRequestMembership(attrMap, attrName, rhsIsReq)
}

/**
 * Collects attribute names still holding the request parameter at the end of __init__.
 * Tracks sequential reassignments so `self.request = request; self.request = SafeRequest()` yields [].
 * @param initNode __init__ FunctionDefinition AST node
 * @param selfName Synthetic self identifier name
 * @returns {string[]} Dotted self.<attr> receiver paths holding the request object
 */
function extractRequestAttrsFromInit(initNode: AstNode, selfName: string): string[] {
  const params = Array.isArray(initNode.parameters) ? initNode.parameters : []
  const reqParamName = resolveRequestParamName(params)
  if (!reqParamName) return []
  const reqAliases = new Set<string>([reqParamName])
  const attrMap = new Set<string>()
  for (const stmt of getFunctionBodyStatements(initNode)) {
    stepInitRequestState(stmt, selfName, reqAliases, attrMap)
  }
  return [...attrMap].map((attr) => `${selfName}.${attr}`)
}

/**
 * Checks whether an AST FunctionDefinition is uast4py's synthetic empty `__init__` placeholder
 * emitted for classes without an explicit constructor (0 params and empty body with no `self` decl).
 * @param methodNode Candidate `__init__` FunctionDefinition node
 * @returns {boolean} True when synthetic placeholder
 */
function isSyntheticEmptyInit(methodNode: AstNode): boolean {
  const params = Array.isArray(methodNode.parameters) ? methodNode.parameters : []
  return params.length === 0 && getFunctionBodyStatements(methodNode).length === 0
}

/**
 * Finds the direct method FunctionDefinition with the given name inside a ClassDefinition body.
 * Skips uast4py's synthetic empty `__init__` placeholder so inheritance resolves base constructors.
 * @param classNode ClassDefinition AST node
 * @param methodName Method name to search
 * @returns {AstNode | null} Matched FunctionDefinition or null
 */
function findDirectClassMethod(classNode: AstNode, methodName: string): AstNode | null {
  const members = Array.isArray(classNode.body) ? classNode.body : []
  for (const member of members) {
    if (member?.type !== FUNC_DEF_TYPE || member.id?.name !== methodName) continue
    if (methodName === '__init__' && isSyntheticEmptyInit(member)) continue
    return member
  }
  return null
}

/**
 * Finds a method on a ClassRecord or its definition-time frozen resolvedSupers chain.
 * @param record Starting ClassRecord
 * @param methodName Method name to resolve
 * @param depth Current inheritance depth
 * @param visited Cycle guard set
 * @returns {{ owner: ClassRecord; methodNode: AstNode } | null} Found method or null
 */
function findClassMethodRecursive(
  record: ClassRecord,
  methodName: string,
  depth: number = 0,
  visited: Set<string> = new Set()
): { owner: ClassRecord; methodNode: AstNode } | null {
  if (depth > MAX_INHERITANCE_DEPTH || visited.has(record.key)) return null
  visited.add(record.key)
  const direct = findDirectClassMethod(record.node, methodName)
  if (direct) return { owner: record, methodNode: direct }
  for (const parent of record.resolvedSupers) {
    const found = findClassMethodRecursive(parent, methodName, depth + 1, visited)
    if (found) return found
  }
  return null
}

/**
 * Discovers request receiver paths for a Pyramid class-based view method.
 * For normal instance methods, uses only validated __init__ request-attribute mappings
 * (never unconditionally tainting extra method parameters). For @staticmethod, uses Pyramid's
 * callable parameter convention.
 * @param classRecord Owning ClassRecord
 * @param methodNode Method FunctionDefinition AST node
 * @returns {string[]} Request receiver paths (e.g. ["self.request"], ["request"])
 */
function resolveClassMethodRequestReceivers(classRecord: ClassRecord, methodNode: AstNode): string[] {
  const params = Array.isArray(methodNode.parameters) ? methodNode.parameters : []
  if (isStaticMethod(methodNode)) {
    const paramName = resolveRequestParamName(params)
    return paramName ? [paramName] : []
  }

  const initMatch = findClassMethodRecursive(classRecord, '__init__')
  const methodSelfName = getMethodSelfName(methodNode)
  if (!initMatch) {
    const hasUnresolvedSuper = classRecord.superNodes.length > classRecord.resolvedSupers.length
    return hasUnresolvedSuper ? [`${methodSelfName}.request`] : []
  }
  const initSelfName = getMethodSelfName(initMatch.methodNode)
  const attrs = extractRequestAttrsFromInit(initMatch.methodNode, initSelfName)
  return attrs
    .map((attr) => attr.split('.').slice(1).join('.'))
    .filter((prop) => prop.length > 0)
    .map((prop) => `${methodSelfName}.${prop}`)
}

/**
 * Registers a standalone function view entrypoint and its scoped request source.
 * @param state Collector state
 * @param file Owning FileSymbols
 * @param funcNode FunctionDefinition AST node
 * @returns {void}
 */
function registerFuncView(state: CollectorState, file: FileSymbols, funcNode: AstNode): void {
  addPyramidEntryPoint(state, file, funcNode)
  const params = Array.isArray(funcNode.parameters) ? funcNode.parameters : []
  const reqParam = resolveRequestParamName(params)
  if (reqParam) addScopedRequestSource(state, file, funcNode, reqParam)
}

/**
 * Registers a class-based view method entrypoint and its scoped request sources.
 * @param state Collector state
 * @param classRecord ClassRecord representing the registered view class
 * @param ownerFile FileSymbols where the method is defined
 * @param methodNode Method FunctionDefinition AST node
 * @returns {void}
 */
function registerClassViewMethod(
  state: CollectorState,
  classRecord: ClassRecord,
  ownerFile: FileSymbols,
  methodNode: AstNode
): void {
  addPyramidEntryPoint(state, ownerFile, methodNode, classRecord.className)
  for (const receiver of resolveClassMethodRequestReceivers(classRecord, methodNode)) {
    addScopedRequestSource(state, ownerFile, methodNode, receiver)
  }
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
 * Resolves a function exported from a target file following local re-exports with cycle guards.
 * Respects final module invalidations (e.g. `detail = None`).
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
 * Resolves whether an exported name in a target file is a Configurator instance.
 * @param file Target FileSymbols
 * @param exportName Exported variable name
 * @param state Collector state
 * @param visited Cycle guard set
 * @returns {boolean} True when name resolves to a Configurator binding
 */
function resolveExportedConfig(
  file: FileSymbols,
  exportName: string,
  state: CollectorState,
  visited: Set<string> = new Set()
): boolean {
  const visitKey = `${file.filename}::cfg::${exportName}`
  if (visited.has(visitKey)) return false
  visited.add(visitKey)
  if (file.exportedConfigs.has(exportName)) return true
  const localImp = file.exportedLocalImports.get(exportName)
  if (!localImp) return false
  const nextFile = resolveImportedModule(localImp.fromModule, file, state)
  return nextFile ? resolveExportedConfig(nextFile, localImp.importedName, state, visited) : false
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
 * Checks whether an AST expression refers to a tracked Configurator binding.
 * @param node Receiver AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {boolean} True when node resolves to a Configurator binding
 */
function isConfigBindingNode(
  node: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): boolean {
  if (!node || typeof node !== 'object') return false
  if (isNamedIdentifier(node)) {
    const owner = findOwningFrame(frame, node.name)
    if (!owner) return false
    if (owner.configBindings.has(node.name)) return true
    const localImp = owner.localImportBindings.get(node.name)
    if (!localImp) return false
    const target = resolveImportedModule(localImp.fromModule, file, state)
    return target ? resolveExportedConfig(target, localImp.importedName, state) : false
  }
  if (!isSimpleMemberAccess(node)) return false
  const target = resolveModuleBinding(node.object.name, frame, file, state)
  return target ? resolveExportedConfig(target, node.property.name, state) : false
}

/**
 * Builds or updates a ClassRecord with definition-time frozen resolvedSupers.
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
  const record: ClassRecord = {
    key: `${file.filename}::${className}::${line}:${col}`,
    file,
    className,
    node: classNode,
    superNodes,
    resolvedSupers,
  }
  state.classRecordByNode.set(classNode, record)
  return record
}

/**
 * Rebinds targetName to a Configurator, class, or function alias derived from rhs.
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
  if (isConfigBindingNode(rhs, file, frame, state)) {
    clearFrameName(frame, targetName)
    frame.configBindings.add(targetName)
    return true
  }
  const classRec = resolveClassFromNode(rhs, file, frame, state)
  if (classRec) {
    clearFrameName(frame, targetName)
    frame.classBindings.set(targetName, classRec)
    return true
  }
  const funcRec = resolveFuncFromNode(rhs, file, frame, state)
  if (funcRec) {
    clearFrameName(frame, targetName)
    frame.funcBindings.set(targetName, funcRec)
    return true
  }
  return false
}

/**
 * Updates targetName when rhs is a Configurator() constructor call.
 * @param targetName Assigned identifier name
 * @param callee Callee AST node
 * @param frame Active ScopeFrame
 * @returns {void}
 */
function assignCallBinding(targetName: string, callee: AstNode, frame: ScopeFrame): void {
  if (isPyramidConfiguratorCanonical(resolveCanonicalPyramidName(callee, frame))) {
    clearFrameName(frame, targetName)
    frame.configBindings.add(targetName)
  } else {
    invalidateName(frame, targetName)
  }
}

/**
 * Updates ScopeFrame bindings for an ImportExpression, VariableDeclaration, or AssignmentExpression.
 * Tracks Configurator bindings, function/class aliases, and invalidates reassigned names.
 * @param stmt Statement AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function processBindingAssignment(stmt: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  if (stmt.type === VAR_DECL_TYPE && stmt.init?.type === IMPORT_EXPR_TYPE) {
    recordFrameImport(stmt, frame)
    return
  }
  const isVarDecl = stmt.type === VAR_DECL_TYPE && isNamedIdentifier(stmt.id)
  if (!isVarDecl && !(stmt.type === ASSIGN_EXPR_TYPE && isNamedIdentifier(stmt.left))) return
  const targetName: string = isVarDecl ? stmt.id.name : stmt.left.name
  const rhs: AstNode | undefined = isVarDecl ? stmt.init : stmt.right

  if (rhs?.type === CALL_EXPR_TYPE && rhs.callee) {
    assignCallBinding(targetName, rhs.callee, frame)
    return
  }
  const isAliasExpr = isNamedIdentifier(rhs) || isSimpleMemberAccess(rhs)
  if (isAliasExpr && assignAliasBinding(targetName, rhs!, file, frame, state)) {
    return
  }
  invalidateName(frame, targetName)
}

/**
 * Handles a Pyramid config.add_view(...) or config.add_route(...) call expression.
 * @param callNode CallExpression AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleConfigCall(callNode: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  const { callee } = callNode
  if (callee?.type !== MEMBER_ACCESS_TYPE || callee.computed || !isNamedIdentifier(callee.property)) {
    return
  }
  const methodName = callee.property.name
  if (methodName !== 'add_view' && methodName !== 'add_route') return
  if (!isConfigBindingNode(callee.object, file, frame, state)) return

  if (methodName === 'add_route') {
    const routeName = extractLiteralString(extractCallArg(callNode, 0, 'name'))
    if (routeName) state.pyramidRoutes.add(routeName)
    return
  }

  const viewNode = extractCallArg(callNode, 0, 'view')
  if (!viewNode) return
  const attrName = extractLiteralString(extractCallArg(callNode, -1, 'attr'))

  const classRec = resolveClassFromNode(viewNode, file, frame, state)
  if (classRec) {
    const methodMatch = findClassMethodRecursive(classRec, attrName ?? '__call__')
    if (methodMatch) {
      registerClassViewMethod(state, classRec, methodMatch.owner.file, methodMatch.methodNode)
    }
    return
  }

  const funcMatch = resolveFuncFromNode(viewNode, file, frame, state)
  if (funcMatch) {
    registerFuncView(state, funcMatch.file, funcMatch.funcNode)
  }
}

/**
 * Registers class-level @view_config decorators targeting an attr method or __call__.
 * @param classRecord Frozen ClassRecord
 * @param outerFrame Frame active when the class header decorators were evaluated
 * @param state Collector state
 * @returns {void}
 */
function registerClassLevelViewConfigs(classRecord: ClassRecord, outerFrame: ScopeFrame, state: CollectorState): void {
  for (const dec of getNodeDecorators(classRecord.node)) {
    const matched = matchViewConfigDecorator(dec, outerFrame)
    if (!matched) continue
    const attrName = matched.type === CALL_EXPR_TYPE ? extractLiteralString(extractCallArg(matched, -1, 'attr')) : null
    const methodMatch = findClassMethodRecursive(classRecord, attrName ?? '__call__')
    if (methodMatch) {
      registerClassViewMethod(state, classRecord, methodMatch.owner.file, methodMatch.methodNode)
    }
  }
}

/**
 * Processes a single member statement inside a class body with sequential shadowing semantics.
 * @param member Class body statement AST node
 * @param classRecord Owning frozen ClassRecord
 * @param file Owning FileSymbols
 * @param classFrame Class-body ScopeFrame
 * @param state Collector state
 * @param emitViews Whether to emit entrypoints/sources
 * @returns {void}
 */
function visitClassBodyMember(
  member: AstNode,
  classRecord: ClassRecord,
  file: FileSymbols,
  classFrame: ScopeFrame,
  state: CollectorState,
  emitViews: boolean
): void {
  if (member.type === FUNC_DEF_TYPE) {
    const isDecorated =
      emitViews && getNodeDecorators(member).some((dec) => matchViewConfigDecorator(dec, classFrame) !== null)
    if (isDecorated) registerClassViewMethod(state, classRecord, file, member)
    if (typeof member.id?.name === 'string' && member.id.name) {
      clearFrameName(classFrame, member.id.name)
      classFrame.funcBindings.set(member.id.name, { file, funcNode: member })
    }
    return
  }
  if (member.type === CLASS_DEF_TYPE && typeof member.id?.name === 'string' && member.id.name) {
    const nestedRec = createFrozenClassRecord(member, file, classFrame, state)
    if (nestedRec) {
      clearFrameName(classFrame, member.id.name)
      classFrame.classBindings.set(member.id.name, nestedRec)
    }
    return
  }
  const expr = member.type === 'ExpressionStatement' ? member.expression : member
  if (expr?.type === VAR_DECL_TYPE || expr?.type === ASSIGN_EXPR_TYPE) {
    processBindingAssignment(expr, file, classFrame, state)
  }
}

/**
 * Walks class-body statements sequentially with an isolated classFrame so internal
 * shadowing (e.g. `def view_config` or `view_config = fake`) affects subsequent methods only.
 * Does NOT auto-register __call__ for standalone @view_defaults without @view_config.
 * @param classRecord Frozen ClassRecord
 * @param file Owning FileSymbols
 * @param outerFrame Enclosing ScopeFrame at class definition site
 * @param state Collector state
 * @param emitViews Whether to emit entrypoints/sources (false during export convergence passes)
 * @returns {void}
 */
function walkClassBody(
  classRecord: ClassRecord,
  file: FileSymbols,
  outerFrame: ScopeFrame,
  state: CollectorState,
  emitViews: boolean
): void {
  if (emitViews) registerClassLevelViewConfigs(classRecord, outerFrame, state)
  const classFrame = createScopeFrame(outerFrame)
  const members = Array.isArray(classRecord.node.body) ? classRecord.node.body : []
  for (const member of members) {
    if (member && typeof member === 'object') {
      visitClassBodyMember(member, classRecord, file, classFrame, state, emitViews)
    }
  }
}

/**
 * Handles a FunctionDefinition statement during scope traversal.
 * Evaluates decorators in the enclosing frame before binding the function name.
 * @param stmt FunctionDefinition AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param depth Current recursion depth
 * @param emitViews Whether to emit entrypoints/sources
 * @param walkChild Recursive statement walker
 * @returns {void}
 */
function visitFunctionStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  depth: number,
  emitViews: boolean,
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => void
): void {
  const isView = emitViews && getNodeDecorators(stmt).some((dec) => matchViewConfigDecorator(dec, frame) !== null)
  if (isView) registerFuncView(state, file, stmt)
  const name = stmt.id?.name
  if (typeof name === 'string' && name) {
    clearFrameName(frame, name)
    frame.funcBindings.set(name, { file, funcNode: stmt })
  }
  const childFrame = createFunctionFrame(frame, file, stmt)
  if (emitViews && !frame.parent) {
    state.deferredModuleFuncs.push({ file, funcNode: stmt, childFrame })
    return
  }
  walkChild(getFunctionBodyStatements(stmt), childFrame, depth + 1)
}

/**
 * Handles a ClassDefinition statement during scope traversal.
 * Freezes resolved superclasses at definition time before updating frame bindings.
 * @param stmt ClassDefinition AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param emitViews Whether to emit entrypoints/sources
 * @returns {void}
 */
function visitClassStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  emitViews: boolean
): void {
  const classRecord = createFrozenClassRecord(stmt, file, frame, state)
  if (!classRecord) return
  clearFrameName(frame, classRecord.className)
  frame.classBindings.set(classRecord.className, classRecord)
  walkClassBody(classRecord, file, frame, state, emitViews)
}

/**
 * Dispatches binding updates and Configurator calls for a single non-definition statement.
 * @param stmt Statement AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param emitViews Whether to register views on config.add_view calls
 * @returns {void}
 */
function visitNonDefStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  emitViews: boolean
): void {
  const expr = stmt.type === 'ExpressionStatement' ? stmt.expression : stmt
  if (expr?.type === VAR_DECL_TYPE || expr?.type === ASSIGN_EXPR_TYPE) {
    processBindingAssignment(expr, file, frame, state)
  } else if (emitViews && expr?.type === CALL_EXPR_TYPE) {
    handleConfigCall(expr, file, frame, state)
  }
}

/**
 * Recursively walks statements in a lexical scope to update bindings and collect Pyramid views.
 * @param stmts Statement list to walk
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param depth Current recursion depth
 * @param emitViews Whether to emit entrypoints/sources
 * @returns {void}
 */
function walkScopeStatements(
  stmts: AstNode[],
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  depth: number,
  emitViews: boolean
): void {
  if (depth > MAX_AST_TRAVERSAL_DEPTH) return
  const walkChild = (children: AstNode[], childFrame: ScopeFrame, nextDepth: number): void => {
    walkScopeStatements(children, file, childFrame, state, nextDepth, emitViews)
  }
  for (const stmt of stmts) {
    if (!stmt || typeof stmt !== 'object') continue
    if (stmt.type === FUNC_DEF_TYPE) {
      visitFunctionStatement(stmt, file, frame, state, depth, emitViews, walkChild)
      continue
    }
    if (stmt.type === CLASS_DEF_TYPE) {
      visitClassStatement(stmt, file, frame, state, emitViews)
      continue
    }
    visitNonDefStatement(stmt, file, frame, state, emitViews)
    const children = getChildStatements(stmt)
    if (children.length > 0) walkChild(children, frame, depth + 1)
  }
}

/**
 * Serializes a ClassRecord's transitive superclass chain with cycle and depth guards
 * so deep inheritance updates prevent premature export-signature stabilization.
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
  const pyr = [...file.exportedPyramid.entries()].sort().map(([k, v]) => `p:${k}=${v}`)
  const loc = [...file.exportedLocalImports.entries()]
    .sort()
    .map(([k, v]) => `l:${k}=${v.fromModule}.${v.importedName}`)
  const mod = [...file.exportedModuleImports.entries()].sort().map(([k, v]) => `m:${k}=${v}`)
  const cfg = [...file.exportedConfigs].sort().map((k) => `c:${k}`)
  const fn = [...file.exportedFuncs.entries()]
    .sort()
    .map(([k, v]) => `f:${k}=${v.file.shortFileName}:${buildNodeLocKey(v.funcNode)}`)
  const cls = [...file.exportedClasses.entries()]
    .sort()
    .map(([k, v]) => `k:${k}=${v.key}:${serializeSuperChain(v.resolvedSupers)}`)
  return [...pyr, ...loc, ...mod, ...cfg, ...fn, ...cls].join('|')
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
    walkScopeStatements(file.body, file, moduleFrame, state, 0, false)
    file.exportedPyramid = moduleFrame.pyramidBindings
    file.exportedLocalImports = moduleFrame.localImportBindings
    file.exportedModuleImports = moduleFrame.moduleImportBindings
    file.exportedConfigs = moduleFrame.configBindings
    file.exportedFuncs = moduleFrame.funcBindings
    file.exportedClasses = moduleFrame.classBindings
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
    exportedPyramid: new Map(),
    exportedLocalImports: new Map(),
    exportedModuleImports: new Map(),
    exportedConfigs: new Set(),
    exportedFuncs: new Map(),
    exportedClasses: new Map(),
  }

  const modName = normalizeModulePath(shortFileName)
  const modList = state.filesByModule.get(modName)
  if (modList) modList.push(file)
  else state.filesByModule.set(modName, [file])
  state.filesByName.set(filename, file)
  return file
}

/**
 * Collects Pyramid web framework entrypoints and scoped request taint sources.
 * Uses bounded fixed-point export convergence so cross-file Configurator/view/class imports
 * are independent of file enumeration order and terminate safely on circular imports.
 * @param filenameAstObj Map of filename to parsed Python UAST node
 * @param dir Project root directory
 * @returns {PyramidEntryPointResult} Collected entrypoints, scoped source rules, and route names
 */
export function findPyramidEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string): PyramidEntryPointResult {
  const state: CollectorState = {
    entryPoints: [],
    entryPointSources: [],
    pyramidRoutes: new Set(),
    seenEntryPoints: new Set(),
    seenSources: new Set(),
    filesByName: new Map(),
    filesByModule: new Map(),
    classRecordByNode: new WeakMap(),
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
    state.deferredModuleFuncs = []
    const moduleFrame = createScopeFrame(null, file.topLevelFuncs, file.topLevelClasses)
    walkScopeStatements(file.body, file, moduleFrame, state, 0, true)
    // Drain module-level function bodies after top-level initialization so global
    // rebindings/invalidations occurring after `def make_app()` are observed.
    for (const deferred of state.deferredModuleFuncs) {
      walkScopeStatements(
        getFunctionBodyStatements(deferred.funcNode),
        deferred.file,
        deferred.childFrame,
        state,
        1,
        true
      )
    }
  }

  return {
    pyramidEntryPointArray: state.entryPoints,
    pyramidEntryPointSourceArray: state.entryPointSources,
    pyramidRoutes: [...state.pyramidRoutes],
  }
}
