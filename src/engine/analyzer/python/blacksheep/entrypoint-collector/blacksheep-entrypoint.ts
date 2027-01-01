import * as fs from 'fs'
import * as Constant from '../../../../../util/constant'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'
import {
  BLACKSHEEP_BINDER_CLASSES,
  BLACKSHEEP_BINDER_SOURCE_ATTR,
  BLACKSHEEP_IGNORED_PARAMS,
  BLACKSHEEP_IMPERATIVE_ADD_METHODS,
  BLACKSHEEP_PARAM_SOURCE_ATTR,
  BLACKSHEEP_REQUEST_SOURCE_ATTR,
  BLACKSHEEP_ROUTE_DECORATOR_METHODS,
  BLACKSHEEP_TAINT_TAG,
  extractRouteParamNames,
  getParamName,
  hasExplicitTypeAnnotation,
  isBlackSheepApplicationCanonical,
  isBlackSheepBinderCanonical,
  isBlackSheepControllerCanonical,
  isBlackSheepModuleName,
  isBlackSheepRequestCanonical,
  isBlackSheepRouteDecoratorCanonical,
  isBlackSheepRouterCanonical,
  isValidCoordSpan,
  toRelativePosixPath,
  type BlackSheepSourceScopeEntry,
} from '../../../../../checker/taint/python/blacksheep-util'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const EntryPointClass = require('../../../common/entrypoint/entrypoint')

const MAX_AST_TRAVERSAL_DEPTH = 64
const MAX_STMT_ARRAY_DEPTH = 32
const MAX_INHERITANCE_DEPTH = 10
const MAX_CANONICAL_DEPTH = 16
const MAX_EXPORT_DEPTH = 32
const MIN_EXPORT_PASSES = 8

const FUNC_DEF_TYPE = 'FunctionDefinition'
const CLASS_DEF_TYPE = 'ClassDefinition'
const IDENTIFIER_TYPE = 'Identifier'
const MEMBER_ACCESS_TYPE = 'MemberAccess'
const CALL_EXPR_TYPE = 'CallExpression'
const VAR_DECL_TYPE = 'VariableDeclaration'
const ASSIGN_EXPR_TYPE = 'AssignmentExpression'
const IMPORT_EXPR_TYPE = 'ImportExpression'
const IF_STMT_TYPE = 'IfStatement'
const TRY_STMT_TYPE = 'TryStatement'
const LOOP_STMT_TYPES = new Set<string>(['ForStatement', 'RangeStatement', 'WhileStatement'])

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

interface AnnotationSnapshot {
  blackSheepBindings: Map<string, string>
  shadowedNames: Set<string>
  sourceLines: string[] | null
}

interface FuncBinding {
  file: FileSymbols
  funcNode: AstNode
  annotationSnapshot?: AnnotationSnapshot
}

interface ClassRecord {
  key: string
  file: FileSymbols
  className: string
  node: AstNode
  superNodes: AstNode[]
  resolvedSupers: ClassRecord[]
  isDirectControllerSuper: boolean
}

interface PendingRouterRegistration {
  file: FileSymbols
  funcNode: AstNode
  snapshot: AnnotationSnapshot
  routePattern: string | null
  receiverType?: string
  routerIds: Set<string>
  alwaysMounted: boolean
}

interface FileSymbols {
  filename: string
  shortFileName: string
  sourceLines: string[] | null
  body: AstNode[]
  topLevelFuncs: Map<string, AstNode[]>
  topLevelClasses: Map<string, AstNode[]>
  localFuncsByScope: WeakMap<AstNode, Map<string, AstNode[]>>
  localClassesByScope: WeakMap<AstNode, Map<string, AstNode[]>>
  exportedBlackSheep: Map<string, string>
  exportedLocalImports: Map<string, LocalImportOrigin>
  exportedModuleImports: Map<string, string>
  exportedAppRouterIds: Map<string, Set<string>>
  exportedRouterIds: Map<string, Set<string>>
  exportedFuncs: Map<string, FuncBinding[]>
  exportedClasses: Map<string, ClassRecord>
}

interface ScopeFrame {
  parent: ScopeFrame | null
  blackSheepBindings: Map<string, string>
  localImportBindings: Map<string, LocalImportOrigin>
  moduleImportBindings: Map<string, string>
  appRouterIds: Map<string, Set<string>>
  routerIds: Map<string, Set<string>>
  funcBindings: Map<string, FuncBinding[]>
  classBindings: Map<string, ClassRecord>
  shadowedVars: Set<string>
  definiteBindings: Set<string>
  funcs: Map<string, AstNode[]>
  classes: Map<string, AstNode[]>
}

interface DeferredModuleFunc {
  file: FileSymbols
  funcNode: AstNode
  snapshot: AnnotationSnapshot
  childFrame: ScopeFrame
}

interface CollectorState {
  entryPoints: EntryPoint[]
  entryPointSources: BlackSheepSourceScopeEntry[]
  blackSheepRoutes: Set<string>
  seenEntryPoints: Set<string>
  seenSources: Set<string>
  filesByName: Map<string, FileSymbols>
  filesByModule: Map<string, FileSymbols[]>
  classRecordByNode: WeakMap<AstNode, ClassRecord>
  deferredModuleFuncs: DeferredModuleFunc[]
  hasApplicationInstance: boolean
  mountedRouterIds: Set<string>
  pendingRegistrations: PendingRouterRegistration[]
}

export interface BlackSheepEntryPointResult {
  blackSheepEntryPointArray: EntryPoint[]
  blackSheepEntryPointSourceArray: BlackSheepSourceScopeEntry[]
  blackSheepRoutes: string[]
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
 * Converts a statement or block node into a flat array of child statements.
 * Guards against cyclic `body` pointers and excessive ScopedStatement nesting depth.
 * @param node Block or statement AST node
 * @param depth Current recursion depth
 * @param visited Active path cycle guard set
 * @returns {AstNode[]} Array of statements
 */
export function toStatementArray(
  node: AstNode | undefined,
  depth: number = 0,
  visited: Set<object> = new Set()
): AstNode[] {
  if (!node || typeof node !== 'object' || depth > MAX_STMT_ARRAY_DEPTH) return []
  if (visited.has(node)) return []
  visited.add(node)
  try {
    if (Array.isArray(node)) return node
    if (Array.isArray(node.body)) return node.body as AstNode[]
    if (node.body && typeof node.body === 'object') return toStatementArray(node.body as AstNode, depth + 1, visited)
    return [node]
  } finally {
    visited.delete(node)
  }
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
 * @param positionalIndex Positional argument index (-1 to skip positional matching)
 * @param keywordNames Allowed keyword argument names
 * @returns {AstNode | null} Matched argument value AST node or null
 */
function extractCallArg(callNode: AstNode, positionalIndex: number, keywordNames: string[]): AstNode | null {
  const args = Array.isArray(callNode.arguments) ? callNode.arguments : []
  let posCount = 0
  for (const arg of args) {
    if (arg?.type === VAR_DECL_TYPE && arg.id?.name) {
      if (keywordNames.includes(arg.id.name)) return arg.init ?? null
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
    blackSheepBindings: new Map(),
    localImportBindings: new Map(),
    moduleImportBindings: new Map(),
    appRouterIds: new Map(),
    routerIds: new Map(),
    funcBindings: new Map(),
    classBindings: new Map(),
    shadowedVars: new Set(),
    definiteBindings: new Set(),
    funcs,
    classes,
  }
}

/**
 * Clones a Map whose values are Sets of strings.
 * @param src Source map
 * @returns {Map<string, Set<string>>} Cloned map
 */
function cloneStringSetMap(src: Map<string, Set<string>>): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>()
  for (const [key, set] of src.entries()) out.set(key, new Set(set))
  return out
}

/**
 * Clones a Map whose values are arrays of FuncBindings.
 * @param src Source map
 * @returns {Map<string, FuncBinding[]>} Cloned map
 */
function cloneFuncBindingMap(src: Map<string, FuncBinding[]>): Map<string, FuncBinding[]> {
  const out = new Map<string, FuncBinding[]>()
  for (const [key, list] of src.entries()) out.set(key, [...list])
  return out
}

/**
 * Clones a ScopeFrame so conditional, try, and loop branches evolve independently.
 * @param frame Source ScopeFrame
 * @returns {ScopeFrame} Shallow-isolated clone sharing parent link
 */
function cloneScopeFrame(frame: ScopeFrame): ScopeFrame {
  return {
    parent: frame.parent,
    blackSheepBindings: new Map(frame.blackSheepBindings),
    localImportBindings: new Map(frame.localImportBindings),
    moduleImportBindings: new Map(frame.moduleImportBindings),
    appRouterIds: cloneStringSetMap(frame.appRouterIds),
    routerIds: cloneStringSetMap(frame.routerIds),
    funcBindings: cloneFuncBindingMap(frame.funcBindings),
    classBindings: new Map(frame.classBindings),
    shadowedVars: new Set(frame.shadowedVars),
    definiteBindings: new Set(frame.definiteBindings),
    funcs: frame.funcs,
    classes: frame.classes,
  }
}

/**
 * Merges a list of Set-valued maps into target using set union.
 * Snapshots source entries before clearing target to stay safe when target is also in sources.
 * @param target Destination map
 * @param sources Source maps from reachable branches
 * @returns {void}
 */
function mergeStringSetMaps(target: Map<string, Set<string>>, sources: Array<Map<string, Set<string>>>): void {
  const snapshots = sources.map((src) => cloneStringSetMap(src))
  const keys = new Set<string>()
  for (const src of snapshots) {
    for (const k of src.keys()) keys.add(k)
  }
  target.clear()
  for (const key of keys) {
    const union = new Set<string>()
    for (const src of snapshots) {
      const vals = src.get(key)
      if (vals) {
        for (const v of vals) union.add(v)
      }
    }
    if (union.size > 0) target.set(key, union)
  }
}

/**
 * Builds a stable deduplication key for a FuncBinding.
 * @param binding Candidate FuncBinding
 * @returns {string} Unique identity key
 */
function funcBindingKey(binding: FuncBinding): string {
  const sLine = binding.funcNode.loc?.start?.line ?? -1
  const sCol = binding.funcNode.loc?.start?.column ?? -1
  return `${binding.file.shortFileName}::${binding.funcNode.id?.name ?? ''}::${sLine}:${sCol}`
}

/**
 * Collects unique FuncBinding candidates for a single name across branch maps.
 * @param key Binding name
 * @param sources Source maps from reachable branches
 * @returns {FuncBinding[]} Deduplicated candidate list
 */
function dedupFuncBindingsForKey(key: string, sources: Array<Map<string, FuncBinding[]>>): FuncBinding[] {
  const seen = new Set<string>()
  const merged: FuncBinding[] = []
  for (const src of sources) {
    for (const b of src.get(key) || []) {
      const bk = funcBindingKey(b)
      if (!seen.has(bk)) {
        seen.add(bk)
        merged.push(b)
      }
    }
  }
  return merged
}

/**
 * Merges FuncBinding candidate lists across reachable branches using union deduplication.
 * Snapshots source entries before clearing target to stay safe when target is also in sources.
 * @param target Destination map
 * @param sources Source maps from reachable branches
 * @returns {void}
 */
function mergeFuncBindingMaps(target: Map<string, FuncBinding[]>, sources: Array<Map<string, FuncBinding[]>>): void {
  const snapshots = sources.map((src) => cloneFuncBindingMap(src))
  const keys = new Set<string>()
  for (const src of snapshots) {
    for (const k of src.keys()) keys.add(k)
  }
  target.clear()
  for (const key of keys) {
    const merged = dedupFuncBindingsForKey(key, snapshots)
    if (merged.length > 0) target.set(key, merged)
  }
}

/**
 * Merges consensus key-value bindings across reachable branches.
 * Snapshots source entries before clearing target to stay safe when target is also in sources.
 * @param target Destination map
 * @param sources Branch maps
 * @param serialize Value serializer for equality comparison
 * @returns {Set<string>} Keys that diverged across branches
 */
function mergeConsensusMap<T>(
  target: Map<string, T>,
  sources: Array<Map<string, T>>,
  serialize: (val: T) => string
): Set<string> {
  const snapshots = sources.map((src) => new Map(src))
  const diverged = new Set<string>()
  const allKeys = new Set<string>()
  for (const src of snapshots) {
    for (const k of src.keys()) allKeys.add(k)
  }
  target.clear()
  for (const key of allKeys) {
    const firstVal = snapshots.find((s) => s.has(key))?.get(key)
    const firstSig = firstVal !== undefined ? serialize(firstVal) : ''
    const allMatch = snapshots.every((s) => s.has(key) && serialize(s.get(key)!) === firstSig)
    if (allMatch && firstVal !== undefined) target.set(key, firstVal)
    else diverged.add(key)
  }
  return diverged
}

/**
 * Updates target.shadowedVars and target.definiteBindings via branch intersection.
 * Snapshots branch[0] sets before mutating target so aliasing remains safe.
 * @param target Destination ScopeFrame
 * @param branches Reachable branch frames
 * @param divergedKeys Keys whose non-union bindings diverged across branches
 * @returns {void}
 */
function updateMergedShadowedVars(target: ScopeFrame, branches: ScopeFrame[], divergedKeys: string[]): void {
  const firstShadowed = [...branches[0].shadowedVars]
  const nextShadowed = new Set<string>()
  for (const key of firstShadowed) {
    if (branches.every((b) => b.shadowedVars.has(key))) nextShadowed.add(key)
  }
  for (const key of divergedKeys) {
    if (!target.appRouterIds.has(key) && !target.routerIds.has(key) && !target.funcBindings.has(key)) {
      nextShadowed.add(key)
    }
  }
  target.shadowedVars = nextShadowed

  const firstDefinite = [...branches[0].definiteBindings]
  const nextDefinite = new Set<string>()
  for (const key of firstDefinite) {
    if (branches.every((b) => b.definiteBindings.has(key))) nextDefinite.add(key)
  }
  target.definiteBindings = nextDefinite
}

/**
 * Merges reachable branch ScopeFrames back into target conservatively.
 * Union-merges router/app/handler candidates so all reachable routes remain visible.
 * @param target Destination ScopeFrame mutated in place
 * @param branches Reachable branch frames
 * @returns {void}
 */
function mergeScopeFrames(target: ScopeFrame, branches: ScopeFrame[]): void {
  if (branches.length === 0) return
  const divergedBs = mergeConsensusMap(
    target.blackSheepBindings,
    branches.map((b) => b.blackSheepBindings),
    (v) => v
  )
  const divergedLoc = mergeConsensusMap(
    target.localImportBindings,
    branches.map((b) => b.localImportBindings),
    (v) => `${v.fromModule}.${v.importedName}`
  )
  const divergedMod = mergeConsensusMap(
    target.moduleImportBindings,
    branches.map((b) => b.moduleImportBindings),
    (v) => v
  )
  const divergedCls = mergeConsensusMap(
    target.classBindings,
    branches.map((b) => b.classBindings),
    (v) => v.key
  )
  mergeStringSetMaps(
    target.appRouterIds,
    branches.map((b) => b.appRouterIds)
  )
  mergeStringSetMaps(
    target.routerIds,
    branches.map((b) => b.routerIds)
  )
  mergeFuncBindingMaps(
    target.funcBindings,
    branches.map((b) => b.funcBindings)
  )
  updateMergedShadowedVars(target, branches, [...divergedBs, ...divergedLoc, ...divergedMod, ...divergedCls])
}

/**
 * Clears all binding slots for a symbol name in the given frame.
 * @param frame Active ScopeFrame
 * @param name Identifier name
 * @returns {void}
 */
function clearFrameName(frame: ScopeFrame, name: string): void {
  frame.blackSheepBindings.delete(name)
  frame.localImportBindings.delete(name)
  frame.moduleImportBindings.delete(name)
  frame.appRouterIds.delete(name)
  frame.routerIds.delete(name)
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
    frame.blackSheepBindings.has(name) ||
    frame.localImportBindings.has(name) ||
    frame.moduleImportBindings.has(name) ||
    frame.appRouterIds.has(name) ||
    frame.routerIds.has(name) ||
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
 * Slices a single UTF-8 source line using 1-based byte column offsets.
 * Fails closed and returns null when byte bounds are out of range or inverted.
 * @param line Source line string
 * @param sByte 0-based inclusive start byte offset
 * @param eByte 0-based exclusive end byte offset (defaults to line byte length)
 * @returns {string | null} Decoded UTF-8 slice or null
 */
function sliceUtf8LineBytes(line: string, sByte: number, eByte?: number): string | null {
  const buf = Buffer.from(line, 'utf8')
  const end = eByte === undefined ? buf.length : eByte
  if (sByte < 0 || end < sByte || end > buf.length) return null
  return buf.subarray(sByte, end).toString('utf8')
}

/**
 * Extracts a text slice from 1-based uast4py line and UTF-8 byte column coordinates.
 * Fails closed and returns null when lines are unavailable or byte bounds are invalid/out of range.
 * @param sourceLines Split UTF-8 source lines
 * @param loc AST node location with 1-based line and UTF-8 byte column values
 * @returns {string | null} Exact source slice or null
 */
export function extractSourceSlice(sourceLines: string[] | null, loc: AstNode | undefined): string | null {
  if (!sourceLines || !loc?.start || !loc?.end) return null
  const sLine = loc.start.line
  const sCol = loc.start.column
  const eLine = loc.end.line
  const eCol = loc.end.column
  if (!isValidCoordSpan(sLine, sCol, eLine, eCol) || sCol < 1 || eCol < 1) return null
  if (sLine > sourceLines.length || eLine > sourceLines.length) return null
  const sByte = sCol - 1
  const eByte = eCol - 1
  if (sLine === eLine) return sliceUtf8LineBytes(sourceLines[sLine - 1], sByte, eByte)
  const firstPart = sliceUtf8LineBytes(sourceLines[sLine - 1], sByte)
  const lastPart = sliceUtf8LineBytes(sourceLines[eLine - 1], 0, eByte)
  if (firstPart === null || lastPart === null) return null
  const parts: string[] = [firstPart]
  for (let line = sLine + 1; line < eLine; line++) parts.push(sourceLines[line - 1])
  parts.push(lastPart)
  return parts.join('\n')
}

/**
 * Resolves a dotted name (e.g. `bs.FromQuery`, `models.FromQuery`, `FQ`) against an AnnotationSnapshot.
 * @param dottedName Dotted Python type expression before `[`
 * @param snapshot Frozen definition-time AnnotationSnapshot
 * @returns {string | null} Canonical blacksheep symbol path or null
 */
function resolveDottedFromSnapshot(dottedName: string, snapshot: AnnotationSnapshot): string | null {
  const parts = dottedName.split('.').filter((p) => p.length > 0)
  if (parts.length === 0 || snapshot.shadowedNames.has(parts[0])) return null
  const rootCanonical = snapshot.blackSheepBindings.get(parts[0])
  if (!rootCanonical) return null
  return parts.length === 1 ? rootCanonical : `${rootCanonical}.${parts.slice(1).join('.')}`
}

/**
 * Captures an immutable annotation identity snapshot from the lexical frame chain at definition time.
 * Ensures later rebindings or re-imports before imperative route registration cannot alter annotations.
 * @param frame ScopeFrame at the function definition site
 * @param sourceLines Optional source lines of the defining file for generic qualifier recovery
 * @returns {AnnotationSnapshot} Frozen annotation lookup snapshot
 */
function snapshotAnnotationBindings(frame: ScopeFrame, sourceLines: string[] | null): AnnotationSnapshot {
  const frames: ScopeFrame[] = []
  let cur: ScopeFrame | null = frame
  while (cur) {
    frames.unshift(cur)
    cur = cur.parent
  }
  const blackSheepBindings = new Map<string, string>()
  const shadowedNames = new Set<string>()
  for (const f of frames) {
    for (const k of f.shadowedVars) {
      blackSheepBindings.delete(k)
      shadowedNames.add(k)
    }
    for (const k of [
      ...f.localImportBindings.keys(),
      ...f.moduleImportBindings.keys(),
      ...f.appRouterIds.keys(),
      ...f.routerIds.keys(),
      ...f.funcBindings.keys(),
      ...f.classBindings.keys(),
    ]) {
      blackSheepBindings.delete(k)
      shadowedNames.add(k)
    }
    for (const [k, v] of f.blackSheepBindings.entries()) {
      shadowedNames.delete(k)
      blackSheepBindings.set(k, v)
    }
  }
  return { blackSheepBindings, shadowedNames, sourceLines }
}

/**
 * Resolves an Identifier or MemberAccess chain against an immutable AnnotationSnapshot.
 * @param node AST expression node
 * @param snapshot Frozen AnnotationSnapshot
 * @param depth Current recursion depth
 * @returns {string | null} Canonical blacksheep symbol path or null
 */
function resolveCanonicalFromSnapshot(node: any, snapshot: AnnotationSnapshot, depth: number = 0): string | null {
  if (!node || typeof node !== 'object' || depth > MAX_CANONICAL_DEPTH) return null
  if (isNamedIdentifier(node)) {
    return snapshot.shadowedNames.has(node.name) ? null : (snapshot.blackSheepBindings.get(node.name) ?? null)
  }
  if (node.type === MEMBER_ACCESS_TYPE && !node.computed) {
    const objCanonical = resolveCanonicalFromSnapshot(node.object, snapshot, depth + 1)
    const propName = node.property?.name
    if (objCanonical && typeof propName === 'string') return `${objCanonical}.${propName}`
  }
  return null
}

/**
 * Checks whether a `blacksheep` or `blacksheep.*` import is shadowed by a project-local file or package.
 * @param moduleName Imported module name
 * @param state Collector state containing filesByModule
 * @returns {boolean} True when a local module named `blacksheep` or matching submodule exists
 */
function isShadowedByLocalBlackSheep(moduleName: string, state: CollectorState): boolean {
  if (state.filesByModule.has('blacksheep')) return true
  return moduleName.startsWith('blacksheep.') && state.filesByModule.has(moduleName)
}

/**
 * Records a sequential Python import declaration into the active ScopeFrame.
 * Refuses to classify project-local `blacksheep.py` or `blacksheep/` packages as the official package.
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
  frame.definiteBindings.add(localName)
  if (fromValue) {
    if (isBlackSheepModuleName(fromValue) && !isShadowedByLocalBlackSheep(fromValue, state)) {
      frame.blackSheepBindings.set(localName, `${fromValue}.${importedName}`)
    } else {
      frame.localImportBindings.set(localName, { fromModule: fromValue, importedName })
    }
    return
  }
  if (isBlackSheepModuleName(importedName) && !isShadowedByLocalBlackSheep(importedName, state)) {
    frame.blackSheepBindings.set(localName, importedName)
    if (localName === importedName && importedName.startsWith('blacksheep.')) {
      frame.blackSheepBindings.set('blacksheep', 'blacksheep')
    }
  } else {
    frame.moduleImportBindings.set(localName, importedName)
  }
}

/**
 * Resolves an Identifier or MemberAccess chain to a canonical blacksheep.* symbol using lexical frames.
 * @param node AST expression node
 * @param frame Active ScopeFrame
 * @param depth Current recursion depth
 * @returns {string | null} Canonical blacksheep symbol path or null
 */
function resolveCanonicalBlackSheepName(node: any, frame: ScopeFrame, depth: number = 0): string | null {
  if (!node || typeof node !== 'object' || depth > MAX_CANONICAL_DEPTH) return null
  if (isNamedIdentifier(node)) {
    const owner = findOwningFrame(frame, node.name)
    return owner ? (owner.blackSheepBindings.get(node.name) ?? null) : null
  }
  if (node.type === MEMBER_ACCESS_TYPE && !node.computed) {
    const objCanonical = resolveCanonicalBlackSheepName(node.object, frame, depth + 1)
    const propName = node.property?.name
    if (objCanonical && typeof propName === 'string') return `${objCanonical}.${propName}`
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
    if (paramName) {
      frame.shadowedVars.add(paramName)
      frame.definiteBindings.add(paramName)
    }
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
 * Resolves an exported class from a target file following local re-exports with cycle and depth guards.
 * @param file Target FileSymbols
 * @param exportName Exported class name
 * @param state Collector state
 * @param visited Cycle guard set
 * @param depth Current recursion depth
 * @returns {ClassRecord | null} Resolved ClassRecord or null
 */
function resolveExportedClass(
  file: FileSymbols,
  exportName: string,
  state: CollectorState,
  visited: Set<string> = new Set(),
  depth: number = 0
): ClassRecord | null {
  if (depth > MAX_EXPORT_DEPTH) return null
  const visitKey = `${file.filename}::cls::${exportName}`
  if (visited.has(visitKey)) return null
  visited.add(visitKey)
  const direct = file.exportedClasses.get(exportName)
  if (direct) return direct
  const localImp = file.exportedLocalImports.get(exportName)
  if (!localImp) return null
  const nextFile = resolveImportedModule(localImp.fromModule, file, state)
  return nextFile ? resolveExportedClass(nextFile, localImp.importedName, state, visited, depth + 1) : null
}

/**
 * Resolves exported FuncBinding candidates from a target file with cycle and depth guards.
 * @param file Target FileSymbols
 * @param exportName Exported function name
 * @param state Collector state
 * @param visited Cycle guard set
 * @param depth Current recursion depth
 * @returns {FuncBinding[]} Resolved FuncBinding candidates
 */
function resolveExportedFuncs(
  file: FileSymbols,
  exportName: string,
  state: CollectorState,
  visited: Set<string> = new Set(),
  depth: number = 0
): FuncBinding[] {
  if (depth > MAX_EXPORT_DEPTH) return []
  const visitKey = `${file.filename}::fn::${exportName}`
  if (visited.has(visitKey)) return []
  visited.add(visitKey)
  const direct = file.exportedFuncs.get(exportName)
  if (direct && direct.length > 0) return direct
  const localImp = file.exportedLocalImports.get(exportName)
  if (!localImp) return []
  const nextFile = resolveImportedModule(localImp.fromModule, file, state)
  return nextFile ? resolveExportedFuncs(nextFile, localImp.importedName, state, visited, depth + 1) : []
}

/**
 * Resolves exported router or app router IDs from a target file with cycle and depth guards.
 * @param file Target FileSymbols
 * @param exportName Exported binding name
 * @param kind Binding category ('app' or 'router')
 * @param state Collector state
 * @param visited Cycle guard set
 * @param depth Current recursion depth
 * @returns {Set<string>} Resolved router IDs (empty if not matched)
 */
function resolveExportedRouterIds(
  file: FileSymbols,
  exportName: string,
  kind: 'app' | 'router',
  state: CollectorState,
  visited: Set<string> = new Set(),
  depth: number = 0
): Set<string> {
  if (depth > MAX_EXPORT_DEPTH) return new Set()
  const visitKey = `${file.filename}::${kind}::${exportName}`
  if (visited.has(visitKey)) return new Set()
  visited.add(visitKey)
  const mapRef = kind === 'app' ? file.exportedAppRouterIds : file.exportedRouterIds
  const direct = mapRef.get(exportName)
  if (direct && direct.size > 0) return new Set(direct)
  const localImp = file.exportedLocalImports.get(exportName)
  if (!localImp) return new Set()
  const nextFile = resolveImportedModule(localImp.fromModule, file, state)
  return nextFile
    ? resolveExportedRouterIds(nextFile, localImp.importedName, kind, state, visited, depth + 1)
    : new Set()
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
 * Resolves FuncBinding candidates referenced by an Identifier in the active ScopeFrame.
 * @param name Identifier name
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {FuncBinding[]} Resolved FuncBinding candidates
 */
function resolveFuncsByIdentifier(
  name: string,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): FuncBinding[] {
  const owner = findOwningFrame(frame, name)
  if (!owner) {
    const hoisted = lookupHoistedFunc(frame, name)
    return hoisted
      ? [{ file, funcNode: hoisted, annotationSnapshot: snapshotAnnotationBindings(frame, file.sourceLines) }]
      : []
  }
  const bound = owner.funcBindings.get(name)
  if (bound && bound.length > 0) return bound
  const localImp = owner.localImportBindings.get(name)
  const targetFile = localImp ? resolveImportedModule(localImp.fromModule, file, state) : null
  return targetFile ? resolveExportedFuncs(targetFile, localImp!.importedName, state) : []
}

/**
 * Resolves FuncBinding candidates referenced by an Identifier or simple MemberAccess in frame.
 * @param node AST expression node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {FuncBinding[]} Resolved FuncBinding candidates
 */
function resolveFuncsFromNode(
  node: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): FuncBinding[] {
  if (!node || typeof node !== 'object') return []
  if (isNamedIdentifier(node)) return resolveFuncsByIdentifier(node.name, file, frame, state)
  if (!isSimpleMemberAccess(node)) return []
  const targetFile = resolveModuleBinding(node.object.name, frame, file, state)
  return targetFile ? resolveExportedFuncs(targetFile, node.property.name, state) : []
}

/**
 * Resolves router IDs directly from a single Identifier binding in frame or local re-export.
 * @param name Identifier name
 * @param kind Binding category ('app' or 'router')
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {Set<string>} Resolved router IDs
 */
function resolveKindRouterIdsByName(
  name: string,
  kind: 'app' | 'router',
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): Set<string> {
  const owner = findOwningFrame(frame, name)
  if (!owner) return new Set()
  const localMap = kind === 'app' ? owner.appRouterIds : owner.routerIds
  const localSet = localMap.get(name)
  if (localSet && localSet.size > 0) return new Set(localSet)
  const localImp = owner.localImportBindings.get(name)
  if (!localImp) return new Set()
  const target = resolveImportedModule(localImp.fromModule, file, state)
  return target ? resolveExportedRouterIds(target, localImp.importedName, kind, state) : new Set()
}

/**
 * Resolves the router IDs associated with an Application or Router binding expression.
 * @param node Receiver AST node
 * @param kind Binding category ('app' or 'router')
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {Set<string>} Set of matching router IDs (empty when unresolved)
 */
function resolveKindRouterIds(
  node: AstNode | undefined,
  kind: 'app' | 'router',
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): Set<string> {
  if (!node || typeof node !== 'object') return new Set()
  if (isNamedIdentifier(node)) return resolveKindRouterIdsByName(node.name, kind, file, frame, state)
  if (!isSimpleMemberAccess(node)) return new Set()
  const target = resolveModuleBinding(node.object.name, frame, file, state)
  return target ? resolveExportedRouterIds(target, node.property.name, kind, state) : new Set()
}

/**
 * Resolves the router IDs referenced by a router expression (`router` or `app.router`).
 * @param node Receiver AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {{ ids: Set<string>; fromAppRouter: boolean } | null} Router info or null
 */
function resolveRouterExpression(
  node: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): { ids: Set<string>; fromAppRouter: boolean } | null {
  if (!node || typeof node !== 'object') return null
  const directIds = resolveKindRouterIds(node, 'router', file, frame, state)
  if (directIds.size > 0) return { ids: directIds, fromAppRouter: false }
  if (node.type === MEMBER_ACCESS_TYPE && !node.computed && node.property?.name === 'router') {
    const appIds = resolveKindRouterIds(node.object, 'app', file, frame, state)
    if (appIds.size > 0) return { ids: appIds, fromAppRouter: true }
  }
  return null
}

/**
 * Checks whether a ClassRecord derives from BlackSheep Controller via its frozen super chain.
 * @param record Candidate ClassRecord
 * @param depth Current inheritance depth
 * @param visited Cycle guard set
 * @returns {boolean} True when Controller is an ancestor
 */
function isControllerClassRecord(record: ClassRecord, depth: number = 0, visited: Set<string> = new Set()): boolean {
  if (depth > MAX_INHERITANCE_DEPTH || visited.has(record.key)) return false
  visited.add(record.key)
  if (record.isDirectControllerSuper) return true
  for (const parent of record.resolvedSupers) {
    if (isControllerClassRecord(parent, depth + 1, visited)) return true
  }
  return false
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
  let isDirectControllerSuper = false
  for (const superNode of superNodes) {
    if (isBlackSheepControllerCanonical(resolveCanonicalBlackSheepName(superNode, frame))) {
      isDirectControllerSuper = true
    }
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
    isDirectControllerSuper,
  }
  state.classRecordByNode.set(classNode, record)
  return record
}

/**
 * Recovers the exact canonical symbol name of a generic DynamicType annotation from UTF-8 source text.
 * Supports optional whitespace around attribute dots and Unicode identifiers.
 * Fails closed (returns null) when source text, byte coordinates, or generic prefix cannot be verified.
 * @param varType Parameter varType AST node
 * @param idNode Terminal string id emitted by uast4py
 * @param snapshot Frozen definition-time AnnotationSnapshot
 * @returns {string | null} Verified canonical blacksheep symbol path or null
 */
function resolveGenericDynamicTypeCanonical(
  varType: AstNode,
  idNode: string,
  snapshot: AnnotationSnapshot
): string | null {
  const slice = extractSourceSlice(snapshot.sourceLines, varType.loc)
  if (!slice) return null
  const match = slice
    .trimStart()
    .match(/^([A-Za-z_\u0080-\uffff][\w\u0080-\uffff]*(?:\s*\.\s*[A-Za-z_\u0080-\uffff][\w\u0080-\uffff]*)*)\s*\[/)
  if (!match || !match[1]) return null
  const dotted = match[1].replace(/\s*\.\s*/g, '.')
  const terminal = dotted.split('.').pop()
  if (terminal !== idNode) return null
  return resolveDottedFromSnapshot(dotted, snapshot)
}

/**
 * Checks whether a parameter varType annotation resolves to BlackSheep Request using an AnnotationSnapshot.
 * Supports aliases such as `from blacksheep import Request as Req` and rejects shadowed local classes.
 * @param varType Parameter varType AST node
 * @param snapshot Frozen definition-time AnnotationSnapshot
 * @returns {boolean} True when annotation matches official BlackSheep Request
 */
function isRequestTypeAnnotation(varType: AstNode | undefined, snapshot: AnnotationSnapshot): boolean {
  if (!varType || typeof varType !== 'object') return false
  if (varType.type === MEMBER_ACCESS_TYPE) {
    return isBlackSheepRequestCanonical(resolveCanonicalFromSnapshot(varType, snapshot))
  }
  const idNode = varType.id
  if (isNamedIdentifier(idNode)) {
    return isBlackSheepRequestCanonical(resolveCanonicalFromSnapshot(idNode, snapshot))
  }
  if (typeof idNode === 'string' && varType.type === 'DynamicType') {
    const canonical = resolveGenericDynamicTypeCanonical(varType, idNode, snapshot)
    return isBlackSheepRequestCanonical(canonical)
  }
  return false
}

/**
 * Checks whether a parameter varType annotation resolves to a BlackSheep binder class using an AnnotationSnapshot.
 * Recovers dropped module qualifiers from source text and verifies exact binding provenance.
 * @param varType Parameter varType AST node
 * @param snapshot Frozen definition-time AnnotationSnapshot
 * @returns {boolean} True when annotation matches an official BlackSheep binder class
 */
function isBinderTypeAnnotation(varType: AstNode | undefined, snapshot: AnnotationSnapshot): boolean {
  if (!varType || typeof varType !== 'object') return false
  if (varType.type === MEMBER_ACCESS_TYPE) {
    return isBlackSheepBinderCanonical(resolveCanonicalFromSnapshot(varType, snapshot))
  }
  const idNode = varType.id
  if (isNamedIdentifier(idNode)) {
    return isBlackSheepBinderCanonical(resolveCanonicalFromSnapshot(idNode, snapshot))
  }
  if (typeof idNode === 'string' && varType.type === 'DynamicType') {
    const canonical = resolveGenericDynamicTypeCanonical(varType, idNode, snapshot)
    if (!canonical || !isBlackSheepBinderCanonical(canonical)) return false
    const terminal = canonical.split('.').pop()
    return terminal ? BLACKSHEEP_BINDER_CLASSES.has(terminal) : false
  }
  return false
}

/**
 * Emits a BlackSheep EntryPoint for a verified handler function or controller method.
 * Fails closed when any of the 4 location coordinates are missing, non-finite, negative, or inverted.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param receiverType Optional controller class name
 * @returns {void}
 */
function addBlackSheepEntryPoint(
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
  if (receiverType) ep.funcReceiverType = receiverType
  state.entryPoints.push(ep)
}

/**
 * Emits a scoped BlackSheep source rule with exact finite non-inverted 4-coordinate FunctionDefinition bounds.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param sourcePath Parameter name or request receiver path
 * @param attribute Source attribute tag (request, param, or binder)
 * @returns {void}
 */
function addScopedBlackSheepSource(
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
    kind: BLACKSHEEP_TAINT_TAG,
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
 * Selects the Request parameter name (preferring explicit canonical Request annotations).
 * Fallback to parameter name `request` is restricted strictly to unannotated parameters.
 * @param validParams Non-ignored handler parameter nodes
 * @param snapshot Frozen definition-time AnnotationSnapshot
 * @returns {string | null} Selected Request parameter name or null
 */
function resolveRequestParamName(validParams: AstNode[], snapshot: AnnotationSnapshot): string | null {
  for (const param of validParams) {
    if (isRequestTypeAnnotation(param?.varType, snapshot)) {
      return getParamName(param)
    }
  }
  const fallback = validParams.find((p) => getParamName(p) === 'request' && !hasExplicitTypeAnnotation(p?.varType))
  return fallback ? 'request' : null
}

/**
 * Emits scoped binder source rules and returns the set of binder parameter names.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param validParams Non-ignored handler parameter nodes
 * @param snapshot Frozen definition-time AnnotationSnapshot
 * @param requestParamName Already-selected Request parameter name (excluded from binder taint)
 * @returns {Set<string>} Set of parameter names marked as BlackSheep binders
 */
function emitBinderParamSources(
  state: CollectorState,
  file: FileSymbols,
  funcNode: AstNode,
  validParams: AstNode[],
  snapshot: AnnotationSnapshot,
  requestParamName: string | null
): Set<string> {
  const binderParams = new Set<string>()
  for (const param of validParams) {
    const name = getParamName(param)
    if (!name || name === requestParamName) continue
    if (isBinderTypeAnnotation(param?.varType, snapshot)) {
      binderParams.add(name)
      addScopedBlackSheepSource(state, file, funcNode, name, BLACKSHEEP_BINDER_SOURCE_ATTR)
    }
  }
  return binderParams
}

/**
 * Emits scoped route path parameter source rules for `{param}` placeholders matching handler parameters.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param validParams Non-ignored handler parameter nodes
 * @param routePattern Route pattern literal string
 * @param excludedNames Request and binder parameter names excluded from route-param rules
 * @returns {void}
 */
function emitRouteParamSources(
  state: CollectorState,
  file: FileSymbols,
  funcNode: AstNode,
  validParams: AstNode[],
  routePattern: string | null,
  excludedNames: Set<string>
): void {
  if (!routePattern) return
  const routeParamNames = new Set(extractRouteParamNames(routePattern))
  for (const param of validParams) {
    const name = getParamName(param)
    if (!name || excludedNames.has(name) || !routeParamNames.has(name)) continue
    addScopedBlackSheepSource(state, file, funcNode, name, BLACKSHEEP_PARAM_SOURCE_ATTR)
  }
}

/**
 * Registers a verified BlackSheep handler entrypoint and emits request, binder, and route-param sources.
 * @param state Collector state
 * @param reg Pending registration record whose router mount has been verified
 * @returns {void}
 */
function materializeRegistration(state: CollectorState, reg: PendingRouterRegistration): void {
  addBlackSheepEntryPoint(state, reg.file, reg.funcNode, reg.receiverType)
  if (reg.routePattern) state.blackSheepRoutes.add(reg.routePattern)

  const params = Array.isArray(reg.funcNode.parameters) ? reg.funcNode.parameters : []
  const validParams = params.filter((p) => {
    const name = getParamName(p)
    return name !== null && !BLACKSHEEP_IGNORED_PARAMS.has(name)
  })

  const requestParamName = resolveRequestParamName(validParams, reg.snapshot)
  if (requestParamName) {
    addScopedBlackSheepSource(state, reg.file, reg.funcNode, requestParamName, BLACKSHEEP_REQUEST_SOURCE_ATTR)
  }
  const excludedNames = emitBinderParamSources(
    state,
    reg.file,
    reg.funcNode,
    validParams,
    reg.snapshot,
    requestParamName
  )
  if (requestParamName) excludedNames.add(requestParamName)
  emitRouteParamSources(state, reg.file, reg.funcNode, validParams, reg.routePattern, excludedNames)
}

/**
 * Matches a decorator AST node as a BlackSheep router decorator or top-level shortcut decorator.
 * @param decorator Decorator AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param allowShortcut Whether top-level `@get`/`@post` shortcuts are allowed at this site
 * @returns {{ pattern: string | null; routerIds: Set<string>; alwaysMounted: boolean } | null} Match info or null
 */
function matchRouteDecorator(
  decorator: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  allowShortcut: boolean
): { pattern: string | null; routerIds: Set<string>; alwaysMounted: boolean } | null {
  if (!decorator || typeof decorator !== 'object') return null
  const isCall = decorator.type === CALL_EXPR_TYPE
  const target = isCall ? decorator.callee : decorator
  const pattern = isCall ? extractLiteralString(extractCallArg(decorator, 0, ['path', 'pattern'])) : null

  if (
    target?.type === MEMBER_ACCESS_TYPE &&
    !target.computed &&
    isNamedIdentifier(target.property) &&
    BLACKSHEEP_ROUTE_DECORATOR_METHODS.has(target.property.name)
  ) {
    const routerInfo = resolveRouterExpression(target.object, file, frame, state)
    if (routerInfo) {
      return { pattern, routerIds: routerInfo.ids, alwaysMounted: routerInfo.fromAppRouter }
    }
  }
  if (allowShortcut && isBlackSheepRouteDecoratorCanonical(resolveCanonicalBlackSheepName(target, frame))) {
    return { pattern, routerIds: new Set(), alwaysMounted: true }
  }
  return null
}

/**
 * Queues route registrations for all matching decorators attached to a FunctionDefinition.
 * @param funcNode FunctionDefinition AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame at definition site
 * @param snapshot Frozen definition-time AnnotationSnapshot
 * @param state Collector state
 * @param allowShortcut Whether top-level `@get`/`@post` shortcuts apply
 * @param receiverType Optional controller class name
 * @returns {void}
 */
function processDecoratedHandler(
  funcNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  snapshot: AnnotationSnapshot,
  state: CollectorState,
  allowShortcut: boolean,
  receiverType?: string
): void {
  for (const dec of getNodeDecorators(funcNode)) {
    const match = matchRouteDecorator(dec, file, frame, state, allowShortcut)
    if (match) {
      state.pendingRegistrations.push({
        file,
        funcNode,
        snapshot,
        routePattern: match.pattern,
        receiverType,
        routerIds: match.routerIds,
        alwaysMounted: match.alwaysMounted,
      })
    }
  }
}

/**
 * Rebinds targetName to an Application, Router, class, or function alias derived from rhs.
 * @param targetName Assigned identifier name
 * @param rhs Identifier, simple MemberAccess, or `.router` RHS expression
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
  const appIds = resolveKindRouterIds(rhs, 'app', file, frame, state)
  if (appIds.size > 0) {
    clearFrameName(frame, targetName)
    frame.appRouterIds.set(targetName, appIds)
    return true
  }
  const routerInfo = resolveRouterExpression(rhs, file, frame, state)
  if (routerInfo) {
    clearFrameName(frame, targetName)
    frame.routerIds.set(targetName, new Set(routerInfo.ids))
    return true
  }
  const classRec = resolveClassFromNode(rhs, file, frame, state)
  if (classRec) {
    clearFrameName(frame, targetName)
    frame.classBindings.set(targetName, classRec)
    return true
  }
  const funcs = resolveFuncsFromNode(rhs, file, frame, state)
  if (funcs.length > 0) {
    clearFrameName(frame, targetName)
    frame.funcBindings.set(targetName, [...funcs])
    return true
  }
  return false
}

/**
 * Records an Application() or Router() constructor binding and tracks mounted router IDs.
 * @param targetName Assigned identifier name
 * @param callNode CallExpression AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param emitViews Whether to record mounted router IDs on global collector state
 * @returns {void}
 */
function assignCallBinding(
  targetName: string,
  callNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  emitViews: boolean
): void {
  const canonical = resolveCanonicalBlackSheepName(callNode.callee, frame)
  const locKey = buildNodeLocKey(callNode)
  if (isBlackSheepApplicationCanonical(canonical)) {
    const routerArg = extractCallArg(callNode, 0, ['router'])
    const passedRouter = routerArg ? resolveRouterExpression(routerArg, file, frame, state) : null
    const boundIds =
      passedRouter && passedRouter.ids.size > 0
        ? new Set(passedRouter.ids)
        : new Set([`${file.shortFileName}::app_router::${locKey}`])
    clearFrameName(frame, targetName)
    frame.appRouterIds.set(targetName, boundIds)
    if (emitViews) {
      state.hasApplicationInstance = true
      for (const id of boundIds) state.mountedRouterIds.add(id)
    }
    return
  }
  if (isBlackSheepRouterCanonical(canonical)) {
    clearFrameName(frame, targetName)
    frame.routerIds.set(targetName, new Set([`${file.shortFileName}::router::${locKey}`]))
    return
  }
  invalidateName(frame, targetName)
}

/**
 * Checks whether an RHS expression is eligible for alias propagation (identifier, member, or `.router`).
 * @param rhs Candidate RHS AST node
 * @returns {boolean} True when rhs can alias a tracked binding
 */
function isAliasExpression(rhs: AstNode | undefined): boolean {
  if (!rhs) return false
  return (
    isNamedIdentifier(rhs) ||
    isSimpleMemberAccess(rhs) ||
    (rhs.type === MEMBER_ACCESS_TYPE && !rhs.computed && rhs.property?.name === 'router')
  )
}

/**
 * Extracts assignment target name and RHS node from a VariableDeclaration or AssignmentExpression.
 * @param stmt Statement AST node
 * @returns {{ targetName: string; rhs: AstNode | undefined } | null} Extracted target and RHS or null
 */
function extractAssignmentParts(stmt: AstNode): { targetName: string; rhs: AstNode | undefined } | null {
  if (stmt.type === VAR_DECL_TYPE && isNamedIdentifier(stmt.id)) {
    return { targetName: stmt.id.name, rhs: stmt.init }
  }
  if (stmt.type === ASSIGN_EXPR_TYPE && isNamedIdentifier(stmt.left)) {
    return { targetName: stmt.left.name, rhs: stmt.right }
  }
  return null
}

/**
 * Updates ScopeFrame bindings for an ImportExpression, VariableDeclaration, or AssignmentExpression.
 * @param stmt Statement AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param emitViews Whether to record mounted router state
 * @returns {void}
 */
function processBindingAssignment(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  emitViews: boolean
): void {
  if (stmt.type === VAR_DECL_TYPE && stmt.init?.type === IMPORT_EXPR_TYPE) {
    recordFrameImport(stmt, frame, state)
    return
  }
  const parts = extractAssignmentParts(stmt)
  if (!parts) return
  if (parts.rhs?.type === CALL_EXPR_TYPE && parts.rhs.callee) {
    assignCallBinding(parts.targetName, parts.rhs, file, frame, state, emitViews)
    frame.definiteBindings.add(parts.targetName)
    return
  }
  if (isAliasExpression(parts.rhs) && assignAliasBinding(parts.targetName, parts.rhs!, file, frame, state)) {
    frame.definiteBindings.add(parts.targetName)
    return
  }
  invalidateName(frame, parts.targetName)
  frame.definiteBindings.add(parts.targetName)
}

/**
 * Builds a fallback AnnotationSnapshot for a handler imported from another file without a stored snapshot.
 * @param targetFile FileSymbols where the handler is defined
 * @returns {AnnotationSnapshot} Snapshot derived from the target file's exported bindings
 */
function buildExportedSnapshot(targetFile: FileSymbols): AnnotationSnapshot {
  const f = createScopeFrame(null, targetFile.topLevelFuncs, targetFile.topLevelClasses)
  f.blackSheepBindings = new Map(targetFile.exportedBlackSheep)
  f.localImportBindings = new Map(targetFile.exportedLocalImports)
  f.moduleImportBindings = new Map(targetFile.exportedModuleImports)
  return snapshotAnnotationBindings(f, targetFile.sourceLines)
}

/**
 * Handles imperative route registration calls such as `app.router.add_get(pattern, handler)`
 * and `router.add(method, pattern, handler)`.
 * @param callNode CallExpression AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleRouterCall(callNode: AstNode, file: FileSymbols, frame: ScopeFrame, state: CollectorState): void {
  const { callee } = callNode
  if (callee?.type !== MEMBER_ACCESS_TYPE || callee.computed || !isNamedIdentifier(callee.property)) {
    return
  }
  const methodName = callee.property.name
  if (!BLACKSHEEP_IMPERATIVE_ADD_METHODS.has(methodName)) return
  const routerInfo = resolveRouterExpression(callee.object, file, frame, state)
  if (!routerInfo) return

  const isGenericAdd = methodName === 'add'
  const patternArg = extractCallArg(callNode, isGenericAdd ? 1 : 0, ['pattern', 'path'])
  const handlerArg = extractCallArg(callNode, isGenericAdd ? 2 : 1, ['handler'])
  if (!handlerArg) return
  const routePattern = extractLiteralString(patternArg)
  const funcMatches = resolveFuncsFromNode(handlerArg, file, frame, state)
  for (const funcMatch of funcMatches) {
    const snapshot = funcMatch.annotationSnapshot ?? buildExportedSnapshot(funcMatch.file)
    state.pendingRegistrations.push({
      file: funcMatch.file,
      funcNode: funcMatch.funcNode,
      snapshot,
      routePattern,
      routerIds: new Set(routerInfo.ids),
      alwaysMounted: routerInfo.fromAppRouter,
    })
  }
}

/**
 * Processes a single member statement inside a class body with sequential shadowing semantics.
 * @param member Class body statement AST node
 * @param classRecord Owning frozen ClassRecord
 * @param isController Whether classRecord derives from BlackSheep Controller
 * @param file Owning FileSymbols
 * @param classFrame Class-body ScopeFrame
 * @param state Collector state
 * @param emitViews Whether to emit entrypoints/sources
 * @returns {void}
 */
function visitClassBodyMember(
  member: AstNode,
  classRecord: ClassRecord,
  isController: boolean,
  file: FileSymbols,
  classFrame: ScopeFrame,
  state: CollectorState,
  emitViews: boolean
): void {
  if (member.type === FUNC_DEF_TYPE) {
    const snapshot = snapshotAnnotationBindings(classFrame, file.sourceLines)
    if (emitViews) {
      processDecoratedHandler(member, file, classFrame, snapshot, state, isController, classRecord.className)
    }
    if (typeof member.id?.name === 'string' && member.id.name) {
      clearFrameName(classFrame, member.id.name)
      classFrame.funcBindings.set(member.id.name, [{ file, funcNode: member, annotationSnapshot: snapshot }])
      classFrame.definiteBindings.add(member.id.name)
    }
    return
  }
  if (member.type === CLASS_DEF_TYPE && typeof member.id?.name === 'string' && member.id.name) {
    const nestedRec = createFrozenClassRecord(member, file, classFrame, state)
    if (nestedRec) {
      clearFrameName(classFrame, member.id.name)
      classFrame.classBindings.set(member.id.name, nestedRec)
      classFrame.definiteBindings.add(member.id.name)
    }
    return
  }
  const expr = member.type === 'ExpressionStatement' ? member.expression : member
  if (expr?.type === VAR_DECL_TYPE || expr?.type === ASSIGN_EXPR_TYPE) {
    processBindingAssignment(expr, file, classFrame, state, emitViews)
  }
}

/**
 * Walks class-body statements sequentially with an isolated classFrame so internal
 * shadowing (e.g. `get = fake_get`) affects subsequent methods only.
 * @param classRecord Frozen ClassRecord
 * @param file Owning FileSymbols
 * @param outerFrame Enclosing ScopeFrame at class definition site
 * @param state Collector state
 * @param emitViews Whether to emit entrypoints/sources
 * @returns {void}
 */
function walkClassBody(
  classRecord: ClassRecord,
  file: FileSymbols,
  outerFrame: ScopeFrame,
  state: CollectorState,
  emitViews: boolean
): void {
  const isController = isControllerClassRecord(classRecord)
  const classFrame = createScopeFrame(outerFrame)
  const members = Array.isArray(classRecord.node.body) ? classRecord.node.body : []
  for (const member of members) {
    if (member && typeof member === 'object') {
      visitClassBodyMember(member, classRecord, isController, file, classFrame, state, emitViews)
    }
  }
}

/**
 * Handles a FunctionDefinition statement during scope traversal.
 * Evaluates decorators and freezes annotation bindings before registering the function name.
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
  const snapshot = snapshotAnnotationBindings(frame, file.sourceLines)
  if (emitViews) {
    processDecoratedHandler(stmt, file, frame, snapshot, state, true)
  }
  const name = stmt.id?.name
  if (typeof name === 'string' && name) {
    clearFrameName(frame, name)
    frame.funcBindings.set(name, [{ file, funcNode: stmt, annotationSnapshot: snapshot }])
    frame.definiteBindings.add(name)
  }
  const childFrame = createFunctionFrame(frame, file, stmt)
  if (emitViews && !frame.parent) {
    state.deferredModuleFuncs.push({ file, funcNode: stmt, snapshot, childFrame })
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
  frame.definiteBindings.add(classRecord.className)
  walkClassBody(classRecord, file, frame, state, emitViews)
}

/**
 * Dispatches binding updates and router registration calls for a single non-definition statement.
 * @param stmt Statement AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param emitViews Whether to emit entrypoints on router add calls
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
    processBindingAssignment(expr, file, frame, state, emitViews)
  } else if (emitViews && expr?.type === CALL_EXPR_TYPE) {
    handleRouterCall(expr, file, frame, state)
  }
}

/**
 * Walks an IfStatement using isolated branch ScopeFrames and conservatively merges reachable bindings.
 * Clones preFrame before walking so no-else merges never alias target and sources[0].
 * @param stmt IfStatement AST node
 * @param frame Active ScopeFrame
 * @param depth Current recursion depth
 * @param walkChild Recursive statement walker
 * @returns {void}
 */
function walkIfStatement(
  stmt: AstNode,
  frame: ScopeFrame,
  depth: number,
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => void
): void {
  const preFrame = cloneScopeFrame(frame)
  const thenFrame = cloneScopeFrame(preFrame)
  walkChild(toStatementArray(stmt.consequent), thenFrame, depth + 1)
  const altNode = stmt.alternative ?? stmt.alternate
  if (altNode) {
    const elseFrame = cloneScopeFrame(preFrame)
    walkChild(toStatementArray(altNode), elseFrame, depth + 1)
    mergeScopeFrames(frame, [thenFrame, elseFrame])
  } else {
    mergeScopeFrames(frame, [preFrame, thenFrame])
  }
}

/**
 * Extracts exception handler nodes from a TryStatement AST node.
 * @param stmt TryStatement AST node
 * @returns {AstNode[]} Exception handler nodes
 */
function getTryHandlers(stmt: AstNode): AstNode[] {
  if (Array.isArray(stmt.handlers)) return stmt.handlers as AstNode[]
  return stmt.handler ? [stmt.handler as AstNode] : []
}

const NON_THROWING_BUILTINS = new Set<string>(['None', 'True', 'False'])

/**
 * Checks whether an identifier is definitely bound along the active lexical frame chain.
 * Unlike candidate lookups, conditional single-branch assignments are excluded via intersection.
 * @param frame Active ScopeFrame
 * @param name Identifier name
 * @returns {boolean} True when name is guaranteed bound before evaluation
 */
function isDefinitelyBound(frame: ScopeFrame, name: string): boolean {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.definiteBindings.has(name)) return true
    if (frameOwnsName(cur, name) || cur.funcs.has(name) || cur.classes.has(name)) {
      return false
    }
    cur = cur.parent
  }
  return false
}

/**
 * Checks whether an RHS expression in a simple assignment cannot raise at runtime.
 * Allows literals and identifiers guaranteed bound on all reaching paths.
 * @param rhs RHS AST expression node
 * @param frame Active ScopeFrame
 * @returns {boolean} True when evaluating rhs is guaranteed non-throwing
 */
function isDeterministicNonThrowingRhs(rhs: AstNode | undefined, frame: ScopeFrame): boolean {
  if (!rhs || typeof rhs !== 'object') return false
  if (rhs.type === 'Literal') return true
  if (!isNamedIdentifier(rhs)) return false
  if (NON_THROWING_BUILTINS.has(rhs.name)) return true
  return isDefinitelyBound(frame, rhs.name)
}

/**
 * Checks whether a statement is a deterministic non-throwing simple local assignment.
 * Calls, subscripts, attribute reads, imports, arithmetic, and control flow conservatively return false.
 * @param stmt Statement AST node inside a `try` block
 * @param frame Active ScopeFrame immediately before stmt executes
 * @returns {boolean} True when stmt cannot raise and needs no exception-entry snapshot
 */
function isDeterministicNonThrowingStatement(stmt: AstNode, frame: ScopeFrame): boolean {
  if (!stmt || typeof stmt !== 'object') return false
  const expr = stmt.type === 'ExpressionStatement' ? stmt.expression : stmt
  if (!expr || typeof expr !== 'object') return false
  if (expr.type === VAR_DECL_TYPE && expr.init?.type === IMPORT_EXPR_TYPE) return false
  const parts = extractAssignmentParts(expr)
  if (!parts) return false
  return isDeterministicNonThrowingRhs(parts.rhs, frame)
}

/**
 * Collects pre-statement snapshots while walking a `try` block only before statements
 * that may raise at runtime. Returns `exceptEntryFrame: null` when every statement in `try`
 * is a deterministic non-throwing local assignment.
 * @param stmt TryStatement AST node
 * @param preTryFrame Cloned frame entering the `try` block
 * @param depth Current recursion depth
 * @param walkChild Recursive statement walker
 * @returns {{ tryFrame: ScopeFrame; exceptEntryFrame: ScopeFrame | null }} Normal and exception-reachable frames
 */
function evaluateTryBlock(
  stmt: AstNode,
  preTryFrame: ScopeFrame,
  depth: number,
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => void
): { tryFrame: ScopeFrame; exceptEntryFrame: ScopeFrame | null } {
  const tryFrame = cloneScopeFrame(preTryFrame)
  const exceptEntrySnapshots: ScopeFrame[] = []
  for (const tryStmt of toStatementArray((stmt.block ?? stmt.body) as AstNode | undefined)) {
    if (!isDeterministicNonThrowingStatement(tryStmt, tryFrame)) {
      exceptEntrySnapshots.push(cloneScopeFrame(tryFrame))
    }
    walkChild([tryStmt], tryFrame, depth + 1)
  }
  if (exceptEntrySnapshots.length === 0) {
    return { tryFrame, exceptEntryFrame: null }
  }
  const exceptEntryFrame = cloneScopeFrame(preTryFrame)
  mergeScopeFrames(exceptEntryFrame, exceptEntrySnapshots)
  return { tryFrame, exceptEntryFrame }
}

/**
 * Walks a TryStatement separating normal/handled continuation flow from unhandled exception flow
 * into `finally`:
 * - When `exceptEntryFrame` is non-null, `except` handlers run on it and `finally` runs on
 *   merge(normalPostFrame, exceptEntryFrame).
 * - When `exceptEntryFrame` is null (all statements in `try` are deterministic non-throwing
 *   assignments), `except` handlers are skipped and `finally` runs directly on `normalPostFrame`.
 * - Code after `try/finally` sees normalPostFrame updated by `finally` (without emitting twice
 *   and without polluting normal continuation with unhandled exception bindings).
 * @param stmt TryStatement AST node
 * @param frame Active ScopeFrame
 * @param depth Current recursion depth
 * @param walkChild Recursive statement walker (with active emitViews)
 * @param walkChildNoEmit Recursive statement walker with emitViews=false
 * @returns {void}
 */
function walkTryStatement(
  stmt: AstNode,
  frame: ScopeFrame,
  depth: number,
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => void,
  walkChildNoEmit: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => void
): void {
  const preTryFrame = cloneScopeFrame(frame)
  const { tryFrame, exceptEntryFrame } = evaluateTryBlock(stmt, preTryFrame, depth, walkChild)

  const normalBranches: ScopeFrame[] = [tryFrame]
  if (exceptEntryFrame) {
    for (const h of getTryHandlers(stmt)) {
      const hFrame = cloneScopeFrame(exceptEntryFrame)
      walkChild(toStatementArray(h), hFrame, depth + 1)
      normalBranches.push(hFrame)
    }
  }
  const normalPostFrame = cloneScopeFrame(preTryFrame)
  mergeScopeFrames(normalPostFrame, normalBranches)

  if (!stmt.finalizer) {
    mergeScopeFrames(frame, [normalPostFrame])
    return
  }
  const finalizerStmts = toStatementArray(stmt.finalizer as AstNode | undefined)
  const finallyEntryFrame = cloneScopeFrame(normalPostFrame)
  if (exceptEntryFrame) {
    mergeScopeFrames(finallyEntryFrame, [normalPostFrame, exceptEntryFrame])
  }
  walkChild(finalizerStmts, finallyEntryFrame, depth + 1)

  const contFrame = cloneScopeFrame(normalPostFrame)
  walkChildNoEmit(finalizerStmts, contFrame, depth + 1)
  mergeScopeFrames(frame, [contFrame])
}

/**
 * Walks a TryStatement or loop statement (ForStatement, RangeStatement, WhileStatement)
 * with conservative branch isolation and alias-safe merging.
 * @param stmt TryStatement or loop AST node
 * @param frame Active ScopeFrame
 * @param depth Current recursion depth
 * @param walkChild Recursive statement walker
 * @param walkChildNoEmit Recursive statement walker with emitViews=false
 * @returns {void}
 */
function walkCompoundBranchStatement(
  stmt: AstNode,
  frame: ScopeFrame,
  depth: number,
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => void,
  walkChildNoEmit: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => void
): void {
  if (stmt.type === TRY_STMT_TYPE) {
    walkTryStatement(stmt, frame, depth, walkChild, walkChildNoEmit)
    return
  }
  const preFrame = cloneScopeFrame(frame)
  const loopFrame = cloneScopeFrame(preFrame)
  walkChild(toStatementArray(stmt.body as AstNode | undefined), loopFrame, depth + 1)
  mergeScopeFrames(frame, [preFrame, loopFrame])
}

/**
 * Dispatches a single statement inside walkScopeStatements with branch isolation.
 * @param stmt Statement AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param depth Current recursion depth
 * @param emitViews Whether to emit entrypoints/sources
 * @param walkChild Recursive statement walker
 * @param walkChildNoEmit Recursive statement walker with emitViews=false
 * @returns {void}
 */
function walkSingleScopeStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  depth: number,
  emitViews: boolean,
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => void,
  walkChildNoEmit: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => void
): void {
  if (stmt.type === FUNC_DEF_TYPE) {
    visitFunctionStatement(stmt, file, frame, state, depth, emitViews, walkChild)
    return
  }
  if (stmt.type === CLASS_DEF_TYPE) {
    visitClassStatement(stmt, file, frame, state, emitViews)
    return
  }
  if (stmt.type === IF_STMT_TYPE) {
    walkIfStatement(stmt, frame, depth, walkChild)
    return
  }
  if (stmt.type === TRY_STMT_TYPE || LOOP_STMT_TYPES.has(stmt.type ?? '')) {
    walkCompoundBranchStatement(stmt, frame, depth, walkChild, walkChildNoEmit)
    return
  }
  visitNonDefStatement(stmt, file, frame, state, emitViews)
  const children = getChildStatements(stmt)
  if (children.length > 0) walkChild(children, frame, depth + 1)
}

/**
 * Recursively walks statements in a lexical scope with branch isolation for control flow.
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
  const walkChildNoEmit = (children: AstNode[], childFrame: ScopeFrame, nextDepth: number): void => {
    walkScopeStatements(children, file, childFrame, state, nextDepth, false)
  }
  for (const stmt of stmts) {
    if (stmt && typeof stmt === 'object') {
      walkSingleScopeStatement(stmt, file, frame, state, depth, emitViews, walkChild, walkChildNoEmit)
    }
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
 * Serializes a Map of string Sets deterministically.
 * @param map Source map
 * @param prefix Signature prefix tag
 * @returns {string[]} Sorted signature entries
 */
function serializeIdSetMap(map: Map<string, Set<string>>, prefix: string): string[] {
  return [...map.entries()].sort().map(([k, v]) => `${prefix}:${k}=${[...v].sort().join(',')}`)
}

/**
 * Serializes a FuncBinding list entry deterministically without nested template literals.
 * @param name Exported function name
 * @param list FuncBinding candidates
 * @returns {string} Deterministic signature entry
 */
function serializeFuncExportEntry(name: string, list: FuncBinding[]): string {
  const locs = list
    .map((v) => `${v.file.shortFileName}:${buildNodeLocKey(v.funcNode)}`)
    .sort()
    .join(',')
  return `f:${name}=${locs}`
}

/**
 * Computes a deterministic snapshot signature of a file's exported bindings for convergence checks.
 * @param file FileSymbols to summarize
 * @returns {string} Serialized signature string
 */
function buildExportSignature(file: FileSymbols): string {
  const bs = [...file.exportedBlackSheep.entries()].sort().map(([k, v]) => `b:${k}=${v}`)
  const loc = [...file.exportedLocalImports.entries()]
    .sort()
    .map(([k, v]) => `l:${k}=${v.fromModule}.${v.importedName}`)
  const mod = [...file.exportedModuleImports.entries()].sort().map(([k, v]) => `m:${k}=${v}`)
  const apps = serializeIdSetMap(file.exportedAppRouterIds, 'a')
  const routers = serializeIdSetMap(file.exportedRouterIds, 'r')
  const fn = [...file.exportedFuncs.entries()].sort().map(([k, list]) => serializeFuncExportEntry(k, list))
  const cls = [...file.exportedClasses.entries()]
    .sort()
    .map(([k, v]) => `k:${k}=${v.key}:${v.isDirectControllerSuper}:${serializeSuperChain(v.resolvedSupers)}`)
  return [...bs, ...loc, ...mod, ...apps, ...routers, ...fn, ...cls].join('|')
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
    file.exportedBlackSheep = moduleFrame.blackSheepBindings
    file.exportedLocalImports = moduleFrame.localImportBindings
    file.exportedModuleImports = moduleFrame.moduleImportBindings
    file.exportedAppRouterIds = moduleFrame.appRouterIds
    file.exportedRouterIds = moduleFrame.routerIds
    file.exportedFuncs = moduleFrame.funcBindings
    file.exportedClasses = moduleFrame.classBindings
    if (buildExportSignature(file) !== prevSig) changed = true
  }
  return changed
}

/**
 * Safely reads UTF-8 source lines for a file path when present on disk.
 * Returns null on missing or unreadable files so qualifier recovery fails closed.
 * @param filename Source file path
 * @returns {string[] | null} Split lines or null
 */
function readSourceLinesSafe(filename: string): string[] | null {
  try {
    if (!fs.existsSync(filename)) return null
    return fs.readFileSync(filename, 'utf8').split(/\r?\n/)
  } catch {
    return null
  }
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
  const sourceLines = readSourceLinesSafe(filename)
  const topLevelFuncs = new Map<string, AstNode[]>()
  const topLevelClasses = new Map<string, AstNode[]>()
  collectDirectScopeDefs(body, topLevelFuncs, topLevelClasses, 0)

  const localFuncsByScope = new WeakMap<AstNode, Map<string, AstNode[]>>()
  const localClassesByScope = new WeakMap<AstNode, Map<string, AstNode[]>>()
  indexNestedScopes(topLevelFuncs, localFuncsByScope, localClassesByScope, 0)

  const file: FileSymbols = {
    filename,
    shortFileName,
    sourceLines,
    body,
    topLevelFuncs,
    topLevelClasses,
    localFuncsByScope,
    localClassesByScope,
    exportedBlackSheep: new Map(),
    exportedLocalImports: new Map(),
    exportedModuleImports: new Map(),
    exportedAppRouterIds: new Map(),
    exportedRouterIds: new Map(),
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
 * Checks whether a pending route registration belongs to a mounted router (or standalone router module).
 * @param reg Pending registration record
 * @param state Collector state containing mounted router IDs
 * @returns {boolean} True when registration should be emitted
 */
function isRegistrationMounted(reg: PendingRouterRegistration, state: CollectorState): boolean {
  if (reg.alwaysMounted) return true
  if (!state.hasApplicationInstance) return true
  for (const id of reg.routerIds) {
    if (state.mountedRouterIds.has(id)) return true
  }
  return false
}

/**
 * Collects BlackSheep ASGI web framework entrypoints and scoped taint sources.
 * Uses bounded fixed-point export convergence with cycle snapshots, router mount tracking,
 * branch-isolated ScopeFrames, and frozen definition-time annotation snapshots.
 * @param filenameAstObj Map of filename to parsed Python UAST node
 * @param dir Project root directory
 * @returns {BlackSheepEntryPointResult} Collected entrypoints, scoped source rules, and route patterns
 */
export function findBlackSheepEntryPointAndSource(
  filenameAstObj: FilenameAstMap,
  dir: string
): BlackSheepEntryPointResult {
  const state: CollectorState = {
    entryPoints: [],
    entryPointSources: [],
    blackSheepRoutes: new Set(),
    seenEntryPoints: new Set(),
    seenSources: new Set(),
    filesByName: new Map(),
    filesByModule: new Map(),
    classRecordByNode: new WeakMap(),
    deferredModuleFuncs: [],
    hasApplicationInstance: false,
    mountedRouterIds: new Set(),
    pendingRegistrations: [],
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

  for (const reg of state.pendingRegistrations) {
    if (isRegistrationMounted(reg, state)) {
      materializeRegistration(state, reg)
    }
  }

  return {
    blackSheepEntryPointArray: state.entryPoints,
    blackSheepEntryPointSourceArray: state.entryPointSources,
    blackSheepRoutes: [...state.blackSheepRoutes],
  }
}
