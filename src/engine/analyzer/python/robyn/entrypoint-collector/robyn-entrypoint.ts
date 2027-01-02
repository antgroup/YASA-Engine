import * as fs from 'fs'
import * as Constant from '../../../../../util/constant'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'
import {
  ROBYN_DI_SOURCE_ATTR,
  ROBYN_HTTP_METHOD_ENUM_MEMBERS,
  ROBYN_IGNORED_PARAMS,
  ROBYN_INTERNAL_DEP_PARAMS,
  ROBYN_MIDDLEWARE_DECORATOR_METHODS,
  ROBYN_NON_REQUEST_PARAM_NAMES,
  ROBYN_PARAM_SOURCE_ATTR,
  ROBYN_REQUEST_SOURCE_ATTR,
  ROBYN_RESERVED_DI_PARAM_NAMES,
  ROBYN_RESERVED_REQUEST_PARAM_NAMES,
  ROBYN_ROUTE_DECORATOR_METHODS,
  ROBYN_TAINT_TAG,
  ROBYN_WS_EVENTS,
  ROBYN_WS_LEGACY_SOURCE_ATTR,
  ROBYN_WS_MSG_SOURCE_ATTR,
  ROBYN_WS_SOURCE_ATTR,
  extractRouteParamNames,
  getParamName,
  isRobynAppCanonical,
  isRobynDiCanonical,
  isRobynHttpMethodCanonical,
  isRobynModuleName,
  isRobynRequestCanonical,
  isRobynSubRouterCanonical,
  isRobynWebSocketCanonical,
  isStandaloneParamType,
  isValidAddRouteStringMethod,
  isValidCoordSpan,
  toRelativePosixPath,
  type RobynSourceScopeEntry,
} from '../../../../../checker/taint/python/robyn-util'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const EntryPointClass = require('../../../common/entrypoint/entrypoint')

const MAX_AST_TRAVERSAL_DEPTH = 64
const MAX_STMT_ARRAY_DEPTH = 32
const MAX_INHERITANCE_DEPTH = 10
const MAX_CANONICAL_DEPTH = 16
const MAX_EXPORT_DEPTH = 32
const MAX_FACTORY_DEPTH = 16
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
const RETURN_STMT_TYPE = 'ReturnStatement'
const THROW_STMT_TYPE = 'ThrowStatement'
const LOOP_STMT_TYPES = new Set<string>(['ForStatement', 'RangeStatement', 'WhileStatement'])
const NON_THROWING_BUILTINS = new Set<string>(['None', 'True', 'False'])

type HandlerKind = 'http' | 'before_request' | 'after_request' | 'ws_modern' | 'ws_message' | 'ws_lifecycle'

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
  robynBindings: Map<string, string>
  classBindings: Map<string, ClassRecord>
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
  resolvedSupers: ClassRecord[]
  isDirectDiSuper: boolean
}

interface PendingRegistration {
  id: number
  seq: number
  ownerFile: string
  file: FileSymbols
  funcNode: AstNode
  snapshot: AnnotationSnapshot
  routePattern: string | null
  handlerKind: HandlerKind
  receiverType?: string
  routerIds: Set<string>
  alwaysMounted: boolean
}

interface RouterEdge {
  parentIds: Set<string>
  childIds: Set<string>
  ownerFile: string
  seq: number
}

interface ResolvedReceiver {
  ids: Set<string>
  alwaysMounted: boolean
}

interface DecoratorMatch {
  pattern: string | null
  handlerKind: HandlerKind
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
  exportedRobyn: Map<string, string>
  exportedLocalImports: Map<string, LocalImportOrigin>
  exportedModuleImports: Map<string, string>
  exportedAppIds: Map<string, Set<string>>
  exportedRouterIds: Map<string, Set<string>>
  exportedWsIds: Map<string, Set<string>>
  exportedFuncs: Map<string, FuncBinding[]>
  exportedClasses: Map<string, ClassRecord>
}

interface ScopeFrame {
  parent: ScopeFrame | null
  robynBindings: Map<string, string>
  localImportBindings: Map<string, LocalImportOrigin>
  moduleImportBindings: Map<string, string>
  appIds: Map<string, Set<string>>
  routerIds: Map<string, Set<string>>
  wsIds: Map<string, Set<string>>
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
  childFrame: ScopeFrame
}

interface CollectorState {
  entryPoints: EntryPoint[]
  entryPointSources: RobynSourceScopeEntry[]
  robynRoutes: Set<string>
  seenEntryPoints: Set<string>
  seenSources: Set<string>
  filesByName: Map<string, FileSymbols>
  filesByModule: Map<string, FileSymbols[]>
  classRecordByNode: WeakMap<AstNode, ClassRecord>
  deferredModuleFuncs: DeferredModuleFunc[]
  hasAppInstance: boolean
  mountedAppIds: Set<string>
  routerEdges: RouterEdge[]
  pendingRegistrations: PendingRegistration[]
  nextRegId: number
  seqCounter: number
  throwCollectors: ScopeFrame[][]
  exitCollectors: ScopeFrame[][]
  activeFactoryKeys: Set<string>
  factoryDepth: number
}

export interface RobynEntryPointResult {
  robynEntryPointArray: EntryPoint[]
  robynEntryPointSourceArray: RobynSourceScopeEntry[]
  robynRoutes: string[]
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
 * Guards against cyclic `body` pointers and excessive nesting depth.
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
    robynBindings: new Map(),
    localImportBindings: new Map(),
    moduleImportBindings: new Map(),
    appIds: new Map(),
    routerIds: new Map(),
    wsIds: new Map(),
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
    robynBindings: new Map(frame.robynBindings),
    localImportBindings: new Map(frame.localImportBindings),
    moduleImportBindings: new Map(frame.moduleImportBindings),
    appIds: cloneStringSetMap(frame.appIds),
    routerIds: cloneStringSetMap(frame.routerIds),
    wsIds: cloneStringSetMap(frame.wsIds),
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
    if (
      !target.appIds.has(key) &&
      !target.routerIds.has(key) &&
      !target.wsIds.has(key) &&
      !target.funcBindings.has(key)
    ) {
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
 * Union-merges app/router/ws/handler candidates so all reachable routes remain visible.
 * Safe even when target is also present in branches because every helper snapshots before clearing.
 * @param target Destination ScopeFrame mutated in place
 * @param branches Reachable branch frames
 * @returns {void}
 */
function mergeScopeFrames(target: ScopeFrame, branches: ScopeFrame[]): void {
  if (branches.length === 0) return
  const divergedRobyn = mergeConsensusMap(
    target.robynBindings,
    branches.map((b) => b.robynBindings),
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
    target.appIds,
    branches.map((b) => b.appIds)
  )
  mergeStringSetMaps(
    target.routerIds,
    branches.map((b) => b.routerIds)
  )
  mergeStringSetMaps(
    target.wsIds,
    branches.map((b) => b.wsIds)
  )
  mergeFuncBindingMaps(
    target.funcBindings,
    branches.map((b) => b.funcBindings)
  )
  updateMergedShadowedVars(target, branches, [...divergedRobyn, ...divergedLoc, ...divergedMod, ...divergedCls])
}

/**
 * Clears all binding slots for a symbol name in the given frame.
 * @param frame Active ScopeFrame
 * @param name Identifier name
 * @returns {void}
 */
function clearFrameName(frame: ScopeFrame, name: string): void {
  frame.robynBindings.delete(name)
  frame.localImportBindings.delete(name)
  frame.moduleImportBindings.delete(name)
  frame.appIds.delete(name)
  frame.routerIds.delete(name)
  frame.wsIds.delete(name)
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
    frame.robynBindings.has(name) ||
    frame.localImportBindings.has(name) ||
    frame.moduleImportBindings.has(name) ||
    frame.appIds.has(name) ||
    frame.routerIds.has(name) ||
    frame.wsIds.has(name) ||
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
 * Slices a single UTF-8 source line using 0-based byte offsets.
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
 * Captures an immutable annotation identity snapshot from the lexical frame chain at definition time.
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
  const robynBindings = new Map<string, string>()
  const classBindings = new Map<string, ClassRecord>()
  const shadowedNames = new Set<string>()
  for (const f of frames) {
    for (const k of f.shadowedVars) {
      robynBindings.delete(k)
      classBindings.delete(k)
      shadowedNames.add(k)
    }
    for (const k of [
      ...f.localImportBindings.keys(),
      ...f.moduleImportBindings.keys(),
      ...f.appIds.keys(),
      ...f.routerIds.keys(),
      ...f.wsIds.keys(),
      ...f.funcBindings.keys(),
    ]) {
      robynBindings.delete(k)
      classBindings.delete(k)
      shadowedNames.add(k)
    }
    for (const [k, v] of f.classBindings.entries()) {
      robynBindings.delete(k)
      shadowedNames.delete(k)
      classBindings.set(k, v)
    }
    for (const [k, v] of f.robynBindings.entries()) {
      classBindings.delete(k)
      shadowedNames.delete(k)
      robynBindings.set(k, v)
    }
  }
  return { robynBindings, classBindings, shadowedNames, sourceLines }
}

/**
 * Resolves a dotted name against an AnnotationSnapshot.
 * @param dottedName Dotted Python type expression before `[`
 * @param snapshot Frozen definition-time AnnotationSnapshot
 * @returns {string | null} Canonical robyn symbol path or null
 */
function resolveDottedFromSnapshot(dottedName: string, snapshot: AnnotationSnapshot): string | null {
  const parts = dottedName.split('.').filter((p) => p.length > 0)
  if (parts.length === 0 || snapshot.shadowedNames.has(parts[0])) return null
  const rootCanonical = snapshot.robynBindings.get(parts[0])
  if (!rootCanonical) return null
  return parts.length === 1 ? rootCanonical : `${rootCanonical}.${parts.slice(1).join('.')}`
}

/**
 * Resolves an Identifier or MemberAccess chain against an immutable AnnotationSnapshot.
 * @param node AST expression node
 * @param snapshot Frozen AnnotationSnapshot
 * @param depth Current recursion depth
 * @returns {string | null} Canonical robyn symbol path or null
 */
function resolveCanonicalFromSnapshot(node: any, snapshot: AnnotationSnapshot, depth: number = 0): string | null {
  if (!node || typeof node !== 'object' || depth > MAX_CANONICAL_DEPTH) return null
  if (isNamedIdentifier(node)) {
    return snapshot.shadowedNames.has(node.name) ? null : (snapshot.robynBindings.get(node.name) ?? null)
  }
  if (node.type === MEMBER_ACCESS_TYPE && !node.computed) {
    const objCanonical = resolveCanonicalFromSnapshot(node.object, snapshot, depth + 1)
    const propName = node.property?.name
    if (objCanonical && typeof propName === 'string') return `${objCanonical}.${propName}`
  }
  return null
}

/**
 * Checks whether a `robyn` or `robyn.*` import is shadowed by a project-local file or package.
 * @param moduleName Imported module name
 * @param state Collector state containing filesByModule
 * @returns {boolean} True when a local module named `robyn` or matching submodule exists
 */
function isShadowedByLocalRobyn(moduleName: string, state: CollectorState): boolean {
  if (state.filesByModule.has('robyn')) return true
  return moduleName.startsWith('robyn.') && state.filesByModule.has(moduleName)
}

/**
 * Records a sequential Python import declaration into the active ScopeFrame.
 * Refuses to classify project-local `robyn.py` or `robyn/` packages as the official package.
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
    if (isRobynModuleName(fromValue) && !isShadowedByLocalRobyn(fromValue, state)) {
      frame.robynBindings.set(localName, `${fromValue}.${importedName}`)
    } else {
      frame.localImportBindings.set(localName, { fromModule: fromValue, importedName })
    }
    return
  }
  if (isRobynModuleName(importedName) && !isShadowedByLocalRobyn(importedName, state)) {
    frame.robynBindings.set(localName, importedName)
    if (localName === importedName && importedName.startsWith('robyn.')) {
      frame.robynBindings.set('robyn', 'robyn')
    }
  } else {
    frame.moduleImportBindings.set(localName, importedName)
  }
}

/**
 * Resolves an Identifier or MemberAccess chain to a canonical robyn.* symbol using lexical frames.
 * @param node AST expression node
 * @param frame Active ScopeFrame
 * @param depth Current recursion depth
 * @returns {string | null} Canonical robyn symbol path or null
 */
function resolveCanonicalRobynName(node: any, frame: ScopeFrame, depth: number = 0): string | null {
  if (!node || typeof node !== 'object' || depth > MAX_CANONICAL_DEPTH) return null
  if (isNamedIdentifier(node)) {
    const owner = findOwningFrame(frame, node.name)
    return owner ? (owner.robynBindings.get(node.name) ?? null) : null
  }
  if (node.type === MEMBER_ACCESS_TYPE && !node.computed) {
    const objCanonical = resolveCanonicalRobynName(node.object, frame, depth + 1)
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
 * Resolves exported app, router, or websocket IDs from a target file with cycle and depth guards.
 * @param file Target FileSymbols
 * @param exportName Exported binding name
 * @param kind Binding category ('app', 'router', or 'ws')
 * @param state Collector state
 * @param visited Cycle guard set
 * @param depth Current recursion depth
 * @returns {Set<string>} Resolved IDs (empty if not matched)
 */
function resolveExportedEntityIds(
  file: FileSymbols,
  exportName: string,
  kind: 'app' | 'router' | 'ws',
  state: CollectorState,
  visited: Set<string> = new Set(),
  depth: number = 0
): Set<string> {
  if (depth > MAX_EXPORT_DEPTH) return new Set()
  const visitKey = `${file.filename}::${kind}::${exportName}`
  if (visited.has(visitKey)) return new Set()
  visited.add(visitKey)
  let mapRef = file.exportedWsIds
  if (kind === 'app') mapRef = file.exportedAppIds
  else if (kind === 'router') mapRef = file.exportedRouterIds
  const direct = mapRef.get(exportName)
  if (direct && direct.size > 0) return new Set(direct)
  const localImp = file.exportedLocalImports.get(exportName)
  if (!localImp) return new Set()
  const nextFile = resolveImportedModule(localImp.fromModule, file, state)
  return nextFile
    ? resolveExportedEntityIds(nextFile, localImp.importedName, kind, state, visited, depth + 1)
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
 * Resolves entity IDs directly from a single Identifier binding in frame or local re-export.
 * @param name Identifier name
 * @param kind Binding category ('app', 'router', or 'ws')
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {Set<string>} Resolved IDs
 */
function resolveEntityIdsByName(
  name: string,
  kind: 'app' | 'router' | 'ws',
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): Set<string> {
  const owner = findOwningFrame(frame, name)
  if (!owner) return new Set()
  let localMap = owner.wsIds
  if (kind === 'app') localMap = owner.appIds
  else if (kind === 'router') localMap = owner.routerIds
  const localSet = localMap.get(name)
  if (localSet && localSet.size > 0) return new Set(localSet)
  const localImp = owner.localImportBindings.get(name)
  if (!localImp) return new Set()
  const target = resolveImportedModule(localImp.fromModule, file, state)
  return target ? resolveExportedEntityIds(target, localImp.importedName, kind, state) : new Set()
}

/**
 * Resolves entity IDs associated with a Robyn app, SubRouter, or WebSocket expression.
 * @param node Receiver AST node
 * @param kind Binding category ('app', 'router', or 'ws')
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {Set<string>} Set of matching IDs (empty when unresolved)
 */
function resolveEntityIds(
  node: AstNode | undefined,
  kind: 'app' | 'router' | 'ws',
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): Set<string> {
  if (!node || typeof node !== 'object') return new Set()
  if (isNamedIdentifier(node)) return resolveEntityIdsByName(node.name, kind, file, frame, state)
  if (!isSimpleMemberAccess(node)) return new Set()
  const target = resolveModuleBinding(node.object.name, frame, file, state)
  return target ? resolveExportedEntityIds(target, node.property.name, kind, state) : new Set()
}

/**
 * Resolves whether an expression refers to a Robyn app (alwaysMounted=true) or SubRouter.
 * @param node Receiver AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {ResolvedReceiver | null} Match info or null
 */
function resolveAppOrRouter(
  node: AstNode | undefined,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): ResolvedReceiver | null {
  const appIds = resolveEntityIds(node, 'app', file, frame, state)
  if (appIds.size > 0) return { ids: appIds, alwaysMounted: true }
  const routerIds = resolveEntityIds(node, 'router', file, frame, state)
  if (routerIds.size > 0) return { ids: routerIds, alwaysMounted: false }
  return null
}

/**
 * Checks whether a ClassRecord derives from a Robyn DI class via its frozen super chain.
 * @param record Candidate ClassRecord
 * @param depth Current inheritance depth
 * @param visited Cycle guard set
 * @returns {boolean} True when a Robyn DI class is an ancestor
 */
function isDiClassRecord(record: ClassRecord, depth: number = 0, visited: Set<string> = new Set()): boolean {
  if (depth > MAX_INHERITANCE_DEPTH || visited.has(record.key)) return false
  visited.add(record.key)
  if (record.isDirectDiSuper) return true
  for (const parent of record.resolvedSupers) {
    if (isDiClassRecord(parent, depth + 1, visited)) return true
  }
  return false
}

/**
 * Creates a ClassRecord with definition-time frozen resolvedSupers.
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
  let isDirectDiSuper = false
  for (const superNode of superNodes) {
    if (isRobynDiCanonical(resolveCanonicalRobynName(superNode, frame))) {
      isDirectDiSuper = true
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
    resolvedSupers,
    isDirectDiSuper,
  }
  state.classRecordByNode.set(classNode, record)
  return record
}

/**
 * Recovers the exact canonical symbol name of a generic DynamicType annotation from UTF-8 source text.
 * @param varType Parameter varType AST node
 * @param idNode Terminal string id emitted by uast4py
 * @param snapshot Frozen definition-time AnnotationSnapshot
 * @returns {string | null} Verified canonical robyn symbol path or null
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
 * Resolves a parameter varType annotation node to its canonical Robyn symbol name.
 * @param varType Parameter varType AST node
 * @param snapshot Frozen definition-time AnnotationSnapshot
 * @returns {string | null} Canonical Robyn symbol name or null
 */
function resolveAnnotationCanonical(varType: AstNode | undefined, snapshot: AnnotationSnapshot): string | null {
  if (!varType || typeof varType !== 'object') return null
  if (varType.type === MEMBER_ACCESS_TYPE) {
    return resolveCanonicalFromSnapshot(varType, snapshot)
  }
  const idNode = varType.id
  if (isNamedIdentifier(idNode)) {
    return resolveCanonicalFromSnapshot(idNode, snapshot)
  }
  if (typeof idNode === 'string' && varType.type === 'DynamicType') {
    return resolveGenericDynamicTypeCanonical(varType, idNode, snapshot)
  }
  return null
}

/**
 * Checks whether a parameter varType annotation resolves to Robyn Request.
 * @param varType Parameter varType AST node
 * @param snapshot Frozen definition-time AnnotationSnapshot
 * @returns {boolean} True when annotation matches official Robyn Request
 */
function isRequestTypeAnnotation(varType: AstNode | undefined, snapshot: AnnotationSnapshot): boolean {
  return isRobynRequestCanonical(resolveAnnotationCanonical(varType, snapshot))
}

/**
 * Checks whether a parameter varType annotation resolves to a Robyn DI type or subclass thereof.
 * @param varType Parameter varType AST node
 * @param snapshot Frozen definition-time AnnotationSnapshot
 * @returns {boolean} True when annotation matches a Robyn DI class or subclass
 */
function isDiTypeAnnotation(varType: AstNode | undefined, snapshot: AnnotationSnapshot): boolean {
  if (isRobynDiCanonical(resolveAnnotationCanonical(varType, snapshot))) return true
  const idNode = varType?.id
  if (isNamedIdentifier(idNode) && !snapshot.shadowedNames.has(idNode.name)) {
    const clsRec = snapshot.classBindings.get(idNode.name)
    if (clsRec && isDiClassRecord(clsRec)) return true
  }
  return false
}

/**
 * Records a PendingRegistration with a monotonically increasing file sequence number.
 * @param state Collector state
 * @param reg Registration payload without id/seq
 * @returns {void}
 */
function pushPendingRegistration(state: CollectorState, reg: Omit<PendingRegistration, 'id' | 'seq'>): void {
  const id = state.nextRegId++
  const seq = state.seqCounter++
  state.pendingRegistrations.push({ id, seq, ...reg })
}

/**
 * Emits a Robyn EntryPoint for a verified handler function.
 * Fails closed when any of the 4 location coordinates are missing, non-finite, negative, or inverted.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param receiverType Optional receiver class name
 * @returns {void}
 */
function addRobynEntryPoint(state: CollectorState, file: FileSymbols, funcNode: AstNode, receiverType?: string): void {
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
 * Emits a scoped Robyn source rule with exact finite non-inverted 4-coordinate FunctionDefinition bounds.
 * @param state Collector state
 * @param file FileSymbols owning the handler
 * @param funcNode FunctionDefinition AST node
 * @param sourcePath Parameter name or receiver path
 * @param attribute Source attribute tag
 * @returns {void}
 */
function addScopedRobynSource(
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
    kind: ROBYN_TAINT_TAG,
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
 * Stage 1 of Robyn parameter resolution: classifies explicit Request and DI component annotations.
 * @param state Collector state
 * @param reg Pending registration record
 * @param validParams Non-ignored, non-internal handler parameter nodes
 * @param classified Output set collecting already-classified parameter names
 * @returns {void}
 */
function emitStageOneComponentSources(
  state: CollectorState,
  reg: PendingRegistration,
  validParams: AstNode[],
  classified: Set<string>
): void {
  for (const param of validParams) {
    const name = getParamName(param)
    if (!name) continue
    if (isRequestTypeAnnotation(param?.varType, reg.snapshot)) {
      classified.add(name)
      addScopedRobynSource(state, reg.file, reg.funcNode, name, ROBYN_REQUEST_SOURCE_ATTR)
    } else if (isDiTypeAnnotation(param?.varType, reg.snapshot)) {
      classified.add(name)
      addScopedRobynSource(state, reg.file, reg.funcNode, name, ROBYN_DI_SOURCE_ATTR)
    }
  }
}

/**
 * Stage 2 of Robyn parameter resolution: classifies reserved parameter names regardless of explicit annotation.
 * Only skips names already consumed by Stage 1.
 * @param state Collector state
 * @param reg Pending registration record
 * @param validParams Non-ignored, non-internal handler parameter nodes
 * @param classified Output set collecting already-classified parameter names
 * @returns {void}
 */
function emitStageTwoReservedSources(
  state: CollectorState,
  reg: PendingRegistration,
  validParams: AstNode[],
  classified: Set<string>
): void {
  for (const param of validParams) {
    const name = getParamName(param)
    if (!name || classified.has(name)) continue
    if (ROBYN_RESERVED_REQUEST_PARAM_NAMES.has(name)) {
      classified.add(name)
      addScopedRobynSource(state, reg.file, reg.funcNode, name, ROBYN_REQUEST_SOURCE_ATTR)
    } else if (ROBYN_RESERVED_DI_PARAM_NAMES.has(name)) {
      classified.add(name)
      addScopedRobynSource(state, reg.file, reg.funcNode, name, ROBYN_DI_SOURCE_ATTR)
    }
  }
}

/**
 * Stage 3 of Robyn parameter resolution: classifies remaining standalone path/query parameters.
 * @param state Collector state
 * @param reg Pending registration record
 * @param validParams Non-ignored, non-internal handler parameter nodes
 * @param classified Set of parameter names already classified in stages 1 and 2
 * @param routeParamNames Route path parameter names extracted from `:param` placeholders
 * @returns {void}
 */
function emitStageThreeStandaloneSources(
  state: CollectorState,
  reg: PendingRegistration,
  validParams: AstNode[],
  classified: Set<string>,
  routeParamNames: Set<string>
): void {
  for (const param of validParams) {
    const name = getParamName(param)
    if (!name || classified.has(name) || ROBYN_NON_REQUEST_PARAM_NAMES.has(name)) continue
    if (routeParamNames.has(name) || isStandaloneParamType(param?.varType)) {
      addScopedRobynSource(state, reg.file, reg.funcNode, name, ROBYN_PARAM_SOURCE_ATTR)
    }
  }
}

/**
 * Applies Robyn v0.88.0 three-stage parameter resolution for HTTP and middleware handlers.
 * @param state Collector state
 * @param reg Pending registration record
 * @param validParams Non-ignored, non-internal handler parameter nodes
 * @param routeParamNames Route path parameter names extracted from `:param` placeholders
 * @returns {void}
 */
function emitHttpAndMiddlewareSources(
  state: CollectorState,
  reg: PendingRegistration,
  validParams: AstNode[],
  routeParamNames: Set<string>
): void {
  const classified = new Set<string>()
  emitStageOneComponentSources(state, reg, validParams, classified)
  emitStageTwoReservedSources(state, reg, validParams, classified)
  if (reg.handlerKind !== 'http') return
  emitStageThreeStandaloneSources(state, reg, validParams, classified, routeParamNames)
}

/**
 * Emits scoped WebSocket sources distinguishing modern v0.88.0 (`robyn_ws`) from legacy v0.65.0 (`robyn_ws_legacy`).
 * @param state Collector state
 * @param reg Pending registration record
 * @param validParams Non-ignored, non-internal handler parameter nodes
 * @returns {Set<string>} Parameter names consumed by WebSocket sources
 */
function emitWebSocketSources(state: CollectorState, reg: PendingRegistration, validParams: AstNode[]): Set<string> {
  const consumed = new Set<string>()
  const firstName = validParams[0] ? getParamName(validParams[0]) : null
  if (reg.handlerKind === 'ws_modern') {
    if (firstName) {
      consumed.add(firstName)
      addScopedRobynSource(state, reg.file, reg.funcNode, firstName, ROBYN_WS_SOURCE_ATTR)
    }
    return consumed
  }
  if (reg.handlerKind === 'ws_lifecycle') {
    if (firstName) {
      consumed.add(firstName)
      addScopedRobynSource(state, reg.file, reg.funcNode, firstName, ROBYN_WS_LEGACY_SOURCE_ATTR)
    }
    return consumed
  }
  if (validParams.length === 1 && firstName) {
    consumed.add(firstName)
    addScopedRobynSource(state, reg.file, reg.funcNode, firstName, ROBYN_WS_MSG_SOURCE_ATTR)
    return consumed
  }
  if (validParams.length >= 2) {
    if (firstName) {
      consumed.add(firstName)
      addScopedRobynSource(state, reg.file, reg.funcNode, firstName, ROBYN_WS_LEGACY_SOURCE_ATTR)
    }
    const msgName = getParamName(validParams[1])
    if (msgName) {
      consumed.add(msgName)
      addScopedRobynSource(state, reg.file, reg.funcNode, msgName, ROBYN_WS_MSG_SOURCE_ATTR)
    }
  }
  return consumed
}

/**
 * Registers a verified Robyn handler entrypoint and emits appropriate scoped taint sources.
 * @param state Collector state
 * @param reg Pending registration record whose router mount has been verified
 * @returns {void}
 */
function materializeRegistration(state: CollectorState, reg: PendingRegistration): void {
  addRobynEntryPoint(state, reg.file, reg.funcNode, reg.receiverType)
  if (reg.routePattern) state.robynRoutes.add(reg.routePattern)

  const params = Array.isArray(reg.funcNode.parameters) ? reg.funcNode.parameters : []
  const validParams = params.filter((p) => {
    const name = getParamName(p)
    return name !== null && !ROBYN_IGNORED_PARAMS.has(name) && !ROBYN_INTERNAL_DEP_PARAMS.has(name)
  })
  const routeParamNames = new Set(reg.routePattern ? extractRouteParamNames(reg.routePattern) : [])

  if (reg.handlerKind === 'ws_modern' || reg.handlerKind === 'ws_message' || reg.handlerKind === 'ws_lifecycle') {
    const wsNames = emitWebSocketSources(state, reg, validParams)
    for (const param of validParams) {
      const name = getParamName(param)
      if (!name || wsNames.has(name) || !routeParamNames.has(name)) continue
      addScopedRobynSource(state, reg.file, reg.funcNode, name, ROBYN_PARAM_SOURCE_ATTR)
    }
    return
  }
  emitHttpAndMiddlewareSources(state, reg, validParams, routeParamNames)
}

/**
 * Matches a classic `@ws.on("message" | "connect" | "close")` decorator AST node.
 * @param decorator Decorator CallExpression AST node
 * @param target MemberAccess callee node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {DecoratorMatch | null} Match info or null
 */
function matchWsOnDecorator(
  decorator: AstNode,
  target: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): DecoratorMatch | null {
  const wsIds = resolveEntityIds(target.object, 'ws', file, frame, state)
  if (wsIds.size === 0) return null
  const eventName = extractLiteralString(extractCallArg(decorator, 0, ['event', 'type']))
  if (!eventName || !ROBYN_WS_EVENTS.has(eventName)) return null
  return {
    pattern: null,
    handlerKind: eventName === 'message' ? 'ws_message' : 'ws_lifecycle',
    routerIds: wsIds,
    alwaysMounted: false,
  }
}

/**
 * Maps a Robyn app/router decorator method name to its handler classification.
 * @param methodName Decorator property name
 * @returns {HandlerKind | null} Handler kind or null when unrecognized
 */
function classifyAppDecoratorMethod(methodName: string): HandlerKind | null {
  if (ROBYN_ROUTE_DECORATOR_METHODS.has(methodName)) return 'http'
  if (methodName === 'websocket') return 'ws_modern'
  if (ROBYN_MIDDLEWARE_DECORATOR_METHODS.has(methodName)) {
    return methodName === 'before_request' ? 'before_request' : 'after_request'
  }
  return null
}

/**
 * Matches a decorator AST node as a Robyn route, middleware, modern websocket, or classic ws.on decorator.
 * Rejects bare `@app.before_request` / `@app.after_request` without call parentheses per Robyn runtime semantics.
 * @param decorator Decorator AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {DecoratorMatch | null} Match info or null
 */
function matchRobynDecorator(
  decorator: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): DecoratorMatch | null {
  if (!decorator || typeof decorator !== 'object') return null
  const isCall = decorator.type === CALL_EXPR_TYPE
  const target = isCall ? decorator.callee : decorator
  if (target?.type !== MEMBER_ACCESS_TYPE || target.computed || !isNamedIdentifier(target.property)) {
    return null
  }
  const methodName = target.property.name
  if (methodName === 'on') {
    return isCall ? matchWsOnDecorator(decorator, target, file, frame, state) : null
  }
  const handlerKind = classifyAppDecoratorMethod(methodName)
  if (!handlerKind) return null
  if ((handlerKind === 'before_request' || handlerKind === 'after_request') && !isCall) {
    return null
  }
  const receiver = resolveAppOrRouter(target.object, file, frame, state)
  if (!receiver) return null
  const pattern = isCall ? extractLiteralString(extractCallArg(decorator, 0, ['endpoint', 'path'])) : null
  return { pattern, handlerKind, routerIds: receiver.ids, alwaysMounted: receiver.alwaysMounted }
}

/**
 * Queues registrations for all matching Robyn decorators attached to a FunctionDefinition.
 * @param funcNode FunctionDefinition AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame at definition site
 * @param snapshot Frozen definition-time AnnotationSnapshot
 * @param state Collector state
 * @param receiverType Optional class name
 * @returns {void}
 */
function processDecoratedHandler(
  funcNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  snapshot: AnnotationSnapshot,
  state: CollectorState,
  receiverType?: string
): void {
  for (const dec of getNodeDecorators(funcNode)) {
    const match = matchRobynDecorator(dec, file, frame, state)
    if (match) {
      pushPendingRegistration(state, {
        ownerFile: file.shortFileName,
        file,
        funcNode,
        snapshot,
        routePattern: match.pattern,
        handlerKind: match.handlerKind,
        receiverType,
        routerIds: match.routerIds,
        alwaysMounted: match.alwaysMounted,
      })
    }
  }
}

/**
 * Rebinds targetName to an app, router, websocket, class, or function alias derived from rhs.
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
  const appIds = resolveEntityIds(rhs, 'app', file, frame, state)
  if (appIds.size > 0) {
    clearFrameName(frame, targetName)
    frame.appIds.set(targetName, appIds)
    return true
  }
  const routerIds = resolveEntityIds(rhs, 'router', file, frame, state)
  if (routerIds.size > 0) {
    clearFrameName(frame, targetName)
    frame.routerIds.set(targetName, routerIds)
    return true
  }
  const wsIds = resolveEntityIds(rhs, 'ws', file, frame, state)
  if (wsIds.size > 0) {
    clearFrameName(frame, targetName)
    frame.wsIds.set(targetName, wsIds)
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
 * Records a Robyn(), SubRouter(), or WebSocket() constructor binding.
 * @param targetName Assigned identifier name
 * @param callNode CallExpression AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param emitViews Whether to record mounted app IDs on global collector state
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
  const canonical = resolveCanonicalRobynName(callNode.callee, frame)
  const locKey = buildNodeLocKey(callNode)
  if (isRobynAppCanonical(canonical)) {
    const appId = `${file.shortFileName}::app::${locKey}`
    clearFrameName(frame, targetName)
    frame.appIds.set(targetName, new Set([appId]))
    if (emitViews) {
      state.hasAppInstance = true
      state.mountedAppIds.add(appId)
    }
    return
  }
  if (isRobynSubRouterCanonical(canonical)) {
    clearFrameName(frame, targetName)
    frame.routerIds.set(targetName, new Set([`${file.shortFileName}::router::${locKey}`]))
    return
  }
  if (isRobynWebSocketCanonical(canonical)) {
    const appArg = extractCallArg(callNode, 0, ['robyn', 'app'])
    const owner = appArg ? resolveAppOrRouter(appArg, file, frame, state) : null
    if (owner && owner.ids.size > 0) {
      clearFrameName(frame, targetName)
      frame.wsIds.set(targetName, new Set(owner.ids))
      return
    }
  }
  invalidateName(frame, targetName)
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
  if (
    (isNamedIdentifier(parts.rhs) || isSimpleMemberAccess(parts.rhs)) &&
    assignAliasBinding(parts.targetName, parts.rhs!, file, frame, state)
  ) {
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
  f.robynBindings = new Map(targetFile.exportedRobyn)
  f.localImportBindings = new Map(targetFile.exportedLocalImports)
  f.moduleImportBindings = new Map(targetFile.exportedModuleImports)
  f.classBindings = new Map(targetFile.exportedClasses)
  return snapshotAnnotationBindings(f, targetFile.sourceLines)
}

/**
 * Handles `app.include_router(subrouter)` and `parent_router.include_router(child_router)`
 * recording copy-on-mount sequence timing.
 * @param callNode CallExpression AST node
 * @param receiver Resolved parent app or SubRouter info
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleIncludeRouterCall(
  callNode: AstNode,
  receiver: ResolvedReceiver,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): void {
  const childArg = extractCallArg(callNode, 0, ['router'])
  const childIds = childArg ? resolveEntityIds(childArg, 'router', file, frame, state) : new Set<string>()
  if (childIds.size === 0) return
  state.routerEdges.push({
    parentIds: new Set(receiver.ids),
    childIds,
    ownerFile: file.shortFileName,
    seq: state.seqCounter++,
  })
}

/**
 * Validates `route_type` in `add_route`:
 * - String literals must be exact uppercase GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS.
 * - Enum members must resolve to an imported Robyn HttpMethod member (including CONNECT/TRACE).
 * @param node route_type argument AST node
 * @param frame Active ScopeFrame
 * @returns {boolean} True when route_type is a valid Robyn add_route HTTP method
 */
function isValidAddRouteMethod(node: AstNode | null, frame: ScopeFrame): boolean {
  if (!node || typeof node !== 'object') return false
  if (node.type === 'Literal' && typeof node.value === 'string') {
    return isValidAddRouteStringMethod(node.value)
  }
  if (node.type === MEMBER_ACCESS_TYPE && !node.computed && isNamedIdentifier(node.property)) {
    const objCanonical = resolveCanonicalRobynName(node.object, frame)
    if (!isRobynHttpMethodCanonical(objCanonical)) return false
    return ROBYN_HTTP_METHOD_ENUM_MEMBERS.has(node.property.name)
  }
  return false
}

/**
 * Handles `app.add_route(route_type, endpoint, handler)` and `router.add_route(...)`.
 * Validates official keyword names (`route_type`, `endpoint`, `handler`) and method provenance.
 * @param callNode CallExpression AST node
 * @param receiver Resolved parent app or SubRouter info
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function handleAddRouteCall(
  callNode: AstNode,
  receiver: ResolvedReceiver,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState
): void {
  const routeTypeArg = extractCallArg(callNode, 0, ['route_type'])
  if (!isValidAddRouteMethod(routeTypeArg, frame)) return
  const endpointArg = extractCallArg(callNode, 1, ['endpoint'])
  const handlerArg = extractCallArg(callNode, 2, ['handler'])
  if (!handlerArg) return
  const routePattern = extractLiteralString(endpointArg)
  const funcMatches = resolveFuncsFromNode(handlerArg, file, frame, state)
  for (const funcMatch of funcMatches) {
    const snapshot = funcMatch.annotationSnapshot ?? buildExportedSnapshot(funcMatch.file)
    pushPendingRegistration(state, {
      ownerFile: file.shortFileName,
      file: funcMatch.file,
      funcNode: funcMatch.funcNode,
      snapshot,
      routePattern,
      handlerKind: 'http',
      routerIds: new Set(receiver.ids),
      alwaysMounted: receiver.alwaysMounted,
    })
  }
}

/**
 * Binds a single argument expression into a factory callee parameter slot when it references a tracked entity.
 * @param paramName Parameter identifier name in the callee
 * @param argNode Argument expression AST node in the caller
 * @param callerFile FileSymbols of the caller
 * @param callerFrame ScopeFrame of the caller
 * @param calleeFrame ScopeFrame of the callee
 * @param state Collector state
 * @returns {void}
 */
function bindFactoryArg(
  paramName: string,
  argNode: AstNode,
  callerFile: FileSymbols,
  callerFrame: ScopeFrame,
  calleeFrame: ScopeFrame,
  state: CollectorState
): void {
  const appIds = resolveEntityIds(argNode, 'app', callerFile, callerFrame, state)
  if (appIds.size > 0) {
    clearFrameName(calleeFrame, paramName)
    calleeFrame.appIds.set(paramName, appIds)
    return
  }
  const routerIds = resolveEntityIds(argNode, 'router', callerFile, callerFrame, state)
  if (routerIds.size > 0) {
    clearFrameName(calleeFrame, paramName)
    calleeFrame.routerIds.set(paramName, routerIds)
    return
  }
  const wsIds = resolveEntityIds(argNode, 'ws', callerFile, callerFrame, state)
  if (wsIds.size > 0) {
    clearFrameName(calleeFrame, paramName)
    calleeFrame.wsIds.set(paramName, wsIds)
  }
}

/**
 * Seeds a callee ScopeFrame with tracked Robyn arguments passed by a reachable factory call.
 * @param callNode CallExpression AST node
 * @param calleeFunc Callee FunctionDefinition AST node
 * @param callerFile FileSymbols of the caller
 * @param callerFrame ScopeFrame of the caller
 * @param calleeFrame Fresh ScopeFrame for the callee body
 * @param state Collector state
 * @returns {void}
 */
function bindFactoryCallArgs(
  callNode: AstNode,
  calleeFunc: AstNode,
  callerFile: FileSymbols,
  callerFrame: ScopeFrame,
  calleeFrame: ScopeFrame,
  state: CollectorState
): void {
  const params = Array.isArray(calleeFunc.parameters) ? calleeFunc.parameters : []
  const args = Array.isArray(callNode.arguments) ? callNode.arguments : []
  let posIdx = 0
  for (const arg of args) {
    if (arg?.type === VAR_DECL_TYPE && arg.id?.name && arg.init) {
      bindFactoryArg(arg.id.name, arg.init, callerFile, callerFrame, calleeFrame, state)
      continue
    }
    const paramName = params[posIdx] ? getParamName(params[posIdx]) : null
    if (paramName && arg) {
      bindFactoryArg(paramName, arg, callerFile, callerFrame, calleeFrame, state)
    }
    posIdx++
  }
}

/**
 * Builds a fallback lexical parent frame seeded with a file's exported bindings for cross-file factory calls.
 * @param file Target FileSymbols
 * @returns {ScopeFrame} Seeded parent ScopeFrame
 */
function createExportedParentFrame(file: FileSymbols): ScopeFrame {
  const f = createScopeFrame(null, file.topLevelFuncs, file.topLevelClasses)
  f.robynBindings = new Map(file.exportedRobyn)
  f.localImportBindings = new Map(file.exportedLocalImports)
  f.moduleImportBindings = new Map(file.exportedModuleImports)
  f.appIds = cloneStringSetMap(file.exportedAppIds)
  f.routerIds = cloneStringSetMap(file.exportedRouterIds)
  f.wsIds = cloneStringSetMap(file.exportedWsIds)
  f.funcBindings = cloneFuncBindingMap(file.exportedFuncs)
  f.classBindings = new Map(file.exportedClasses)
  return f
}

/**
 * Walks a reachable factory function called from top-level or another reachable factory.
 * Uncalled module-level functions are never walked during entrypoint emission.
 * @param callNode CallExpression AST node
 * @param file FileSymbols of the caller
 * @param frame ScopeFrame of the caller
 * @param state Collector state
 * @param walkBody Callback walking the callee body statements
 * @returns {void}
 */
function maybeWalkReachableFactory(
  callNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  walkBody: (stmts: AstNode[], calleeFile: FileSymbols, calleeFrame: ScopeFrame) => boolean
): void {
  if (state.factoryDepth >= MAX_FACTORY_DEPTH) return
  const matches = resolveFuncsFromNode(callNode.callee, file, frame, state)
  for (const match of matches) {
    if (getNodeDecorators(match.funcNode).length > 0) continue
    const key = `${match.file.shortFileName}::${match.funcNode.id?.name ?? ''}::${buildNodeLocKey(match.funcNode)}`
    if (state.activeFactoryKeys.has(key)) continue
    state.activeFactoryKeys.add(key)
    const deferred = state.deferredModuleFuncs.find((d) => d.funcNode === match.funcNode)
    const baseParent = deferred?.childFrame.parent ?? createExportedParentFrame(match.file)
    const calleeFrame = createFunctionFrame(baseParent, match.file, match.funcNode)
    bindFactoryCallArgs(callNode, match.funcNode, file, frame, calleeFrame, state)
    const savedThrows = state.throwCollectors
    const savedExits = state.exitCollectors
    state.throwCollectors = []
    state.exitCollectors = []
    state.factoryDepth++
    try {
      walkBody(getFunctionBodyStatements(match.funcNode), match.file, calleeFrame)
    } finally {
      state.factoryDepth--
      state.throwCollectors = savedThrows
      state.exitCollectors = savedExits
      state.activeFactoryKeys.delete(key)
    }
  }
}

/**
 * Handles imperative Robyn calls (`include_router`, `add_route`) and reachable factory invocations.
 * @param callNode CallExpression AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param walkBody Callback walking a reachable factory body
 * @returns {void}
 */
function handleRobynCall(
  callNode: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  walkBody: (stmts: AstNode[], calleeFile: FileSymbols, calleeFrame: ScopeFrame) => boolean
): void {
  const { callee } = callNode
  if (callee?.type === MEMBER_ACCESS_TYPE && !callee.computed && isNamedIdentifier(callee.property)) {
    const methodName = callee.property.name
    if (methodName === 'include_router' || methodName === 'add_route') {
      const receiver = resolveAppOrRouter(callee.object, file, frame, state)
      if (!receiver) return
      if (methodName === 'include_router') handleIncludeRouterCall(callNode, receiver, file, frame, state)
      else handleAddRouteCall(callNode, receiver, file, frame, state)
      return
    }
  }
  maybeWalkReachableFactory(callNode, file, frame, state, walkBody)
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
    const snapshot = snapshotAnnotationBindings(classFrame, file.sourceLines)
    if (emitViews) {
      processDecoratedHandler(member, file, classFrame, snapshot, state, classRecord.className)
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
 * Walks class-body statements sequentially with an isolated classFrame and isolated collector stacks.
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
  const savedThrows = state.throwCollectors
  const savedExits = state.exitCollectors
  state.throwCollectors = []
  state.exitCollectors = []
  try {
    const classFrame = createScopeFrame(outerFrame)
    const members = Array.isArray(classRecord.node.body) ? classRecord.node.body : []
    for (const member of members) {
      if (member && typeof member === 'object') {
        visitClassBodyMember(member, classRecord, file, classFrame, state, emitViews)
      }
    }
  } finally {
    state.throwCollectors = savedThrows
    state.exitCollectors = savedExits
  }
}

/**
 * Handles a FunctionDefinition statement during scope traversal.
 * Isolates throwCollectors and exitCollectors across function boundaries.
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
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => boolean
): void {
  const snapshot = snapshotAnnotationBindings(frame, file.sourceLines)
  if (emitViews) {
    processDecoratedHandler(stmt, file, frame, snapshot, state)
  }
  const name = stmt.id?.name
  if (typeof name === 'string' && name) {
    clearFrameName(frame, name)
    frame.funcBindings.set(name, [{ file, funcNode: stmt, annotationSnapshot: snapshot }])
    frame.definiteBindings.add(name)
  }
  const childFrame = createFunctionFrame(frame, file, stmt)
  if (emitViews && !frame.parent) {
    state.deferredModuleFuncs.push({ file, funcNode: stmt, childFrame })
    return
  }
  const savedThrows = state.throwCollectors
  const savedExits = state.exitCollectors
  state.throwCollectors = []
  state.exitCollectors = []
  try {
    walkChild(getFunctionBodyStatements(stmt), childFrame, depth + 1)
  } finally {
    state.throwCollectors = savedThrows
    state.exitCollectors = savedExits
  }
}

/**
 * Handles a ClassDefinition statement during scope traversal.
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
 * Dispatches binding updates and Robyn registration calls for a single non-definition statement.
 * @param stmt Statement AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param emitViews Whether to emit entrypoints on Robyn calls
 * @param walkBody Callback walking a reachable factory body
 * @returns {void}
 */
function visitNonDefStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  emitViews: boolean,
  walkBody: (stmts: AstNode[], calleeFile: FileSymbols, calleeFrame: ScopeFrame) => boolean
): void {
  const expr = stmt.type === 'ExpressionStatement' ? stmt.expression : stmt
  if (expr?.type === VAR_DECL_TYPE || expr?.type === ASSIGN_EXPR_TYPE) {
    processBindingAssignment(expr, file, frame, state, emitViews)
  } else if (emitViews && expr?.type === CALL_EXPR_TYPE) {
    handleRobynCall(expr, file, frame, state, walkBody)
  }
}

/**
 * Records a cloned ScopeFrame into all active throwCollectors when a statement may raise.
 * @param frame Active ScopeFrame immediately before the potentially throwing statement
 * @param state Collector state containing throwCollectors stack
 * @returns {void}
 */
function recordThrowSnapshot(frame: ScopeFrame, state: CollectorState): void {
  if (state.throwCollectors.length === 0) return
  const snapshot = cloneScopeFrame(frame)
  const top = state.throwCollectors[state.throwCollectors.length - 1]
  top.push(snapshot)
}

/**
 * Records an early-exit ScopeFrame into the active exitCollector if present.
 * @param frame Active ScopeFrame at return or raise
 * @param state Collector state containing exitCollectors stack
 * @returns {void}
 */
function recordExitSnapshot(frame: ScopeFrame, state: CollectorState): void {
  if (state.exitCollectors.length === 0) return
  state.exitCollectors[state.exitCollectors.length - 1].push(cloneScopeFrame(frame))
}

/**
 * Checks whether an identifier is definitely bound along the active lexical frame chain.
 * @param frame Active ScopeFrame
 * @param name Identifier name
 * @returns {boolean} True when name is guaranteed bound before evaluation
 */
function isDefinitelyBound(frame: ScopeFrame, name: string): boolean {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.definiteBindings.has(name)) return true
    if (frameOwnsName(cur, name) || cur.funcs.has(name) || cur.classes.has(name)) return false
    cur = cur.parent
  }
  return false
}

/**
 * Checks whether an expression node is deterministic and non-throwing (literal, builtin, or bound identifier).
 * @param expr Candidate AST expression node
 * @param frame Active ScopeFrame
 * @returns {boolean} True when evaluating expr cannot raise at runtime
 */
function isDeterministicNonThrowingExpr(expr: AstNode | undefined, frame: ScopeFrame): boolean {
  if (!expr || typeof expr !== 'object') return true
  if (expr.type === 'Literal') return true
  if (!isNamedIdentifier(expr)) return false
  if (NON_THROWING_BUILTINS.has(expr.name)) return true
  return isDefinitelyBound(frame, expr.name)
}

/**
 * Walks an IfStatement using isolated branch ScopeFrames, recording throw snapshots for non-trivial tests.
 * Uses uast4py's `.alternative` field (falling back to `.alternate`).
 * @param stmt IfStatement AST node
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param depth Current recursion depth
 * @param walkChild Recursive statement walker returning true when branch unconditionally exited
 * @returns {boolean} True when both branches unconditionally exit
 */
function walkIfStatement(
  stmt: AstNode,
  frame: ScopeFrame,
  state: CollectorState,
  depth: number,
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => boolean
): boolean {
  if (!isDeterministicNonThrowingExpr(stmt.test, frame)) {
    recordThrowSnapshot(frame, state)
  }
  const preFrame = cloneScopeFrame(frame)
  const thenFrame = cloneScopeFrame(preFrame)
  const thenExited = walkChild(toStatementArray(stmt.consequent), thenFrame, depth + 1)
  const altNode = stmt.alternative ?? stmt.alternate
  if (!altNode) {
    if (!thenExited) mergeScopeFrames(frame, [preFrame, thenFrame])
    return false
  }
  const elseFrame = cloneScopeFrame(preFrame)
  const elseExited = walkChild(toStatementArray(altNode), elseFrame, depth + 1)
  if (thenExited && elseExited) return true
  if (thenExited) mergeScopeFrames(frame, [elseFrame])
  else if (elseExited) mergeScopeFrames(frame, [thenFrame])
  else mergeScopeFrames(frame, [thenFrame, elseFrame])
  return false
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

/**
 * Checks whether a statement is a deterministic non-throwing simple local assignment.
 * @param stmt Statement AST node inside a `try` block
 * @param frame Active ScopeFrame immediately before stmt executes
 * @returns {boolean} True when stmt cannot raise at runtime
 */
function isDeterministicNonThrowingStatement(stmt: AstNode, frame: ScopeFrame): boolean {
  if (!stmt || typeof stmt !== 'object') return false
  const expr = stmt.type === 'ExpressionStatement' ? stmt.expression : stmt
  if (!expr || typeof expr !== 'object') return false
  if (expr.type === VAR_DECL_TYPE && expr.init?.type === IMPORT_EXPR_TYPE) return false
  const parts = extractAssignmentParts(expr)
  if (!parts || !parts.rhs || typeof parts.rhs !== 'object') return false
  if (parts.rhs.type === 'Literal') return true
  if (!isNamedIdentifier(parts.rhs)) return false
  if (NON_THROWING_BUILTINS.has(parts.rhs.name)) return true
  return isDefinitelyBound(frame, parts.rhs.name)
}

/**
 * Evaluates a `try` block body with an isolated throwCollector and exitCollector.
 * @param stmt TryStatement AST node
 * @param preTryFrame Cloned frame entering the `try` block
 * @param state Collector state
 * @param depth Current recursion depth
 * @param walkChild Recursive statement walker
 * @returns {{ tryFrame: ScopeFrame; tryExited: boolean; exceptSnapshots: ScopeFrame[]; exitSnapshots: ScopeFrame[] }} Evaluation results
 */
function evaluateTryBlockBody(
  stmt: AstNode,
  preTryFrame: ScopeFrame,
  state: CollectorState,
  depth: number,
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => boolean
): { tryFrame: ScopeFrame; tryExited: boolean; exceptSnapshots: ScopeFrame[]; exitSnapshots: ScopeFrame[] } {
  const tryFrame = cloneScopeFrame(preTryFrame)
  const exceptSnapshots: ScopeFrame[] = []
  const exitSnapshots: ScopeFrame[] = []
  state.throwCollectors.push(exceptSnapshots)
  state.exitCollectors.push(exitSnapshots)
  let tryExited = false
  try {
    tryExited = walkChild(toStatementArray((stmt.block ?? stmt.body) as AstNode | undefined), tryFrame, depth + 1)
  } finally {
    state.throwCollectors.pop()
    state.exitCollectors.pop()
  }
  return { tryFrame, tryExited, exceptSnapshots, exitSnapshots }
}

const CATCH_ALL_EXCEPTION_NAMES = new Set<string>(['Exception', 'BaseException'])

/**
 * Checks whether a single CatchClause parameter represents a catch-all exception clause.
 * @param param CatchClause parameter AST node or null
 * @param sourceLines Source lines of the owning file for recovering dropped bare exception type names
 * @returns {boolean} True when param matches bare `except:`, `Exception`, or `BaseException`
 */
function matchesCatchAllParam(param: AstNode | null | undefined, sourceLines: string[] | null): boolean {
  if (!param) return true
  if (isNamedIdentifier(param.init)) return CATCH_ALL_EXCEPTION_NAMES.has(param.init.name)
  if (!param.init && param.loc) {
    const text = extractSourceSlice(sourceLines, param.loc)?.trim()
    return Boolean(text && CATCH_ALL_EXCEPTION_NAMES.has(text))
  }
  return false
}

/**
 * Checks whether a Python CatchClause is a catch-all handler (bare `except:`, `Exception`, or `BaseException`).
 * Typed handlers such as `except KeyError:` return false so unhandled throws continue propagating.
 * @param handler CatchClause AST node
 * @param sourceLines Source lines of the owning file for recovering dropped bare exception type names
 * @returns {boolean} True when handler catches all standard exceptions
 */
function isCatchAllHandler(handler: AstNode, sourceLines: string[] | null): boolean {
  const params = Array.isArray(handler?.parameter) ? handler.parameter : []
  if (params.length === 0) return true
  return params.some((param) => matchesCatchAllParam(param, sourceLines))
}

/**
 * Runs exception handlers for a TryStatement, capturing any throws or early exits raised inside the handlers.
 * @param stmt TryStatement AST node
 * @param exceptEntryFrame Merged exception-entry frame or null
 * @param state Collector state
 * @param depth Current recursion depth
 * @param walkChild Recursive statement walker
 * @returns {{ continuing: ScopeFrame[]; handlerThrows: ScopeFrame[]; handlerExits: ScopeFrame[] }} Handler results
 */
function runTryHandlers(
  stmt: AstNode,
  exceptEntryFrame: ScopeFrame | null,
  state: CollectorState,
  depth: number,
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => boolean
): { continuing: ScopeFrame[]; handlerThrows: ScopeFrame[]; handlerExits: ScopeFrame[] } {
  const continuing: ScopeFrame[] = []
  const handlerThrows: ScopeFrame[] = []
  const handlerExits: ScopeFrame[] = []
  if (!exceptEntryFrame) return { continuing, handlerThrows, handlerExits }
  state.throwCollectors.push(handlerThrows)
  state.exitCollectors.push(handlerExits)
  try {
    for (const h of getTryHandlers(stmt)) {
      const hFrame = cloneScopeFrame(exceptEntryFrame)
      const hExited = walkChild(toStatementArray(h), hFrame, depth + 1)
      if (!hExited) continuing.push(hFrame)
    }
  } finally {
    state.throwCollectors.pop()
    state.exitCollectors.pop()
  }
  return { continuing, handlerThrows, handlerExits }
}

/**
 * Runs a finalizer over a snapshot list and pushes surviving post-finally frames into an outer collector.
 * Isolates throwCollectors and exitCollectors during synthetic replay so pre-finalizer snapshots cannot leak.
 * @param finalizerStmts Statements inside the finally block
 * @param snapshots Snapshots entering finally on throw or return
 * @param outerCollector Outer throw or exit collector receiving post-finally frames
 * @param state Collector state whose stacks are temporarily isolated
 * @param depth Current recursion depth
 * @param walkChildNoEmit Recursive statement walker with emitViews=false
 * @returns {void}
 */
function propagateSnapshotsThroughFinally(
  finalizerStmts: AstNode[],
  snapshots: ScopeFrame[],
  outerCollector: ScopeFrame[],
  state: CollectorState,
  depth: number,
  walkChildNoEmit: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => boolean
): void {
  const savedThrows = state.throwCollectors
  const savedExits = state.exitCollectors
  state.throwCollectors = []
  state.exitCollectors = []
  try {
    for (const snap of snapshots) {
      const postFrame = cloneScopeFrame(snap)
      const exited = walkChildNoEmit(finalizerStmts, postFrame, depth + 1)
      if (!exited) outerCollector.push(postFrame)
    }
  } finally {
    state.throwCollectors = savedThrows
    state.exitCollectors = savedExits
  }
}

/**
 * Pushes raw or finally-transformed snapshots into an outer collector array.
 * @param outerCollector Target outer collector array
 * @param snapshots Source snapshots from inner try block
 * @param finalizerStmts Optional finalizer statements to replay over snapshots
 * @param state Collector state
 * @param depth Current recursion depth
 * @param walkChildNoEmit Recursive statement walker with emitViews=false
 * @returns {void}
 */
function pushTransformedSnapshots(
  outerCollector: ScopeFrame[],
  snapshots: ScopeFrame[],
  finalizerStmts: AstNode[] | null,
  state: CollectorState,
  depth: number,
  walkChildNoEmit: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => boolean
): void {
  if (finalizerStmts) {
    propagateSnapshotsThroughFinally(finalizerStmts, snapshots, outerCollector, state, depth, walkChildNoEmit)
    return
  }
  for (const snap of snapshots) outerCollector.push(cloneScopeFrame(snap))
}

/**
 * Propagates unhandled inner try snapshots and early returns to outer collector stacks.
 * When finalizerStmts are present, transforms each snapshot through the finalizer before propagating.
 * @param state Collector state
 * @param unhandledThrows Whether the inner try can escape via unhandled exception
 * @param exceptSnapshots Snapshots captured at inner throw points
 * @param exitSnapshots Snapshots captured at inner return points
 * @param propagateExits Whether inner returns escape through finally
 * @param finalizerStmts Optional finalizer statements executed on exit/throw paths
 * @param depth Current recursion depth
 * @param walkChildNoEmit Recursive statement walker with emitViews=false
 * @returns {void}
 */
function propagateNestedTryEffects(
  state: CollectorState,
  unhandledThrows: boolean,
  exceptSnapshots: ScopeFrame[],
  exitSnapshots: ScopeFrame[],
  propagateExits: boolean,
  finalizerStmts: AstNode[] | null,
  depth: number,
  walkChildNoEmit: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => boolean
): void {
  if (unhandledThrows && state.throwCollectors.length > 0 && exceptSnapshots.length > 0) {
    const outerThrows = state.throwCollectors[state.throwCollectors.length - 1]
    pushTransformedSnapshots(outerThrows, exceptSnapshots, finalizerStmts, state, depth, walkChildNoEmit)
  }
  if (propagateExits && state.exitCollectors.length > 0 && exitSnapshots.length > 0) {
    const outerExits = state.exitCollectors[state.exitCollectors.length - 1]
    pushTransformedSnapshots(outerExits, exitSnapshots, finalizerStmts, state, depth, walkChildNoEmit)
  }
}

/**
 * Walks a TryStatement separating normal continuation, typed/catch-all exception propagation,
 * handler throws/exits, and post-finally transforms into outer collectors.
 * @param stmt TryStatement AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param depth Current recursion depth
 * @param walkChild Recursive statement walker (with active emitViews)
 * @param walkChildNoEmit Recursive statement walker with emitViews=false
 * @returns {boolean} True when all paths through try/except/finally unconditionally exit
 */
function walkTryStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  depth: number,
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => boolean,
  walkChildNoEmit: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => boolean
): boolean {
  const preTryFrame = cloneScopeFrame(frame)
  const { tryFrame, tryExited, exceptSnapshots, exitSnapshots } = evaluateTryBlockBody(
    stmt,
    preTryFrame,
    state,
    depth,
    walkChild
  )
  const handlers = getTryHandlers(stmt)
  const exceptEntryFrame = exceptSnapshots.length > 0 ? cloneScopeFrame(preTryFrame) : null
  if (exceptEntryFrame) mergeScopeFrames(exceptEntryFrame, exceptSnapshots)

  const { continuing, handlerThrows, handlerExits } = runTryHandlers(stmt, exceptEntryFrame, state, depth, walkChild)
  const normalBranches: ScopeFrame[] = tryExited ? [...continuing] : [tryFrame, ...continuing]
  const hasNormal = normalBranches.length > 0
  const normalPostFrame = cloneScopeFrame(preTryFrame)
  if (hasNormal) mergeScopeFrames(normalPostFrame, normalBranches)

  const hasCatchAll = handlers.some((h) => isCatchAllHandler(h, file.sourceLines))
  const propagatingThrows: ScopeFrame[] = [...(!hasCatchAll ? exceptSnapshots : []), ...handlerThrows]
  const propagatingExits: ScopeFrame[] = [...exitSnapshots, ...handlerExits]
  const unhandledThrows = propagatingThrows.length > 0
  if (!stmt.finalizer) {
    propagateNestedTryEffects(
      state,
      unhandledThrows,
      propagatingThrows,
      propagatingExits,
      true,
      null,
      depth,
      walkChildNoEmit
    )
    if (hasNormal) mergeScopeFrames(frame, [normalPostFrame])
    return !hasNormal
  }

  const finalizerStmts = toStatementArray(stmt.finalizer as AstNode | undefined)
  const finallyInputs: ScopeFrame[] = [...propagatingExits, ...handlerThrows]
  if (hasNormal) finallyInputs.push(normalPostFrame)
  if (exceptEntryFrame) finallyInputs.push(exceptEntryFrame)
  const finallyEntryFrame = cloneScopeFrame(preTryFrame)
  if (finallyInputs.length > 0) mergeScopeFrames(finallyEntryFrame, finallyInputs)
  const finExited = walkChild(finalizerStmts, finallyEntryFrame, depth + 1)
  propagateNestedTryEffects(
    state,
    unhandledThrows,
    propagatingThrows,
    propagatingExits,
    !finExited,
    finalizerStmts,
    depth,
    walkChildNoEmit
  )

  if (!hasNormal || finExited) return true
  const contFrame = cloneScopeFrame(normalPostFrame)
  const savedThrows = state.throwCollectors
  const savedExits = state.exitCollectors
  state.throwCollectors = []
  state.exitCollectors = []
  try {
    walkChildNoEmit(finalizerStmts, contFrame, depth + 1)
  } finally {
    state.throwCollectors = savedThrows
    state.exitCollectors = savedExits
  }
  mergeScopeFrames(frame, [contFrame])
  return false
}

/**
 * Records throw or early-exit snapshots for a ReturnStatement or ThrowStatement.
 * @param stmt ReturnStatement or ThrowStatement AST node
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @returns {void}
 */
function recordReturnOrThrow(stmt: AstNode, frame: ScopeFrame, state: CollectorState): void {
  if (stmt.type === THROW_STMT_TYPE) {
    recordThrowSnapshot(frame, state)
    return
  }
  if (stmt.argument && !isDeterministicNonThrowingExpr(stmt.argument, frame)) {
    recordThrowSnapshot(frame, state)
  }
  recordExitSnapshot(frame, state)
}

/**
 * Dispatches a single statement inside walkScopeStatements with branch isolation and throw tracking.
 * @param stmt Statement AST node
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param depth Current recursion depth
 * @param emitViews Whether to emit entrypoints/sources
 * @param walkChild Recursive statement walker
 * @param walkChildNoEmit Recursive statement walker with emitViews=false
 * @param walkFactoryBody Callback walking a reachable factory function body
 * @returns {boolean} True when statement unconditionally exits the enclosing block
 */
function walkSingleScopeStatement(
  stmt: AstNode,
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  depth: number,
  emitViews: boolean,
  walkChild: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => boolean,
  walkChildNoEmit: (stmts: AstNode[], childFrame: ScopeFrame, nextDepth: number) => boolean,
  walkFactoryBody: (stmts: AstNode[], calleeFile: FileSymbols, calleeFrame: ScopeFrame) => boolean
): boolean {
  if (stmt.type === RETURN_STMT_TYPE || stmt.type === THROW_STMT_TYPE) {
    recordReturnOrThrow(stmt, frame, state)
    return true
  }
  if (stmt.type === FUNC_DEF_TYPE) {
    visitFunctionStatement(stmt, file, frame, state, depth, emitViews, walkChild)
    return false
  }
  if (stmt.type === CLASS_DEF_TYPE) {
    visitClassStatement(stmt, file, frame, state, emitViews)
    return false
  }
  if (stmt.type === IF_STMT_TYPE) {
    return walkIfStatement(stmt, frame, state, depth, walkChild)
  }
  if (stmt.type === TRY_STMT_TYPE) {
    return walkTryStatement(stmt, file, frame, state, depth, walkChild, walkChildNoEmit)
  }
  if (LOOP_STMT_TYPES.has(stmt.type ?? '')) {
    recordThrowSnapshot(frame, state)
    const preFrame = cloneScopeFrame(frame)
    const loopFrame = cloneScopeFrame(preFrame)
    walkChild(toStatementArray(stmt.body as AstNode | undefined), loopFrame, depth + 1)
    mergeScopeFrames(frame, [preFrame, loopFrame])
    return false
  }
  if (!isDeterministicNonThrowingStatement(stmt, frame)) {
    recordThrowSnapshot(frame, state)
  }
  visitNonDefStatement(stmt, file, frame, state, emitViews, walkFactoryBody)
  const children = getChildStatements(stmt)
  return children.length > 0 ? walkChild(children, frame, depth + 1) : false
}

/**
 * Recursively walks statements in a lexical scope with branch isolation and early-exit handling.
 * @param stmts Statement list to walk
 * @param file Owning FileSymbols
 * @param frame Active ScopeFrame
 * @param state Collector state
 * @param depth Current recursion depth
 * @param emitViews Whether to emit entrypoints/sources
 * @returns {boolean} True when statement list unconditionally exited via return/raise
 */
function walkScopeStatements(
  stmts: AstNode[],
  file: FileSymbols,
  frame: ScopeFrame,
  state: CollectorState,
  depth: number,
  emitViews: boolean
): boolean {
  if (depth > MAX_AST_TRAVERSAL_DEPTH) return false
  const walkChild = (children: AstNode[], childFrame: ScopeFrame, nextDepth: number): boolean =>
    walkScopeStatements(children, file, childFrame, state, nextDepth, emitViews)
  const walkChildNoEmit = (children: AstNode[], childFrame: ScopeFrame, nextDepth: number): boolean =>
    walkScopeStatements(children, file, childFrame, state, nextDepth, false)
  const walkFactoryBody = (bodyStmts: AstNode[], calleeFile: FileSymbols, calleeFrame: ScopeFrame): boolean =>
    walkScopeStatements(bodyStmts, calleeFile, calleeFrame, state, 1, true)
  for (const stmt of stmts) {
    if (!stmt || typeof stmt !== 'object') continue
    if (
      walkSingleScopeStatement(stmt, file, frame, state, depth, emitViews, walkChild, walkChildNoEmit, walkFactoryBody)
    ) {
      return true
    }
  }
  return false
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
 * Serializes a FuncBinding list entry deterministically.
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
  const rb = [...file.exportedRobyn.entries()].sort().map(([k, v]) => `r:${k}=${v}`)
  const loc = [...file.exportedLocalImports.entries()]
    .sort()
    .map(([k, v]) => `l:${k}=${v.fromModule}.${v.importedName}`)
  const mod = [...file.exportedModuleImports.entries()].sort().map(([k, v]) => `m:${k}=${v}`)
  const apps = serializeIdSetMap(file.exportedAppIds, 'a')
  const routers = serializeIdSetMap(file.exportedRouterIds, 'sr')
  const ws = serializeIdSetMap(file.exportedWsIds, 'ws')
  const fn = [...file.exportedFuncs.entries()].sort().map(([k, list]) => serializeFuncExportEntry(k, list))
  const cls = [...file.exportedClasses.entries()]
    .sort()
    .map(([k, v]) => `k:${k}=${v.key}:${v.isDirectDiSuper}:${serializeSuperChain(v.resolvedSupers)}`)
  return [...rb, ...loc, ...mod, ...apps, ...routers, ...ws, ...fn, ...cls].join('|')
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
    file.exportedRobyn = moduleFrame.robynBindings
    file.exportedLocalImports = moduleFrame.localImportBindings
    file.exportedModuleImports = moduleFrame.moduleImportBindings
    file.exportedAppIds = moduleFrame.appIds
    file.exportedRouterIds = moduleFrame.routerIds
    file.exportedWsIds = moduleFrame.wsIds
    file.exportedFuncs = moduleFrame.funcBindings
    file.exportedClasses = moduleFrame.classBindings
    if (buildExportSignature(file) !== prevSig) changed = true
  }
  return changed
}

/**
 * Safely reads UTF-8 source lines for a file path when present on disk.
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
    exportedRobyn: new Map(),
    exportedLocalImports: new Map(),
    exportedModuleImports: new Map(),
    exportedAppIds: new Map(),
    exportedRouterIds: new Map(),
    exportedWsIds: new Map(),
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
 * Records a registration timestamp on a router map if earlier than any existing entry.
 * @param routerTimes Map from router ID to (regId -> earliest seq)
 * @param routerId Target router or app ID
 * @param regId Registration ID
 * @param seq Sequence timestamp when attached to routerId
 * @returns {boolean} True when a new or earlier attachment was recorded
 */
function recordRouterRegTime(
  routerTimes: Map<string, Map<number, number>>,
  routerId: string,
  regId: number,
  seq: number
): boolean {
  let regMap = routerTimes.get(routerId)
  if (!regMap) {
    regMap = new Map()
    routerTimes.set(routerId, regMap)
  }
  const prev = regMap.get(regId)
  if (prev !== undefined && prev <= seq) return false
  regMap.set(regId, seq)
  return true
}

/**
 * Copies eligible registrations from a single child router map across an `include_router` edge.
 * @param edge Router mount edge
 * @param childRegs Child router registration timestamp map
 * @param routerTimes Active router-to-registration timestamp map
 * @param regById Map of registration ID to PendingRegistration
 * @returns {boolean} True when at least one registration was copied
 */
function copyChildRegsForEdge(
  edge: RouterEdge,
  childRegs: Map<number, number>,
  routerTimes: Map<string, Map<number, number>>,
  regById: Map<number, PendingRegistration>
): boolean {
  let changed = false
  for (const [regId, regSeq] of childRegs.entries()) {
    const reg = regById.get(regId)
    if (!reg) continue
    if (reg.ownerFile === edge.ownerFile && regSeq >= edge.seq) continue
    for (const parentId of edge.parentIds) {
      if (recordRouterRegTime(routerTimes, parentId, regId, edge.seq)) changed = true
    }
  }
  return changed
}

/**
 * Copies eligible child registrations across one `include_router` edge respecting copy-on-mount timing.
 * Same-file registrations added at or after edge.seq are excluded; cross-file imported routes are copied at edge.seq.
 * @param edge Router mount edge
 * @param routerTimes Active router-to-registration timestamp map
 * @param regById Map of registration ID to PendingRegistration
 * @returns {boolean} True when at least one registration was copied
 */
function propagateCopyOnMountEdge(
  edge: RouterEdge,
  routerTimes: Map<string, Map<number, number>>,
  regById: Map<number, PendingRegistration>
): boolean {
  let changed = false
  for (const childId of edge.childIds) {
    const childRegs = routerTimes.get(childId)
    if (childRegs && copyChildRegsForEdge(edge, childRegs, routerTimes, regById)) {
      changed = true
    }
  }
  return changed
}

/**
 * Computes the set of registration IDs transitively copied onto a Robyn app using copy-on-mount semantics.
 * @param state Collector state
 * @returns {Set<number>} Set of mounted registration IDs
 */
function computeMountedRegistrationIds(state: CollectorState): Set<number> {
  const routerTimes = new Map<string, Map<number, number>>()
  const regById = new Map<number, PendingRegistration>()
  for (const reg of state.pendingRegistrations) {
    regById.set(reg.id, reg)
    for (const rid of reg.routerIds) {
      recordRouterRegTime(routerTimes, rid, reg.id, reg.seq)
    }
  }
  const sortedEdges = [...state.routerEdges].sort((a, b) => a.seq - b.seq)
  let changed = true
  while (changed) {
    changed = false
    for (const edge of sortedEdges) {
      if (propagateCopyOnMountEdge(edge, routerTimes, regById)) changed = true
    }
  }
  const mounted = new Set<number>()
  for (const appId of state.mountedAppIds) {
    const regs = routerTimes.get(appId)
    if (!regs) continue
    for (const regId of regs.keys()) mounted.add(regId)
  }
  return mounted
}

/**
 * Checks whether a pending route registration should be emitted under copy-on-mount semantics.
 * @param reg Pending registration record
 * @param state Collector state
 * @param mountedRegIds Set of registration IDs copied onto mounted Robyn apps
 * @returns {boolean} True when registration should be emitted
 */
function isRegistrationMounted(reg: PendingRegistration, state: CollectorState, mountedRegIds: Set<number>): boolean {
  if (reg.alwaysMounted) return true
  if (!state.hasAppInstance) return true
  return mountedRegIds.has(reg.id)
}

/**
 * Runs bounded fixed-point convergence of module-level exported bindings across all files.
 * @param files Indexed FileSymbols list
 * @param state Collector state
 * @returns {void}
 */
function runExportConvergence(files: FileSymbols[], state: CollectorState): void {
  const maxExportPasses = Math.max(files.length + 2, MIN_EXPORT_PASSES)
  const seenSnapshots = new Set<string>()
  for (let pass = 0; pass < maxExportPasses; pass++) {
    const changed = runSingleExportPass(files, state)
    const snapshot = files.map((file) => `${file.shortFileName}#${buildExportSignature(file)}`).join(';;')
    if (!changed || seenSnapshots.has(snapshot)) break
    seenSnapshots.add(snapshot)
  }
}

/**
 * Walks top-level statements across all files (reachable factories are invoked on demand at call sites).
 * @param files Indexed FileSymbols list
 * @param state Collector state
 * @returns {void}
 */
function walkAllTopLevelFiles(files: FileSymbols[], state: CollectorState): void {
  for (const file of files) {
    state.deferredModuleFuncs = []
    const moduleFrame = createScopeFrame(null, file.topLevelFuncs, file.topLevelClasses)
    walkScopeStatements(file.body, file, moduleFrame, state, 0, true)
  }
}

/**
 * Emits mounted pending registrations after copy-on-mount propagation.
 * @param state Collector state
 * @returns {void}
 */
function materializeMountedRegistrations(state: CollectorState): void {
  const mountedRegIds = computeMountedRegistrationIds(state)
  for (const reg of state.pendingRegistrations) {
    if (isRegistrationMounted(reg, state, mountedRegIds)) {
      materializeRegistration(state, reg)
    }
  }
}

/**
 * Collects Robyn web framework entrypoints and scoped taint sources.
 * Uses bounded fixed-point export convergence, copy-on-mount SubRouter propagation,
 * reachable-only factory traversal, nested exception snapshots, and frozen annotation snapshots.
 * @param filenameAstObj Map of filename to parsed Python UAST node
 * @param dir Project root directory
 * @returns {RobynEntryPointResult} Collected entrypoints, scoped source rules, and route patterns
 */
export function findRobynEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string): RobynEntryPointResult {
  const state: CollectorState = {
    entryPoints: [],
    entryPointSources: [],
    robynRoutes: new Set(),
    seenEntryPoints: new Set(),
    seenSources: new Set(),
    filesByName: new Map(),
    filesByModule: new Map(),
    classRecordByNode: new WeakMap(),
    deferredModuleFuncs: [],
    hasAppInstance: false,
    mountedAppIds: new Set(),
    routerEdges: [],
    pendingRegistrations: [],
    nextRegId: 1,
    seqCounter: 1,
    throwCollectors: [],
    exitCollectors: [],
    activeFactoryKeys: new Set(),
    factoryDepth: 0,
  }

  const files: FileSymbols[] = []
  for (const [filename, ast] of Object.entries(filenameAstObj || {})) {
    if (!ast || typeof ast !== 'object') continue
    files.push(indexFileSymbols(filename, ast, dir, state))
  }

  runExportConvergence(files, state)
  walkAllTopLevelFiles(files, state)
  materializeMountedRegistrations(state)

  return {
    robynEntryPointArray: state.entryPoints,
    robynEntryPointSourceArray: state.entryPointSources,
    robynRoutes: [...state.robynRoutes],
  }
}
