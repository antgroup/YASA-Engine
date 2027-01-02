import type {
  AssignmentExpression,
  BaseNode,
  CallExpression,
  CompileUnit,
  FunctionDefinition,
  Identifier,
  ImportExpression,
  MemberAccess,
  Node,
  VariableDeclaration,
} from '../../../../types/uast'

const AstUtil = require('../../../../util/ast-util')
const IntroduceTaint = require('../../common-kit/source-util')
const EntryPoint = require('../../../../engine/analyzer/common/entrypoint/entrypoint')
const entryPointConfig = require('../../../../engine/analyzer/common/entrypoint/current-entrypoint')
const constValue = require('../../../../util/constant')
const config = require('../../../../config')
const { handleException } = require('../../../../engine/analyzer/common/exception-handler')
const logger = require('../../../../util/logger')(__filename)
const { FunctionValue } = require('../../../../engine/analyzer/common/value/function')
const { Scoped } = require('../../../../engine/analyzer/common/value/scoped')
const ExpressTaintChecker = require('../express/express-taint-checker')

const CHECKER_ID_POLKA = 'taint_flow_polka_input'
const TAINT_TAG_NAME_POLKA = 'POLKA_INPUT'
const ANONYMOUS_FUNC_NAME = '<anonymous>'
const POLKA_MODULE = 'polka'

const ROLE_HANDLER = 'handler'
const ROLE_ERROR = 'error'

const KIND_POLKA_ESM_NS = 'polka-esm-ns'
const KIND_POLKA_CJS_MOD = 'polka-cjs-mod'
const KIND_POLKA_FACTORY = 'polka-factory'
const KIND_POLKA_APP = 'polka-app'
const KIND_HANDLER_ARRAY = 'handler-array'
const KIND_HANDLER_OBJECT = 'handler-object'
const KIND_PATH_LIKE = 'path-like'
const KIND_FUNCTION = 'function'
const KIND_OTHER = 'other'

const POLKA_HTTP_METHODS = new Set([
  'get',
  'post',
  'put',
  'delete',
  'patch',
  'head',
  'options',
  'connect',
  'trace',
  'all',
])
const POLKA_CHAIN_METHODS = new Set([...POLKA_HTTP_METHODS, 'use', 'add'])
const POLKA_OPTION_REQ_PARAM_INDEX = new Map<string, number>([
  ['onError', 1],
  ['onNoMatch', 0],
])

// Core fields populated by Polka 0.5.x / 1.0-next and Node.js http.IncomingMessage.
// Note: Polka populates `req.path` (not `req.pathname`).
const POLKA_CORE_REQ_SOURCE_PREFIXES = [
  'params',
  'query',
  'search',
  'path',
  'url',
  'originalUrl',
  'headers',
  'rawHeaders',
]
// Common middleware-populated extension fields (e.g. body/cookie/multipart parsers).
const POLKA_MIDDLEWARE_REQ_SOURCE_PREFIXES = ['body', 'cookies', 'files']
const POLKA_REQ_SOURCE_PREFIXES = [...POLKA_CORE_REQ_SOURCE_PREFIXES, ...POLKA_MIDDLEWARE_REQ_SOURCE_PREFIXES]

const AST_SKIP_KEYS = new Set(['parent', 'loc', '_meta', 'tokens', 'comments'])
const BLOCK_LIKE_NODES = new Set(['ScopedStatement', 'BlockStatement'])
const MAX_AST_WALK_DEPTH = 200

type PolkaRole = typeof ROLE_HANDLER | typeof ROLE_ERROR

type BindingKind =
  | typeof KIND_POLKA_ESM_NS
  | typeof KIND_POLKA_CJS_MOD
  | typeof KIND_POLKA_FACTORY
  | typeof KIND_POLKA_APP
  | typeof KIND_HANDLER_ARRAY
  | typeof KIND_HANDLER_OBJECT
  | typeof KIND_PATH_LIKE
  | typeof KIND_FUNCTION
  | typeof KIND_OTHER

interface FrozenHandlerEntry {
  fnNode?: FunctionDefinition
  enclosingFnChain: FunctionDefinition[]
  handlerName?: string
  handlerNode: Node
  sourcefile: string
  skipModuleFallback?: boolean
}

interface LexicalBinding {
  kind: BindingKind
  moduleSpec?: string
  appId?: string
  containedAppIds?: string[]
  fnNode?: FunctionDefinition
  enclosingFnChain?: FunctionDefinition[]
  frozenHandlers?: FrozenHandlerEntry[]
  frozenOptions?: Map<string, FrozenHandlerEntry[]>
  frozenMethods?: Map<string, FrozenHandlerEntry[]>
  candidates?: LexicalBinding[]
}

interface ScopeFrame {
  parent: ScopeFrame | null
  bindings: Map<string, LexicalBinding>
  isFunctionBoundary: boolean
}

interface ReqScopeFrame {
  parent: ReqScopeFrame | null
  bindings: Map<string, boolean>
  isFunctionBoundary: boolean
}

interface AstSpan {
  startLine: number
  startCol: number
  endLine: number
  endCol: number
}

interface PolkaHandlerScope {
  filePath: string
  normalizedFilePath: string
  functionName: string
  role: PolkaRole
  reqParamIndex: number
  reqParamName: string
  span: AstSpan
  validReqRootSpans: Set<string>
  fnNode: FunctionDefinition
}

interface PolkaCollectedHandler {
  fnNode?: FunctionDefinition
  enclosingFnChain: FunctionDefinition[]
  handlerName?: string
  handlerNode: Node
  method: string
  role: PolkaRole
  reqParamIndex: number
  sourcefile: string
  appId?: string
  skipModuleFallback?: boolean
}

interface PolkaCollectedFileResult {
  handlers: PolkaCollectedHandler[]
}

interface AccessChain {
  rootName: string
  rootNode: Identifier
  segments: string[]
}

interface CollectionState {
  hasPolkaImport: boolean
  emitEnabled: boolean
  handlers: PolkaCollectedHandler[]
  fileSource: string
  enclosingFnStack: FunctionDefinition[]
  activeNodes: Set<Node>
  appCounter: number
  callAppIds: WeakMap<Node, string>
  mountEdges: Map<string, Set<string>>
  listenedAppIds: Set<string>
  exportedAppIds: Set<string>
  createdAppIds: Set<string>
}

interface FuncSymbolLike {
  vtype?: string
  parent?: unknown
  ast?: { node?: FunctionDefinition }
}

interface ObjectPropertyLike {
  key?: Node
  value?: Node
  computed?: boolean
}

interface ControlFlowOps<F> {
  clone: (frame: F) => F
  createBlock: (parent: F) => F
  getParent: (frame: F) => F | null
  merge: (target: F, branches: F[], includeTarget: boolean) => void
  runSilent: (run: () => void) => void
  walkNormal: (node: Node, frame: F) => void
  bindCatchParam: (catchBlock: F, paramName: string) => void
}

interface FlowEvalCtx<F> {
  ops: ControlFlowOps<F>
  activeNodes: Set<Node>
  breakFrames?: F[]
  throwSnapshots?: F[]
  exitSnapshots?: F[]
}

interface ReqWalkContext {
  validSpans: Set<string>
  activeNodes: Set<Node>
  emitEnabled: boolean
}

/**
 * Normalize a file path for cross-platform equality checks.
 * @param filePath Raw path string
 * @returns {string} Normalized POSIX-style path with lowercase Windows drive letter
 */
function normalizePath(filePath: string | undefined): string {
  if (!filePath || typeof filePath !== 'string') return ''
  return filePath.replace(/\\/g, '/').replace(/^([A-Z]):/, (_match, drive: string) => `${drive.toLowerCase()}:`)
}

/**
 * Extract the source file path from an AST node location.
 * @param node AST node
 * @returns {string | undefined} Source file path if present
 */
function getSourcefile(node: BaseNode | undefined): string | undefined {
  return node?.loc?.sourcefile ?? undefined
}

/**
 * Check whether an AST node is an Identifier.
 * @param node AST node
 * @returns {boolean} True when node type is Identifier
 */
function isIdentifier(node: Node | undefined): node is Identifier {
  return node?.type === 'Identifier'
}

/**
 * Check whether an AST node is a MemberAccess.
 * @param node AST node
 * @returns {boolean} True when node type is MemberAccess
 */
function isMemberAccess(node: Node | undefined): node is MemberAccess {
  return node?.type === 'MemberAccess'
}

/**
 * Check whether an AST node is a CallExpression.
 * @param node AST node
 * @returns {boolean} True when node type is CallExpression
 */
function isCallExpression(node: Node | undefined): node is CallExpression {
  return node?.type === 'CallExpression'
}

/**
 * Check whether an AST node is a FunctionDefinition.
 * @param node AST node
 * @returns {boolean} True when node type is FunctionDefinition
 */
function isFunctionDefinition(node: Node | undefined): node is FunctionDefinition {
  return node?.type === 'FunctionDefinition'
}

/**
 * Check whether an AST node is a CompileUnit.
 * @param node AST node
 * @returns {boolean} True when node type is CompileUnit
 */
function isCompileUnit(node: Node | undefined): node is CompileUnit {
  return node?.type === 'CompileUnit'
}

/**
 * Extract string value from a Literal node.
 * @param node AST node
 * @returns {string | undefined} String value when node is a string literal
 */
function getStringLiteralValue(node: Node | undefined): string | undefined {
  if (!node || node.type !== 'Literal') return undefined
  const lit = node as unknown as { value?: unknown }
  return typeof lit.value === 'string' ? lit.value : undefined
}

/**
 * Check whether an AST node is a string, template, or RegExp literal path value.
 * @param node Candidate AST node
 * @returns {boolean} True for string literals, regex literals, or template literals
 */
function isPathLiteralNode(node: Node | undefined): boolean {
  if (!node) return false
  const nodeType: string = node.type
  if (nodeType === 'TemplateLiteral' || nodeType === 'RegExpLiteral') return true
  if (nodeType !== 'Literal') return false
  const lit = node as unknown as { value?: unknown; literalType?: string; regex?: unknown }
  return typeof lit.value === 'string' || lit.literalType === 'regex' || Boolean(lit.regex)
}

/**
 * Extract a static property name from a MemberAccess or ObjectProperty key node.
 * Rejects dynamic computed identifier keys so arbitrary variable names never leak.
 * @param propNode Property AST node
 * @param computed Whether the access or property key is computed
 * @returns {string | undefined} Static property name if determinable
 */
function getMemberPropertyName(propNode: Node | undefined, computed?: boolean): string | undefined {
  if (!propNode) return undefined
  if (!computed && isIdentifier(propNode)) return propNode.name
  if (computed) return getStringLiteralValue(propNode)
  return isIdentifier(propNode) ? propNode.name : getStringLiteralValue(propNode)
}

/**
 * Extract the variable identifier name from a parameter or declaration node.
 * @param node AST node
 * @returns {string | undefined} Identifier name if present
 */
function getDeclName(node: Node | undefined): string | undefined {
  if (!node) return undefined
  if (isIdentifier(node)) return node.name
  const decl = node as unknown as { id?: Node; name?: string }
  if (isIdentifier(decl.id)) return decl.id.name
  return typeof decl.name === 'string' && decl.name.length > 0 ? decl.name : undefined
}

/**
 * Compare two (line, column) source positions.
 * @param lineA First line number
 * @param colA First column number
 * @param lineB Second line number
 * @param colB Second column number
 * @returns {number} Negative if A < B, zero if equal, positive if A > B
 */
function comparePos(lineA: number, colA: number, lineB: number, colB: number): number {
  return lineA !== lineB ? lineA - lineB : colA - colB
}

/**
 * Check whether a coordinate value is a finite integer at or above `minVal`.
 * @param value Candidate coordinate value
 * @param minVal Minimum allowed integer value (1 for line, 0 for column)
 * @returns {boolean} True when valid
 */
function isValidCoord(value: unknown, minVal: number): value is number {
  return typeof value === 'number' && Number.isFinite(value) && Number.isInteger(value) && value >= minVal
}

/**
 * Extract a complete, valid (startLine, startCol, endLine, endCol) AST span.
 * Fails closed on missing, NaN, Infinity, float, negative, or inverted coordinates.
 * @param loc AST node location object
 * @returns {AstSpan | undefined} Complete validated AstSpan or undefined
 */
function extractSpan(loc: BaseNode['loc'] | undefined): AstSpan | undefined {
  const startLine = loc?.start?.line
  const startCol = loc?.start?.column
  const endLine = loc?.end?.line
  const endCol = loc?.end?.column
  if (
    !isValidCoord(startLine, 1) ||
    !isValidCoord(startCol, 0) ||
    !isValidCoord(endLine, 1) ||
    !isValidCoord(endCol, 0)
  ) {
    return undefined
  }
  if (comparePos(startLine, startCol, endLine, endCol) > 0) return undefined
  return { startLine, startCol, endLine, endCol }
}

/**
 * Format an AstSpan as a deterministic lookup key.
 * @param span Complete AST span
 * @returns {string} Span key string
 */
function formatSpanKey(span: AstSpan): string {
  return `${span.startLine}:${span.startCol}-${span.endLine}:${span.endCol}`
}

/**
 * Check whether two AST spans share identical start and end coordinates.
 * @param a First span
 * @param b Second span
 * @returns {boolean} True when identical
 */
function spansEqual(a: AstSpan, b: AstSpan): boolean {
  return a.startLine === b.startLine && a.startCol === b.startCol && a.endLine === b.endLine && a.endCol === b.endCol
}

/**
 * Check whether an inner AST span lies completely within an outer AST span.
 * @param inner Candidate inner span
 * @param outer Candidate outer span
 * @returns {boolean} True when inner is enclosed by outer
 */
function isSpanWithin(inner: AstSpan, outer: AstSpan): boolean {
  return (
    comparePos(inner.startLine, inner.startCol, outer.startLine, outer.startCol) >= 0 &&
    comparePos(inner.endLine, inner.endCol, outer.endLine, outer.endCol) <= 0
  )
}

/**
 * Compare the size of two AST spans (smaller span sorts first).
 * @param a First span
 * @param b Second span
 * @returns {number} Negative if a is smaller than b
 */
function compareSpanSize(a: AstSpan, b: AstSpan): number {
  const lineDiff = a.endLine - a.startLine - (b.endLine - b.startLine)
  if (lineDiff !== 0) return lineDiff
  return a.endCol - a.startCol - (b.endCol - b.startCol)
}

/**
 * Return a stable identity string for a FunctionDefinition AST node.
 * @param fnNode FunctionDefinition AST node
 * @returns {string} Span-based identity key or empty string when location is incomplete
 */
function getFnNodeIdentity(fnNode: FunctionDefinition): string {
  const span = extractSpan(fnNode.loc)
  return span ? formatSpanKey(span) : ''
}

/**
 * Check whether a value looks like a traversable AST node.
 * @param value Candidate property value
 * @returns {boolean} True when value is an object with string `type`
 */
function isAstNodeLike(value: unknown): value is Node {
  return Boolean(value && typeof value === 'object' && typeof (value as { type?: unknown }).type === 'string')
}

/**
 * Invoke a visitor callback on direct AST child nodes (skipping metadata/parent pointers).
 * @param node Parent AST node
 * @param visitor Callback invoked for each child node
 */
function visitChildren(node: Node, visitor: (child: Node) => void): void {
  const record = node as unknown as Record<string, unknown>
  for (const key of Object.keys(record)) {
    if (AST_SKIP_KEYS.has(key)) continue
    const val = record[key]
    if (Array.isArray(val)) {
      for (const item of val) {
        if (isAstNodeLike(item)) visitor(item)
      }
    } else if (isAstNodeLike(val)) {
      visitor(val)
    }
  }
}

/**
 * Unwrap the UAST parser's single outer ScopedStatement wrapper for a function body
 * without unwrapping a genuine user-authored nested block statement.
 * @param body FunctionDefinition body node
 * @returns {Node[]} Direct top-level statements inside the function body
 */
function unwrapFunctionBodyStatements(body: Node | undefined): Node[] {
  if (!body || body.type !== 'ScopedStatement') return body ? [body] : []
  const outerStmts = ((body as unknown as { body?: Node[] }).body || []) as Node[]
  const [firstStmt] = outerStmts
  if (outerStmts.length === 1 && firstStmt?.type === 'ScopedStatement') {
    const outerEnd = body.loc?.end
    const innerEnd = firstStmt.loc?.end
    const sameEnd = !outerEnd || !innerEnd || (outerEnd.line === innerEnd.line && outerEnd.column === innerEnd.column)
    if (sameEnd) {
      return ((firstStmt as unknown as { body?: Node[] }).body || []) as Node[]
    }
  }
  return outerStmts
}

/**
 * Read the `properties` array from an ObjectExpression node.
 * @param node Candidate AST node
 * @returns {ObjectPropertyLike[]} Property list or empty array when not an ObjectExpression
 */
function getObjectProperties(node: Node | undefined): ObjectPropertyLike[] {
  if (!node || node.type !== 'ObjectExpression') return []
  const obj = node as unknown as { properties?: ObjectPropertyLike[] }
  return Array.isArray(obj.properties) ? obj.properties : []
}

/**
 * Check whether an AST node represents an array literal (ArrayExpression or UAST lowered ObjectExpression).
 * @param node Candidate AST node
 * @returns {boolean} True when node encodes sequential numeric elements
 */
function isArrayLikeNode(node: Node | undefined): boolean {
  if (!node) return false
  if ((node.type as string) === 'ArrayExpression') return true
  if (node.type !== 'ObjectExpression') return false
  const props = getObjectProperties(node)
  if (props.length === 0) return false
  return props.every((prop, idx) => {
    const key = prop.key as unknown as { type?: string; value?: unknown } | undefined
    return key?.type === 'Literal' && key.value === idx
  })
}

/**
 * Extract element AST nodes from an ArrayExpression or UAST lowered array ObjectExpression.
 * @param node Array-like AST node
 * @returns {Node[]} Ordered array element nodes
 */
function getArrayLikeElements(node: Node): Node[] {
  if ((node.type as string) === 'ArrayExpression') {
    const arr = node as unknown as { elements?: Array<Node | null> }
    return (arr.elements || []).filter((item): item is Node => Boolean(item))
  }
  return getObjectProperties(node)
    .map((prop) => prop.value)
    .filter((item): item is Node => Boolean(item))
}

/**
 * Extract a flattened identifier + static property chain from a MemberAccess AST node.
 * Returns undefined if any computed segment is non-static or the root is not an Identifier.
 * @param node Candidate MemberAccess AST node
 * @returns {AccessChain | undefined} Flattened access chain or undefined
 */
function extractAccessChain(node: Node | undefined): AccessChain | undefined {
  if (!node) return undefined
  const segments: string[] = []
  let cur: Node | undefined = node
  const visited = new Set<Node>()
  while (cur && isMemberAccess(cur) && !visited.has(cur)) {
    visited.add(cur)
    const propName = getMemberPropertyName(cur.property, cur.computed)
    if (!propName) return undefined
    segments.unshift(propName)
    cur = cur.object
  }
  if (!isIdentifier(cur) || segments.length === 0) return undefined
  return { rootName: cur.name, rootNode: cur, segments }
}

/**
 * Create a new lexical scope frame for Polka binding tracking.
 * @param parent Parent frame or null for file root
 * @param isFunctionBoundary Whether reassignments stop at this frame
 * @returns {ScopeFrame} Initialized scope frame
 */
function createScopeFrame(parent: ScopeFrame | null, isFunctionBoundary = false): ScopeFrame {
  return { parent, bindings: new Map<string, LexicalBinding>(), isFunctionBoundary }
}

/**
 * Look up the nearest lexical binding for `name`.
 * @param scope Starting lexical scope frame
 * @param name Identifier name
 * @returns {LexicalBinding | undefined} Binding if declared in enclosing scopes
 */
function lookupBinding(scope: ScopeFrame, name: string): LexicalBinding | undefined {
  let cur: ScopeFrame | null = scope
  while (cur) {
    const found = cur.bindings.get(name)
    if (found) return found
    cur = cur.parent
  }
  return undefined
}

/**
 * Find the scope frame owning `name` without crossing a function boundary.
 * @param scope Starting lexical scope frame
 * @param name Identifier name
 * @returns {ScopeFrame | undefined} Owning frame within current function boundary
 */
function findOwningScopeInFunction(scope: ScopeFrame, name: string): ScopeFrame | undefined {
  let cur: ScopeFrame | null = scope
  while (cur) {
    if (cur.bindings.has(name)) return cur
    if (cur.isFunctionBoundary) return undefined
    cur = cur.parent
  }
  return undefined
}

/**
 * Return the nearest enclosing function-boundary scope frame.
 * @param scope Starting lexical scope frame
 * @returns {ScopeFrame} Enclosing function or root scope frame
 */
function findCurrentFunctionScope(scope: ScopeFrame): ScopeFrame {
  let cur: ScopeFrame = scope
  while (!cur.isFunctionBoundary && cur.parent) {
    cur = cur.parent
  }
  return cur
}

/**
 * Expand a binding into all flat candidate bindings (flattening nested branch unions).
 * @param binding Candidate binding or undefined
 * @returns {LexicalBinding[]} Leaf candidate bindings
 */
function expandBindingCandidates(binding: LexicalBinding | undefined): LexicalBinding[] {
  if (!binding) return []
  if (binding.candidates && binding.candidates.length > 0) return binding.candidates
  return [binding]
}

/**
 * Compute a stable signature string for a list of frozen handler entries,
 * encoding each entry's function AST identity, enclosing function chain, name, and file.
 * @param entries Frozen handler entries
 * @returns {string} Canonical sorted signature string
 */
function getFrozenEntriesSignature(entries: FrozenHandlerEntry[]): string {
  const parts = entries.map((entry) => {
    const fnId = entry.fnNode ? getFnNodeIdentity(entry.fnNode) || entry.fnNode.name || ANONYMOUS_FUNC_NAME : ''
    const chainId = entry.enclosingFnChain
      .map((fn) => getFnNodeIdentity(fn) || fn.name || ANONYMOUS_FUNC_NAME)
      .join('>')
    return `${normalizePath(entry.sourcefile)}#${fnId}@${chainId}:${entry.handlerName || ''}`
  })
  return parts.sort().join('|')
}

/**
 * Compute a stable signature string for a map of handler keys to frozen handler entries.
 * @param map Map of option/method key to frozen handler entries
 * @returns {string} Canonical sorted signature string
 */
function getFrozenEntryMapSignature(map: Map<string, FrozenHandlerEntry[]> | undefined): string {
  if (!map || map.size === 0) return ''
  return [...map.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, entries]) => `${key}=[${getFrozenEntriesSignature(entries)}]`)
    .join(';')
}

/**
 * Produce a stable signature key for deduplicating merged LexicalBinding candidates.
 * @param b LexicalBinding candidate
 * @returns {string} Signature key string
 */
function getBindingSignature(b: LexicalBinding): string {
  const appsSuffix =
    b.containedAppIds && b.containedAppIds.length > 0 ? `|apps:${[...b.containedAppIds].sort().join(',')}` : ''
  if (b.kind === KIND_POLKA_APP) {
    return `app:${b.appId || ''}${appsSuffix}`
  }
  if (b.kind === KIND_FUNCTION && b.fnNode) {
    const chainId = (b.enclosingFnChain || []).map((fn) => getFnNodeIdentity(fn) || fn.name || '').join('>')
    return `fn:${getFnNodeIdentity(b.fnNode) || b.fnNode.name || ANONYMOUS_FUNC_NAME}@${chainId}${appsSuffix}`
  }
  if (b.kind === KIND_HANDLER_ARRAY && b.frozenHandlers) {
    return `arr:${getFrozenEntriesSignature(b.frozenHandlers)}${appsSuffix}`
  }
  if (b.kind === KIND_HANDLER_OBJECT) {
    return `obj:${getFrozenEntryMapSignature(b.frozenOptions)}#${getFrozenEntryMapSignature(b.frozenMethods)}${appsSuffix}`
  }
  return `${b.kind}:${b.moduleSpec || ''}${appsSuffix}`
}

/**
 * Merge multiple candidate bindings into a single deduplicated LexicalBinding.
 * @param candidates Candidate bindings from control-flow branches
 * @returns {LexicalBinding} Merged binding
 */
function mergeBindingSet(candidates: LexicalBinding[]): LexicalBinding {
  const unique = new Map<string, LexicalBinding>()
  for (const item of candidates) {
    for (const leaf of expandBindingCandidates(item)) {
      const sig = getBindingSignature(leaf)
      if (!unique.has(sig)) unique.set(sig, leaf)
    }
  }
  const values = [...unique.values()]
  if (values.length === 0) return { kind: KIND_OTHER }
  if (values.length === 1) return values[0]
  return { kind: KIND_OTHER, candidates: values }
}

/**
 * Check whether two bindings represent the same set of leaf candidates.
 * @param a First binding
 * @param b Second binding
 * @returns {boolean} True when candidate signatures match exactly
 */
function sameBindingSet(a: LexicalBinding, b: LexicalBinding): boolean {
  const sigsA = expandBindingCandidates(a).map(getBindingSignature).sort()
  const sigsB = expandBindingCandidates(b).map(getBindingSignature).sort()
  if (sigsA.length !== sigsB.length) return false
  return sigsA.every((sig, idx) => sig === sigsB[idx])
}

/**
 * Clone a lexical scope frame chain up to (and including) the nearest function boundary.
 * @param scope Active lexical scope frame
 * @returns {ScopeFrame} Cloned branch frame
 */
function cloneScopeBranchFrame(scope: ScopeFrame): ScopeFrame {
  const cloned = createScopeFrame(null, scope.isFunctionBoundary)
  for (const [k, v] of scope.bindings.entries()) {
    cloned.bindings.set(k, v)
  }
  cloned.parent = !scope.isFunctionBoundary && scope.parent ? cloneScopeBranchFrame(scope.parent) : scope.parent
  return cloned
}

/**
 * Collect all variable bindings visible in `scope` up to the nearest function boundary.
 * @param scope Active lexical scope frame
 * @returns {Map<string, LexicalBinding>} Snapshot of visible bindings
 */
function collectVisibleScopeBindings(scope: ScopeFrame): Map<string, LexicalBinding> {
  const visible = new Map<string, LexicalBinding>()
  let cur: ScopeFrame | null = scope
  while (cur) {
    for (const [k, v] of cur.bindings.entries()) {
      if (!visible.has(k)) visible.set(k, v)
    }
    if (cur.isFunctionBoundary) break
    cur = cur.parent
  }
  return visible
}

/**
 * Merge branch lexical scope frames back into `target` without clearing target in place.
 * @param target Pre-branch lexical scope frame
 * @param branchFrames Post-branch lexical scope frames
 * @param includeTarget Whether the pre-branch path may skip all branches
 */
function mergeScopeFrames(target: ScopeFrame, branchFrames: ScopeFrame[], includeTarget: boolean): void {
  if (branchFrames.length === 0 && !includeTarget) return
  for (const [name, beforeBinding] of collectVisibleScopeBindings(target).entries()) {
    const candidates: LexicalBinding[] = includeTarget ? [beforeBinding] : []
    for (const bf of branchFrames) {
      candidates.push(lookupBinding(bf, name) ?? { kind: KIND_OTHER })
    }
    if (candidates.length === 0) continue
    const merged = mergeBindingSet(candidates)
    if (!sameBindingSet(merged, beforeBinding)) {
      const owner = findOwningScopeInFunction(target, name) ?? findCurrentFunctionScope(target)
      owner.bindings.set(name, merged)
    }
  }
}

/**
 * Check whether a CallExpression is an unshadowed `require('polka')` call.
 * @param node Candidate AST node
 * @param scope Active lexical scope
 * @returns {boolean} True when node is an unshadowed `require('polka')` call
 */
function isPolkaRequireCall(node: Node | undefined, scope: ScopeFrame): boolean {
  if (!isCallExpression(node) || !isIdentifier(node.callee) || node.callee.name !== 'require') return false
  if (lookupBinding(scope, 'require')) return false
  return getStringLiteralValue(node.arguments?.[0]) === POLKA_MODULE
}

/**
 * Check whether an ImportExpression imports the `polka` module.
 * @param node Candidate AST node
 * @returns {boolean} True when node is an ImportExpression for `polka`
 */
function isPolkaImportExpr(node: Node | undefined): node is ImportExpression {
  if (!node || node.type !== 'ImportExpression') return false
  const imp = node as ImportExpression
  return getStringLiteralValue(imp.from as Node | undefined) === POLKA_MODULE
}

/**
 * Check whether an expression resolves to a callable Polka factory.
 * Accepts `import polka from 'polka'`, `import * as ns from 'polka'; ns.default()`,
 * and CJS `require('polka')()`. Rejects direct `ns()` and native CJS `require('polka').default()`.
 * @param expr Callee AST node
 * @param scope Active lexical scope
 * @returns {boolean} True when expression is a valid callable Polka factory
 */
function isPolkaFactoryExpr(expr: Node | undefined, scope: ScopeFrame): boolean {
  if (!expr) return false
  if (isPolkaRequireCall(expr, scope)) return true
  if (isIdentifier(expr)) {
    return expandBindingCandidates(lookupBinding(scope, expr.name)).some(
      (b) => b.kind === KIND_POLKA_FACTORY || b.kind === KIND_POLKA_CJS_MOD
    )
  }
  if (isMemberAccess(expr)) {
    if (getMemberPropertyName(expr.property, expr.computed) !== 'default') return false
    // Native Polka CJS exports the factory directly via module.exports with no `.default` property.
    if (isIdentifier(expr.object)) {
      return expandBindingCandidates(lookupBinding(scope, expr.object.name)).some((b) => b.kind === KIND_POLKA_ESM_NS)
    }
  }
  return false
}

/**
 * Allocate or retrieve the deterministic app ID for a `polka(...)` factory CallExpression.
 * @param call Factory CallExpression AST node
 * @param state File-level collection state
 * @returns {string} Unique app ID for this creation site
 */
function getOrCreateAppId(call: Node, state: CollectionState): string {
  const existing = state.callAppIds.get(call)
  if (existing) return existing
  state.appCounter += 1
  const appId = `app_${state.appCounter}`
  state.callAppIds.set(call, appId)
  state.createdAppIds.add(appId)
  return appId
}

/**
 * Collect Polka app IDs referenced by an identifier binding (direct app or container object).
 * @param name Identifier name
 * @param scope Active lexical scope
 * @returns {string[]} Matched app IDs
 */
function resolveIdentifierAppIds(name: string, scope: ScopeFrame): string[] {
  const ids: string[] = []
  for (const b of expandBindingCandidates(lookupBinding(scope, name))) {
    if (b.kind === KIND_POLKA_APP && b.appId) ids.push(b.appId)
  }
  return ids
}

/**
 * Resolve all Polka app IDs represented by an expression (unwrapping chainable route/middleware calls).
 * Returns an empty array when the expression does not evaluate to a verified Polka instance.
 * @param expr Receiver or expression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {string[]} Matched app IDs (possibly multiple after branch merges)
 */
function resolvePolkaAppIds(expr: Node | undefined, scope: ScopeFrame, state: CollectionState): string[] {
  const visited = new Set<Node>()
  let cur = expr
  while (cur && !visited.has(cur)) {
    visited.add(cur)
    if (isIdentifier(cur)) return resolveIdentifierAppIds(cur.name, scope)
    if (!isCallExpression(cur)) return []
    if (isPolkaFactoryExpr(cur.callee, scope)) return [getOrCreateAppId(cur, state)]
    if (!isMemberAccess(cur.callee)) return []
    const method = getMemberPropertyName(cur.callee.property, cur.callee.computed)
    if (!method || !POLKA_CHAIN_METHODS.has(method)) return []
    cur = cur.callee.object
  }
  return []
}

/**
 * Check whether an expression evaluates to a verified Polka instance in the active scope.
 * @param expr Receiver or expression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {boolean} True when node evaluates to a Polka instance
 */
function isPolkaAppExpr(expr: Node | undefined, scope: ScopeFrame, state: CollectionState): boolean {
  return resolvePolkaAppIds(expr, scope, state).length > 0
}

/**
 * Record a directed sub-app mount edge `parentAppId -> childAppId`.
 * @param parentAppIds Receiver Polka app IDs
 * @param childAppIds Mounted sub-app Polka app IDs
 * @param state File-level collection state
 */
function recordMountEdges(parentAppIds: string[], childAppIds: string[], state: CollectionState): void {
  if (!state.emitEnabled) return
  for (const parentId of parentAppIds) {
    let children = state.mountEdges.get(parentId)
    if (!children) {
      children = new Set<string>()
      state.mountEdges.set(parentId, children)
    }
    for (const childId of childAppIds) {
      if (childId !== parentId) children.add(childId)
    }
  }
}

/**
 * Add contained Polka app IDs referenced by an Identifier's binding candidates.
 * @param name Identifier name
 * @param scope Active lexical scope
 * @param found Output set of app IDs
 */
function addBindingContainedAppIds(name: string, scope: ScopeFrame, found: Set<string>): void {
  for (const cand of expandBindingCandidates(lookupBinding(scope, name))) {
    for (const id of cand.containedAppIds || []) found.add(id)
  }
}

/**
 * Collect Polka app IDs directly represented by or nested inside a value/container expression.
 * @param node Candidate AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param depth Current recursion depth
 * @param visited Active AST nodes along current path
 * @returns {string[]} Unique contained Polka app IDs
 */
function resolveContainedAppIds(
  node: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState,
  depth = 0,
  visited = new Set<Node>()
): string[] {
  if (!node || depth > MAX_AST_WALK_DEPTH || visited.has(node)) return []
  visited.add(node)
  const found = new Set<string>()
  try {
    for (const id of resolvePolkaAppIds(node, scope, state)) found.add(id)
    if (isIdentifier(node)) {
      addBindingContainedAppIds(node.name, scope, found)
    } else if (node.type === 'ObjectExpression') {
      for (const prop of getObjectProperties(node)) {
        for (const id of resolveContainedAppIds(prop.value, scope, state, depth + 1, visited)) found.add(id)
      }
    }
  } finally {
    visited.delete(node)
  }
  return [...found]
}

/**
 * Recursively mark Polka app IDs reachable from an exported AST node or container variable.
 * @param node Exported value AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function markExportedApps(node: Node | undefined, scope: ScopeFrame, state: CollectionState): void {
  if (!state.emitEnabled) return
  for (const id of resolveContainedAppIds(node, scope, state)) {
    state.exportedAppIds.add(id)
  }
}

/**
 * Check whether an AST node references `module.exports`.
 * @param node Candidate AST node
 * @returns {boolean} True when node is `module.exports`
 */
function isModuleExportsExpr(node: Node | undefined): boolean {
  return (
    isMemberAccess(node) &&
    isIdentifier(node.object) &&
    node.object.name === 'module' &&
    getMemberPropertyName(node.property, node.computed) === 'exports'
  )
}

/**
 * Check whether an assignment target writes to `module.exports`, `module.exports.<prop>`, or `exports.<prop>`.
 * @param target Left-hand side AST node
 * @returns {boolean} True when target is a CommonJS export slot
 */
function isCjsExportTarget(target: Node | undefined): boolean {
  if (!isMemberAccess(target)) return false
  if (isIdentifier(target.object) && target.object.name === 'exports') return true
  if (isModuleExportsExpr(target)) return true
  return isModuleExportsExpr(target.object)
}

/**
 * Check whether a variable name is locally shadowed by a non-polka binding in the active scope.
 * @param scope Active lexical scope
 * @param name Root identifier name
 * @returns {boolean} True when shadowed locally
 */
function isLocallyShadowed(scope: ScopeFrame, name: string): boolean {
  const binding = lookupBinding(scope, name)
  return Boolean(binding && binding.kind !== KIND_FUNCTION)
}

/**
 * Freeze an identifier referencing a function or pre-frozen handler array at declaration site.
 * @param arg Identifier AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {FrozenHandlerEntry[]} Frozen handler entries
 */
function freezeIdentifierHandler(arg: Identifier, scope: ScopeFrame, state: CollectionState): FrozenHandlerEntry[] {
  const binding = lookupBinding(scope, arg.name)
  if (!binding) {
    return [
      {
        enclosingFnChain: [...state.enclosingFnStack],
        handlerName: arg.name,
        handlerNode: arg,
        sourcefile: state.fileSource,
      },
    ]
  }
  const out: FrozenHandlerEntry[] = []
  for (const cand of expandBindingCandidates(binding)) {
    if (cand.kind === KIND_FUNCTION && cand.fnNode) {
      out.push({
        fnNode: cand.fnNode,
        enclosingFnChain: cand.enclosingFnChain ? [...cand.enclosingFnChain] : [...state.enclosingFnStack],
        handlerName: arg.name,
        handlerNode: arg,
        sourcefile: getSourcefile(cand.fnNode) || state.fileSource,
      })
    } else if (cand.kind === KIND_HANDLER_ARRAY && cand.frozenHandlers) {
      out.push(...cand.frozenHandlers)
    }
  }
  return out
}

/**
 * Freeze a MemberAccess handler reference (preferring frozen object method declarations).
 * @param arg MemberAccess AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {FrozenHandlerEntry[]} Frozen handler entries
 */
function freezeMemberHandler(arg: MemberAccess, scope: ScopeFrame, state: CollectionState): FrozenHandlerEntry[] {
  const chain = extractAccessChain(arg)
  if (chain && chain.segments.length === 1) {
    const rootBinding = lookupBinding(scope, chain.rootName)
    const prop = chain.segments[0]
    const matched: FrozenHandlerEntry[] = []
    for (const cand of expandBindingCandidates(rootBinding)) {
      const entries = cand.kind === KIND_HANDLER_OBJECT ? cand.frozenMethods?.get(prop) : undefined
      if (entries) matched.push(...entries)
    }
    if (matched.length > 0) return matched
  }
  const printed = AstUtil.prettyPrintAST(arg)
  if (!printed) return []
  return [
    {
      enclosingFnChain: [...state.enclosingFnStack],
      handlerName: printed,
      handlerNode: arg,
      sourcefile: getSourcefile(arg) || state.fileSource,
      skipModuleFallback: Boolean(chain && isLocallyShadowed(scope, chain.rootName)),
    },
  ]
}

/**
 * Freeze an array-like handler expression recursively with depth and cycle guards.
 * @param arg Array-like AST node
 * @param freezeElem Callback freezing each element node
 * @param depth Current recursion depth
 * @param visited Active array nodes along recursion path
 * @returns {FrozenHandlerEntry[]} Frozen handler entries from array elements
 */
function freezeHandlerArrayWith(
  arg: Node,
  freezeElem: (elem: Node, nextDepth: number, nextVisited: Set<Node>) => FrozenHandlerEntry[],
  depth: number,
  visited: Set<Node>
): FrozenHandlerEntry[] {
  if (depth > MAX_AST_WALK_DEPTH || visited.has(arg)) return []
  visited.add(arg)
  const out: FrozenHandlerEntry[] = []
  try {
    for (const elem of getArrayLikeElements(arg)) {
      out.push(...freezeElem(elem, depth + 1, visited))
    }
  } finally {
    visited.delete(arg)
  }
  return out
}

/**
 * Freeze a non-array handler AST node (function, identifier, or member access).
 * @param arg Non-array handler AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {FrozenHandlerEntry[]} Frozen handler entries
 */
function freezeSimpleHandlerNode(arg: Node, scope: ScopeFrame, state: CollectionState): FrozenHandlerEntry[] {
  if (isFunctionDefinition(arg)) {
    return [
      {
        fnNode: arg,
        enclosingFnChain: [...state.enclosingFnStack],
        handlerName: isIdentifier(arg.id as Node | undefined) ? (arg.id as Identifier).name : arg.name,
        handlerNode: arg,
        sourcefile: getSourcefile(arg) || state.fileSource,
      },
    ]
  }
  if (isIdentifier(arg)) return freezeIdentifierHandler(arg, scope, state)
  if (isMemberAccess(arg)) return freezeMemberHandler(arg, scope, state)
  return []
}

/**
 * Freeze a single handler node into zero or more FrozenHandlerEntry values at declaration site.
 * Unwraps SpreadElement arguments (`...handlerList`).
 * @param arg Handler AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param depth Current recursion depth for nested arrays
 * @param visited Active array nodes along current recursion path
 * @returns {FrozenHandlerEntry[]} Frozen handler entries
 */
function freezeHandlerNode(
  arg: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState,
  depth = 0,
  visited = new Set<Node>()
): FrozenHandlerEntry[] {
  if (!arg || depth > MAX_AST_WALK_DEPTH) return []
  if ((arg.type as string) === 'SpreadElement') {
    const spreadArg = (arg as unknown as { argument?: Node }).argument
    return freezeHandlerNode(spreadArg, scope, state, depth + 1, visited)
  }
  if (isPathLiteralNode(arg) || isCallExpression(arg) || isPolkaAppExpr(arg, scope, state)) return []
  if (isArrayLikeNode(arg)) {
    return freezeHandlerArrayWith(
      arg,
      (elem, nextDepth, nextVisited) => freezeHandlerNode(elem, scope, state, nextDepth, nextVisited),
      depth,
      visited
    )
  }
  return freezeSimpleHandlerNode(arg, scope, state)
}

/**
 * Freeze an array-like handler expression recursively with depth and cycle guards.
 * @param arg Array-like AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param depth Current recursion depth
 * @param visited Active array nodes along recursion path
 * @returns {FrozenHandlerEntry[]} Frozen handler entries from array elements
 */
function freezeHandlerArray(
  arg: Node,
  scope: ScopeFrame,
  state: CollectionState,
  depth: number,
  visited: Set<Node>
): FrozenHandlerEntry[] {
  return freezeHandlerArrayWith(
    arg,
    (elem, nextDepth, nextVisited) => freezeHandlerNode(elem, scope, state, nextDepth, nextVisited),
    depth,
    visited
  )
}

/**
 * Freeze an ObjectExpression into Polka option handlers (`onError`, `onNoMatch`) and method handlers.
 * @param objNode ObjectExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {LexicalBinding} Frozen handler-object binding or `other` when empty
 */
function classifyObjectBinding(objNode: Node, scope: ScopeFrame, state: CollectionState): LexicalBinding {
  const frozenOptions = new Map<string, FrozenHandlerEntry[]>()
  const frozenMethods = new Map<string, FrozenHandlerEntry[]>()
  const containedSet = new Set<string>()
  for (const prop of getObjectProperties(objNode)) {
    const keyName = getMemberPropertyName(prop.key, prop.computed)
    if (!keyName || !prop.value) continue
    for (const id of resolveContainedAppIds(prop.value, scope, state)) containedSet.add(id)
    const entries = freezeHandlerNode(prop.value, scope, state)
    if (entries.length === 0) continue
    if (POLKA_OPTION_REQ_PARAM_INDEX.has(keyName)) {
      frozenOptions.set(keyName, entries)
    }
    frozenMethods.set(keyName, entries)
  }
  const containedAppIds = containedSet.size > 0 ? [...containedSet] : undefined
  if (frozenOptions.size === 0 && frozenMethods.size === 0) {
    return containedAppIds ? { kind: KIND_OTHER, containedAppIds } : { kind: KIND_OTHER }
  }
  return { kind: KIND_HANDLER_OBJECT, frozenOptions, frozenMethods, containedAppIds }
}

/**
 * Classify a MemberAccess RHS against an imported Polka ESM namespace (`default` export).
 * Native CJS `require('polka').default` is rejected because Polka exports the factory directly.
 * @param init MemberAccess AST node
 * @param scope Active lexical scope
 * @returns {LexicalBinding | undefined} Classified binding or undefined if unrelated
 */
function classifyMemberInitBinding(init: MemberAccess, scope: ScopeFrame): LexicalBinding | undefined {
  const propName = getMemberPropertyName(init.property, init.computed)
  if (!propName) return undefined
  const isEsmNsObj =
    isIdentifier(init.object) &&
    expandBindingCandidates(lookupBinding(scope, init.object.name)).some((b) => b.kind === KIND_POLKA_ESM_NS)
  if (!isEsmNsObj) return undefined
  return propName === 'default' ? { kind: KIND_POLKA_FACTORY, moduleSpec: POLKA_MODULE } : { kind: KIND_OTHER }
}

/**
 * Build a `polka-app` LexicalBinding (or candidate union) for a list of app IDs.
 * @param appIds Resolved app IDs
 * @returns {LexicalBinding} Polka app binding
 */
function buildPolkaAppBinding(appIds: string[]): LexicalBinding {
  if (appIds.length === 1) return { kind: KIND_POLKA_APP, appId: appIds[0] }
  return { kind: KIND_OTHER, candidates: appIds.map((appId) => ({ kind: KIND_POLKA_APP, appId })) }
}

/**
 * Classify import, require, or direct Polka factory/app initializer expressions.
 * @param init Initializer AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {LexicalBinding | undefined} Matched binding or undefined
 */
function classifyImportOrCallInit(init: Node, scope: ScopeFrame, state: CollectionState): LexicalBinding | undefined {
  if (isPolkaImportExpr(init)) {
    state.hasPolkaImport = true
    return { kind: KIND_POLKA_ESM_NS, moduleSpec: POLKA_MODULE }
  }
  if (isPolkaRequireCall(init, scope)) {
    state.hasPolkaImport = true
    return { kind: KIND_POLKA_CJS_MOD, moduleSpec: POLKA_MODULE }
  }
  if (isMemberAccess(init)) return classifyMemberInitBinding(init, scope)
  if (isCallExpression(init)) {
    const appIds = resolvePolkaAppIds(init, scope, state)
    if (appIds.length > 0) return buildPolkaAppBinding(appIds)
  }
  return undefined
}

/**
 * Classify the RHS expression of a variable declaration or assignment in the active scope.
 * @param init Initializer or RHS AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {LexicalBinding} Classified lexical binding
 */
function classifyInitBinding(init: Node | undefined, scope: ScopeFrame, state: CollectionState): LexicalBinding {
  if (!init) return { kind: KIND_OTHER }
  const modOrCall = classifyImportOrCallInit(init, scope, state)
  if (modOrCall) return modOrCall
  if (isPathLiteralNode(init)) return { kind: KIND_PATH_LIKE }
  if (isIdentifier(init)) return lookupBinding(scope, init.name) ?? { kind: KIND_OTHER }
  if (isFunctionDefinition(init)) {
    return { kind: KIND_FUNCTION, fnNode: init, enclosingFnChain: [...state.enclosingFnStack] }
  }
  if (isArrayLikeNode(init)) {
    const frozenHandlers = freezeHandlerArray(init, scope, state, 0, new Set<Node>())
    return frozenHandlers.length > 0 ? { kind: KIND_HANDLER_ARRAY, frozenHandlers } : { kind: KIND_OTHER }
  }
  if (init.type === 'ObjectExpression') return classifyObjectBinding(init, scope, state)
  return { kind: KIND_OTHER }
}

/**
 * Push frozen handler entries onto the collection state with role, parameter, and app ID metadata.
 * @param entries Frozen handler entries
 * @param method Registration method label
 * @param role Handler role (`handler` or `error`)
 * @param reqParamIndex Parameter index of `req` (0 for handlers, 1 for `onError`)
 * @param appId Owning Polka app ID
 * @param state File-level collection state
 */
function pushCollectedHandlers(
  entries: FrozenHandlerEntry[],
  method: string,
  role: PolkaRole,
  reqParamIndex: number,
  appId: string,
  state: CollectionState
): void {
  if (!state.emitEnabled) return
  for (const entry of entries) {
    state.handlers.push({
      fnNode: entry.fnNode,
      enclosingFnChain: [...entry.enclosingFnChain],
      handlerName: entry.handlerName,
      handlerNode: entry.handlerNode,
      method,
      role,
      reqParamIndex,
      sourcefile: entry.sourcefile,
      appId,
      skipModuleFallback: entry.skipModuleFallback,
    })
  }
}

/**
 * Push `onError` (param 1) and `onNoMatch` (param 0) entries from a frozen options object binding.
 * @param binding Candidate LexicalBinding
 * @param appId Owning Polka app ID
 * @param state File-level collection state
 */
function pushOptionHandlersFromBinding(binding: LexicalBinding, appId: string, state: CollectionState): void {
  if (binding.kind !== KIND_HANDLER_OBJECT || !binding.frozenOptions) return
  for (const [optKey, reqParamIndex] of POLKA_OPTION_REQ_PARAM_INDEX.entries()) {
    const entries = binding.frozenOptions.get(optKey)
    if (!entries || entries.length === 0) continue
    const role: PolkaRole = reqParamIndex === 1 ? ROLE_ERROR : ROLE_HANDLER
    pushCollectedHandlers(entries, optKey, role, reqParamIndex, appId, state)
  }
}

/**
 * Collect `onError` and `onNoMatch` option handlers passed to `polka(opts)`.
 * @param optsArg First argument AST node of `polka(...)`
 * @param appId Created Polka app ID
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function collectPolkaOptionHandlers(
  optsArg: Node | undefined,
  appId: string,
  scope: ScopeFrame,
  state: CollectionState
): void {
  if (!optsArg) return
  if (optsArg.type === 'ObjectExpression' && !isArrayLikeNode(optsArg)) {
    const objBinding = classifyObjectBinding(optsArg, scope, state)
    pushOptionHandlersFromBinding(objBinding, appId, state)
    return
  }
  if (isIdentifier(optsArg)) {
    for (const cand of expandBindingCandidates(lookupBinding(scope, optsArg.name))) {
      pushOptionHandlersFromBinding(cand, appId, state)
    }
  }
}

/**
 * Check whether an argument statically represents a known handler function or frozen handler array.
 * @param arg Argument AST node
 * @param scope Active lexical scope
 * @returns {boolean} True when argument is a function or handler-array binding
 */
function isKnownHandlerArg(arg: Node | undefined, scope: ScopeFrame): boolean {
  if (!arg) return false
  if (isFunctionDefinition(arg) || isArrayLikeNode(arg) || (arg.type as string) === 'SpreadElement') return true
  if (isIdentifier(arg)) {
    return expandBindingCandidates(lookupBinding(scope, arg.name)).some(
      (b) => b.kind === KIND_FUNCTION || b.kind === KIND_HANDLER_ARRAY
    )
  }
  return false
}

/**
 * Determine whether `args[0]` in `app.use(...)` should be skipped as a mount path prefix.
 * @param args Arguments passed to `app.use(...)`
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {boolean} True when `args[0]` is a path prefix rather than middleware
 */
function shouldSkipUseFirstArg(args: Node[], scope: ScopeFrame, state: CollectionState): boolean {
  const first = args[0]
  if (!first) return false
  if (isPathLiteralNode(first)) return true
  if (args.length < 2) return false
  if (isIdentifier(first)) {
    const binding = lookupBinding(scope, first.name)
    if (binding?.kind === KIND_PATH_LIKE) return true
    return !isKnownHandlerArg(first, scope) && !isPolkaAppExpr(first, scope, state)
  }
  return false
}

/**
 * Select the handler arguments slice for a verified Polka instance method call.
 * @param methodName Called method name
 * @param args Full argument list
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {Node[]} Handler AST nodes to register
 */
function selectPolkaHandlerArgs(methodName: string, args: Node[], scope: ScopeFrame, state: CollectionState): Node[] {
  if (methodName === 'add') return args.length >= 3 ? args.slice(2) : []
  if (POLKA_HTTP_METHODS.has(methodName)) return args.length >= 2 ? args.slice(1) : []
  if (methodName === 'use') {
    const startIdx = shouldSkipUseFirstArg(args, scope, state) ? 1 : 0
    return args.slice(startIdx)
  }
  return []
}

/**
 * Register a single Polka `.use()` / HTTP method argument (sub-app mount edge or handler entries).
 * @param methodName Called method name
 * @param handlerArg Candidate handler or sub-app AST node
 * @param receiverAppIds Owning receiver Polka app IDs
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function registerPolkaMethodArg(
  methodName: string,
  handlerArg: Node,
  receiverAppIds: string[],
  scope: ScopeFrame,
  state: CollectionState
): void {
  if (methodName === 'use') {
    const childAppIds = resolvePolkaAppIds(handlerArg, scope, state)
    if (childAppIds.length > 0) {
      recordMountEdges(receiverAppIds, childAppIds, state)
      return
    }
  }
  const entries = freezeHandlerNode(handlerArg, scope, state)
  for (const appId of receiverAppIds) {
    pushCollectedHandlers(entries, methodName, ROLE_HANDLER, 0, appId, state)
  }
}

/**
 * Inspect a verified Polka instance method call for `.listen()`, `.use()` sub-app mounts, and handlers.
 * @param call CallExpression AST node
 * @param callee MemberAccess callee node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function inspectInstanceCall(
  call: CallExpression,
  callee: MemberAccess,
  scope: ScopeFrame,
  state: CollectionState
): void {
  const methodName = getMemberPropertyName(callee.property, callee.computed)
  if (!methodName) return
  const receiverAppIds = resolvePolkaAppIds(callee.object, scope, state)
  if (receiverAppIds.length === 0) return
  if (methodName === 'listen') {
    if (state.emitEnabled) receiverAppIds.forEach((id) => state.listenedAppIds.add(id))
    return
  }
  if (!POLKA_CHAIN_METHODS.has(methodName)) return
  for (const handlerArg of selectPolkaHandlerArgs(methodName, call.arguments || [], scope, state)) {
    registerPolkaMethodArg(methodName, handlerArg, receiverAppIds, scope, state)
  }
}

/**
 * Inspect a CallExpression for Polka factory options, route handlers, middleware, and sub-app mounts.
 * @param call CallExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function inspectCallExpression(call: CallExpression, scope: ScopeFrame, state: CollectionState): void {
  if (isPolkaRequireCall(call, scope)) {
    state.hasPolkaImport = true
    return
  }
  if (isPolkaFactoryExpr(call.callee, scope)) {
    const appId = getOrCreateAppId(call, state)
    collectPolkaOptionHandlers(call.arguments?.[0], appId, scope, state)
    return
  }
  if (isMemberAccess(call.callee)) {
    inspectInstanceCall(call, call.callee, scope, state)
  }
}

/**
 * Handle an ImportExpression node inside the active lexical scope.
 * Distinguishes namespace imports from specific named/default imports.
 * @param imp ImportExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function handleImportNode(imp: ImportExpression, scope: ScopeFrame, state: CollectionState): void {
  if (!isPolkaImportExpr(imp)) return
  state.hasPolkaImport = true
  if (!isIdentifier(imp.local as Node | undefined)) return
  const localName = (imp.local as Identifier).name
  const importedName = isIdentifier(imp.imported as Node | undefined) ? (imp.imported as Identifier).name : undefined
  if (importedName === 'default') {
    scope.bindings.set(localName, { kind: KIND_POLKA_FACTORY, moduleSpec: POLKA_MODULE })
    return
  }
  if (importedName && importedName !== '*') {
    scope.bindings.set(localName, { kind: KIND_OTHER })
    return
  }
  scope.bindings.set(localName, { kind: KIND_POLKA_ESM_NS, moduleSpec: POLKA_MODULE })
}

/**
 * Hoist direct named FunctionDefinition declarations in a statement list into the active scope.
 * @param stmts Statement list
 * @param scope Active lexical scope frame
 * @param enclosingFnChain Enclosing function chain at declaration site
 */
function hoistNamedFunctions(stmts: Node[], scope: ScopeFrame, enclosingFnChain: FunctionDefinition[]): void {
  for (const stmt of stmts) {
    if (isFunctionDefinition(stmt) && isIdentifier(stmt.id as Node | undefined)) {
      scope.bindings.set((stmt.id as Identifier).name, {
        kind: KIND_FUNCTION,
        fnNode: stmt,
        enclosingFnChain: [...enclosingFnChain],
      })
    }
  }
}

/**
 * Unwind a cloned frame past `blockDepth` inner block frames so `break` or `throw`
 * snapshots never leak block-local `let`/`const` shadows outside the block.
 * @param frame Active frame at the exit/throw site
 * @param blockDepth Number of inner block scopes entered inside the enclosing construct
 * @param getParent Parent-frame accessor
 * @returns {F} Unwound frame corresponding to the enclosing scope
 */
function unwindBlockDepth<F>(frame: F, blockDepth: number, getParent: (f: F) => F | null): F {
  let cur = frame
  for (let i = 0; i < blockDepth; i++) {
    const parent = getParent(cur)
    if (!parent) break
    cur = parent
  }
  return cur
}

/**
 * Conservatively determine whether an expression can throw at runtime.
 * Deterministic literals, identifiers, functions, and safe object literals return false.
 * @param node Candidate expression AST node
 * @param depth Current recursion depth
 * @param visited Active AST nodes along current path
 * @returns {boolean} True when evaluating `node` may throw
 */
function exprMayThrow(node: Node | undefined, depth = 0, visited = new Set<Node>()): boolean {
  if (!node || depth > MAX_AST_WALK_DEPTH || visited.has(node)) return false
  visited.add(node)
  try {
    const t: string = node.type
    if (t === 'Literal' || t === 'Identifier' || t === 'FunctionDefinition') return false
    if (t === 'ObjectExpression') {
      return getObjectProperties(node).some((p) => exprMayThrow(p.value, depth + 1, visited))
    }
    if (t === 'ConditionalExpression') {
      const c = node as unknown as { test?: Node; consequent?: Node; alternative?: Node; alternate?: Node }
      return (
        exprMayThrow(c.test, depth + 1, visited) ||
        exprMayThrow(c.consequent, depth + 1, visited) ||
        exprMayThrow(c.alternative ?? c.alternate, depth + 1, visited)
      )
    }
    return true
  } finally {
    visited.delete(node)
  }
}

/**
 * Conservatively determine whether a simple statement can throw at runtime.
 * Simple identifier declarations/assignments with non-throwing RHS expressions return false.
 * @param stmt Statement AST node
 * @returns {boolean} True when executing `stmt` may throw
 */
function stmtMayThrow(stmt: Node): boolean {
  const t: string = stmt.type
  if (t === 'VariableDeclaration') {
    const decl = stmt as VariableDeclaration
    return !isIdentifier(decl.id as Node | undefined) || exprMayThrow(decl.init as Node | undefined)
  }
  if (t === 'AssignmentExpression') {
    const assign = stmt as AssignmentExpression
    return !isIdentifier(assign.left as Node | undefined) || exprMayThrow(assign.right as Node | undefined)
  }
  if (t === 'ExpressionStatement') {
    return stmtMayThrow((stmt as unknown as { expression?: Node }).expression as Node)
  }
  if (t === 'BreakStatement' || t === 'ContinueStatement' || t === 'ReturnStatement') return false
  if (t === 'Noop' || t === 'EmptyStatement') return false
  return t !== 'Literal' && t !== 'Identifier' && t !== 'FunctionDefinition'
}

const COMPOUND_FLOW_NODE_TYPES = new Set([
  ...BLOCK_LIKE_NODES,
  'IfStatement',
  'SwitchStatement',
  'TryStatement',
  'ForStatement',
  'WhileStatement',
  'DoWhileStatement',
])

/**
 * Capture a pre-expression exception snapshot when evaluating a potentially throwing expression inside `try`.
 * @param expr Expression AST node (`if.test`, `switch.discriminant`, `return.argument`, loop condition)
 * @param frame Active frame
 * @param blockDepth Current inner block depth relative to the `try` body
 * @param ctx Flow evaluation context
 */
function captureExprThrowSnapshot<F>(expr: Node | undefined, frame: F, blockDepth: number, ctx: FlowEvalCtx<F>): void {
  if (!ctx.throwSnapshots || !expr || !exprMayThrow(expr)) return
  ctx.throwSnapshots.push(ctx.ops.clone(unwindBlockDepth(frame, blockDepth, ctx.ops.getParent)))
}

/**
 * Capture a pre-statement exception snapshot when evaluating a potentially throwing leaf statement inside `try`.
 * Compound containers delegate throw capture to their inner statements so deterministic blocks stay clean.
 * @param stmt Statement about to execute
 * @param frame Active frame
 * @param blockDepth Current inner block depth relative to the `try` body
 * @param ctx Flow evaluation context
 */
function captureThrowSnapshot<F>(stmt: Node, frame: F, blockDepth: number, ctx: FlowEvalCtx<F>): void {
  if (!ctx.throwSnapshots || COMPOUND_FLOW_NODE_TYPES.has(stmt.type) || !stmtMayThrow(stmt)) return
  ctx.throwSnapshots.push(ctx.ops.clone(unwindBlockDepth(frame, blockDepth, ctx.ops.getParent)))
}

/**
 * Capture an exit snapshot when executing `return` inside a `try` block with a `finally`.
 * @param frame Active frame
 * @param blockDepth Current inner block depth relative to the `try` body
 * @param ctx Flow evaluation context
 */
function captureExitSnapshot<F>(frame: F, blockDepth: number, ctx: FlowEvalCtx<F>): void {
  if (!ctx.exitSnapshots) return
  ctx.exitSnapshots.push(ctx.ops.clone(unwindBlockDepth(frame, blockDepth, ctx.ops.getParent)))
}

/**
 * Evaluate a conditional statement with termination-aware branch merging.
 * Terminating branches (`return`/`throw`/`break`/`continue`) are excluded from normal continuation.
 * @param node IfStatement AST node
 * @param frame Active continuation frame
 * @param ctx Flow evaluation context
 * @param depth Current recursion depth
 * @param blockDepth Inner block depth
 * @param evalStmt Recursive statement evaluator
 * @returns {boolean} True when all paths terminate
 */
function evalFlowIf<F>(
  node: Node,
  frame: F,
  ctx: FlowEvalCtx<F>,
  depth: number,
  blockDepth: number,
  evalStmt: (stmt: Node, curFrame: F, curDepth: number, curBlockDepth: number) => boolean
): boolean {
  const ifNode = node as unknown as { test?: Node; consequent?: Node; alternative?: Node; alternate?: Node }
  if (ifNode.test) {
    captureExprThrowSnapshot(ifNode.test, frame, blockDepth, ctx)
    ctx.ops.walkNormal(ifNode.test, frame)
  }
  const thenFrame = ctx.ops.clone(frame)
  const thenTerm = ifNode.consequent ? evalStmt(ifNode.consequent, thenFrame, depth + 1, blockDepth) : false
  const elseNode = ifNode.alternative ?? ifNode.alternate
  if (!elseNode) {
    if (!thenTerm) ctx.ops.merge(frame, [thenFrame], true)
    return false
  }
  const elseFrame = ctx.ops.clone(frame)
  const elseTerm = evalStmt(elseNode, elseFrame, depth + 1, blockDepth)
  if (thenTerm && elseTerm) return true
  if (!thenTerm && !elseTerm) {
    ctx.ops.merge(frame, [thenFrame, elseFrame], false)
    return false
  }
  ctx.ops.merge(frame, [thenTerm ? elseFrame : thenFrame], false)
  return false
}

/**
 * Evaluate a sequence of statements stopping when one definitely terminates.
 * @param stmts Statement list
 * @param frame Active frame
 * @param ctx Flow evaluation context
 * @param depth Current recursion depth
 * @param blockDepth Inner block depth
 * @param evalStmt Recursive statement evaluator
 * @returns {boolean} True when normal execution terminates before the end
 */
function evalStmtSequence<F>(
  stmts: Node[],
  frame: F,
  ctx: FlowEvalCtx<F>,
  depth: number,
  blockDepth: number,
  evalStmt: (stmt: Node, curFrame: F, curDepth: number, curBlockDepth: number) => boolean
): boolean {
  for (const stmt of stmts) {
    if (evalStmt(stmt, frame, depth + 1, blockDepth)) return true
  }
  return false
}

/**
 * Normalize a switch CaseClause body into a flat statement list.
 * @param body CaseClause body node or array
 * @returns {Node[]} Array of direct body nodes
 */
function getCaseBodyStatements(body: Node | Node[] | undefined): Node[] {
  if (!body) return []
  return Array.isArray(body) ? body : [body]
}

/**
 * Evaluate a SwitchStatement with path-sensitive `break` snapshot capture and fallthrough.
 * @param node SwitchStatement AST node
 * @param frame Pre-switch frame
 * @param ctx Enclosing flow context (preserving `activeNodes` and `depth`)
 * @param depth Current recursion depth
 * @param blockDepth Current inner block depth relative to enclosing `try`
 * @param evalStmt Statement evaluator helper
 * @returns {boolean} True when all switch paths terminate without breaking
 */
function evalFlowSwitch<F>(
  node: Node,
  frame: F,
  ctx: FlowEvalCtx<F>,
  depth: number,
  blockDepth: number,
  evalStmt: (stmt: Node, curFrame: F, curCtx: FlowEvalCtx<F>, curDepth: number, curBlockDepth: number) => boolean
): boolean {
  const sw = node as unknown as { discriminant?: Node; cases?: Array<{ test?: Node | null; body?: Node | Node[] }> }
  if (sw.discriminant) {
    captureExprThrowSnapshot(sw.discriminant, frame, blockDepth, ctx)
    ctx.ops.walkNormal(sw.discriminant, frame)
  }
  const swCtx: FlowEvalCtx<F> = {
    ops: ctx.ops,
    activeNodes: ctx.activeNodes,
    breakFrames: [],
    throwSnapshots: ctx.throwSnapshots,
    exitSnapshots: ctx.exitSnapshots,
  }
  let fallthrough: F | null = null
  let hasDefault = false
  for (const clause of sw.cases || []) {
    if (!clause.test) hasDefault = true
    const caseFrame = ctx.ops.clone(frame)
    if (fallthrough) ctx.ops.merge(caseFrame, [fallthrough], true)
    if (clause.test) ctx.ops.walkNormal(clause.test, caseFrame)
    const terminated = getCaseBodyStatements(clause.body).some((stmt) => evalStmt(stmt, caseFrame, swCtx, depth + 1, 0))
    fallthrough = terminated ? null : caseFrame
  }
  const exits = swCtx.breakFrames || []
  if (fallthrough) exits.push(fallthrough)
  if (exits.length === 0 && hasDefault) return true
  ctx.ops.merge(frame, exits, !hasDefault)
  return false
}

/**
 * Bind catch clause parameter(s) inside an isolated child block scope so outer bindings
 * are restored automatically when exiting `catch`. Handles YASA's array or single-node format.
 * @param paramField CatchClause `parameter` field (Node or Node[])
 * @param catchBlock Isolated catch child scope frame
 * @param bindCatchParam Frame-specific parameter shadowing callback
 */
function bindCatchParameters<F>(
  paramField: Node | Node[] | undefined,
  catchBlock: F,
  bindCatchParam: (block: F, paramName: string) => void
): void {
  if (!paramField) return
  const list = Array.isArray(paramField) ? paramField : [paramField]
  for (const param of list) {
    const name = getDeclName(param)
    if (name) bindCatchParam(catchBlock, name)
  }
}

/**
 * Evaluate all `catch` clauses against merged throw snapshots from the enclosing `try` body.
 * @param handlers CatchClause list
 * @param frame Pre-try frame
 * @param localThrows Exception snapshots captured inside `try`
 * @param tryFrame Normal post-try frame
 * @param tryTerm Whether the `try` body definitely terminates
 * @param parentCtx Enclosing flow context
 * @param localExits Early `return` exit snapshots
 * @param evalStmt Statement evaluator helper
 * @param depth Current recursion depth
 * @returns {{ normalAfter: F[]; postTerm: boolean; catchThrows: F[] }} Continuation frames, termination flag, and throws raised inside catch
 */
function evalCatchClauses<F>(
  handlers: Array<{ parameter?: Node | Node[]; body?: Node }>,
  frame: F,
  localThrows: F[],
  tryFrame: F,
  tryTerm: boolean,
  parentCtx: FlowEvalCtx<F>,
  localExits: F[],
  evalStmt: (stmt: Node, curFrame: F, curCtx: FlowEvalCtx<F>, curDepth: number, curBlockDepth: number) => boolean,
  depth: number
): { normalAfter: F[]; postTerm: boolean; catchThrows: F[] } {
  const { ops } = parentCtx
  const catchThrows: F[] = []
  if (localThrows.length === 0) {
    return { normalAfter: tryTerm ? [] : [tryFrame], postTerm: tryTerm, catchThrows }
  }
  const catchBase = ops.clone(frame)
  ops.merge(catchBase, localThrows, false)
  const normalAfter: F[] = tryTerm ? [] : [tryFrame]
  for (const handler of handlers) {
    const catchFrame = ops.clone(catchBase)
    const catchBlock = ops.createBlock(catchFrame)
    bindCatchParameters(handler.parameter, catchBlock, ops.bindCatchParam)
    const catchCtx: FlowEvalCtx<F> = {
      ops,
      activeNodes: parentCtx.activeNodes,
      throwSnapshots: catchThrows,
      exitSnapshots: localExits,
    }
    const catchTerm = handler.body ? evalStmt(handler.body, catchBlock, catchCtx, depth + 1, 1) : false
    if (!catchTerm) normalAfter.push(catchFrame)
  }
  return { normalAfter, postTerm: normalAfter.length === 0, catchThrows }
}

/**
 * Advance a single channel of entry frames through `finalizer` with side-effect emission disabled.
 * @param entryFrames Frames entering `finally` along one channel (normal, throw, or early return)
 * @param baseTemplate Template frame cloned when merging multiple entry frames
 * @param finalizer Finally AST node
 * @param parentCtx Enclosing flow context
 * @param evalStmt Statement evaluator helper
 * @param depth Current recursion depth
 * @returns {{ survived: F[]; finThrows: F[]; finExits: F[] }} Advanced channel states
 */
function advanceChannelThroughFinally<F>(
  entryFrames: F[],
  baseTemplate: F,
  finalizer: Node,
  parentCtx: FlowEvalCtx<F>,
  evalStmt: (stmt: Node, curFrame: F, curCtx: FlowEvalCtx<F>, curDepth: number, curBlockDepth: number) => boolean,
  depth: number
): { survived: F[]; finThrows: F[]; finExits: F[] } {
  const { ops } = parentCtx
  const survived: F[] = []
  const finThrows: F[] = []
  const finExits: F[] = []
  if (entryFrames.length === 0) return { survived, finThrows, finExits }
  const workFrame = ops.clone(baseTemplate)
  ops.merge(workFrame, entryFrames, false)
  const silentCtx: FlowEvalCtx<F> = {
    ops,
    activeNodes: parentCtx.activeNodes,
    throwSnapshots: finThrows,
    exitSnapshots: finExits,
  }
  let term = false
  ops.runSilent(() => {
    term = evalStmt(finalizer, workFrame, silentCtx, depth + 1, 0)
  })
  if (!term) survived.push(workFrame)
  return { survived, finThrows, finExits }
}

/**
 * Evaluate a `finally` block once with emission enabled across all reachable entry states,
 * then advance normal, unhandled-throw, and early-return channels independently with emission disabled
 * so abnormal states never leak into normal continuation and inner `finally` updates reach outer handlers.
 * @param finalizer Finally AST node
 * @param frame Target continuation frame to update
 * @param normalAfter Normal continuation frames from `try`/`catch`
 * @param unhandledThrows Uncaught throw snapshots
 * @param localExits Early `return` exit snapshots
 * @param parentCtx Enclosing flow context
 * @param evalStmt Statement evaluator helper
 * @param depth Current recursion depth
 * @returns {{ finTerm: boolean; nextThrows: F[]; nextExits: F[] }} Termination and propagated abnormal states
 */
function evalFinallyBlock<F>(
  finalizer: Node,
  frame: F,
  normalAfter: F[],
  unhandledThrows: F[],
  localExits: F[],
  parentCtx: FlowEvalCtx<F>,
  evalStmt: (stmt: Node, curFrame: F, curCtx: FlowEvalCtx<F>, curDepth: number, curBlockDepth: number) => boolean,
  depth: number
): { finTerm: boolean; nextThrows: F[]; nextExits: F[] } {
  const { ops } = parentCtx
  const finFrame = ops.clone(frame)
  const finEntries = [...normalAfter, ...unhandledThrows, ...localExits]
  if (finEntries.length > 0) ops.merge(finFrame, finEntries, false)
  const emitThrows: F[] = []
  const emitExits: F[] = []
  const emitCtx: FlowEvalCtx<F> = {
    ops,
    activeNodes: parentCtx.activeNodes,
    throwSnapshots: emitThrows,
    exitSnapshots: emitExits,
  }
  const finTerm = evalStmt(finalizer, finFrame, emitCtx, depth + 1, 0)
  const normAdv = advanceChannelThroughFinally(normalAfter, frame, finalizer, parentCtx, evalStmt, depth)
  const throwAdv = advanceChannelThroughFinally(unhandledThrows, frame, finalizer, parentCtx, evalStmt, depth)
  const exitAdv = advanceChannelThroughFinally(localExits, frame, finalizer, parentCtx, evalStmt, depth)
  if (!finTerm && normAdv.survived.length > 0) {
    ops.merge(frame, normAdv.survived, false)
  }
  return {
    finTerm,
    nextThrows: [...throwAdv.survived, ...normAdv.finThrows, ...throwAdv.finThrows, ...exitAdv.finThrows],
    nextExits: [...exitAdv.survived, ...normAdv.finExits, ...throwAdv.finExits, ...exitAdv.finExits],
  }
}

/**
 * Forward propagated throw and early-return snapshots to the enclosing flow context.
 * @param parentCtx Enclosing flow context
 * @param nextThrows Uncaught throw snapshots to propagate
 * @param nextExits Early `return` snapshots to propagate
 */
function propagateAbnormalSnapshots<F>(parentCtx: FlowEvalCtx<F>, nextThrows: F[], nextExits: F[]): void {
  if (parentCtx.throwSnapshots && nextThrows.length > 0) parentCtx.throwSnapshots.push(...nextThrows)
  if (parentCtx.exitSnapshots && nextExits.length > 0) parentCtx.exitSnapshots.push(...nextExits)
}

/**
 * Evaluate a TryStatement distinguishing normal continuation, may-throw snapshots, and early exits.
 * @param node TryStatement AST node
 * @param frame Pre-try frame
 * @param parentCtx Enclosing flow context (preserving `activeNodes` and `depth`)
 * @param evalStmt Statement evaluator helper
 * @param depth Current recursion depth
 * @returns {boolean} True when normal flow after try/catch/finally definitely terminates
 */
function evalFlowTry<F>(
  node: Node,
  frame: F,
  parentCtx: FlowEvalCtx<F>,
  evalStmt: (stmt: Node, curFrame: F, curCtx: FlowEvalCtx<F>, curDepth: number, curBlockDepth: number) => boolean,
  depth: number
): boolean {
  const { ops } = parentCtx
  const tryNode = node as unknown as {
    body?: Node
    handlers?: Array<{ parameter?: Node | Node[]; body?: Node }>
    finalizer?: Node
  }
  const localThrows: F[] = []
  const localExits: F[] = []
  const tryCtx: FlowEvalCtx<F> = {
    ops,
    activeNodes: parentCtx.activeNodes,
    throwSnapshots: localThrows,
    exitSnapshots: localExits,
  }
  const tryFrame = ops.clone(frame)
  const tryTerm = tryNode.body ? evalStmt(tryNode.body, tryFrame, tryCtx, depth + 1, 0) : false
  const handlers = tryNode.handlers || []
  const caught =
    handlers.length > 0
      ? evalCatchClauses(handlers, frame, localThrows, tryFrame, tryTerm, parentCtx, localExits, evalStmt, depth)
      : { normalAfter: tryTerm ? [] : [tryFrame], postTerm: tryTerm, catchThrows: [] }
  const unhandledThrows: F[] = handlers.length > 0 ? caught.catchThrows : localThrows
  if (!tryNode.finalizer) {
    if (!caught.postTerm && caught.normalAfter.length > 0) ops.merge(frame, caught.normalAfter, false)
    propagateAbnormalSnapshots(parentCtx, unhandledThrows, localExits)
    return caught.postTerm
  }
  const finRes = evalFinallyBlock(
    tryNode.finalizer,
    frame,
    caught.normalAfter,
    unhandledThrows,
    localExits,
    parentCtx,
    evalStmt,
    depth
  )
  propagateAbnormalSnapshots(parentCtx, finRes.nextThrows, finRes.nextExits)
  return finRes.finTerm || caught.postTerm
}

/**
 * Evaluate a loop statement conservatively while preserving `activeNodes`, `depth`, and snapshots.
 * @param node Loop AST node
 * @param frame Pre-loop frame
 * @param ctx Flow evaluation context
 * @param depth Current recursion depth
 * @param blockDepth Current inner block depth relative to enclosing `try`
 * @param evalStmt Statement evaluator helper
 */
function evalFlowLoop<F>(
  node: Node,
  frame: F,
  ctx: FlowEvalCtx<F>,
  depth: number,
  blockDepth: number,
  evalStmt: (stmt: Node, curFrame: F, curCtx: FlowEvalCtx<F>, curDepth: number, curBlockDepth: number) => boolean
): void {
  const loopNode = node as unknown as {
    init?: Node
    test?: Node
    update?: Node
    body?: Node
    isPostTest?: boolean
  }
  if (loopNode.init) {
    captureExprThrowSnapshot(loopNode.init, frame, blockDepth, ctx)
    ctx.ops.walkNormal(loopNode.init, frame)
  }
  const isDoWhile = (node.type as string) === 'DoWhileStatement' || Boolean(loopNode.isPostTest)
  const bodyFrame = ctx.ops.clone(frame)
  const bodyCtx: FlowEvalCtx<F> = {
    ops: ctx.ops,
    activeNodes: ctx.activeNodes,
    throwSnapshots: ctx.throwSnapshots,
    exitSnapshots: ctx.exitSnapshots,
  }
  if (isDoWhile) {
    if (loopNode.body) evalStmt(loopNode.body, bodyFrame, bodyCtx, depth + 1, blockDepth)
    if (loopNode.test) {
      captureExprThrowSnapshot(loopNode.test, bodyFrame, blockDepth, bodyCtx)
      ctx.ops.walkNormal(loopNode.test, bodyFrame)
    }
    ctx.ops.merge(frame, [bodyFrame], false)
    return
  }
  if (loopNode.test) {
    captureExprThrowSnapshot(loopNode.test, bodyFrame, blockDepth, bodyCtx)
    ctx.ops.walkNormal(loopNode.test, bodyFrame)
  }
  if (loopNode.body) evalStmt(loopNode.body, bodyFrame, bodyCtx, depth + 1, blockDepth)
  if (loopNode.update) ctx.ops.walkNormal(loopNode.update, bodyFrame)
  ctx.ops.merge(frame, [bodyFrame], true)
}

const LOOP_NODE_TYPES = new Set(['ForStatement', 'WhileStatement', 'DoWhileStatement'])

/**
 * Dispatch compound control-flow statements (block, if, switch, try, loops).
 * @param stmt Compound statement AST node
 * @param frame Active continuation frame
 * @param ctx Flow evaluation context
 * @param depth Current recursion depth
 * @param blockDepth Inner block depth
 * @param evalStmt Recursive statement evaluator
 * @returns {boolean | undefined} Termination boolean if handled, undefined for simple statements
 */
function dispatchCompoundFlowStmt<F>(
  stmt: Node,
  frame: F,
  ctx: FlowEvalCtx<F>,
  depth: number,
  blockDepth: number,
  evalStmt: (s: Node, f: F, c: FlowEvalCtx<F>, d: number, bd: number) => boolean
): boolean | undefined {
  const stmtType: string = stmt.type
  if (BLOCK_LIKE_NODES.has(stmtType)) {
    const blockFrame = ctx.ops.createBlock(frame)
    const body = ((stmt as unknown as { body?: Node[] }).body || []) as Node[]
    return evalStmtSequence(body, blockFrame, ctx, depth, blockDepth + 1, (s, f, d, bd) => evalStmt(s, f, ctx, d, bd))
  }
  if (stmtType === 'IfStatement') {
    return evalFlowIf(stmt, frame, ctx, depth, blockDepth, (s, f, d, bd) => evalStmt(s, f, ctx, d, bd))
  }
  if (stmtType === 'SwitchStatement') return evalFlowSwitch(stmt, frame, ctx, depth, blockDepth, evalStmt)
  if (stmtType === 'TryStatement') return evalFlowTry(stmt, frame, ctx, evalStmt, depth)
  if (LOOP_NODE_TYPES.has(stmtType)) {
    evalFlowLoop(stmt, frame, ctx, depth, blockDepth, evalStmt)
    return false
  }
  return undefined
}

/**
 * Handle `ReturnStatement` and `ThrowStatement` with pre-expression throw and exit snapshots.
 * @param stmt Return or throw statement node
 * @param frame Active continuation frame
 * @param ctx Flow evaluation context
 * @param blockDepth Current inner block depth relative to enclosing `try`
 */
function evalReturnOrThrowStmt<F>(stmt: Node, frame: F, ctx: FlowEvalCtx<F>, blockDepth: number): void {
  const isReturn = stmt.type === 'ReturnStatement'
  const arg = (stmt as unknown as { argument?: Node }).argument
  if (isReturn) captureExprThrowSnapshot(arg, frame, blockDepth, ctx)
  if (arg) ctx.ops.walkNormal(arg, frame)
  if (isReturn) {
    captureExitSnapshot(frame, blockDepth, ctx)
    return
  }
  if (ctx.throwSnapshots) {
    ctx.throwSnapshots.push(ctx.ops.clone(unwindBlockDepth(frame, blockDepth, ctx.ops.getParent)))
  }
}

/**
 * Evaluate a single statement with termination tracking, break capture, exit and throw snapshots.
 * @param stmt Statement AST node
 * @param frame Active continuation frame
 * @param ctx Flow evaluation context
 * @param depth Current recursion depth
 * @param blockDepth Current inner block depth relative to enclosing switch/try
 * @returns {boolean} True when normal execution definitely terminates
 */
function evalFlowStmt<F>(stmt: Node, frame: F, ctx: FlowEvalCtx<F>, depth = 0, blockDepth = 0): boolean {
  if (depth > MAX_AST_WALK_DEPTH || ctx.activeNodes.has(stmt)) return false
  ctx.activeNodes.add(stmt)
  try {
    const stmtType: string = stmt.type
    captureThrowSnapshot(stmt, frame, blockDepth, ctx)
    if (stmtType === 'BreakStatement') {
      if (ctx.breakFrames) {
        ctx.breakFrames.push(ctx.ops.clone(unwindBlockDepth(frame, blockDepth, ctx.ops.getParent)))
      }
      return true
    }
    if (stmtType === 'ReturnStatement' || stmtType === 'ThrowStatement') {
      evalReturnOrThrowStmt(stmt, frame, ctx, blockDepth)
      return true
    }
    if (stmtType === 'ContinueStatement') return true
    const compoundResult = dispatchCompoundFlowStmt(stmt, frame, ctx, depth, blockDepth, evalFlowStmt)
    if (compoundResult !== undefined) return compoundResult
    ctx.ops.walkNormal(stmt, frame)
    return false
  } finally {
    ctx.activeNodes.delete(stmt)
  }
}

/**
 * Dispatch control-flow AST nodes (`If`, `Switch`, `Try`, loops) with termination-aware flow evaluation.
 * @param node Current AST node
 * @param frame Active frame
 * @param ops Control-flow operations
 * @returns {boolean} True when handled as a control-flow statement
 */
function dispatchControlFlow<F>(node: Node, frame: F, ops: ControlFlowOps<F>): boolean {
  const nodeType: string = node.type
  if (
    nodeType !== 'IfStatement' &&
    nodeType !== 'SwitchStatement' &&
    nodeType !== 'TryStatement' &&
    nodeType !== 'ForStatement' &&
    nodeType !== 'WhileStatement' &&
    nodeType !== 'DoWhileStatement'
  ) {
    return false
  }
  const ctx: FlowEvalCtx<F> = { ops, activeNodes: new Set<Node>() }
  evalFlowStmt(node, frame, ctx, 0, 0)
  return true
}

/**
 * Walk a VariableDeclaration or AssignmentExpression while updating lexical bindings
 * and tracking CommonJS exports.
 * @param node Declaration or assignment node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param walk Recursive walk callback
 */
function walkBindingNode(
  node: VariableDeclaration | AssignmentExpression,
  scope: ScopeFrame,
  state: CollectionState,
  walk: (child: Node, childScope: ScopeFrame) => void
): void {
  const isVarDecl = node.type === 'VariableDeclaration'
  const targetNode = (isVarDecl ? node.id : node.left) as Node | undefined
  const rhsNode = (isVarDecl ? node.init : node.right) as Node | undefined
  if (rhsNode) walk(rhsNode, scope)
  if (!isVarDecl && isCjsExportTarget(targetNode)) {
    markExportedApps(rhsNode, scope, state)
    return
  }
  if (!isIdentifier(targetNode)) return
  const resolved = classifyInitBinding(rhsNode, scope, state)
  if (isVarDecl) {
    scope.bindings.set(targetNode.name, resolved)
    return
  }
  const targetScope = findOwningScopeInFunction(scope, targetNode.name) ?? findCurrentFunctionScope(scope)
  targetScope.bindings.set(targetNode.name, resolved)
}

/**
 * Walk a FunctionDefinition node within an isolated function scope boundary.
 * @param fn FunctionDefinition node
 * @param scope Enclosing lexical scope
 * @param state File-level collection state
 * @param recurse Recursive walk callback
 */
function walkFunctionNode(
  fn: FunctionDefinition,
  scope: ScopeFrame,
  state: CollectionState,
  recurse: (child: Node, childScope: ScopeFrame) => void
): void {
  if (!fn.body) return
  const fnScope = createScopeFrame(scope, true)
  if (isIdentifier(fn.id as Node | undefined)) {
    fnScope.bindings.set((fn.id as Identifier).name, {
      kind: KIND_FUNCTION,
      fnNode: fn,
      enclosingFnChain: [...state.enclosingFnStack],
    })
  }
  for (const param of fn.parameters || []) {
    const paramName = getDeclName(param as Node)
    if (paramName) fnScope.bindings.set(paramName, { kind: KIND_OTHER })
  }
  state.enclosingFnStack.push(fn)
  try {
    const body = unwrapFunctionBodyStatements(fn.body as Node | undefined)
    hoistNamedFunctions(body, fnScope, state.enclosingFnStack)
    for (const stmt of body) recurse(stmt, fnScope)
  } finally {
    state.enclosingFnStack.pop()
  }
}

/**
 * Build control-flow operations for lexical ScopeFrame tracking with silent-mode support.
 * @param state File-level collection state
 * @param recurse Recursive AST walk callback
 * @returns {ControlFlowOps<ScopeFrame>} Configured ScopeFrame operations
 */
function buildScopeFlowOps(
  state: CollectionState,
  recurse: (child: Node, childScope: ScopeFrame) => void
): ControlFlowOps<ScopeFrame> {
  return {
    clone: cloneScopeBranchFrame,
    createBlock: (parent) => createScopeFrame(parent, false),
    getParent: (f) => f.parent,
    merge: mergeScopeFrames,
    runSilent: (run) => {
      const prev = state.emitEnabled
      state.emitEnabled = false
      try {
        run()
      } finally {
        state.emitEnabled = prev
      }
    },
    walkNormal: recurse,
    bindCatchParam: (cf, name) => cf.bindings.set(name, { kind: KIND_OTHER }),
  }
}

/**
 * Walk a statement list in a fresh child block scope with termination-aware control-flow dispatch.
 * @param body Statement array
 * @param blockScope Scope frame for this statement list
 * @param state File-level collection state
 * @param recurse Recursive walk callback
 */
function walkStatementListWithFlow(
  body: Node[],
  blockScope: ScopeFrame,
  state: CollectionState,
  recurse: (child: Node, childScope: ScopeFrame) => void
): void {
  hoistNamedFunctions(body, blockScope, state.enclosingFnStack)
  const ops = buildScopeFlowOps(state, recurse)
  const ctx: FlowEvalCtx<ScopeFrame> = { ops, activeNodes: new Set<Node>() }
  evalStmtSequence(body, blockScope, ctx, 0, 0, (s, f, d, bd) => evalFlowStmt(s, f, ctx, d, bd))
}

/**
 * Dispatch AST node traversal for a single non-cyclic node in scope.
 * @param node Current AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param recurse Recursive walk callback
 */
function dispatchWalkNode(
  node: Node,
  scope: ScopeFrame,
  state: CollectionState,
  recurse: (child: Node, childScope: ScopeFrame) => void
): void {
  const nodeType: string = node.type
  if (nodeType === 'ImportExpression') {
    handleImportNode(node as ImportExpression, scope, state)
    return
  }
  if (nodeType === 'ExportStatement') {
    const arg = (node as unknown as { argument?: Node }).argument
    if (arg) recurse(arg, scope)
    markExportedApps(arg, scope, state)
    return
  }
  if (isCompileUnit(node)) {
    walkStatementListWithFlow((node.body || []) as Node[], scope, state, recurse)
    return
  }
  if (nodeType === 'ScopedStatement') {
    walkStatementListWithFlow(
      ((node as unknown as { body?: Node[] }).body || []) as Node[],
      createScopeFrame(scope),
      state,
      recurse
    )
    return
  }
  if (isFunctionDefinition(node)) {
    walkFunctionNode(node, scope, state, recurse)
    return
  }
  if (dispatchControlFlow(node, scope, buildScopeFlowOps(state, recurse))) return
  if (nodeType === 'VariableDeclaration' || nodeType === 'AssignmentExpression') {
    walkBindingNode(node as VariableDeclaration | AssignmentExpression, scope, state, recurse)
    return
  }
  if (isCallExpression(node)) inspectCallExpression(node, scope, state)
  visitChildren(node, (child) => recurse(child, scope))
}

/**
 * Recursively walk an AST node while maintaining lexical scopes and Polka bindings.
 * @param node Current AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param depth Current recursion depth
 */
function walkNodeInScope(node: Node, scope: ScopeFrame, state: CollectionState, depth = 0): void {
  if (depth > MAX_AST_WALK_DEPTH || state.activeNodes.has(node)) return
  state.activeNodes.add(node)
  const recurse = (child: Node, childScope: ScopeFrame): void => walkNodeInScope(child, childScope, state, depth + 1)
  try {
    dispatchWalkNode(node, scope, state, recurse)
  } finally {
    state.activeNodes.delete(node)
  }
}

/**
 * Filter collected handlers to apps that are listened, exported, or transitively mounted onto one.
 * Conservative policy: when a file contains no `.listen()` and no exported Polka app (for example
 * standalone route snippets), all collected apps remain active.
 * @param state Completed file-level collection state
 * @returns {PolkaCollectedHandler[]} Active collected handlers
 */
function selectActiveAppHandlers(state: CollectionState): PolkaCollectedHandler[] {
  const roots = new Set<string>([...state.listenedAppIds, ...state.exportedAppIds])
  if (roots.size === 0) return state.handlers
  const active = new Set<string>()
  const queue = [...roots]
  while (queue.length > 0) {
    const id = queue.shift() as string
    if (active.has(id)) continue
    active.add(id)
    const children = state.mountEdges.get(id)
    if (children) {
      for (const childId of children) {
        if (!active.has(childId)) queue.push(childId)
      }
    }
  }
  return state.handlers.filter((h) => !h.appId || active.has(h.appId))
}

/**
 * Collect Polka route, middleware, `onError`, and `onNoMatch` handlers from a file AST.
 * Returns empty results if the file does not explicitly import or require `polka`.
 * @param ast Compiled unit AST
 * @param fallbackSourcefile Fallback source file path if AST nodes lack loc.sourcefile
 * @returns {PolkaCollectedFileResult} Collected Polka handlers
 */
function collectPolkaHandlersFromAst(ast: CompileUnit, fallbackSourcefile = ''): PolkaCollectedFileResult {
  const state: CollectionState = {
    hasPolkaImport: false,
    emitEnabled: true,
    handlers: [],
    fileSource: getSourcefile(ast) || fallbackSourcefile,
    enclosingFnStack: [],
    activeNodes: new Set<Node>(),
    appCounter: 0,
    callAppIds: new WeakMap<Node, string>(),
    mountEdges: new Map<string, Set<string>>(),
    listenedAppIds: new Set<string>(),
    exportedAppIds: new Set<string>(),
    createdAppIds: new Set<string>(),
  }
  const rootScope = createScopeFrame(null, true)
  walkNodeInScope(ast, rootScope, state)
  if (!state.hasPolkaImport) {
    return { handlers: [] }
  }
  return { handlers: selectActiveAppHandlers(state) }
}

/**
 * Create a new lexical `req`-identity scope frame.
 * @param parent Parent frame or null for handler root
 * @param isFunctionBoundary Whether reassignments stop at this frame
 * @returns {ReqScopeFrame} Newly initialized frame
 */
function createReqScopeFrame(parent: ReqScopeFrame | null, isFunctionBoundary = false): ReqScopeFrame {
  return { parent, bindings: new Map<string, boolean>(), isFunctionBoundary }
}

/**
 * Look up whether a variable name currently carries the handler's `req` identity.
 * @param frame Starting req scope frame
 * @param name Identifier name
 * @returns {boolean} True when nearest binding refers to `req`
 */
function lookupReqBinding(frame: ReqScopeFrame, name: string): boolean {
  let cur: ReqScopeFrame | null = frame
  while (cur) {
    const val = cur.bindings.get(name)
    if (typeof val === 'boolean') return val
    cur = cur.parent
  }
  return false
}

/**
 * Find the scope frame owning `name` without crossing a function boundary.
 * @param frame Starting req scope frame
 * @param name Identifier name
 * @returns {ReqScopeFrame | undefined} Owning frame within current function boundary
 */
function findReqOwnerInFunction(frame: ReqScopeFrame, name: string): ReqScopeFrame | undefined {
  let cur: ReqScopeFrame | null = frame
  while (cur) {
    if (cur.bindings.has(name)) return cur
    if (cur.isFunctionBoundary) return undefined
    cur = cur.parent
  }
  return undefined
}

/**
 * Return the nearest enclosing function-boundary req scope frame.
 * @param frame Starting req scope frame
 * @returns {ReqScopeFrame} Enclosing function or root frame
 */
function findCurrentReqFnScope(frame: ReqScopeFrame): ReqScopeFrame {
  let cur: ReqScopeFrame = frame
  while (!cur.isFunctionBoundary && cur.parent) {
    cur = cur.parent
  }
  return cur
}

/**
 * Clone req scope frames up to (and including) the nearest function boundary.
 * @param frame Active req scope frame
 * @returns {ReqScopeFrame} Cloned branch frame
 */
function cloneReqBranchFrame(frame: ReqScopeFrame): ReqScopeFrame {
  const cloned = createReqScopeFrame(null, frame.isFunctionBoundary)
  for (const [k, v] of frame.bindings.entries()) {
    cloned.bindings.set(k, v)
  }
  cloned.parent = !frame.isFunctionBoundary && frame.parent ? cloneReqBranchFrame(frame.parent) : frame.parent
  return cloned
}

/**
 * Collect all variable bindings visible up to the nearest function boundary.
 * @param frame Active req scope frame
 * @returns {Map<string, boolean>} Visible binding snapshot
 */
function collectVisibleReqBindings(frame: ReqScopeFrame): Map<string, boolean> {
  const visible = new Map<string, boolean>()
  let cur: ReqScopeFrame | null = frame
  while (cur) {
    for (const [k, v] of cur.bindings.entries()) {
      if (!visible.has(k)) visible.set(k, v)
    }
    if (cur.isFunctionBoundary) break
    cur = cur.parent
  }
  return visible
}

/**
 * Merge branch req bindings back into `target` using may-be-req union semantics.
 * Never mutates `target` via clearing; writes only changed bindings.
 * @param target Pre-branch req scope frame
 * @param branchFrames Post-branch req scope frames
 * @param includeTarget Whether the pre-branch path may skip all branches
 */
function mergeReqFrameList(target: ReqScopeFrame, branchFrames: ReqScopeFrame[], includeTarget: boolean): void {
  if (branchFrames.length === 0 && !includeTarget) return
  for (const [name, beforeVal] of collectVisibleReqBindings(target).entries()) {
    let merged = includeTarget ? beforeVal : false
    for (const bf of branchFrames) {
      merged = merged || lookupReqBinding(bf, name)
    }
    if (merged !== beforeVal) {
      const owner = findReqOwnerInFunction(target, name) ?? findCurrentReqFnScope(target)
      owner.bindings.set(name, merged)
    }
  }
}

/**
 * Record an identifier node's span when it refers to a valid `req` binding.
 * @param idNode Identifier AST node
 * @param frame Active req scope frame
 * @param ctx Req walk context carrying `validSpans` and `emitEnabled`
 */
function recordReqIdentifierIfValid(idNode: Identifier, frame: ReqScopeFrame, ctx: ReqWalkContext): void {
  if (!ctx.emitEnabled || !lookupReqBinding(frame, idNode.name)) return
  const span = extractSpan(idNode.loc)
  if (span) ctx.validSpans.add(formatSpanKey(span))
}

/**
 * Evaluate whether an initializer/RHS expression preserves `req` identity.
 * Includes depth and visited cycle guards against malformed or deeply nested AST nodes.
 * @param rhsNode Initializer or RHS AST node
 * @param frame Active req scope frame
 * @param depth Current recursion depth
 * @param visited Active AST nodes along current recursion path
 * @returns {boolean} True when expression may evaluate to the handler's `req`
 */
function rhsCarriesReq(rhsNode: Node | undefined, frame: ReqScopeFrame, depth = 0, visited = new Set<Node>()): boolean {
  if (!rhsNode || depth > MAX_AST_WALK_DEPTH || visited.has(rhsNode)) return false
  visited.add(rhsNode)
  try {
    if (isIdentifier(rhsNode)) return lookupReqBinding(frame, rhsNode.name)
    if (rhsNode.type === 'ConditionalExpression') {
      const cond = rhsNode as unknown as { consequent?: Node; alternative?: Node; alternate?: Node }
      return (
        rhsCarriesReq(cond.consequent, frame, depth + 1, visited) ||
        rhsCarriesReq(cond.alternative ?? cond.alternate, frame, depth + 1, visited)
      )
    }
    return false
  } finally {
    visited.delete(rhsNode)
  }
}

/**
 * Track `req` alias creation and reassignment for VariableDeclaration and AssignmentExpression nodes.
 * @param node Declaration or assignment node
 * @param frame Active req scope frame
 * @param walk Recursive req walk callback
 */
function walkReqBindingNode(
  node: VariableDeclaration | AssignmentExpression,
  frame: ReqScopeFrame,
  walk: (child: Node, childFrame: ReqScopeFrame) => void
): void {
  const isVarDecl = node.type === 'VariableDeclaration'
  const targetNode = (isVarDecl ? node.id : node.left) as Node | undefined
  const rhsNode = (isVarDecl ? node.init : node.right) as Node | undefined
  if (rhsNode) walk(rhsNode, frame)
  if (targetNode && !isIdentifier(targetNode) && isMemberAccess(targetNode)) {
    walk(targetNode.object, frame)
  }
  if (!isIdentifier(targetNode)) return
  const inheritsReq = rhsCarriesReq(rhsNode, frame)
  if (isVarDecl) {
    frame.bindings.set(targetNode.name, inheritsReq)
    return
  }
  const owner = findReqOwnerInFunction(frame, targetNode.name) ?? findCurrentReqFnScope(frame)
  owner.bindings.set(targetNode.name, inheritsReq)
}

/**
 * Walk a nested FunctionDefinition inside a Polka handler, shadowing its name and parameters.
 * @param fn Nested FunctionDefinition node
 * @param frame Active req scope frame
 * @param ops Control-flow operations for the nested function body
 */
function walkNestedReqFunction(fn: FunctionDefinition, frame: ReqScopeFrame, ops: ControlFlowOps<ReqScopeFrame>): void {
  const fnFrame = createReqScopeFrame(frame, true)
  if (isIdentifier(fn.id as Node | undefined)) {
    fnFrame.bindings.set((fn.id as Identifier).name, false)
  }
  for (const param of fn.parameters || []) {
    const paramName = getDeclName(param as Node)
    if (paramName) fnFrame.bindings.set(paramName, false)
  }
  const ctx: FlowEvalCtx<ReqScopeFrame> = { ops, activeNodes: new Set<Node>() }
  evalStmtSequence(unwrapFunctionBodyStatements(fn.body as Node | undefined), fnFrame, ctx, 0, 0, (s, f, d, bd) =>
    evalFlowStmt(s, f, ctx, d, bd)
  )
}

/**
 * Handle structural container nodes (`VariableDeclaration`, `AssignmentExpression`, `Sequence`, blocks, nested fns).
 * @param node Current AST node
 * @param frame Active req scope frame
 * @param ops Control-flow operations
 * @param walk Recursive req walk callback
 * @returns {boolean} True when the node was handled
 */
function walkReqContainerNode(
  node: Node,
  frame: ReqScopeFrame,
  ops: ControlFlowOps<ReqScopeFrame>,
  walk: (child: Node, childFrame: ReqScopeFrame) => void
): boolean {
  const nodeType: string = node.type
  if (nodeType === 'VariableDeclaration' || nodeType === 'AssignmentExpression') {
    walkReqBindingNode(node as VariableDeclaration | AssignmentExpression, frame, walk)
    return true
  }
  if (nodeType === 'Sequence') {
    const exprs = ((node as unknown as { expressions?: Node[] }).expressions || []) as Node[]
    for (const expr of exprs) walk(expr, frame)
    return true
  }
  if (BLOCK_LIKE_NODES.has(nodeType)) {
    const blockFrame = createReqScopeFrame(frame, false)
    const body = ((node as unknown as { body?: Node[] }).body || []) as Node[]
    const ctx: FlowEvalCtx<ReqScopeFrame> = { ops, activeNodes: new Set<Node>() }
    evalStmtSequence(body, blockFrame, ctx, 0, 0, (s, f, d, bd) => evalFlowStmt(s, f, ctx, d, bd))
    return true
  }
  if (isFunctionDefinition(node)) {
    walkNestedReqFunction(node, frame, ops)
    return true
  }
  return false
}

/**
 * Build control-flow operations for tracking `req` identity across branches, loops, switches, and try/catch.
 * @param ctx Req walk context (for silent state advancement inside `finally`)
 * @param walk Recursive req walk callback
 * @returns {ControlFlowOps<ReqScopeFrame>} Configured ReqScopeFrame operations
 */
function buildReqFlowOps(
  ctx: ReqWalkContext,
  walk: (child: Node, childFrame: ReqScopeFrame) => void
): ControlFlowOps<ReqScopeFrame> {
  return {
    clone: cloneReqBranchFrame,
    createBlock: (parent) => createReqScopeFrame(parent, false),
    getParent: (f) => f.parent,
    merge: mergeReqFrameList,
    runSilent: (run) => {
      const prev = ctx.emitEnabled
      ctx.emitEnabled = false
      try {
        run()
      } finally {
        ctx.emitEnabled = prev
      }
    },
    walkNormal: walk,
    bindCatchParam: (cf, name) => cf.bindings.set(name, false),
  }
}

/**
 * Dispatch traversal for a single AST node while tracking valid `req` identifier spans.
 * @param node Current AST node
 * @param frame Active req scope frame
 * @param ctx Req walk context
 * @param walk Recursive req walk callback
 */
function dispatchReqWalk(
  node: Node,
  frame: ReqScopeFrame,
  ctx: ReqWalkContext,
  walk: (child: Node, childFrame: ReqScopeFrame) => void
): void {
  if (isIdentifier(node)) {
    recordReqIdentifierIfValid(node, frame, ctx)
    return
  }
  if (isMemberAccess(node)) {
    walk(node.object, frame)
    if (node.computed && node.property) walk(node.property, frame)
    return
  }
  const ops = buildReqFlowOps(ctx, walk)
  if (walkReqContainerNode(node, frame, ops, walk)) return
  if (dispatchControlFlow(node, frame, ops)) return
  visitChildren(node, (child) => walk(child, frame))
}

/**
 * Recursively collect exact AST spans for live `req` bindings inside a handler body.
 * @param node Current AST node
 * @param frame Active req scope frame
 * @param ctx Req walk context
 * @param depth Current recursion depth
 */
function walkReqNode(node: Node, frame: ReqScopeFrame, ctx: ReqWalkContext, depth = 0): void {
  if (depth > MAX_AST_WALK_DEPTH || ctx.activeNodes.has(node)) return
  ctx.activeNodes.add(node)
  const walk = (child: Node, childFrame: ReqScopeFrame): void => walkReqNode(child, childFrame, ctx, depth + 1)
  try {
    dispatchReqWalk(node, frame, ctx, walk)
  } finally {
    ctx.activeNodes.delete(node)
  }
}

/**
 * Collect exact AST spans for all live `req` bindings in `handlerFn`.
 * Only parameter `reqParamIndex` (0 for route/middleware/`onNoMatch`, 1 for `onError`) is seeded true.
 * @param handlerFn Handler FunctionDefinition AST node
 * @param reqParamIndex Index of the `req` parameter
 * @returns {{ reqParamName: string | undefined; validReqRootSpans: Set<string> }} Parameter name and valid root spans
 */
function collectValidReqRootSpans(
  handlerFn: FunctionDefinition,
  reqParamIndex: number
): { reqParamName: string | undefined; validReqRootSpans: Set<string> } {
  const params = handlerFn.parameters || []
  const reqParamName = getDeclName(params[reqParamIndex] as Node | undefined)
  const validReqRootSpans = new Set<string>()
  if (!reqParamName || !handlerFn.body) {
    return { reqParamName, validReqRootSpans }
  }
  const rootFrame = createReqScopeFrame(null, true)
  for (let i = 0; i < params.length; i++) {
    const pName = getDeclName(params[i] as Node | undefined)
    if (pName) rootFrame.bindings.set(pName, i === reqParamIndex)
  }
  const ctx: ReqWalkContext = { validSpans: validReqRootSpans, activeNodes: new Set<Node>(), emitEnabled: true }
  const ops = buildReqFlowOps(ctx, (child, childFrame) => walkReqNode(child, childFrame, ctx))
  const flowCtx: FlowEvalCtx<ReqScopeFrame> = { ops, activeNodes: new Set<Node>() }
  evalStmtSequence(unwrapFunctionBodyStatements(handlerFn.body as Node), rootFrame, flowCtx, 0, 0, (s, f, d, bd) =>
    evalFlowStmt(s, f, flowCtx, d, bd)
  )
  return { reqParamName, validReqRootSpans }
}

/**
 * Check whether property segments match any allowed Polka `req` source prefix.
 * @param segments Flattened property segments after `req`
 * @returns {boolean} True when segments equal or extend a Polka `req` source property
 */
function isPolkaReqMemberSource(segments: string[]): boolean {
  if (segments.length === 0) return false
  const joined = segments.join('.')
  return POLKA_REQ_SOURCE_PREFIXES.some((prefix) => joined === prefix || joined.startsWith(`${prefix}.`))
}

/**
 * Check whether a MemberAccess node is directly the callee of an enclosing CallExpression.
 * @param node Candidate MemberAccess AST node
 * @returns {boolean} True when node is a call callee
 */
function isCallCallee(node: Node): boolean {
  const { parent } = node as unknown as { parent?: Node }
  return Boolean(parent && isCallExpression(parent) && parent.callee === node)
}

/**
 * Check whether a matching `req.*` MemberAccess sits directly as the object of a larger
 * non-callee static MemberAccess so only the outermost matching expression is marked as SOURCE.
 * @param node Candidate MemberAccess AST node
 * @returns {boolean} True when marking should defer to the enclosing MemberAccess
 */
function shouldDeferToOuterMemberAccess(node: MemberAccess): boolean {
  const { parent } = node as unknown as { parent?: Node }
  if (!parent || !isMemberAccess(parent) || parent.object !== node || isCallCallee(parent)) return false
  const parentChain = extractAccessChain(parent)
  return Boolean(parentChain && isPolkaReqMemberSource(parentChain.segments))
}

/**
 * Build a role-aware deduplication key for a collected Polka handler.
 * @param filePath Handler source file path
 * @param fnNode Handler AST node
 * @param role Handler role (`handler` or `error`)
 * @param fallbackName Fallback handler name
 * @returns {string} Deduplication key string
 */
function buildHandlerDedupKey(
  filePath: string,
  fnNode: FunctionDefinition | undefined,
  role: PolkaRole,
  fallbackName?: string
): string {
  const normalized = normalizePath(filePath)
  const span = extractSpan(fnNode?.loc)
  if (span) return `${normalized}::${formatSpanKey(span)}::${role}`
  return `${normalized}::name:${fallbackName || fnNode?.name || ANONYMOUS_FUNC_NAME}::${role}`
}

/**
 * Index `topScope.context.funcs` once per normalized source file path for handler symbol lookup.
 * @param analyzer Analyzer instance
 * @returns {Map<string, FuncSymbolLike[]>} Map from normalized source file path to function symbols
 */
function buildFuncsByFileIndex(analyzer: any): Map<string, FuncSymbolLike[]> {
  const index = new Map<string, FuncSymbolLike[]>()
  const funcs = analyzer?.topScope?.context?.funcs
  if (!funcs || typeof funcs !== 'object') return index
  for (const fclos of Object.values(funcs) as FuncSymbolLike[]) {
    if (!fclos || fclos.vtype !== 'fclos') continue
    const file = normalizePath(getSourcefile(fclos.ast?.node))
    if (!file) continue
    const list = index.get(file)
    if (list) list.push(fclos)
    else index.set(file, [fclos])
  }
  return index
}

/**
 * Match a handler's AST node or exact start/end span inside pre-indexed file function symbols.
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param sourcefile Source file path
 * @param fnNode Resolved AST function node
 * @returns {FuncSymbolLike | undefined} Matched function closure symbol or undefined
 */
function findSymbolInFileIndex(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  sourcefile: string,
  fnNode: FunctionDefinition | undefined
): FuncSymbolLike | undefined {
  const candidates = funcsByFile.get(normalizePath(sourcefile))
  if (!candidates || candidates.length === 0) return undefined
  const targetSpan = extractSpan(fnNode?.loc)
  for (const fclos of candidates) {
    const fNode = fclos.ast?.node
    if (!fNode) continue
    if (fnNode && fNode === fnNode) return fclos
    const fSpan = extractSpan(fNode.loc)
    if (targetSpan && fSpan && spansEqual(targetSpan, fSpan)) return fclos
  }
  return undefined
}

/**
 * Build a FunctionValue closure bound to `parentScope` with a span- and role-qualified unique `qid`.
 * @param sid Symbol name
 * @param fnNode Backing FunctionDefinition AST node
 * @param parentScope Lexical parent scope symbol
 * @param sourcefile Fallback source file path for QID generation
 * @param roleSuffix Optional role disambiguator for multi-role shared functions
 * @returns {FuncSymbolLike} Initialized FunctionValue closure symbol
 */
function buildFunctionClosure(
  sid: string,
  fnNode: FunctionDefinition,
  parentScope: any,
  sourcefile: string,
  roleSuffix = ''
): FuncSymbolLike {
  const parentQid = parentScope.qid || normalizePath(sourcefile)
  const span = extractSpan(fnNode.loc)
  const spanSuffix = span ? `_${span.startLine}_${span.startCol}_${span.endLine}_${span.endCol}` : ''
  const rolePart = roleSuffix ? `_${roleSuffix}` : ''
  const closure = new FunctionValue(parentQid, {
    sid,
    qid: `${parentQid}.${sid}${spanSuffix}${rolePart}`,
    parent: parentScope,
    ast: fnNode,
    overloaded: [fnNode],
    fdef: fnNode,
    _this: parentScope,
  }) as unknown as FuncSymbolLike
  if (closure.ast) {
    const astRef = closure.ast as unknown as { fdef?: FunctionDefinition; node?: FunctionDefinition }
    astRef.fdef = fnNode
    astRef.node = fnNode
  }
  return closure
}

/**
 * Extract a named function declaration or variable-initialized function from a statement node.
 * @param stmt Direct statement or sequence expression node
 * @returns {{ name: string; fnNode: FunctionDefinition } | undefined} Function binding pair if matched
 */
function extractDirectHelperDecl(stmt: Node): { name: string; fnNode: FunctionDefinition } | undefined {
  if (isFunctionDefinition(stmt) && isIdentifier(stmt.id as Node | undefined)) {
    return { name: (stmt.id as Identifier).name, fnNode: stmt }
  }
  if (stmt.type === 'VariableDeclaration') {
    const decl = stmt as VariableDeclaration
    if (isIdentifier(decl.id as Node | undefined) && isFunctionDefinition(decl.init as Node | undefined)) {
      return { name: (decl.id as Identifier).name, fnNode: decl.init as FunctionDefinition }
    }
  }
  return undefined
}

/**
 * Register direct local helper functions declared inside an enclosing function body onto `enclosingScope`.
 * @param enclosingFnNode Enclosing FunctionDefinition node
 * @param enclosingScope Synthesized lexical scope for the enclosing function body
 * @param sourcefile Source file path for QID generation
 */
function populateEnclosingLocalHelpers(
  enclosingFnNode: FunctionDefinition,
  enclosingScope: any,
  sourcefile: string
): void {
  const registerNode = (node: Node): void => {
    const helper = extractDirectHelperDecl(node)
    if (helper) {
      enclosingScope.members.set(
        helper.name,
        buildFunctionClosure(helper.name, helper.fnNode, enclosingScope, sourcefile)
      )
    }
  }
  for (const stmt of unwrapFunctionBodyStatements(enclosingFnNode.body as Node | undefined)) {
    if (stmt.type === 'Sequence') {
      const exprs = ((stmt as unknown as { expressions?: Node[] }).expressions || []) as Node[]
      exprs.forEach(registerNode)
      continue
    }
    registerNode(stmt)
  }
}

/**
 * Resolve or build the chained lexical parent scope for a Polka handler.
 * @param handler Collected Polka handler descriptor
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object owning the file
 * @param enclosingScopeCache Per-analysis cache mapping enclosing function AST node to synthesized Scoped frame
 * @returns {any} Lexical parent scope symbol or undefined
 */
function getOrCreateEnclosingScope(
  handler: PolkaCollectedHandler,
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  enclosingScopeCache: Map<FunctionDefinition, any>
): any {
  let currentScope = modSym?.parent ?? modSym
  for (const enclosingFnNode of handler.enclosingFnChain) {
    const cached = enclosingScopeCache.get(enclosingFnNode)
    if (cached) {
      currentScope = cached
      continue
    }
    const enclosingSym = findSymbolInFileIndex(funcsByFile, handler.sourcefile, enclosingFnNode) as any
    const enclosingSpan = extractSpan(enclosingFnNode.loc)
    const fallbackTag = enclosingSpan
      ? `<fn_${enclosingSpan.startLine}_${enclosingSpan.startCol}_${enclosingSpan.endLine}_${enclosingSpan.endCol}>`
      : `<fn_${enclosingFnNode.name || ANONYMOUS_FUNC_NAME}>`
    const baseParentQid = currentScope?.qid || normalizePath(handler.sourcefile)
    const scope = new Scoped(baseParentQid, {
      sid: enclosingSym?.sid || fallbackTag,
      qid: enclosingSym?.qid || `${baseParentQid}.${fallbackTag}`,
      parent: currentScope,
    })
    populateEnclosingLocalHelpers(enclosingFnNode, scope, handler.sourcefile)
    enclosingScopeCache.set(enclosingFnNode, scope)
    currentScope = scope
  }
  return currentScope
}

/**
 * Check whether the nearest binding named `name` in `scope`'s chain matches `expectedSym`.
 * @param scope Starting symbol scope
 * @param name Helper member name
 * @param expectedSym Synthesized helper symbol from the enclosing function scope
 * @returns {boolean} True when nearest binding matches `expectedSym`
 */
function hasMemberInScopeChain(scope: any, name: string, expectedSym: any): boolean {
  const expectedNode = expectedSym?.ast?.node
  const expectedSpan = extractSpan(expectedNode?.loc)
  let cur = scope
  while (cur) {
    const actual = cur.members?.get?.(name)
    if (actual) {
      if (!expectedNode) return true
      const actualNode = actual.ast?.node
      if (actualNode === expectedNode) return true
      const actualSpan = extractSpan(actualNode?.loc)
      return Boolean(expectedSpan && actualSpan && spansEqual(expectedSpan, actualSpan))
    }
    cur = cur.parent
  }
  return false
}

/**
 * Check whether any helper declared along a synthesized enclosing scope chain is missing on `existingParent`.
 * @param enclosingScope Synthesized innermost enclosing scope
 * @param modBaseScope Module base scope where traversal stops
 * @param existingParent Existing parent scope of a pre-indexed handler symbol
 * @returns {boolean} True when at least one enclosing local helper is missing or shadowed
 */
function isMissingEnclosingLocalHelper(enclosingScope: any, modBaseScope: any, existingParent: any): boolean {
  let cur = enclosingScope
  while (cur && cur !== modBaseScope) {
    if (cur.members) {
      for (const [name, expectedSym] of cur.members.entries() as Iterable<[string, any]>) {
        if (!hasMemberInScopeChain(existingParent, name, expectedSym)) return true
      }
    }
    cur = cur.parent
  }
  return false
}

/**
 * Look up a named or dotted handler symbol inside module scope or module exports.
 * @param modSym Module symbol object
 * @param targetName Identifier or dotted member path
 * @returns {FuncSymbolLike | undefined} Matched function closure symbol or undefined
 */
function lookupNamedHandlerSymbol(modSym: any, targetName: string | undefined): FuncSymbolLike | undefined {
  if (!targetName) return undefined
  let cur = modSym?.parent
  for (const part of targetName.split('.')) {
    cur = cur?.members?.get?.(part)
    if (!cur) break
  }
  if (cur?.vtype === 'fclos') return cur
  const exported = modSym?.members?.get?.(targetName)
  return exported?.vtype === 'fclos' ? exported : undefined
}

/**
 * Resolve a collected handler's function closure symbol, prioritizing exact AST/span matches.
 * Uses a distinct role-qualified closure when a single function is registered under both `handler` and `error` roles.
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object
 * @param handler Collected Polka handler descriptor
 * @param enclosingScopeCache Per-analysis cache of synthesized enclosing scopes
 * @param isMultiRole Whether the underlying function node already has another registered role
 * @returns {FuncSymbolLike | undefined} Resolved or synthesized function closure symbol
 */
function resolveHandlerSymbol(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  handler: PolkaCollectedHandler,
  enclosingScopeCache: Map<FunctionDefinition, any>,
  isMultiRole: boolean
): FuncSymbolLike | undefined {
  const { fnNode } = handler
  if (!fnNode) {
    if (handler.skipModuleFallback) return undefined
    return lookupNamedHandlerSymbol(modSym, handler.handlerName)
  }
  const exactMatch = findSymbolInFileIndex(funcsByFile, handler.sourcefile, fnNode)
  const modBaseScope = modSym?.parent ?? modSym
  const parentScope = getOrCreateEnclosingScope(handler, funcsByFile, modSym, enclosingScopeCache)
  if (
    !isMultiRole &&
    exactMatch &&
    (handler.enclosingFnChain.length === 0 ||
      !isMissingEnclosingLocalHelper(parentScope, modBaseScope, exactMatch.parent))
  ) {
    return exactMatch
  }
  if (!parentScope) return exactMatch
  const sid = handler.handlerName || (fnNode.id as Identifier | undefined)?.name || fnNode.name || ANONYMOUS_FUNC_NAME
  return buildFunctionClosure(sid, fnNode, parentScope, handler.sourcefile, isMultiRole ? handler.role : '')
}

/**
 * JavaScript/TypeScript Polka (`polka`) HTTP framework taint analysis checker.
 *
 * Supported contract and boundaries:
 * - Imports: explicit ESM default (`import polka from 'polka'`, `import { default as p } from 'polka'`,
 *   `import * as ns from 'polka'` with `ns.default()`) and native CJS (`const polka = require('polka')`).
 *   Rejects direct ESM namespace calls (`ns()`), non-factory named exports, and native CJS `.default()`.
 * - Options callbacks: `polka({ onError(err, req, res, next) {...}, onNoMatch(req, res) {...} })`
 *   (inline or declaration-site frozen options variable). For `onError`, `req` is parameter index 1;
 *   for `onNoMatch` and all route/middleware handlers, `req` is parameter index 0.
 * - Routing, middleware, and sub-app mounting: chainable `.use`, `.all`, `.add(method, pattern, ...handlers)`,
 *   and HTTP verb methods (`.get`, `.post`, `.put`, `.delete`, `.patch`, `.head`, `.options`, `.connect`,
 *   `.trace`), supporting variadic handlers, spread arguments (`...handlerList`), Polka 1.0-next handler
 *   arrays, object methods, named/arrow functions, and sub-app mount reachability tracking.
 * - Taint sources: core `req.{params,query,search,path,url,originalUrl,headers,rawHeaders}` (Polka does
 *   not populate `req.pathname`) plus middleware-populated extension fields `req.{body,cookies,files}`.
 * - Reuses sink matching and finding construction from `ExpressTaintChecker` with tag `POLKA_INPUT`.
 */
class PolkaTaintChecker extends ExpressTaintChecker {
  static readonly CHECKER_ID_POLKA = CHECKER_ID_POLKA

  static readonly TAINT_TAG_NAME_POLKA = TAINT_TAG_NAME_POLKA

  static readonly POLKA_CORE_REQ_SOURCE_PREFIXES = POLKA_CORE_REQ_SOURCE_PREFIXES

  static readonly POLKA_MIDDLEWARE_REQ_SOURCE_PREFIXES = POLKA_MIDDLEWARE_REQ_SOURCE_PREFIXES

  static readonly POLKA_REQ_SOURCE_PREFIXES = POLKA_REQ_SOURCE_PREFIXES

  static readonly collectPolkaHandlersFromAst = collectPolkaHandlersFromAst

  static readonly collectValidReqRootSpans = collectValidReqRootSpans

  static readonly isPolkaReqMemberSource = isPolkaReqMemberSource

  static readonly extractAccessChain = extractAccessChain

  static readonly getMemberPropertyName = getMemberPropertyName

  static readonly rhsCarriesReq = rhsCarriesReq

  static readonly extractSpan = extractSpan

  readonly handlerScopesByFile: Map<string, PolkaHandlerScope[]>

  private readonly seenHandlerKeys: Set<string>

  private readonly seenFnNodeRoles: Map<string, Set<PolkaRole>>

  /**
   * Initialize Polka taint checker with `taint_flow_polka_input` and `POLKA_INPUT`.
   * @param resultManager Result manager instance
   */
  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID_POLKA, TAINT_TAG_NAME_POLKA)
    this.handlerScopesByFile = new Map<string, PolkaHandlerScope[]>()
    this.seenHandlerKeys = new Set<string>()
    this.seenFnNodeRoles = new Map<string, Set<PolkaRole>>()
  }

  /**
   * Collect Polka entrypoints at analysis start idempotently.
   * Removes previously registered entries from this checker instance while preserving external entrypoints.
   * @param analyzer JavaScript analyzer instance
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    if (this.entryPoints.length > 0 && Array.isArray(analyzer.entryPoints)) {
      const prevSet = new Set(this.entryPoints)
      for (let i = analyzer.entryPoints.length - 1; i >= 0; i--) {
        if (prevSet.has(analyzer.entryPoints[i])) {
          analyzer.entryPoints.splice(i, 1)
        }
      }
    }
    this.entryPoints = []
    this.handlerScopesByFile.clear()
    this.seenHandlerKeys.clear()
    this.seenFnNodeRoles.clear()
    this.prepareEntryPoints(analyzer, analyzer.topScope, analyzer.fileManager)
    if (this.entryPoints.length > 0) {
      analyzer.entryPoints.push(...this.entryPoints)
    }
  }

  /**
   * Disabled to avoid applying unscoped global rules outside Polka handlers.
   */
  triggerAtIdentifier(): void {
    // Polka taint sources are strictly scoped via triggerAtMemberAccess.
  }

  /**
   * Discover Polka route, middleware, `onError`, and `onNoMatch` handlers across parsed files.
   * @param analyzer JavaScript analyzer instance
   * @param topScope Analyzer top-level scope
   * @param fileManager Analyzer file manager map
   */
  prepareEntryPoints(analyzer: any, topScope: any, fileManager: any): void {
    if (config.entryPointMode === 'ONLY_CUSTOM' || !fileManager || typeof fileManager !== 'object') {
      return
    }
    logger.info('YASA collecting polka source and entrypoint...')
    const funcsByFile = buildFuncsByFileIndex(analyzer)

    for (const filePath of Object.getOwnPropertyNames(fileManager)) {
      try {
        this.collectEntryPointsForFile(filePath, fileManager[filePath], analyzer, topScope, funcsByFile)
      } catch (e: any) {
        handleException(
          e,
          '[polka-taint-checker] An error occurred while collecting polka entrypoints',
          '[polka-taint-checker] An error occurred while collecting polka entrypoints'
        )
      }
    }
  }

  /**
   * Collect and register Polka entrypoints and scoped taint ranges for a single file.
   * @param filePath File path key in fileManager
   * @param fileRecord File manager entry
   * @param analyzer Analyzer instance
   * @param topScope Analyzer top scope
   * @param funcsByFile Pre-indexed function symbols grouped by normalized file path
   */
  private collectEntryPointsForFile(
    filePath: string,
    fileRecord: any,
    analyzer: any,
    topScope: any,
    funcsByFile: Map<string, FuncSymbolLike[]>
  ): void {
    const astNode = fileRecord?.astNode ?? analyzer?.symbolTable?.get?.(fileRecord)?.ast?.node
    if (!isCompileUnit(astNode)) return

    const sourcefile = getSourcefile(astNode) || filePath
    const { handlers } = collectPolkaHandlersFromAst(astNode, sourcefile)
    if (handlers.length === 0) return

    const modSym = topScope?.context?.modules?.members?.get?.(filePath)
    const enclosingScopeCache = new Map<FunctionDefinition, any>()
    for (const handler of handlers) {
      this.processCollectedHandler(handler, sourcefile, funcsByFile, modSym, enclosingScopeCache)
    }
  }

  /**
   * Check whether a function identity has already been registered under a different role.
   * @param fnIdentity Stable span-based identity key for the function node
   * @param role Incoming handler role
   * @returns {boolean} True when registered previously with a different role
   */
  private isMultiRoleRegistration(fnIdentity: string, role: PolkaRole): boolean {
    if (!fnIdentity) return false
    const existingRoles = this.seenFnNodeRoles.get(fnIdentity)
    return Boolean(existingRoles && existingRoles.size > 0 && !existingRoles.has(role))
  }

  /**
   * Record a successfully registered role for a function node identity.
   * @param fnIdentity Stable span-based identity key
   * @param role Registered handler role
   */
  private recordFnNodeRole(fnIdentity: string, role: PolkaRole): void {
    if (!fnIdentity) return
    const rolesSet = this.seenFnNodeRoles.get(fnIdentity) || new Set<PolkaRole>()
    rolesSet.add(role)
    this.seenFnNodeRoles.set(fnIdentity, rolesSet)
  }

  /**
   * Resolve, deduplicate by `(location, role)`, and register a single collected Polka handler.
   * @param handler Collected Polka handler descriptor
   * @param sourcefile Fallback source file path
   * @param funcsByFile Pre-indexed function symbols grouped by normalized file path
   * @param modSym Module symbol owning the file
   * @param enclosingScopeCache Per-analysis cache of synthesized enclosing scopes
   */
  private processCollectedHandler(
    handler: PolkaCollectedHandler,
    sourcefile: string,
    funcsByFile: Map<string, FuncSymbolLike[]>,
    modSym: any,
    enclosingScopeCache: Map<FunctionDefinition, any>
  ): void {
    const baseFnNode = handler.fnNode
    const previewFile = getSourcefile(baseFnNode) || handler.sourcefile || sourcefile
    if (this.seenHandlerKeys.has(buildHandlerDedupKey(previewFile, baseFnNode, handler.role, handler.handlerName))) {
      return
    }
    const fnIdentity = baseFnNode ? getFnNodeIdentity(baseFnNode) : ''
    const isMultiRole = this.isMultiRoleRegistration(fnIdentity, handler.role)
    const fclos = resolveHandlerSymbol(funcsByFile, modSym, handler, enclosingScopeCache, isMultiRole)
    if (!fclos || fclos.vtype !== 'fclos') return

    const resolvedFnNode = baseFnNode || fclos.ast?.node
    const handlerFile = getSourcefile(resolvedFnNode) || previewFile
    const finalDedupKey = buildHandlerDedupKey(handlerFile, resolvedFnNode, handler.role, handler.handlerName)
    if (this.seenHandlerKeys.has(finalDedupKey)) return

    if (!this.registerHandlerScope(handlerFile, handler, resolvedFnNode)) return
    this.seenHandlerKeys.add(finalDedupKey)
    this.recordFnNodeRole(fnIdentity, handler.role)
    this.registerEntryPoint(handlerFile, handler, resolvedFnNode, fclos, modSym, isMultiRole)
  }

  /**
   * Record a verified Polka handler's exact 4-coord span and flow-sensitive `req` root spans.
   * Returns undefined when location metadata or the expected `req` parameter is missing.
   * @param handlerFile Handler source file path
   * @param handler Collected Polka handler descriptor
   * @param resolvedFnNode Handler AST node
   * @returns {PolkaHandlerScope | undefined} Registered scope entry or undefined when incomplete
   */
  private registerHandlerScope(
    handlerFile: string,
    handler: PolkaCollectedHandler,
    resolvedFnNode: FunctionDefinition | undefined
  ): PolkaHandlerScope | undefined {
    const span = extractSpan(resolvedFnNode?.loc)
    if (!resolvedFnNode || !span) return undefined

    const { reqParamName, validReqRootSpans } = collectValidReqRootSpans(resolvedFnNode, handler.reqParamIndex)
    if (!reqParamName) return undefined

    const normalizedFilePath = normalizePath(handlerFile)
    const scopeEntry: PolkaHandlerScope = {
      filePath: handlerFile,
      normalizedFilePath,
      functionName: handler.handlerName || resolvedFnNode.name || ANONYMOUS_FUNC_NAME,
      role: handler.role,
      reqParamIndex: handler.reqParamIndex,
      reqParamName,
      span,
      validReqRootSpans,
      fnNode: resolvedFnNode,
    }
    const existing = this.handlerScopesByFile.get(normalizedFilePath)
    if (existing) existing.push(scopeEntry)
    else this.handlerScopesByFile.set(normalizedFilePath, [scopeEntry])
    return scopeEntry
  }

  /**
   * Create and append a function-call EntryPoint for a verified Polka handler symbol.
   * @param handlerFile Handler source file path
   * @param handler Collected Polka handler descriptor
   * @param resolvedFnNode Handler AST node
   * @param fclos Verified function closure symbol
   * @param modSym Module symbol fallback for scopeVal
   * @param isMultiRole Whether the function node already has another registered role
   */
  private registerEntryPoint(
    handlerFile: string,
    handler: PolkaCollectedHandler,
    resolvedFnNode: FunctionDefinition | undefined,
    fclos: FuncSymbolLike,
    modSym: any,
    isMultiRole: boolean
  ): void {
    const baseName = handler.handlerName || resolvedFnNode?.name || ANONYMOUS_FUNC_NAME
    const entryPoint = new EntryPoint(constValue.ENGIN_START_FUNCALL)
    entryPoint.scopeVal = fclos.parent ?? modSym?.parent ?? modSym
    entryPoint.argValues = []
    entryPoint.functionName = isMultiRole ? `${baseName}#${handler.role}` : baseName
    entryPoint.filePath = handlerFile
    entryPoint.attribute = 'HTTP'
    entryPoint.framework = 'polka'
    entryPoint.polkaRoleKey = handler.role
    entryPoint.funcLocStart = resolvedFnNode?.loc?.start?.line
    entryPoint.funcLocEnd = resolvedFnNode?.loc?.end?.line
    entryPoint.entryPointSymVal = fclos
    this.entryPoints.push(entryPoint)
  }

  /**
   * Locate the innermost registered Polka handler scope enclosing `node`.
   * Fails closed (returns undefined) when multiple roles share the exact span and no active
   * entrypoint `polkaRoleKey` matches.
   * @param node AST node under evaluation
   * @returns {PolkaHandlerScope | undefined} Matching PolkaHandlerScope or undefined
   */
  findMatchingHandlerScope(node: BaseNode | undefined): PolkaHandlerScope | undefined {
    const normalizedFile = normalizePath(getSourcefile(node))
    const nodeSpan = extractSpan(node?.loc)
    if (!normalizedFile || !nodeSpan) return undefined

    const scopes = this.handlerScopesByFile.get(normalizedFile)
    if (!scopes || scopes.length === 0) return undefined

    const matches: PolkaHandlerScope[] = []
    let bestSize: AstSpan | undefined
    for (const hs of scopes) {
      if (!isSpanWithin(nodeSpan, hs.span)) continue
      if (!bestSize || compareSpanSize(hs.span, bestSize) < 0) {
        bestSize = hs.span
        matches.length = 0
        matches.push(hs)
      } else if (compareSpanSize(hs.span, bestSize) === 0) {
        matches.push(hs)
      }
    }
    if (matches.length <= 1) return matches[0]
    const currentRole = entryPointConfig.getCurrentEntryPoint()?.polkaRoleKey
    if (!currentRole) return undefined
    return matches.find((hs) => hs.role === currentRole)
  }

  /**
   * Mark `POLKA_INPUT` taint on verified Polka `req.*` member accesses inside registered handler scopes.
   * @param _analyzer Analyzer instance (unused)
   * @param _scope Scope object (unused)
   * @param node MemberAccess AST node
   * @param _state Execution state (unused)
   * @param info Trigger payload containing `res`
   */
  triggerAtMemberAccess(_analyzer: any, _scope: any, node: any, _state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer' || config.entryPointMode === 'ONLY_CUSTOM' || !info?.res?.taint) {
      return
    }
    if (!isMemberAccess(node) || !extractSpan(node.loc) || isCallCallee(node)) return
    if (shouldDeferToOuterMemberAccess(node)) return
    const handlerScope = this.findMatchingHandlerScope(node)
    if (!handlerScope) return
    const chain = extractAccessChain(node)
    if (!chain) return
    const rootSpan = extractSpan(chain.rootNode.loc)
    if (!rootSpan || !handlerScope.validReqRootSpans.has(formatSpanKey(rootSpan))) return
    if (isPolkaReqMemberSource(chain.segments)) {
      IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_NAME_POLKA })
    }
  }
}

export = PolkaTaintChecker
