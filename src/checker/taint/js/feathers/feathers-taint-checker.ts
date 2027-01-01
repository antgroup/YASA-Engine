import type {
  AssignmentExpression,
  BaseNode,
  CallExpression,
  ClassDefinition,
  CompileUnit,
  FunctionDefinition,
  Identifier,
  ImportExpression,
  MemberAccess,
  Node,
  VariableDeclaration,
} from '../../../../types/uast'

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

const CHECKER_ID_FEATHERS = 'taint_flow_feathers_input'
const TAINT_TAG_NAME_FEATHERS = 'FEATHERS_INPUT'
const ANONYMOUS_FUNC_NAME = '<anonymous>'

const FEATHERS_CORE_MODULE = '@feathersjs/feathers'
const FEATHERS_EXPRESS_MODULE = '@feathersjs/express'

const KIND_FEATHERS_ESM_NS = 'feathers-esm-ns'
const KIND_FEATHERS_CJS_MOD = 'feathers-cjs-mod'
const KIND_FEATHERS_FACTORY = 'feathers-factory'
const KIND_EXPRESS_ESM_NS = 'express-esm-ns'
const KIND_EXPRESS_CJS_MOD = 'express-cjs-mod'
const KIND_EXPRESS_FACTORY = 'express-factory'
const KIND_FEATHERS_APP = 'feathers-app'
const KIND_FEATHERS_SERVICE_REF = 'feathers-service-ref'
const KIND_CLASS = 'class'
const KIND_CLASS_INSTANCE = 'class-instance'
const KIND_SERVICE_OBJECT = 'service-object'
const KIND_HOOK_CONFIG = 'hook-config'
const KIND_HOOK_ARRAY = 'hook-array'

const AST_SKIP_KEYS = new Set(['parent', 'loc', '_meta', 'tokens', 'comments'])
const BLOCK_LIKE_NODES = new Set(['ScopedStatement', 'BlockStatement'])
const MAX_AST_WALK_DEPTH = 200

type FeathersParamKind = 'id' | 'data' | 'params' | 'context'

const FEATHERS_METHOD_PARAM_ROLES: Record<string, FeathersParamKind[]> = {
  find: ['params'],
  get: ['id', 'params'],
  create: ['data', 'params'],
  update: ['id', 'data', 'params'],
  patch: ['id', 'data', 'params'],
  remove: ['id', 'params'],
}

interface HookMethodCaps {
  hasId: boolean
  hasData: boolean
  argSlots: Array<'id' | 'data' | 'params'>
}

const FEATHERS_HOOK_METHOD_CAPS: Record<string, HookMethodCaps> = {
  find: { hasId: false, hasData: false, argSlots: ['params'] },
  get: { hasId: true, hasData: false, argSlots: ['id', 'params'] },
  create: { hasId: false, hasData: true, argSlots: ['data', 'params'] },
  update: { hasId: true, hasData: true, argSlots: ['id', 'data', 'params'] },
  patch: { hasId: true, hasData: true, argSlots: ['id', 'data', 'params'] },
  remove: { hasId: true, hasData: false, argSlots: ['id', 'params'] },
  all: { hasId: true, hasData: true, argSlots: [] },
}

const FEATHERS_SERVICE_METHODS = new Set(Object.keys(FEATHERS_METHOD_PARAM_ROLES))
const FEATHERS_HOOK_PHASES = new Set(['before', 'after', 'around'])
const FEATHERS_HOOK_METHOD_KEYS = new Set(['all', ...FEATHERS_SERVICE_METHODS])

const FEATHERS_PARAMS_SOURCE_PREFIXES = ['query', 'headers', 'route', 'body', 'cookies']
const FEATHERS_PARAMS_METADATA_KEYS = new Set(['provider', 'authenticated'])

interface FeathersRoles {
  id: boolean
  data: boolean
  params: boolean
  context: boolean
  contextArgs: boolean
  fromAllArgs: boolean
}

const ROLE_NONE: FeathersRoles = {
  id: false,
  data: false,
  params: false,
  context: false,
  contextArgs: false,
  fromAllArgs: false,
}
const ROLE_ID: FeathersRoles = {
  id: true,
  data: false,
  params: false,
  context: false,
  contextArgs: false,
  fromAllArgs: false,
}
const ROLE_DATA: FeathersRoles = {
  id: false,
  data: true,
  params: false,
  context: false,
  contextArgs: false,
  fromAllArgs: false,
}
const ROLE_PARAMS: FeathersRoles = {
  id: false,
  data: false,
  params: true,
  context: false,
  contextArgs: false,
  fromAllArgs: false,
}
const ROLE_CONTEXT: FeathersRoles = {
  id: false,
  data: false,
  params: false,
  context: true,
  contextArgs: false,
  fromAllArgs: false,
}
const ROLE_CONTEXT_ARGS: FeathersRoles = {
  id: false,
  data: false,
  params: false,
  context: false,
  contextArgs: true,
  fromAllArgs: false,
}

type BindingKind =
  | typeof KIND_FEATHERS_ESM_NS
  | typeof KIND_FEATHERS_CJS_MOD
  | typeof KIND_FEATHERS_FACTORY
  | typeof KIND_EXPRESS_ESM_NS
  | typeof KIND_EXPRESS_CJS_MOD
  | typeof KIND_EXPRESS_FACTORY
  | typeof KIND_FEATHERS_APP
  | typeof KIND_FEATHERS_SERVICE_REF
  | typeof KIND_CLASS
  | typeof KIND_CLASS_INSTANCE
  | typeof KIND_SERVICE_OBJECT
  | typeof KIND_HOOK_CONFIG
  | typeof KIND_HOOK_ARRAY
  | 'function'
  | 'other'

interface MethodEntry {
  fnNode: FunctionDefinition
  enclosingFnChain: FunctionDefinition[]
}

interface FrozenHookEntry {
  fnNode: FunctionDefinition
  enclosingFnChain: FunctionDefinition[]
  handlerName?: string
}

interface LexicalBinding {
  kind: BindingKind
  moduleSpec?: string
  fnNode?: FunctionDefinition
  className?: string
  methods?: Map<string, MethodEntry[]>
  hookEntries?: FrozenHookEntry[]
  hookConfigMap?: Map<string, FrozenHookEntry[]>
  enclosingFnChain?: FunctionDefinition[]
  candidates?: LexicalBinding[]
}

interface ScopeFrame {
  parent: ScopeFrame | null
  bindings: Map<string, LexicalBinding>
  isFunctionBoundary: boolean
}

interface RoleScopeFrame {
  parent: RoleScopeFrame | null
  bindings: Map<string, FeathersRoles>
  isFunctionBoundary: boolean
}

interface AstSpan {
  startLine: number
  startCol: number
  endLine: number
  endCol: number
}

interface FeathersHandlerScope {
  filePath: string
  normalizedFilePath: string
  functionName: string
  handlerKind: 'service' | 'hook'
  methodName: string
  roleKey: string
  span: AstSpan
  validRootRoles: Map<string, FeathersRoles>
  fnNode: FunctionDefinition
}

interface FeathersCollectedHandler {
  fnNode?: FunctionDefinition
  enclosingFnChain: FunctionDefinition[]
  handlerName?: string
  handlerNode: Node
  handlerKind: 'service' | 'hook'
  methodName: string
  sourcefile: string
}

interface FeathersCollectedFileResult {
  handlers: FeathersCollectedHandler[]
}

interface AccessChain {
  rootName: string
  rootNode: Identifier
  segments: string[]
}

interface CollectionState {
  hasFeathersImport: boolean
  handlers: FeathersCollectedHandler[]
  fileSource: string
  enclosingFnStack: FunctionDefinition[]
  activeNodes: Set<Node>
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

interface RoleWalkContext {
  handlerKind: 'service' | 'hook'
  methodName: string
  validRootRoles: Map<string, FeathersRoles>
  activeNodes: Set<Node>
}

interface SwitchCaseOps<F> {
  clone: (frame: F) => F
  createBlock: (parent: F) => F
  getParent: (frame: F) => F | null
  merge: (target: F, branches: F[], includeTarget: boolean) => void
  walkNormal: (node: Node, frame: F) => void
}

interface SwitchCaseCtx<F> {
  ops: SwitchCaseOps<F>
  exitFrames: F[]
  activeNodes: Set<Node>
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
 * Check whether an AST node is a ClassDefinition.
 * @param node AST node
 * @returns {boolean} True when node type is ClassDefinition
 */
function isClassDefinition(node: Node | undefined): node is ClassDefinition {
  return node?.type === 'ClassDefinition'
}

/**
 * Check whether a module specifier is `@feathersjs/feathers` or `@feathersjs/express`.
 * @param spec Module specifier string
 * @returns {boolean} True for supported Feathers packages
 */
function isSupportedFeathersModule(spec: string | undefined): spec is string {
  return spec === FEATHERS_CORE_MODULE || spec === FEATHERS_EXPRESS_MODULE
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
 * Extract a non-negative integer index from a property node (static numeric or digit string literal).
 * @param propNode Property AST node
 * @returns {number | undefined} Non-negative integer index or undefined
 */
function getStaticArgIndex(propNode: Node | undefined): number | undefined {
  if (!propNode || propNode.type !== 'Literal') return undefined
  const { value } = propNode as unknown as { value?: unknown }
  if (typeof value === 'number' && Number.isInteger(value) && value >= 0) return value
  if (typeof value === 'string' && /^\d+$/.test(value)) return Number(value)
  return undefined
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
 * Extract the class name from a ClassDefinition node.
 * @param cls ClassDefinition AST node
 * @returns {string | undefined} Class identifier name if present
 */
function getClassName(cls: ClassDefinition): string | undefined {
  if (isIdentifier(cls.id as Node | undefined)) return (cls.id as Identifier).name
  return typeof cls.name === 'string' && cls.name.length > 0 ? cls.name : undefined
}

/**
 * Return the role signature string for a collected Feathers handler.
 * @param handlerKind Handler category (`service` or `hook`)
 * @param methodName Service method or hook method key
 * @returns {string} Canonical role key string
 */
function formatRoleKey(handlerKind: 'service' | 'hook', methodName: string): string {
  return `${handlerKind}:${methodName}`
}

/**
 * Look up hook context capabilities for a hook method key.
 * @param methodName Hook method key (`find`, `get`, `create`, `update`, `patch`, `remove`, or `all`)
 * @returns {HookMethodCaps} Method capability descriptor
 */
function getHookMethodCaps(methodName: string): HookMethodCaps {
  return FEATHERS_HOOK_METHOD_CAPS[methodName] || FEATHERS_HOOK_METHOD_CAPS.all
}

/**
 * Combine `fromAllArgs` metadata-exclusion flags when unioning two role sets.
 * Preserves metadata exclusion only when every active `id`/`data` source comes from `all` hook arguments.
 * @param a First role set
 * @param b Second role set
 * @returns {boolean} Merged `fromAllArgs` flag
 */
function mergeFromAllArgsFlag(a: FeathersRoles, b: FeathersRoles): boolean {
  const aPayload = a.id || a.data
  const bPayload = b.id || b.data
  if (aPayload && bPayload) return a.fromAllArgs && b.fromAllArgs
  if (aPayload) return a.fromAllArgs
  if (bPayload) return b.fromAllArgs
  return false
}

/**
 * Combine two Feathers role sets using union semantics.
 * @param a First role set
 * @param b Second role set
 * @returns {FeathersRoles} Union of both role sets
 */
function unionRoles(a: FeathersRoles, b: FeathersRoles): FeathersRoles {
  return {
    id: a.id || b.id,
    data: a.data || b.data,
    params: a.params || b.params,
    context: a.context || b.context,
    contextArgs: a.contextArgs || b.contextArgs,
    fromAllArgs: mergeFromAllArgsFlag(a, b),
  }
}

/**
 * Check whether two Feathers role sets contain identical flags.
 * @param a First role set
 * @param b Second role set
 * @returns {boolean} True when all flags match
 */
function sameRoles(a: FeathersRoles, b: FeathersRoles): boolean {
  return (
    a.id === b.id &&
    a.data === b.data &&
    a.params === b.params &&
    a.context === b.context &&
    a.contextArgs === b.contextArgs &&
    a.fromAllArgs === b.fromAllArgs
  )
}

/**
 * Check whether a Feathers role set has at least one active role.
 * @param roles Role set to inspect
 * @returns {boolean} True when any role flag is active
 */
function hasAnyRole(roles: FeathersRoles): boolean {
  return roles.id || roles.data || roles.params || roles.context || roles.contextArgs
}

/**
 * Map a Feathers parameter kind to its initial FeathersRoles object.
 * @param kind Feathers parameter kind
 * @returns {FeathersRoles} Initial role object
 */
function roleForParamKind(kind: FeathersParamKind): FeathersRoles {
  if (kind === 'id') return ROLE_ID
  if (kind === 'data') return ROLE_DATA
  if (kind === 'params') return ROLE_PARAMS
  return ROLE_CONTEXT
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
 * @returns {ObjectPropertyLike[]} Property list, or empty array when not an ObjectExpression
 */
function getObjectProperties(node: Node | undefined): ObjectPropertyLike[] {
  if (!node || node.type !== 'ObjectExpression') return []
  return ((node as unknown as { properties?: ObjectPropertyLike[] }).properties || []) as ObjectPropertyLike[]
}

/**
 * Check whether an ObjectExpression represents a lowered JavaScript array literal (numeric keys).
 * @param node Candidate AST node
 * @returns {boolean} True when node is an ArrayExpression or numeric-keyed ObjectExpression
 */
function isArrayLikeNode(node: Node | undefined): boolean {
  if (!node) return false
  const nodeType: string = node.type
  if (nodeType === 'ArrayExpression') return true
  if (nodeType !== 'ObjectExpression') return false
  const props = getObjectProperties(node)
  if (props.length === 0) return false
  return props.every((prop) => {
    const key = prop.key as unknown as { type?: string; value?: unknown } | undefined
    return key?.type === 'Literal' && typeof key.value === 'number'
  })
}

/**
 * Extract elements from an ArrayExpression or lowered numeric-keyed ObjectExpression.
 * @param node Array-like AST node
 * @returns {Node[]} Array element nodes
 */
function getArrayLikeElements(node: Node | undefined): Node[] {
  if (!node) return []
  const nodeType: string = node.type
  if (nodeType === 'ArrayExpression') {
    return ((node as unknown as { elements?: Node[] }).elements || []) as Node[]
  }
  return getObjectProperties(node)
    .map((prop) => prop.value)
    .filter((value): value is Node => Boolean(value))
}

/**
 * Extract the static segment for a single MemberAccess property node.
 * @param current MemberAccess AST node
 * @returns {string} Static property name, numeric literal string, or wildcard `*`
 */
function extractSingleSegment(current: MemberAccess): string {
  const staticProp = getMemberPropertyName(current.property, current.computed)
  if (staticProp !== undefined) return staticProp
  if (current.computed && current.property?.type === 'Literal') {
    const lit = current.property as unknown as { value?: unknown }
    return typeof lit.value === 'number' ? String(lit.value) : '*'
  }
  return '*'
}

/**
 * Flatten a MemberAccess chain into its root identifier node, name, and property segments.
 * Respects `computed` and guards against cyclic AST shapes.
 * @param node AST node
 * @returns {AccessChain | undefined} Flattened access chain or undefined
 */
function extractAccessChain(node: Node | undefined): AccessChain | undefined {
  const segments: string[] = []
  const visited = new Set<Node>()
  let current: Node | undefined = node
  while (current && isMemberAccess(current)) {
    if (visited.has(current)) return undefined
    visited.add(current)
    segments.unshift(extractSingleSegment(current))
    current = current.object
  }
  if (!isIdentifier(current)) return undefined
  return { rootName: current.name, rootNode: current, segments }
}

/**
 * Create a new lexical scope frame.
 * @param parent Parent scope frame or null for module root
 * @param isFunctionBoundary Whether this frame isolates assignments from outer scopes
 * @returns {ScopeFrame} Newly initialized scope frame
 */
function createScopeFrame(parent: ScopeFrame | null, isFunctionBoundary = false): ScopeFrame {
  return { parent, bindings: new Map<string, LexicalBinding>(), isFunctionBoundary }
}

/**
 * Look up a binding along the lexical scope chain.
 * @param scope Starting lexical scope frame
 * @param name Identifier name
 * @returns {LexicalBinding | undefined} Matching binding if declared in scope chain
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
 * Find the scope frame that owns `name` without crossing a function/module boundary.
 * @param scope Starting lexical scope frame
 * @param name Identifier name
 * @returns {ScopeFrame | undefined} Owning scope frame if found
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
 * Return the nearest enclosing function-boundary scope frame (or module root).
 * @param scope Starting lexical scope frame
 * @returns {ScopeFrame} Enclosing function or module root scope frame
 */
function findCurrentFunctionScope(scope: ScopeFrame): ScopeFrame {
  let cur: ScopeFrame = scope
  while (!cur.isFunctionBoundary && cur.parent) {
    cur = cur.parent
  }
  return cur
}

/**
 * Extract the module specifier and import kind from a CommonJS `require(...)` or ESM `ImportExpression`.
 * Rejects shadowed local `require` bindings when a lexical scope is supplied.
 * @param node AST node
 * @param scope Optional active lexical scope
 * @returns {{ spec: string; style: 'esm' | 'cjs' } | undefined} Module specifier and import style
 */
function getImportInfo(node: Node | undefined, scope?: ScopeFrame): { spec: string; style: 'esm' | 'cjs' } | undefined {
  if (!node) return undefined
  if (isCallExpression(node) && isIdentifier(node.callee) && node.callee.name === 'require') {
    if (scope && lookupBinding(scope, 'require')) return undefined
    const spec = getStringLiteralValue(node.arguments?.[0])
    return spec ? { spec, style: 'cjs' } : undefined
  }
  if (node.type === 'ImportExpression') {
    const spec = getStringLiteralValue((node as ImportExpression).from as Node | undefined)
    return spec ? { spec, style: 'esm' } : undefined
  }
  return undefined
}

const NODE_IDENTITY_IDS = new WeakMap<object, number>()
let nextNodeIdentityId = 1

/**
 * Return a stable deterministic identity token for an AST node.
 * @param node AST node or undefined
 * @returns {string} Stable identity token
 */
function getAstNodeIdentity(node: Node | undefined): string {
  if (!node) return 'none'
  const span = extractSpan(node.loc)
  if (span) return `${normalizePath(getSourcefile(node))}:${formatSpanKey(span)}`
  let id = NODE_IDENTITY_IDS.get(node)
  if (!id) {
    id = nextNodeIdentityId++
    NODE_IDENTITY_IDS.set(node, id)
  }
  return `ref#${id}`
}

/**
 * Format a map of method entry lists into a deterministic identity key fragment.
 * @param methods Method entry list map
 * @returns {string} Sorted method identity string
 */
function formatMethodsKey(methods: Map<string, MethodEntry[]> | undefined): string {
  return Array.from(methods?.entries() || [])
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, entries]) => {
      const entryKeys = entries
        .map((info) => {
          const chain = info.enclosingFnChain.map((fn) => getAstNodeIdentity(fn)).join('>')
          return `${getAstNodeIdentity(info.fnNode)}@${chain}`
        })
        .sort()
        .join('|')
      return `${name}=[${entryKeys}]`
    })
    .join(',')
}

/**
 * Format a list of frozen hook entries into a deterministic identity key fragment.
 * @param entries Frozen hook entry list
 * @returns {string} Sorted hook entry identity string
 */
function formatHookEntriesKey(entries: FrozenHookEntry[] | undefined): string {
  return (entries || [])
    .map((entry) => {
      const chain = entry.enclosingFnChain.map((fn) => getAstNodeIdentity(fn)).join('>')
      return `${getAstNodeIdentity(entry.fnNode)}@${chain}`
    })
    .sort()
    .join('|')
}

/**
 * Format a frozen hook configuration map into a deterministic identity key fragment.
 * @param configMap Method-to-hook-entries map
 * @returns {string} Sorted hook configuration identity string
 */
function formatHookConfigMapKey(configMap: Map<string, FrozenHookEntry[]> | undefined): string {
  return Array.from(configMap?.entries() || [])
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([methodKey, entries]) => `${methodKey}=[${formatHookEntriesKey(entries)}]`)
    .join(',')
}

/**
 * Compute a stable identity string for a single non-union LexicalBinding.
 * @param binding LexicalBinding instance
 * @returns {string} Deterministic binding identity key
 */
function bindingIdentityKey(binding: LexicalBinding): string {
  if (binding.kind === 'other') return 'other'
  if (binding.kind === 'function') {
    const chain = (binding.enclosingFnChain || []).map((fn) => getAstNodeIdentity(fn)).join('>')
    return `function|${getAstNodeIdentity(binding.fnNode)}|${chain}`
  }
  if (binding.kind === KIND_CLASS || binding.kind === KIND_CLASS_INSTANCE || binding.kind === KIND_SERVICE_OBJECT) {
    return `${binding.kind}|${binding.className || ''}|${formatMethodsKey(binding.methods)}`
  }
  if (binding.kind === KIND_HOOK_CONFIG) return `hook-config|${formatHookConfigMapKey(binding.hookConfigMap)}`
  if (binding.kind === KIND_HOOK_ARRAY) return `hook-array|${formatHookEntriesKey(binding.hookEntries)}`
  return `${binding.kind}|${binding.moduleSpec || ''}`
}

/**
 * Expand a LexicalBinding (including branch unions) into individual candidates.
 * @param binding LexicalBinding or undefined
 * @returns {LexicalBinding[]} Non-empty candidate list
 */
function expandBindingCandidates(binding: LexicalBinding | undefined): LexicalBinding[] {
  if (!binding) return [{ kind: 'other' }]
  if (binding.candidates && binding.candidates.length > 0) return binding.candidates
  return [binding]
}

/**
 * Combine multiple LexicalBinding candidates conservatively without losing distinct identities.
 * @param rawCandidates Input binding candidates
 * @returns {LexicalBinding} Collapsed single binding or union binding
 */
function mergeBindingSet(rawCandidates: LexicalBinding[]): LexicalBinding {
  const uniqueMap = new Map<string, LexicalBinding>()
  for (const raw of rawCandidates) {
    for (const candidate of expandBindingCandidates(raw)) {
      if (candidate.kind === 'other') continue
      const key = bindingIdentityKey(candidate)
      if (!uniqueMap.has(key)) {
        uniqueMap.set(key, { ...candidate, candidates: undefined })
      }
    }
  }
  const unique = Array.from(uniqueMap.values())
  if (unique.length === 0) return { kind: 'other' }
  if (unique.length === 1) return unique[0]
  return { ...unique[0], candidates: unique }
}

/**
 * Check whether two LexicalBindings represent identical candidate identity sets.
 * @param a First binding
 * @param b Second binding
 * @returns {boolean} True when candidate identity sets match
 */
function sameBindingSet(a: LexicalBinding, b: LexicalBinding): boolean {
  const keysA = Array.from(new Set(expandBindingCandidates(a).map(bindingIdentityKey))).sort()
  const keysB = Array.from(new Set(expandBindingCandidates(b).map(bindingIdentityKey))).sort()
  if (keysA.length !== keysB.length) return false
  return keysA.every((key, idx) => key === keysB[idx])
}

/**
 * Extract standard Feathers CRUD method definitions from a ClassDefinition body.
 * @param cls ClassDefinition AST node
 * @param enclosingFnChain Enclosing function chain at class declaration site
 * @returns {Map<string, MethodEntry[]>} Map from Feathers method name to method entry list
 */
function extractClassServiceMethods(
  cls: ClassDefinition,
  enclosingFnChain: FunctionDefinition[]
): Map<string, MethodEntry[]> {
  const methods = new Map<string, MethodEntry[]>()
  for (const member of (cls.body || []) as Node[]) {
    if (!isFunctionDefinition(member)) continue
    const methodName = isIdentifier(member.id as Node | undefined) ? (member.id as Identifier).name : member.name
    if (methodName && FEATHERS_SERVICE_METHODS.has(methodName)) {
      methods.set(methodName, [{ fnNode: member, enclosingFnChain: [...enclosingFnChain] }])
    }
  }
  return methods
}

/**
 * Extract ALL candidate method entries referenced by an object property value.
 * Preserves multi-branch candidates and each candidate's declaration-site closure chain.
 * @param val Property value AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {MethodEntry[]} Resolved method entry candidates
 */
function resolveServiceMethodCandidates(
  val: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState
): MethodEntry[] {
  if (!val) return []
  if (isFunctionDefinition(val)) {
    return [{ fnNode: val, enclosingFnChain: [...state.enclosingFnStack] }]
  }
  if (!isIdentifier(val)) return []
  const seen = new Set<string>()
  const entries: MethodEntry[] = []
  const fnCandidates = expandBindingCandidates(lookupBinding(scope, val.name)).filter(
    (c) => c.kind === 'function' && c.fnNode
  )
  for (const candidate of fnCandidates) {
    const fnNode = candidate.fnNode as FunctionDefinition
    const chain = [...(candidate.enclosingFnChain || state.enclosingFnStack)]
    const key = `${getAstNodeIdentity(fnNode)}@${chain.map((fn) => getAstNodeIdentity(fn)).join('>')}`
    if (!seen.has(key)) {
      seen.add(key)
      entries.push({ fnNode, enclosingFnChain: chain })
    }
  }
  return entries
}

/**
 * Extract standard Feathers CRUD method definitions from an ObjectExpression service literal.
 * @param objNode ObjectExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {Map<string, MethodEntry[]>} Map from Feathers method name to candidate method entries
 */
function extractObjectServiceMethods(
  objNode: Node,
  scope: ScopeFrame,
  state: CollectionState
): Map<string, MethodEntry[]> {
  const methods = new Map<string, MethodEntry[]>()
  for (const prop of getObjectProperties(objNode)) {
    const methodName = getMemberPropertyName(prop.key, prop.computed)
    if (!methodName || !FEATHERS_SERVICE_METHODS.has(methodName)) continue
    const entries = resolveServiceMethodCandidates(prop.value, scope, state)
    if (entries.length > 0) methods.set(methodName, entries)
  }
  return methods
}

/**
 * Classify a direct `require()` or `ImportExpression` binding for a supported Feathers module.
 * Distinguishes ESM namespaces (not directly callable) from CJS module objects.
 * @param modSpec Imported module specifier
 * @param style Import style (`esm` or `cjs`)
 * @param state File-level collection state
 * @returns {LexicalBinding} Classified module binding
 */
function classifyImportBinding(modSpec: string, style: 'esm' | 'cjs', state: CollectionState): LexicalBinding {
  if (!isSupportedFeathersModule(modSpec)) return { kind: 'other' }
  if (modSpec === FEATHERS_CORE_MODULE) {
    state.hasFeathersImport = true
    return {
      kind: style === 'esm' ? KIND_FEATHERS_ESM_NS : KIND_FEATHERS_CJS_MOD,
      moduleSpec: modSpec,
    }
  }
  return {
    kind: style === 'esm' ? KIND_EXPRESS_ESM_NS : KIND_EXPRESS_CJS_MOD,
    moduleSpec: modSpec,
  }
}

/**
 * Classify an import root binding into core or express package metadata.
 * @param candidate Lexical binding candidate
 * @returns {{ kind: 'core' | 'express'; moduleSpec: string } | undefined} Package metadata if matched
 */
function extractModuleRootMeta(
  candidate: LexicalBinding
): { kind: 'core' | 'express'; moduleSpec: string } | undefined {
  if (!candidate.moduleSpec) return undefined
  if (candidate.kind === KIND_FEATHERS_ESM_NS || candidate.kind === KIND_FEATHERS_CJS_MOD) {
    return { kind: 'core', moduleSpec: candidate.moduleSpec }
  }
  if (candidate.kind === KIND_EXPRESS_ESM_NS || candidate.kind === KIND_EXPRESS_CJS_MOD) {
    return { kind: 'express', moduleSpec: candidate.moduleSpec }
  }
  return undefined
}

/**
 * Resolve the module root metadata for a MemberAccess object node.
 * @param objNode Object node of MemberAccess
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {{ kind: 'core' | 'express'; moduleSpec: string } | undefined} Root package metadata
 */
function getFeathersImportRoot(
  objNode: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState
): { kind: 'core' | 'express'; moduleSpec: string } | undefined {
  if (isIdentifier(objNode)) {
    for (const candidate of expandBindingCandidates(lookupBinding(scope, objNode.name))) {
      const meta = extractModuleRootMeta(candidate)
      if (meta) return meta
    }
    return undefined
  }
  const imp = getImportInfo(objNode, scope)
  if (!imp || !isSupportedFeathersModule(imp.spec)) return undefined
  if (imp.spec === FEATHERS_CORE_MODULE) {
    state.hasFeathersImport = true
    return { kind: 'core', moduleSpec: imp.spec }
  }
  return { kind: 'express', moduleSpec: imp.spec }
}

/**
 * Classify a named/default export accessed from a Feathers core or express module namespace.
 * Non-factory exports (e.g. `notFeathers`, `json`) resolve to `{ kind: 'other' }`.
 * @param exportName Exported member name
 * @param kind Root package kind (`core` or `express`)
 * @param moduleSpec Root package module specifier
 * @returns {LexicalBinding} Classified export binding
 */
function classifyModuleExport(exportName: string, kind: 'core' | 'express', moduleSpec: string): LexicalBinding {
  if (kind === 'core' && (exportName === 'feathers' || exportName === 'default')) {
    return { kind: KIND_FEATHERS_FACTORY, moduleSpec }
  }
  if (kind === 'express' && exportName === 'default') {
    return { kind: KIND_EXPRESS_FACTORY, moduleSpec }
  }
  return { kind: 'other' }
}

/**
 * Check whether an AST node evaluates to a callable Feathers app factory.
 * Allows explicit factory exports and CJS v4 callable modules, but rejects ESM namespaces.
 * @param node Callee AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {boolean} True when callee is a callable Feathers factory
 */
function isFeathersFactoryExpr(node: Node | undefined, scope: ScopeFrame, state: CollectionState): boolean {
  if (!node) return false
  if (isIdentifier(node)) {
    return expandBindingCandidates(lookupBinding(scope, node.name)).some(
      (c) => c.kind === KIND_FEATHERS_FACTORY || c.kind === KIND_FEATHERS_CJS_MOD
    )
  }
  if (isMemberAccess(node)) {
    const propName = getMemberPropertyName(node.property, node.computed)
    if (propName !== 'feathers' && propName !== 'default') return false
    const root = getFeathersImportRoot(node.object, scope, state)
    return Boolean(root && root.kind === 'core')
  }
  return false
}

/**
 * Check whether an AST node evaluates to a callable `@feathersjs/express` wrapper factory.
 * Rejects ESM namespace objects invoked directly (`expressNs(app)`) and non-default exports.
 * @param node Callee AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {boolean} True when callee is a callable `@feathersjs/express` factory
 */
function isFeathersExpressFactoryExpr(node: Node | undefined, scope: ScopeFrame, state: CollectionState): boolean {
  if (!node) return false
  if (isIdentifier(node)) {
    return expandBindingCandidates(lookupBinding(scope, node.name)).some(
      (c) => c.kind === KIND_EXPRESS_FACTORY || c.kind === KIND_EXPRESS_CJS_MOD
    )
  }
  if (isMemberAccess(node)) {
    const propName = getMemberPropertyName(node.property, node.computed)
    if (propName !== 'default') return false
    const root = getFeathersImportRoot(node.object, scope, state)
    return Boolean(root && root.kind === 'express')
  }
  return false
}

/**
 * Check whether an AST node evaluates to a verified Feathers application instance.
 * Protected against cyclic and deeply nested wrapper calls via `visited` and `depth`.
 * @param node Candidate AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param visited Active node cycle-guard set
 * @param depth Current recursion depth
 * @returns {boolean} True when node resolves to a Feathers app
 */
function isFeathersAppExpr(
  node: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState,
  visited = new Set<Node>(),
  depth = 0
): boolean {
  if (!node || depth > MAX_AST_WALK_DEPTH || visited.has(node)) return false
  if (isIdentifier(node)) {
    return expandBindingCandidates(lookupBinding(scope, node.name)).some((c) => c.kind === KIND_FEATHERS_APP)
  }
  if (!isCallExpression(node)) return false
  if (isFeathersFactoryExpr(node.callee, scope, state)) return true
  if (!isFeathersExpressFactoryExpr(node.callee, scope, state)) return false
  visited.add(node)
  try {
    return isFeathersAppExpr(node.arguments?.[0], scope, state, visited, depth + 1)
  } finally {
    visited.delete(node)
  }
}

/**
 * Check whether an AST node evaluates to a Feathers service reference (`app.service(...)`).
 * @param node Candidate AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param visited Active node cycle-guard set
 * @param depth Current recursion depth
 * @returns {boolean} True when node resolves to a Feathers service reference
 */
function isFeathersServiceRefExpr(
  node: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState,
  visited = new Set<Node>(),
  depth = 0
): boolean {
  if (!node || depth > MAX_AST_WALK_DEPTH || visited.has(node)) return false
  if (isIdentifier(node)) {
    return expandBindingCandidates(lookupBinding(scope, node.name)).some((c) => c.kind === KIND_FEATHERS_SERVICE_REF)
  }
  if (isCallExpression(node) && isMemberAccess(node.callee)) {
    const methodName = getMemberPropertyName(node.callee.property, node.callee.computed)
    if (methodName !== 'service') return false
    visited.add(node)
    try {
      return isFeathersAppExpr(node.callee.object, scope, state, visited, depth + 1)
    } finally {
      visited.delete(node)
    }
  }
  return false
}

/**
 * Classify a CallExpression result binding in the active lexical scope.
 * @param call CallExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {LexicalBinding} Classified call result binding
 */
function classifyCallBinding(call: CallExpression, scope: ScopeFrame, state: CollectionState): LexicalBinding {
  const imp = getImportInfo(call, scope)
  if (imp) return classifyImportBinding(imp.spec, imp.style, state)
  if (isFeathersAppExpr(call, scope, state)) return { kind: KIND_FEATHERS_APP }
  if (isFeathersServiceRefExpr(call, scope, state)) return { kind: KIND_FEATHERS_SERVICE_REF }
  return { kind: 'other' }
}

/**
 * Classify a `new ClassName()` expression as a class instance when the class is known in scope.
 * @param node NewExpression AST node
 * @param scope Active lexical scope
 * @returns {LexicalBinding} Class instance binding or `other`
 */
function classifyNewExpressionBinding(node: Node, scope: ScopeFrame): LexicalBinding {
  const { callee } = node as unknown as { callee?: Node }
  if (!isIdentifier(callee)) return { kind: 'other' }
  const classCandidates = expandBindingCandidates(lookupBinding(scope, callee.name)).filter(
    (c) => c.kind === KIND_CLASS && c.methods
  )
  if (classCandidates.length === 0) return { kind: 'other' }
  return mergeBindingSet(
    classCandidates.map((c) => ({
      kind: KIND_CLASS_INSTANCE,
      className: c.className || callee.name,
      methods: c.methods,
    }))
  )
}

/**
 * Classify an identifier alias binding in the active lexical scope.
 * @param sourceName Source identifier name
 * @param scope Active lexical scope
 * @returns {LexicalBinding} Inherited lexical binding or `other`
 */
function classifyAliasBinding(sourceName: string, scope: ScopeFrame): LexicalBinding {
  const existing = lookupBinding(scope, sourceName)
  if (!existing) return { kind: 'other' }
  return mergeBindingSet(
    expandBindingCandidates(existing).map((candidate) => ({ ...candidate, candidates: undefined }))
  )
}

/**
 * Classify a MemberAccess RHS expression when rooted at a Feathers import.
 * @param node MemberAccess AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {LexicalBinding} Classified export binding or `other`
 */
function classifyMemberBinding(node: MemberAccess, scope: ScopeFrame, state: CollectionState): LexicalBinding {
  const propName = getMemberPropertyName(node.property, node.computed)
  if (!propName) return { kind: 'other' }
  const root = getFeathersImportRoot(node.object, scope, state)
  return root ? classifyModuleExport(propName, root.kind, root.moduleSpec) : { kind: 'other' }
}

/**
 * Check whether an ObjectExpression has at least one static Feathers hook phase key.
 * @param node Candidate ObjectExpression AST node
 * @returns {boolean} True when object resembles a Feathers hooks configuration
 */
function looksLikeHookConfigObject(node: Node): boolean {
  if (node.type !== 'ObjectExpression' || isArrayLikeNode(node)) return false
  return getObjectProperties(node).some((prop) => {
    const key = getMemberPropertyName(prop.key, prop.computed)
    return Boolean(key && FEATHERS_HOOK_PHASES.has(key))
  })
}

/**
 * Deduplicate frozen hook entries by `(fnNode identity, enclosingFnChain)`.
 * @param entries Raw hook entry candidates
 * @returns {FrozenHookEntry[]} Deduplicated frozen hook entries
 */
function dedupHookEntries(entries: FrozenHookEntry[]): FrozenHookEntry[] {
  const seen = new Set<string>()
  const out: FrozenHookEntry[] = []
  for (const entry of entries) {
    const chain = entry.enclosingFnChain.map((fn) => getAstNodeIdentity(fn)).join('>')
    const key = `${getAstNodeIdentity(entry.fnNode)}@${chain}`
    if (!seen.has(key)) {
      seen.add(key)
      out.push(entry)
    }
  }
  return out
}

/**
 * Resolve a single hook AST element into declaration-site frozen hook entries.
 * Preserves multi-branch candidates and declaration-site closure chains.
 * @param node Hook function or identifier AST node
 * @param scope Declaration-site lexical scope
 * @param state File-level collection state
 * @returns {FrozenHookEntry[]} Frozen hook entry candidates
 */
function resolveSingleHookEntries(
  node: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState
): FrozenHookEntry[] {
  if (!node) return []
  if (isFunctionDefinition(node)) {
    const fnId = isIdentifier(node.id as Node | undefined) ? (node.id as Identifier).name : node.name
    return [{ fnNode: node, enclosingFnChain: [...state.enclosingFnStack], handlerName: fnId || undefined }]
  }
  if (!isIdentifier(node)) return []
  const candidates = expandBindingCandidates(lookupBinding(scope, node.name))
  const fnCandidates = candidates.filter((c) => c.kind === 'function' && c.fnNode)
  return fnCandidates.map((candidate) => ({
    fnNode: candidate.fnNode as FunctionDefinition,
    enclosingFnChain: [...(candidate.enclosingFnChain || state.enclosingFnStack)],
    handlerName: candidates.length > 1 ? getDeclName(candidate.fnNode) || node.name : node.name,
  }))
}

/**
 * Resolve a hook entry list node (array literal, function, function identifier, or frozen hook-array alias)
 * into declaration-site frozen hook entries.
 * @param entryNode Hook entry list AST node
 * @param scope Declaration-site lexical scope
 * @param state File-level collection state
 * @returns {FrozenHookEntry[]} Deduplicated frozen hook entries
 */
function freezeHookEntryList(
  entryNode: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState
): FrozenHookEntry[] {
  if (!entryNode) return []
  if (isArrayLikeNode(entryNode)) {
    const items: FrozenHookEntry[] = []
    for (const elem of getArrayLikeElements(entryNode)) {
      items.push(...resolveSingleHookEntries(elem, scope, state))
    }
    return dedupHookEntries(items)
  }
  const merged: FrozenHookEntry[] = []
  if (isIdentifier(entryNode)) {
    const arrayAliases = expandBindingCandidates(lookupBinding(scope, entryNode.name)).filter(
      (c) => c.kind === KIND_HOOK_ARRAY && c.hookEntries
    )
    for (const alias of arrayAliases) {
      merged.push(...(alias.hookEntries || []))
    }
  }
  merged.push(...resolveSingleHookEntries(entryNode, scope, state))
  return dedupHookEntries(merged)
}

/**
 * Append frozen hook entries into a method-keyed hook configuration map.
 * @param targetMap Destination map from hook method key to frozen entries
 * @param methodKey Hook method key (`all`, `find`, `create`, etc.)
 * @param entries Frozen hook entries to append
 */
function appendFrozenHookMethod(
  targetMap: Map<string, FrozenHookEntry[]>,
  methodKey: string,
  entries: FrozenHookEntry[]
): void {
  if (entries.length === 0) return
  const prev = targetMap.get(methodKey) || []
  targetMap.set(methodKey, dedupHookEntries([...prev, ...entries]))
}

/**
 * Resolve and freeze a hook phase value (direct array/fn/alias or method map) at declaration time.
 * @param phaseVal Phase value AST node
 * @param targetMap Output map keyed by hook method name
 * @param scope Declaration-site lexical scope
 * @param state File-level collection state
 */
function freezeHookPhaseIntoMap(
  phaseVal: Node,
  targetMap: Map<string, FrozenHookEntry[]>,
  scope: ScopeFrame,
  state: CollectionState
): void {
  if (isArrayLikeNode(phaseVal) || isFunctionDefinition(phaseVal) || isIdentifier(phaseVal)) {
    appendFrozenHookMethod(targetMap, 'all', freezeHookEntryList(phaseVal, scope, state))
    return
  }
  for (const methodProp of getObjectProperties(phaseVal)) {
    const methodKey = getMemberPropertyName(methodProp.key, methodProp.computed)
    if (!methodKey || !FEATHERS_HOOK_METHOD_KEYS.has(methodKey)) continue
    appendFrozenHookMethod(targetMap, methodKey, freezeHookEntryList(methodProp.value, scope, state))
  }
}

/**
 * Resolve and freeze an entire `{ before, after, around }` hook configuration object at declaration time.
 * @param objNode ObjectExpression AST node
 * @param scope Declaration-site lexical scope
 * @param state File-level collection state
 * @returns {Map<string, FrozenHookEntry[]>} Frozen method-keyed hook map
 */
function freezeHookConfigObject(
  objNode: Node,
  scope: ScopeFrame,
  state: CollectionState
): Map<string, FrozenHookEntry[]> {
  const byMethod = new Map<string, FrozenHookEntry[]>()
  for (const phaseProp of getObjectProperties(objNode)) {
    const phaseName = getMemberPropertyName(phaseProp.key, phaseProp.computed)
    if (!phaseName || !FEATHERS_HOOK_PHASES.has(phaseName) || !phaseProp.value) continue
    freezeHookPhaseIntoMap(phaseProp.value, byMethod, scope, state)
  }
  return byMethod
}

/**
 * Classify an ObjectExpression or ArrayExpression RHS as a service object, frozen hook config, or frozen hook array.
 * @param init ObjectExpression or ArrayExpression AST node
 * @param scope Declaration-site lexical scope
 * @param state File-level collection state
 * @returns {LexicalBinding} Classified binding with declaration-site frozen function identities
 */
function classifyObjectLiteralBinding(init: Node, scope: ScopeFrame, state: CollectionState): LexicalBinding {
  if (isArrayLikeNode(init)) {
    const hookEntries = freezeHookEntryList(init, scope, state)
    return hookEntries.length > 0 ? { kind: KIND_HOOK_ARRAY, hookEntries } : { kind: 'other' }
  }
  const methods = extractObjectServiceMethods(init, scope, state)
  if (methods.size > 0) return { kind: KIND_SERVICE_OBJECT, methods }
  if (looksLikeHookConfigObject(init)) {
    return { kind: KIND_HOOK_CONFIG, hookConfigMap: freezeHookConfigObject(init, scope, state) }
  }
  return { kind: 'other' }
}

/**
 * Classify the RHS expression of a variable declaration or assignment in the active scope.
 * @param init Initializer or RHS AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {LexicalBinding} Classified lexical binding
 */
function classifyInitBinding(init: Node | undefined, scope: ScopeFrame, state: CollectionState): LexicalBinding {
  if (!init) return { kind: 'other' }
  const imp = getImportInfo(init, scope)
  if (imp) return classifyImportBinding(imp.spec, imp.style, state)
  if (isMemberAccess(init)) return classifyMemberBinding(init, scope, state)
  if (isCallExpression(init)) return classifyCallBinding(init, scope, state)
  if ((init.type as string) === 'NewExpression') return classifyNewExpressionBinding(init, scope)
  if (isIdentifier(init)) return classifyAliasBinding(init.name, scope)
  if (isFunctionDefinition(init)) {
    return { kind: 'function', fnNode: init, enclosingFnChain: [...state.enclosingFnStack] }
  }
  if (isClassDefinition(init)) {
    return {
      kind: KIND_CLASS,
      className: getClassName(init),
      methods: extractClassServiceMethods(init, state.enclosingFnStack),
    }
  }
  if (init.type === 'ObjectExpression' || (init.type as string) === 'ArrayExpression') {
    return classifyObjectLiteralBinding(init, scope, state)
  }
  return { kind: 'other' }
}

/**
 * Hoist direct named FunctionDefinition and ClassDefinition declarations in a statement list.
 * @param stmts Statement list belonging to the current block or CompileUnit
 * @param scope Active lexical scope frame
 * @param enclosingFnChain Enclosing function chain at declaration site
 */
function hoistNamedDeclarations(stmts: Node[], scope: ScopeFrame, enclosingFnChain: FunctionDefinition[]): void {
  for (const stmt of stmts) {
    if (isFunctionDefinition(stmt) && isIdentifier(stmt.id as Node | undefined)) {
      scope.bindings.set((stmt.id as Identifier).name, {
        kind: 'function',
        fnNode: stmt,
        enclosingFnChain: [...enclosingFnChain],
      })
      continue
    }
    if (isClassDefinition(stmt)) {
      const className = getClassName(stmt)
      if (className) {
        scope.bindings.set(className, {
          kind: KIND_CLASS,
          className,
          methods: extractClassServiceMethods(stmt, enclosingFnChain),
        })
      }
    }
  }
}

/**
 * Build a readable entrypoint name for a service method candidate.
 * Qualifies with the referenced function name when multiple branch candidates exist.
 * @param prefix Service variable or class name prefix
 * @param methodName Feathers CRUD method name
 * @param entry Method candidate descriptor
 * @param totalCandidates Total candidates bound to this method key
 * @returns {string} Entrypoint display name
 */
function formatServiceHandlerName(
  prefix: string,
  methodName: string,
  entry: MethodEntry,
  totalCandidates: number
): string {
  const base = prefix ? `${prefix}.${methodName}` : methodName
  if (totalCandidates <= 1) return base
  const fnName = getDeclName(entry.fnNode)
  return fnName ? `${base}#${fnName}` : base
}

/**
 * Record all standard Feathers methods (and all branch candidates) from a resolved service binding.
 * @param candidate Resolved service object or class instance candidate
 * @param fallbackPrefix Fallback prefix for method entrypoint names
 * @param handlerNode Service registration argument node
 * @param state File-level collection state
 */
function pushServiceMethodsFromBinding(
  candidate: LexicalBinding,
  fallbackPrefix: string,
  handlerNode: Node,
  state: CollectionState
): void {
  if (!candidate.methods) return
  const prefix = candidate.className || fallbackPrefix
  for (const [methodName, entries] of candidate.methods.entries()) {
    for (const info of entries) {
      state.handlers.push({
        fnNode: info.fnNode,
        enclosingFnChain: [...info.enclosingFnChain],
        handlerName: formatServiceHandlerName(prefix, methodName, info, entries.length),
        handlerNode,
        handlerKind: 'service',
        methodName,
        sourcefile: getSourcefile(info.fnNode) || state.fileSource,
      })
    }
  }
}

/**
 * Extract the display name for a service mounted via `app.use(path, service)`.
 * @param pathArg First argument of `app.use`
 * @returns {string} Sanitized service label
 */
function extractServiceLabel(pathArg: Node | undefined): string {
  const pathLit = getStringLiteralValue(pathArg)
  if (!pathLit) return 'service'
  const trimmed = pathLit.replace(/^\/+/, '').replace(/\/+$/, '')
  return trimmed || 'service'
}

/**
 * Record Feathers service CRUD handlers from a variable identifier argument of `app.use`.
 * @param serviceArg Identifier AST node referencing a service object or class instance
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordServiceIdentifierArg(serviceArg: Identifier, scope: ScopeFrame, state: CollectionState): void {
  const binding = lookupBinding(scope, serviceArg.name)
  for (const candidate of expandBindingCandidates(binding)) {
    if (candidate.kind === KIND_SERVICE_OBJECT || candidate.kind === KIND_CLASS_INSTANCE) {
      pushServiceMethodsFromBinding(candidate, candidate.className || serviceArg.name, serviceArg, state)
    }
  }
}

/**
 * Record Feathers service CRUD handlers from the second argument of `app.use(path, service)`.
 * @param serviceArg Second argument AST node of `app.use`
 * @param pathArg First argument AST node of `app.use`
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordServiceArgHandlers(
  serviceArg: Node | undefined,
  pathArg: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState
): void {
  if (!serviceArg) return
  const fallbackPrefix = extractServiceLabel(pathArg)
  if (serviceArg.type === 'ObjectExpression' && !isArrayLikeNode(serviceArg)) {
    const methods = extractObjectServiceMethods(serviceArg, scope, state)
    pushServiceMethodsFromBinding({ kind: KIND_SERVICE_OBJECT, methods }, fallbackPrefix, serviceArg, state)
    return
  }
  if ((serviceArg.type as string) === 'NewExpression') {
    const instanceBinding = classifyNewExpressionBinding(serviceArg, scope)
    for (const candidate of expandBindingCandidates(instanceBinding)) {
      if (candidate.kind === KIND_CLASS_INSTANCE) {
        pushServiceMethodsFromBinding(candidate, fallbackPrefix, serviceArg, state)
      }
    }
    return
  }
  if (isIdentifier(serviceArg)) {
    recordServiceIdentifierArg(serviceArg, scope, state)
  }
}

/**
 * Push frozen hook entries for a given method key onto the collection state.
 * @param methodKey Hook method key (`all`, `find`, `create`, etc.)
 * @param entries Frozen hook entries resolved at declaration time
 * @param handlerNode Registration AST node
 * @param state File-level collection state
 */
function pushFrozenHookEntries(
  methodKey: string,
  entries: FrozenHookEntry[],
  handlerNode: Node,
  state: CollectionState
): void {
  for (const entry of entries) {
    state.handlers.push({
      fnNode: entry.fnNode,
      enclosingFnChain: [...entry.enclosingFnChain],
      handlerName: entry.handlerName,
      handlerNode,
      handlerKind: 'hook',
      methodName: methodKey,
      sourcefile: getSourcefile(entry.fnNode) || state.fileSource,
    })
  }
}

/**
 * Record Feathers hook handlers from `app.hooks(...)` or `service.hooks(...)`.
 * Uses declaration-site frozen bindings for hook config variables and hook array aliases.
 * @param hooksObjArg First argument AST node of `.hooks(...)`
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordHooksArgHandlers(hooksObjArg: Node | undefined, scope: ScopeFrame, state: CollectionState): void {
  if (!hooksObjArg) return
  if (hooksObjArg.type === 'ObjectExpression' && !isArrayLikeNode(hooksObjArg)) {
    const byMethod = freezeHookConfigObject(hooksObjArg, scope, state)
    for (const [methodKey, entries] of byMethod.entries()) {
      pushFrozenHookEntries(methodKey, entries, hooksObjArg, state)
    }
    return
  }
  if (isIdentifier(hooksObjArg)) {
    const configs = expandBindingCandidates(lookupBinding(scope, hooksObjArg.name)).filter(
      (c) => c.kind === KIND_HOOK_CONFIG && c.hookConfigMap
    )
    for (const cfg of configs) {
      for (const [methodKey, entries] of (cfg.hookConfigMap as Map<string, FrozenHookEntry[]>).entries()) {
        pushFrozenHookEntries(methodKey, entries, hooksObjArg, state)
      }
    }
  }
}

/**
 * Inspect a CallExpression for Feathers imports, service mounts (`app.use`), and hook registrations (`.hooks`).
 * @param call CallExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function inspectCallExpression(call: CallExpression, scope: ScopeFrame, state: CollectionState): void {
  if (getImportInfo(call, scope)?.spec === FEATHERS_CORE_MODULE) {
    state.hasFeathersImport = true
  }
  if (!isMemberAccess(call.callee)) return
  const methodName = getMemberPropertyName(call.callee.property, call.callee.computed)
  const receiver = call.callee.object
  const args = call.arguments || []
  if (methodName === 'use' && isFeathersAppExpr(receiver, scope, state)) {
    recordServiceArgHandlers(args[1], args[0], scope, state)
    return
  }
  if (
    methodName === 'hooks' &&
    (isFeathersAppExpr(receiver, scope, state) || isFeathersServiceRefExpr(receiver, scope, state))
  ) {
    recordHooksArgHandlers(args[0], scope, state)
  }
}

/**
 * Handle an ImportExpression node inside the active lexical scope.
 * Distinguishes namespace imports from specific named/default exports.
 * @param imp ImportExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function handleImportNode(imp: ImportExpression, scope: ScopeFrame, state: CollectionState): void {
  const modSpec = getStringLiteralValue(imp.from as Node | undefined)
  if (!isSupportedFeathersModule(modSpec)) return
  if (modSpec === FEATHERS_CORE_MODULE) {
    state.hasFeathersImport = true
  }
  if (!isIdentifier(imp.local as Node | undefined)) return
  const localName = (imp.local as Identifier).name
  const importedName = isIdentifier(imp.imported as Node | undefined) ? (imp.imported as Identifier).name : undefined
  if (importedName && importedName !== '*') {
    const kind = modSpec === FEATHERS_CORE_MODULE ? 'core' : 'express'
    scope.bindings.set(localName, classifyModuleExport(importedName, kind, modSpec))
    return
  }
  scope.bindings.set(localName, {
    kind: modSpec === FEATHERS_CORE_MODULE ? KIND_FEATHERS_ESM_NS : KIND_EXPRESS_ESM_NS,
    moduleSpec: modSpec,
  })
}

/**
 * Clone a lexical scope frame chain up to (and including) the nearest function boundary.
 * @param scope Active lexical scope frame
 * @returns {ScopeFrame} Cloned branch frame
 */
function cloneScopeBranchFrame(scope: ScopeFrame): ScopeFrame {
  const cloned = createScopeFrame(null, scope.isFunctionBoundary)
  for (const [k, v] of scope.bindings.entries()) {
    cloned.bindings.set(k, { ...v })
  }
  cloned.parent = !scope.isFunctionBoundary && scope.parent ? cloneScopeBranchFrame(scope.parent) : scope.parent
  return cloned
}

/**
 * Collect all variable bindings visible in `scope` up to the nearest function boundary.
 * @param scope Active lexical scope frame
 * @returns {Map<string, LexicalBinding>} Visible bindings map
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
 * Merge one or more branch lexical scope frames back into `target`.
 * @param target Pre-branch lexical scope frame
 * @param branchFrames Post-branch lexical scope frames
 * @param includeTarget Whether the pre-branch path may skip all branches
 */
function mergeScopeFrames(target: ScopeFrame, branchFrames: ScopeFrame[], includeTarget: boolean): void {
  if (branchFrames.length === 0 && !includeTarget) return
  for (const [name, beforeBinding] of collectVisibleScopeBindings(target).entries()) {
    const candidates: LexicalBinding[] = includeTarget ? [beforeBinding] : []
    for (const bf of branchFrames) {
      candidates.push(lookupBinding(bf, name) ?? { kind: 'other' })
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
 * Unwind a cloned frame past `blockDepth` switch-case inner block frames so `break`
 * snapshots never leak block-local `let`/`const` shadows outside the switch case.
 * @param frame Active frame at the `break` statement site
 * @param blockDepth Number of inner block scopes entered inside the current switch case
 * @param getParent Parent-frame accessor
 * @returns {F} Case-root frame corresponding to the active branch clone
 */
function unwindSwitchBlockDepth<F>(frame: F, blockDepth: number, getParent: (f: F) => F | null): F {
  let cur = frame
  for (let i = 0; i < blockDepth; i++) {
    const parent = getParent(cur)
    if (!parent) break
    cur = parent
  }
  return cur
}

/**
 * Walk a conditional statement inside a switch case while capturing break-site snapshots.
 * @param node IfStatement AST node
 * @param frame Active continuation frame
 * @param ctx Switch case walk context
 * @param depth Current recursion depth
 * @param blockDepth Number of inner block scopes entered inside the current switch case
 * @param evalStmt Recursive case statement walker
 * @returns {boolean} True when both paths terminate before continuing the case
 */
function walkSwitchCaseIf<F>(
  node: Node,
  frame: F,
  ctx: SwitchCaseCtx<F>,
  depth: number,
  blockDepth: number,
  evalStmt: (stmt: Node, curFrame: F, curDepth: number, curBlockDepth: number) => boolean
): boolean {
  const ifNode = node as unknown as { test?: Node; consequent?: Node; alternative?: Node; alternate?: Node }
  if (ifNode.test) ctx.ops.walkNormal(ifNode.test, frame)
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
 * Walk a single statement inside a switch case while capturing exact state at each `break`.
 * Evaluates expressions carried by `ReturnStatement` and `ThrowStatement` before terminating the path.
 * @param stmt Statement AST node
 * @param frame Active continuation frame
 * @param ctx Switch case walk context
 * @param depth Current recursion depth
 * @param blockDepth Number of inner block scopes entered inside the current switch case
 * @returns {boolean} True when the statement definitely terminates normal case execution
 */
function walkSwitchCaseStmt<F>(stmt: Node, frame: F, ctx: SwitchCaseCtx<F>, depth = 0, blockDepth = 0): boolean {
  if (depth > MAX_AST_WALK_DEPTH || ctx.activeNodes.has(stmt)) return false
  ctx.activeNodes.add(stmt)
  try {
    const stmtType: string = stmt.type
    if (stmtType === 'BreakStatement') {
      const caseRoot = unwindSwitchBlockDepth(frame, blockDepth, ctx.ops.getParent)
      ctx.exitFrames.push(ctx.ops.clone(caseRoot))
      return true
    }
    if (stmtType === 'ReturnStatement' || stmtType === 'ThrowStatement') {
      const arg = (stmt as unknown as { argument?: Node }).argument
      if (arg) ctx.ops.walkNormal(arg, frame)
      return true
    }
    if (stmtType === 'ContinueStatement') return true
    if (BLOCK_LIKE_NODES.has(stmtType)) {
      const blockFrame = ctx.ops.createBlock(frame)
      const body = ((stmt as unknown as { body?: Node[] }).body || []) as Node[]
      return body.some((child) => walkSwitchCaseStmt(child, blockFrame, ctx, depth + 1, blockDepth + 1))
    }
    if (stmtType === 'IfStatement') {
      return walkSwitchCaseIf(stmt, frame, ctx, depth, blockDepth, (child, f, d, bd) =>
        walkSwitchCaseStmt(child, f, ctx, d, bd)
      )
    }
    ctx.ops.walkNormal(stmt, frame)
    return false
  } finally {
    ctx.activeNodes.delete(stmt)
  }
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
 * Walk a SwitchStatement with path-sensitive `break` snapshot capture and sequential fallthrough.
 * @param node SwitchStatement AST node
 * @param frame Pre-switch frame
 * @param ops Frame-type specific clone/block/merge/walk operations
 */
function walkSwitchWithBreakCapture<F>(node: Node, frame: F, ops: SwitchCaseOps<F>): void {
  const sw = node as unknown as { discriminant?: Node; cases?: Array<{ test?: Node | null; body?: Node | Node[] }> }
  if (sw.discriminant) ops.walkNormal(sw.discriminant, frame)
  const ctx: SwitchCaseCtx<F> = { ops, exitFrames: [], activeNodes: new Set<Node>() }
  let fallthrough: F | null = null
  let hasDefault = false
  for (const clause of sw.cases || []) {
    if (!clause.test) hasDefault = true
    const caseFrame = ops.clone(frame)
    if (fallthrough) ops.merge(caseFrame, [fallthrough], true)
    if (clause.test) ops.walkNormal(clause.test, caseFrame)
    const terminated = getCaseBodyStatements(clause.body).some((stmt) => walkSwitchCaseStmt(stmt, caseFrame, ctx, 0, 0))
    fallthrough = terminated ? null : caseFrame
  }
  if (fallthrough) ctx.exitFrames.push(fallthrough)
  ops.merge(frame, ctx.exitFrames, !hasDefault)
}

/**
 * Walk a TryStatement with isolated try/catch states and post-merge finally.
 * @param node TryStatement AST node
 * @param frame Pre-try frame
 * @param ops Frame-type specific operations
 * @param bindCatchParam Callback to shadow catch parameter binding
 */
function walkGenericTry<F>(
  node: Node,
  frame: F,
  ops: SwitchCaseOps<F>,
  bindCatchParam: (catchFrame: F, paramName: string) => void
): void {
  const tryNode = node as unknown as {
    body?: Node
    handlers?: Array<{ parameter?: Node; body?: Node }>
    finalizer?: Node
  }
  const tryFrame = ops.clone(frame)
  if (tryNode.body) ops.walkNormal(tryNode.body, tryFrame)
  const handlers = tryNode.handlers || []
  if (handlers.length > 0) {
    const catchBase = ops.clone(frame)
    ops.merge(catchBase, [tryFrame], true)
    const branchFrames: F[] = [tryFrame]
    for (const handler of handlers) {
      const catchFrame = ops.clone(catchBase)
      if (handler.parameter && isIdentifier(handler.parameter)) {
        bindCatchParam(catchFrame, handler.parameter.name)
      }
      if (handler.body) ops.walkNormal(handler.body, catchFrame)
      branchFrames.push(catchFrame)
    }
    ops.merge(frame, branchFrames, false)
  } else {
    ops.merge(frame, [tryFrame], true)
  }
  if (tryNode.finalizer) ops.walkNormal(tryNode.finalizer, frame)
}

/**
 * Walk a loop statement with conservative branch merging.
 * @param node Loop AST node
 * @param frame Pre-loop frame
 * @param ops Frame-type specific operations
 */
function walkGenericLoop<F>(node: Node, frame: F, ops: SwitchCaseOps<F>): void {
  const loopNode = node as unknown as {
    init?: Node
    test?: Node
    update?: Node
    body?: Node
    isPostTest?: boolean
  }
  if (loopNode.init) ops.walkNormal(loopNode.init, frame)
  const isDoWhile = (node.type as string) === 'DoWhileStatement' || Boolean(loopNode.isPostTest)
  const bodyFrame = ops.clone(frame)
  if (isDoWhile) {
    if (loopNode.body) ops.walkNormal(loopNode.body, bodyFrame)
    if (loopNode.test) ops.walkNormal(loopNode.test, bodyFrame)
    ops.merge(frame, [bodyFrame], false)
    return
  }
  if (loopNode.test) ops.walkNormal(loopNode.test, bodyFrame)
  if (loopNode.body) ops.walkNormal(loopNode.body, bodyFrame)
  if (loopNode.update) ops.walkNormal(loopNode.update, bodyFrame)
  ops.merge(frame, [bodyFrame], true)
}

/**
 * Dispatch control-flow AST nodes (`If`, `Switch`, `Try`, loops) with generic frame operations.
 * @param node Current AST node
 * @param frame Active frame
 * @param ops Frame-type specific operations
 * @param bindCatchParam Optional callback to shadow catch parameter inside catch frame
 * @returns {boolean} True when handled as a control-flow statement
 */
function dispatchGenericControlFlow<F>(
  node: Node,
  frame: F,
  ops: SwitchCaseOps<F>,
  bindCatchParam: (catchFrame: F, paramName: string) => void
): boolean {
  const nodeType: string = node.type
  if (nodeType === 'IfStatement') {
    const ifNode = node as unknown as { test?: Node; consequent?: Node; alternative?: Node; alternate?: Node }
    if (ifNode.test) ops.walkNormal(ifNode.test, frame)
    const thenFrame = ops.clone(frame)
    if (ifNode.consequent) ops.walkNormal(ifNode.consequent, thenFrame)
    const elseNode = ifNode.alternative ?? ifNode.alternate
    if (elseNode) {
      const elseFrame = ops.clone(frame)
      ops.walkNormal(elseNode, elseFrame)
      ops.merge(frame, [thenFrame, elseFrame], false)
      return true
    }
    ops.merge(frame, [thenFrame], true)
    return true
  }
  if (nodeType === 'SwitchStatement') {
    walkSwitchWithBreakCapture(node, frame, ops)
    return true
  }
  if (nodeType === 'TryStatement') {
    walkGenericTry(node, frame, ops, bindCatchParam)
    return true
  }
  if (nodeType === 'ForStatement' || nodeType === 'WhileStatement' || nodeType === 'DoWhileStatement') {
    walkGenericLoop(node, frame, ops)
    return true
  }
  return false
}

/**
 * Populate a fresh child scope for a FunctionDefinition with parameter bindings.
 * @param fn FunctionDefinition node
 * @param parentScope Enclosing lexical scope
 * @param enclosingFnChain Enclosing function chain outside `fn`
 * @returns {ScopeFrame} Fresh child scope for the function body
 */
function createFunctionScope(
  fn: FunctionDefinition,
  parentScope: ScopeFrame,
  enclosingFnChain: FunctionDefinition[]
): ScopeFrame {
  const fnScope = createScopeFrame(parentScope, true)
  if (isIdentifier(fn.id as Node | undefined)) {
    fnScope.bindings.set((fn.id as Identifier).name, {
      kind: 'function',
      fnNode: fn,
      enclosingFnChain: [...enclosingFnChain],
    })
  }
  for (const param of fn.parameters || []) {
    const paramName = getDeclName(param as Node)
    if (paramName) fnScope.bindings.set(paramName, { kind: 'other' })
  }
  return fnScope
}

/**
 * Walk a CompileUnit or ScopedStatement body after hoisting direct named declarations.
 * @param body Statement array
 * @param blockScope Scope frame for the statement list
 * @param enclosingFnChain Enclosing function chain at this statement list
 * @param walk Recursive walk callback
 */
function walkStatementList(
  body: Node[],
  blockScope: ScopeFrame,
  enclosingFnChain: FunctionDefinition[],
  walk: (child: Node, childScope: ScopeFrame) => void
): void {
  hoistNamedDeclarations(body, blockScope, enclosingFnChain)
  for (const stmt of body) {
    walk(stmt, blockScope)
  }
}

/**
 * Walk a VariableDeclaration or AssignmentExpression while updating lexical bindings.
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
  const fnScope = createFunctionScope(fn, scope, state.enclosingFnStack)
  state.enclosingFnStack.push(fn)
  try {
    walkStatementList(
      unwrapFunctionBodyStatements(fn.body as Node | undefined),
      fnScope,
      state.enclosingFnStack,
      recurse
    )
  } finally {
    state.enclosingFnStack.pop()
  }
}

/**
 * Walk a ClassDefinition node while registering it in the active scope and walking method bodies.
 * @param cls ClassDefinition node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param recurse Recursive walk callback
 */
function walkClassNode(
  cls: ClassDefinition,
  scope: ScopeFrame,
  state: CollectionState,
  recurse: (child: Node, childScope: ScopeFrame) => void
): void {
  const className = getClassName(cls)
  if (className) {
    scope.bindings.set(className, {
      kind: KIND_CLASS,
      className,
      methods: extractClassServiceMethods(cls, state.enclosingFnStack),
    })
  }
  const classScope = createScopeFrame(scope)
  for (const member of (cls.body || []) as Node[]) {
    recurse(member, classScope)
  }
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
  if (node.type === 'ImportExpression') {
    handleImportNode(node as ImportExpression, scope, state)
    return
  }
  if (isCompileUnit(node)) {
    walkStatementList((node.body || []) as Node[], scope, state.enclosingFnStack, recurse)
    return
  }
  if (node.type === 'ScopedStatement') {
    walkStatementList(
      ((node as unknown as { body?: Node[] }).body || []) as Node[],
      createScopeFrame(scope),
      state.enclosingFnStack,
      recurse
    )
    return
  }
  if (isFunctionDefinition(node)) {
    walkFunctionNode(node, scope, state, recurse)
    return
  }
  if (isClassDefinition(node)) {
    walkClassNode(node, scope, state, recurse)
    return
  }
  const ops: SwitchCaseOps<ScopeFrame> = {
    clone: cloneScopeBranchFrame,
    createBlock: (parent) => createScopeFrame(parent, false),
    getParent: (f) => f.parent,
    merge: mergeScopeFrames,
    walkNormal: recurse,
  }
  if (dispatchGenericControlFlow(node, scope, ops, (cf, name) => cf.bindings.set(name, { kind: 'other' }))) {
    return
  }
  if (node.type === 'VariableDeclaration' || node.type === 'AssignmentExpression') {
    walkBindingNode(node as VariableDeclaration | AssignmentExpression, scope, state, recurse)
    return
  }
  if (isCallExpression(node)) {
    inspectCallExpression(node, scope, state)
  }
  visitChildren(node, (child) => recurse(child, scope))
}

/**
 * Recursively walk an AST node while maintaining lexical scopes and Feathers bindings.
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
 * Collect Feathers service method and hook handlers from a file AST.
 * Returns empty results if the file does not explicitly import `@feathersjs/feathers`.
 * @param ast Compiled unit AST
 * @param fallbackSourcefile Fallback source file path if AST nodes lack loc.sourcefile
 * @returns {FeathersCollectedFileResult} Collected Feathers handlers
 */
function collectFeathersHandlersFromAst(ast: CompileUnit, fallbackSourcefile = ''): FeathersCollectedFileResult {
  const state: CollectionState = {
    hasFeathersImport: false,
    handlers: [],
    fileSource: getSourcefile(ast) || fallbackSourcefile,
    enclosingFnStack: [],
    activeNodes: new Set<Node>(),
  }
  const rootScope = createScopeFrame(null, true)
  walkNodeInScope(ast, rootScope, state)
  if (!state.hasFeathersImport) {
    return { handlers: [] }
  }
  return { handlers: state.handlers }
}

/**
 * Create a new lexical Feathers role-tracking scope frame.
 * @param parent Parent role scope frame or null for handler root
 * @param isFunctionBoundary Whether this frame isolates reassignments from outer scopes
 * @returns {RoleScopeFrame} Newly initialized role scope frame
 */
function createRoleScopeFrame(parent: RoleScopeFrame | null, isFunctionBoundary = false): RoleScopeFrame {
  return { parent, bindings: new Map<string, FeathersRoles>(), isFunctionBoundary }
}

/**
 * Look up the Feathers role set for an identifier name in the active scope chain.
 * @param frame Starting role scope frame
 * @param name Identifier name
 * @returns {FeathersRoles} Role set (ROLE_NONE when unbound)
 */
function lookupRole(frame: RoleScopeFrame, name: string): FeathersRoles {
  let cur: RoleScopeFrame | null = frame
  while (cur) {
    const val = cur.bindings.get(name)
    if (val) return val
    cur = cur.parent
  }
  return ROLE_NONE
}

/**
 * Find the scope frame owning `name` without crossing a function boundary.
 * @param frame Starting role scope frame
 * @param name Identifier name
 * @returns {RoleScopeFrame | undefined} Owning frame if found
 */
function findRoleOwnerInFunction(frame: RoleScopeFrame, name: string): RoleScopeFrame | undefined {
  let cur: RoleScopeFrame | null = frame
  while (cur) {
    if (cur.bindings.has(name)) return cur
    if (cur.isFunctionBoundary) return undefined
    cur = cur.parent
  }
  return undefined
}

/**
 * Return the nearest enclosing function-boundary role scope frame.
 * @param frame Starting role scope frame
 * @returns {RoleScopeFrame} Enclosing function or root role scope frame
 */
function findCurrentRoleFnScope(frame: RoleScopeFrame): RoleScopeFrame {
  let cur: RoleScopeFrame = frame
  while (!cur.isFunctionBoundary && cur.parent) {
    cur = cur.parent
  }
  return cur
}

/**
 * Clone role scope frames up to (and including) the nearest function boundary.
 * @param frame Active role scope frame
 * @returns {RoleScopeFrame} Cloned branch frame
 */
function cloneRoleBranchFrame(frame: RoleScopeFrame): RoleScopeFrame {
  const cloned = createRoleScopeFrame(null, frame.isFunctionBoundary)
  for (const [k, v] of frame.bindings.entries()) {
    cloned.bindings.set(k, v)
  }
  cloned.parent = !frame.isFunctionBoundary && frame.parent ? cloneRoleBranchFrame(frame.parent) : frame.parent
  return cloned
}

/**
 * Collect all variable bindings visible up to the nearest function boundary.
 * @param frame Active role scope frame
 * @returns {Map<string, FeathersRoles>} Visible binding role map
 */
function collectVisibleRoleBindings(frame: RoleScopeFrame): Map<string, FeathersRoles> {
  const visible = new Map<string, FeathersRoles>()
  let cur: RoleScopeFrame | null = frame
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
 * Merge one or more branch role scope frames back into `target` using may-role union.
 * @param target Pre-branch role scope frame
 * @param branchFrames Post-branch role scope frames
 * @param includeTarget Whether the pre-branch path may bypass all branches
 */
function mergeRoleFrameList(target: RoleScopeFrame, branchFrames: RoleScopeFrame[], includeTarget: boolean): void {
  if (branchFrames.length === 0) return
  for (const [name, beforeRole] of collectVisibleRoleBindings(target).entries()) {
    let merged = includeTarget ? beforeRole : ROLE_NONE
    for (const bf of branchFrames) {
      merged = unionRoles(merged, lookupRole(bf, name))
    }
    if (!sameRoles(merged, beforeRole)) {
      const owner = findRoleOwnerInFunction(target, name) ?? findCurrentRoleFnScope(target)
      owner.bindings.set(name, merged)
    }
  }
}

/**
 * Map a static `context.arguments[idx]` access to its exact parameter role for the active hook method.
 * @param index Static argument index
 * @param methodName Hook method key
 * @returns {FeathersRoles} Exact role for that argument slot
 */
function inferHookArgumentRole(index: number | undefined, methodName: string): FeathersRoles {
  if (index === undefined) return ROLE_NONE
  if (methodName === 'all') {
    if (index === 0) {
      return { id: true, data: true, params: true, context: false, contextArgs: false, fromAllArgs: true }
    }
    if (index === 1) {
      return { id: false, data: true, params: true, context: false, contextArgs: false, fromAllArgs: true }
    }
    if (index === 2) return ROLE_PARAMS
    return ROLE_NONE
  }
  const slot = getHookMethodCaps(methodName).argSlots[index]
  return slot ? roleForParamKind(slot) : ROLE_NONE
}

/**
 * Map a direct member access on a `HookContext` binding to its child role for the active hook method.
 * @param propName Static property name accessed on `context`
 * @param methodName Active hook method key
 * @returns {FeathersRoles} Derived child role
 */
function inferContextPropertyRole(propName: string | undefined, methodName: string): FeathersRoles {
  const caps = getHookMethodCaps(methodName)
  if (propName === 'data') return caps.hasData ? ROLE_DATA : ROLE_NONE
  if (propName === 'id') return caps.hasId ? ROLE_ID : ROLE_NONE
  if (propName === 'params') return ROLE_PARAMS
  if (propName === 'arguments') return ROLE_CONTEXT_ARGS
  return ROLE_NONE
}

/**
 * Infer the Feathers role produced by a MemberAccess on a `context` or `contextArgs` root.
 * Respects the active hook method's `hasId`, `hasData`, and `argSlots` matrix.
 * @param rhsNode MemberAccess AST node
 * @param frame Active role scope frame
 * @param methodName Active handler method name
 * @returns {FeathersRoles} Inferred role set
 */
function inferRoleFromMemberExpr(rhsNode: MemberAccess, frame: RoleScopeFrame, methodName: string): FeathersRoles {
  if (isIdentifier(rhsNode.object)) {
    const objRole = lookupRole(frame, rhsNode.object.name)
    if (objRole.context) {
      return inferContextPropertyRole(getMemberPropertyName(rhsNode.property, rhsNode.computed), methodName)
    }
    if (objRole.contextArgs) {
      return inferHookArgumentRole(getStaticArgIndex(rhsNode.property), methodName)
    }
    return ROLE_NONE
  }
  if (!isMemberAccess(rhsNode.object) || !isIdentifier(rhsNode.object.object)) return ROLE_NONE
  const rootRole = lookupRole(frame, rhsNode.object.object.name)
  const midProp = getMemberPropertyName(rhsNode.object.property, rhsNode.object.computed)
  if (rootRole.context && midProp === 'arguments') {
    return inferHookArgumentRole(getStaticArgIndex(rhsNode.property), methodName)
  }
  return ROLE_NONE
}

/**
 * Infer the Feathers role set produced by an expression in `frame`.
 * @param rhsNode Initializer or assignment RHS AST node
 * @param frame Active role scope frame
 * @param methodName Active handler method name
 * @returns {FeathersRoles} Inferred role set
 */
function inferRoleFromExpr(rhsNode: Node | undefined, frame: RoleScopeFrame, methodName: string): FeathersRoles {
  if (!rhsNode) return ROLE_NONE
  if (isIdentifier(rhsNode)) return lookupRole(frame, rhsNode.name)
  if (isMemberAccess(rhsNode)) return inferRoleFromMemberExpr(rhsNode, frame, methodName)
  return ROLE_NONE
}

/**
 * Record an identifier node's span and role set when it holds any live Feathers role.
 * @param idNode Identifier AST node
 * @param frame Active role scope frame
 * @param validRootRoles Output map from span key to role set
 */
function recordRoleIdentifierIfValid(
  idNode: Identifier,
  frame: RoleScopeFrame,
  validRootRoles: Map<string, FeathersRoles>
): void {
  const role = lookupRole(frame, idNode.name)
  if (!hasAnyRole(role)) return
  const span = extractSpan(idNode.loc)
  if (!span) return
  const key = formatSpanKey(span)
  const prev = validRootRoles.get(key) ?? ROLE_NONE
  validRootRoles.set(key, unionRoles(prev, role))
}

/**
 * Track Feathers role creation, aliasing, and reassignment invalidation.
 * @param node Declaration or assignment node
 * @param frame Active role scope frame
 * @param methodName Active handler method name
 * @param walk Recursive role walk callback
 */
function walkRoleBindingNode(
  node: VariableDeclaration | AssignmentExpression,
  frame: RoleScopeFrame,
  methodName: string,
  walk: (child: Node, childFrame: RoleScopeFrame) => void
): void {
  const isVarDecl = node.type === 'VariableDeclaration'
  const targetNode = (isVarDecl ? node.id : node.left) as Node | undefined
  const rhsNode = (isVarDecl ? node.init : node.right) as Node | undefined
  if (rhsNode) walk(rhsNode, frame)
  if (targetNode && !isIdentifier(targetNode) && isMemberAccess(targetNode)) {
    walk(targetNode.object, frame)
  }
  if (!isIdentifier(targetNode)) return
  const newRole = inferRoleFromExpr(rhsNode, frame, methodName)
  if (isVarDecl) {
    frame.bindings.set(targetNode.name, newRole)
    return
  }
  const owner = findRoleOwnerInFunction(frame, targetNode.name) ?? findCurrentRoleFnScope(frame)
  owner.bindings.set(targetNode.name, newRole)
}

/**
 * Walk a nested FunctionDefinition inside a Feathers handler, shadowing its name and parameters.
 * @param fn Nested FunctionDefinition node
 * @param frame Active role scope frame
 * @param walk Recursive role walk callback
 */
function walkNestedRoleFunction(
  fn: FunctionDefinition,
  frame: RoleScopeFrame,
  walk: (child: Node, childFrame: RoleScopeFrame) => void
): void {
  const fnFrame = createRoleScopeFrame(frame, true)
  if (isIdentifier(fn.id as Node | undefined)) {
    fnFrame.bindings.set((fn.id as Identifier).name, ROLE_NONE)
  }
  for (const param of fn.parameters || []) {
    const paramName = getDeclName(param as Node)
    if (paramName) fnFrame.bindings.set(paramName, ROLE_NONE)
  }
  for (const stmt of unwrapFunctionBodyStatements(fn.body as Node | undefined)) {
    walk(stmt, fnFrame)
  }
}

/**
 * Handle structural container nodes (`VariableDeclaration`, `AssignmentExpression`, `Sequence`, blocks, nested fns).
 * @param node Current AST node
 * @param frame Active role scope frame
 * @param ctx Role walk context
 * @param walk Recursive role walk callback
 * @returns {boolean} True when the node was handled
 */
function walkRoleContainerNode(
  node: Node,
  frame: RoleScopeFrame,
  ctx: RoleWalkContext,
  walk: (child: Node, childFrame: RoleScopeFrame) => void
): boolean {
  const nodeType: string = node.type
  if (nodeType === 'VariableDeclaration' || nodeType === 'AssignmentExpression') {
    walkRoleBindingNode(node as VariableDeclaration | AssignmentExpression, frame, ctx.methodName, walk)
    return true
  }
  if (nodeType === 'Sequence') {
    const exprs = ((node as unknown as { expressions?: Node[] }).expressions || []) as Node[]
    for (const expr of exprs) walk(expr, frame)
    return true
  }
  if (BLOCK_LIKE_NODES.has(nodeType)) {
    const blockFrame = createRoleScopeFrame(frame, false)
    const body = ((node as unknown as { body?: Node[] }).body || []) as Node[]
    for (const stmt of body) walk(stmt, blockFrame)
    return true
  }
  if (isFunctionDefinition(node)) {
    walkNestedRoleFunction(node, frame, walk)
    return true
  }
  return false
}

/**
 * Dispatch traversal for a single AST node while tracking valid Feathers role identifier spans.
 * @param node Current AST node
 * @param frame Active role scope frame
 * @param ctx Role walk context
 * @param walk Recursive role walk callback
 */
function dispatchRoleWalk(
  node: Node,
  frame: RoleScopeFrame,
  ctx: RoleWalkContext,
  walk: (child: Node, childFrame: RoleScopeFrame) => void
): void {
  if (isIdentifier(node)) {
    recordRoleIdentifierIfValid(node, frame, ctx.validRootRoles)
    return
  }
  if (isMemberAccess(node)) {
    walk(node.object, frame)
    if (node.computed && node.property) walk(node.property, frame)
    return
  }
  if (walkRoleContainerNode(node, frame, ctx, walk)) return
  const ops: SwitchCaseOps<RoleScopeFrame> = {
    clone: cloneRoleBranchFrame,
    createBlock: (parent) => createRoleScopeFrame(parent, false),
    getParent: (f) => f.parent,
    merge: mergeRoleFrameList,
    walkNormal: walk,
  }
  if (dispatchGenericControlFlow(node, frame, ops, (cf, name) => cf.bindings.set(name, ROLE_NONE))) {
    return
  }
  visitChildren(node, (child) => walk(child, frame))
}

/**
 * Recursively collect exact AST spans and role sets for live Feathers bindings.
 * @param node Current AST node
 * @param frame Active role scope frame
 * @param ctx Role walk context
 * @param depth Current recursion depth
 */
function walkRoleNode(node: Node, frame: RoleScopeFrame, ctx: RoleWalkContext, depth = 0): void {
  if (depth > MAX_AST_WALK_DEPTH || ctx.activeNodes.has(node)) return
  ctx.activeNodes.add(node)
  const walk = (child: Node, childFrame: RoleScopeFrame): void => walkRoleNode(child, childFrame, ctx, depth + 1)
  try {
    dispatchRoleWalk(node, frame, ctx, walk)
  } finally {
    ctx.activeNodes.delete(node)
  }
}

/**
 * Compute initial parameter role mappings for a Feathers service method or hook handler.
 * @param handlerFn Handler FunctionDefinition AST node
 * @param handlerKind Whether the handler is a service CRUD method or hook
 * @param methodName Service method name or hook method key
 * @returns {RoleScopeFrame} Initialized root role scope frame
 */
function seedHandlerRootFrame(
  handlerFn: FunctionDefinition,
  handlerKind: 'service' | 'hook',
  methodName: string
): RoleScopeFrame {
  const rootFrame = createRoleScopeFrame(null, true)
  const params = handlerFn.parameters || []
  const paramKinds: FeathersParamKind[] =
    handlerKind === 'hook' ? ['context'] : FEATHERS_METHOD_PARAM_ROLES[methodName] || []
  for (let i = 0; i < paramKinds.length; i++) {
    const paramName = getDeclName(params[i] as Node | undefined)
    if (paramName) {
      rootFrame.bindings.set(paramName, roleForParamKind(paramKinds[i]))
    }
  }
  return rootFrame
}

/**
 * Collect exact AST spans and role sets for all live Feathers source bindings in `handlerFn`.
 * Handles lowered `__tmpN__` destructured parameters, aliases, branches, shadowing, and reassignment.
 * @param handlerFn Handler FunctionDefinition node
 * @param handlerKind Whether the handler is a service method or hook
 * @param methodName Service method name or hook key
 * @returns {Map<string, FeathersRoles>} Map from identifier span key to role set
 */
function collectValidFeathersRootRoles(
  handlerFn: FunctionDefinition,
  handlerKind: 'service' | 'hook',
  methodName: string
): Map<string, FeathersRoles> {
  const ctx: RoleWalkContext = {
    handlerKind,
    methodName,
    validRootRoles: new Map<string, FeathersRoles>(),
    activeNodes: new Set<Node>(),
  }
  if (!handlerFn.body) return ctx.validRootRoles
  const rootFrame = seedHandlerRootFrame(handlerFn, handlerKind, methodName)
  for (const stmt of unwrapFunctionBodyStatements(handlerFn.body as Node)) {
    walkRoleNode(stmt, rootFrame, ctx)
  }
  return ctx.validRootRoles
}

/**
 * Check whether segments match any prefix in `prefixes`.
 * @param segments Property segment list
 * @param prefixes Allowed dot-separated prefixes
 * @returns {boolean} True when segments equal or extend any allowed prefix
 */
function matchesPrefixList(segments: string[], prefixes: string[]): boolean {
  if (segments.length === 0) return false
  const joined = segments.join('.')
  return prefixes.some((prefix) => joined === prefix || joined.startsWith(`${prefix}.`))
}

/**
 * Validate a member access chain rooted at `context.arguments` or an alias of it
 * using the active hook method's parameter slot signature.
 * @param argSegments Segments immediately following `arguments`
 * @param methodName Hook method key (`find`, `get`, `create`, `update`, `patch`, `remove`, or `all`)
 * @returns {boolean} True when the indexed slot represents tainted user input
 */
function matchesArgumentsSourceSegments(argSegments: string[], methodName: string): boolean {
  if (argSegments.length === 0) return false
  const [idxKey, ...rest] = argSegments
  if (!/^\d+$/.test(idxKey)) return false
  const idx = Number(idxKey)
  if (methodName === 'all') {
    if (rest.length > 0 && FEATHERS_PARAMS_METADATA_KEYS.has(rest[0])) return false
    if (idx === 0 || idx === 1) return true
    if (idx === 2) return matchesPrefixList(rest, FEATHERS_PARAMS_SOURCE_PREFIXES)
    return false
  }
  const slot = getHookMethodCaps(methodName).argSlots[idx]
  if (slot === 'id' || slot === 'data') return true
  if (slot === 'params') return matchesPrefixList(rest, FEATHERS_PARAMS_SOURCE_PREFIXES)
  return false
}

/**
 * Validate a member access chain rooted at a `HookContext` binding for the active hook method.
 * @param segments Property segments after `context`
 * @param methodName Hook method key
 * @returns {boolean} True when the member chain is a tainted input for this hook method
 */
function matchesContextSourceSegments(segments: string[], methodName: string): boolean {
  if (segments.length === 0) return false
  const [first, ...rest] = segments
  const caps = getHookMethodCaps(methodName)
  if (first === 'data') return caps.hasData
  if (first === 'id') return caps.hasId
  if (first === 'params') return matchesPrefixList(rest, FEATHERS_PARAMS_SOURCE_PREFIXES)
  if (first === 'arguments') return matchesArgumentsSourceSegments(rest, methodName)
  return false
}

/**
 * Check whether a MemberAccess chain matches a Feathers taint source for the given role set and hook method.
 * @param chain Flattened access chain
 * @param roles Tracked role set for `chain.rootNode`
 * @param methodName Active service method or hook method key
 * @returns {boolean} True when the member chain is a Feathers taint source
 */
function matchesFeathersMemberSourceByRole(chain: AccessChain, roles: FeathersRoles, methodName = 'all'): boolean {
  if (roles.fromAllArgs && chain.segments.length > 0 && FEATHERS_PARAMS_METADATA_KEYS.has(chain.segments[0])) {
    return false
  }
  if (roles.id || roles.data) return chain.segments.length >= 1
  if (roles.params && matchesPrefixList(chain.segments, FEATHERS_PARAMS_SOURCE_PREFIXES)) return true
  if (roles.contextArgs && matchesArgumentsSourceSegments(chain.segments, methodName)) return true
  return roles.context && matchesContextSourceSegments(chain.segments, methodName)
}

/**
 * Check whether an Identifier node directly represents a Feathers taint source (`id` or `data`).
 * Note: `params` and `contextArgs` are validated at member-access time so metadata fields stay excluded.
 * @param roles Tracked role set for the identifier
 * @returns {boolean} True when direct identifier access should be tainted
 */
function isDirectFeathersIdentifierSource(roles: FeathersRoles): boolean {
  return roles.id || roles.data
}

/**
 * Look up the tracked Feathers role set for an identifier AST node in `handlerScope`.
 * @param idNode Identifier AST node
 * @param handlerScope Enclosing FeathersHandlerScope
 * @returns {FeathersRoles} Tracked role set (ROLE_NONE when untracked or invalid span)
 */
function getScopedRootRole(idNode: Identifier, handlerScope: FeathersHandlerScope): FeathersRoles {
  const rootSpan = extractSpan(idNode.loc)
  if (!rootSpan) return ROLE_NONE
  return handlerScope.validRootRoles.get(formatSpanKey(rootSpan)) ?? ROLE_NONE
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
 * Check whether a parent node places `node` in a binding, key, or pure identifier-to-identifier alias copy slot.
 * Skipping pure alias copies defers tainting until an actual value use so branch-killed aliases stay clean.
 * @param parent Parent AST node
 * @param node Candidate child Identifier node
 * @returns {boolean} True when direct identifier tainting should be skipped at this position
 */
function isParentBindingSlot(parent: Node, node: Identifier): boolean {
  const pType: string = parent.type
  if (pType === 'VariableDeclaration') {
    const decl = parent as VariableDeclaration
    if (decl.id === node) return true
    return decl.init === node && isIdentifier(decl.id as Node | undefined)
  }
  if (pType === 'AssignmentExpression') {
    const assign = parent as AssignmentExpression
    if (assign.left === node) return true
    return assign.right === node && isIdentifier(assign.left as Node | undefined)
  }
  if (pType === 'MemberAccess') {
    const mem = parent as MemberAccess
    return mem.object === node && !isCallCallee(mem)
  }
  if (pType === 'ConditionalExpression') {
    return (parent as unknown as { test?: Node }).test === node
  }
  if (pType === 'ObjectProperty') return (parent as unknown as ObjectPropertyLike).key === node
  if (isFunctionDefinition(parent)) return (parent.id as Node | undefined) === node
  return false
}

/**
 * Check whether an Identifier node sits in a non-read or pure alias-copy position.
 * @param node Identifier AST node
 * @returns {boolean} True when direct identifier tainting should be skipped
 */
function isNonReadIdentifierPosition(node: Identifier): boolean {
  const { parent } = node as unknown as { parent?: Node }
  return Boolean(parent && isParentBindingSlot(parent, node))
}

/**
 * Check whether an `all`-hook `context.arguments[idx]` MemberAccess sits in a deferrable position
 * (outer member object, pure alias copy, or optional-chaining null guard) so metadata exclusions
 * remain consistent across direct, aliased, and destructured reads.
 * @param node Candidate MemberAccess AST node
 * @param chain Flattened access chain for `node`
 * @param roles Tracked roles for `chain.rootNode`
 * @param handlerScope Enclosing FeathersHandlerScope
 * @returns {boolean} True when marking should be deferred to the outer use site
 */
function shouldDeferAllHookArgSlot(
  node: MemberAccess,
  chain: AccessChain,
  roles: FeathersRoles,
  handlerScope: FeathersHandlerScope
): boolean {
  if (handlerScope.handlerKind !== 'hook' || handlerScope.methodName !== 'all') return false
  const isArgSlot =
    (roles.context && chain.segments.length === 2 && chain.segments[0] === 'arguments') ||
    (roles.contextArgs && chain.segments.length === 1)
  if (!isArgSlot) return false
  const { parent } = node as unknown as { parent?: Node }
  return Boolean(parent && isParentBindingSlot(parent, node as unknown as Identifier))
}

/**
 * Build a role-aware deduplication key for a Feathers handler.
 * Preserves distinct roles when the same function is registered across different methods or as a hook.
 * @param filePath Handler source file path
 * @param fnNode Handler AST node
 * @param handlerKind Handler category (`service` or `hook`)
 * @param methodName Service method name or hook method key
 * @param fallbackName Fallback handler name
 * @returns {string} Role-aware deduplication key string
 */
function buildHandlerDedupKey(
  filePath: string,
  fnNode: FunctionDefinition | undefined,
  handlerKind: 'service' | 'hook',
  methodName: string,
  fallbackName?: string
): string {
  const normalized = normalizePath(filePath)
  const roleKey = formatRoleKey(handlerKind, methodName)
  const span = extractSpan(fnNode?.loc)
  if (span) return `${normalized}::${formatSpanKey(span)}::${roleKey}`
  return `${normalized}::name:${fallbackName || fnNode?.name || ANONYMOUS_FUNC_NAME}::${roleKey}`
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
  const rolePart = roleSuffix ? `_${roleSuffix.replace(/[^a-zA-Z0-9_]/g, '_')}` : ''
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
 * Extract a named function declaration or variable-initialized function from a single statement node.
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
 * Resolve or build the chained lexical parent scope for a Feathers handler.
 * @param handler Collected Feathers handler descriptor
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object owning the file
 * @param enclosingScopeCache Per-analysis cache mapping enclosing function AST node to synthesized Scoped frame
 * @returns {any} Lexical parent scope symbol or undefined
 */
function getOrCreateEnclosingScope(
  handler: FeathersCollectedHandler,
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
 * @returns {boolean} True when the nearest binding matches `expectedSym`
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
 * Resolve a handler function node from the file symbol index or by synthesizing a FunctionValue closure.
 * Uses a distinct role-qualified closure when a single function is registered under multiple roles.
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object
 * @param handler Collected Feathers handler descriptor
 * @param enclosingScopeCache Per-analysis cache of synthesized enclosing scopes
 * @param roleKey Canonical role key for disambiguating multi-role shared functions
 * @param isMultiRole Whether the underlying function node has already been seen with another role
 * @returns {FuncSymbolLike | undefined} Resolved or synthesized function closure symbol
 */
function resolveHandlerSymbol(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  handler: FeathersCollectedHandler,
  enclosingScopeCache: Map<FunctionDefinition, any>,
  roleKey: string,
  isMultiRole: boolean
): FuncSymbolLike | undefined {
  const { fnNode } = handler
  if (!fnNode) return undefined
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
  return buildFunctionClosure(sid, fnNode, parentScope, handler.sourcefile, isMultiRole ? roleKey : '')
}

/**
 * JavaScript/TypeScript Feathers (`@feathersjs/feathers` v4/v5) taint analysis checker.
 *
 * Supported contract and boundaries:
 * - Imports: explicit ESM imports (`import { feathers } from '@feathersjs/feathers'`,
 *   `import feathers from '@feathersjs/feathers'`, `import * as ns from '@feathersjs/feathers'` with
 *   `ns.feathers()` / `ns.default()`), CJS v5 destructured (`const { feathers } = require('@feathersjs/feathers')`),
 *   and CJS v4 default (`const feathers = require('@feathersjs/feathers')`). ESM namespace objects cannot be
 *   called directly; non-factory exports are rejected. `@feathersjs/express` is accepted only when wrapping
 *   a verified Feathers app via `express(feathers())`.
 * - Service registration: `app.use(path, service)` with same-file object literals (including multi-branch
 *   referenced method candidates) or class instances (`new MessagesService()`). Recognizes `find(params)`,
 *   `get(id, params)`, `create(data, params)`, `update(id, data, params)`, `patch(id, data, params)`, and
 *   `remove(id, params)`.
 * - Hooks registration: `app.hooks(...)` and `app.service(...).hooks(...)` (including same-file static config
 *   object variables and standalone hook array aliases) for `before`, `after`, and `around` phases targeting
 *   `all` or standard CRUD method names. Dynamic/factory-returned hook configs are outside current scope.
 * - Taint sources: service `id` and `data` (direct or member access), `params.{query,headers,route,body,cookies}`
 *   (excluding metadata like `params.provider` and `params.authenticated`), and method-scoped hook
 *   `context.{data,id,arguments}` plus `context.params.{query,headers,route,body,cookies}`. For `create` and
 *   `find` hooks, `context.id` is excluded; for `find`/`get`/`remove` hooks, `context.data` is excluded.
 *   `context.arguments[idx]` resolves per-method parameter slots with metadata exclusion.
 * - Reuses sink matching and finding construction from `ExpressTaintChecker` with tag `FEATHERS_INPUT`.
 */
class FeathersTaintChecker extends ExpressTaintChecker {
  static readonly CHECKER_ID_FEATHERS = CHECKER_ID_FEATHERS

  static readonly TAINT_TAG_NAME_FEATHERS = TAINT_TAG_NAME_FEATHERS

  static readonly FEATHERS_SERVICE_METHODS = FEATHERS_SERVICE_METHODS

  static readonly collectFeathersHandlersFromAst = collectFeathersHandlersFromAst

  static readonly collectValidFeathersRootRoles = collectValidFeathersRootRoles

  static readonly matchesFeathersMemberSourceByRole = matchesFeathersMemberSourceByRole

  static readonly extractAccessChain = extractAccessChain

  static readonly getMemberPropertyName = getMemberPropertyName

  readonly handlerScopesByFile: Map<string, FeathersHandlerScope[]>

  private readonly seenHandlerKeys: Set<string>

  private readonly seenFnNodeRoles: Map<string, Set<string>>

  /**
   * Initialize Feathers taint checker with `taint_flow_feathers_input` and `FEATHERS_INPUT`.
   * @param resultManager Result manager instance
   */
  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID_FEATHERS, TAINT_TAG_NAME_FEATHERS)
    this.handlerScopesByFile = new Map<string, FeathersHandlerScope[]>()
    this.seenHandlerKeys = new Set<string>()
    this.seenFnNodeRoles = new Map<string, Set<string>>()
  }

  /**
   * Collect Feathers entrypoints at analysis start idempotently.
   * Removes previously registered entries from this checker instance before re-collecting.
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
   * Disabled to avoid applying unscoped global rules outside Feathers handlers.
   */
  triggerAtIdentifier(): void {
    // Feathers taint sources are strictly scoped via triggerAtMemberAccess and triggerAtEndOfNode.
  }

  /**
   * Discover Feathers service and hook handlers across all parsed files in `fileManager`.
   * @param analyzer JavaScript analyzer instance
   * @param topScope Analyzer top-level scope
   * @param fileManager Analyzer file manager map
   */
  prepareEntryPoints(analyzer: any, topScope: any, fileManager: any): void {
    if (config.entryPointMode === 'ONLY_CUSTOM' || !fileManager || typeof fileManager !== 'object') {
      return
    }
    logger.info('YASA collecting feathers source and entrypoint...')
    const funcsByFile = buildFuncsByFileIndex(analyzer)

    for (const filePath of Object.getOwnPropertyNames(fileManager)) {
      try {
        this.collectEntryPointsForFile(filePath, fileManager[filePath], analyzer, topScope, funcsByFile)
      } catch (e: any) {
        handleException(
          e,
          '[feathers-taint-checker] An error occurred while collecting feathers entrypoints',
          '[feathers-taint-checker] An error occurred while collecting feathers entrypoints'
        )
      }
    }
  }

  /**
   * Collect and register Feathers entrypoints and scoped taint ranges for a single file.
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
    const { handlers } = collectFeathersHandlersFromAst(astNode, sourcefile)
    if (handlers.length === 0) return

    const modSym = topScope?.context?.modules?.members?.get?.(filePath)
    const enclosingScopeCache = new Map<FunctionDefinition, any>()
    for (const handler of handlers) {
      this.processCollectedHandler(handler, sourcefile, funcsByFile, modSym, enclosingScopeCache)
    }
  }

  /**
   * Resolve, deduplicate by `(location, role)`, and register a single collected Feathers handler.
   * @param handler Collected Feathers handler descriptor
   * @param sourcefile Fallback source file path
   * @param funcsByFile Pre-indexed function symbols grouped by normalized file path
   * @param modSym Module symbol owning the file
   * @param enclosingScopeCache Per-analysis cache of synthesized enclosing scopes
   */
  private processCollectedHandler(
    handler: FeathersCollectedHandler,
    sourcefile: string,
    funcsByFile: Map<string, FuncSymbolLike[]>,
    modSym: any,
    enclosingScopeCache: Map<FunctionDefinition, any>
  ): void {
    const roleKey = formatRoleKey(handler.handlerKind, handler.methodName)
    const baseFnNode = handler.fnNode
    const handlerFilePreview = getSourcefile(baseFnNode) || handler.sourcefile || sourcefile
    const dedupKey = buildHandlerDedupKey(
      handlerFilePreview,
      baseFnNode,
      handler.handlerKind,
      handler.methodName,
      handler.handlerName
    )
    if (this.seenHandlerKeys.has(dedupKey)) return

    const fnIdentity = baseFnNode ? getAstNodeIdentity(baseFnNode) : ''
    const existingRoles = fnIdentity ? this.seenFnNodeRoles.get(fnIdentity) : undefined
    const isMultiRole = Boolean(existingRoles && existingRoles.size > 0)

    const fclos = resolveHandlerSymbol(funcsByFile, modSym, handler, enclosingScopeCache, roleKey, isMultiRole)
    if (!fclos || fclos.vtype !== 'fclos') return

    const resolvedFnNode = baseFnNode || fclos.ast?.node
    const handlerFile = getSourcefile(resolvedFnNode) || handlerFilePreview
    const finalDedupKey = buildHandlerDedupKey(
      handlerFile,
      resolvedFnNode,
      handler.handlerKind,
      handler.methodName,
      handler.handlerName
    )
    if (this.seenHandlerKeys.has(finalDedupKey)) return

    const scopeEntry = this.registerHandlerScope(handlerFile, handler, resolvedFnNode, roleKey)
    if (!scopeEntry) return
    this.seenHandlerKeys.add(finalDedupKey)
    if (fnIdentity) {
      const rolesSet = existingRoles || new Set<string>()
      rolesSet.add(roleKey)
      this.seenFnNodeRoles.set(fnIdentity, rolesSet)
    }
    this.registerEntryPoint(handlerFile, handler, resolvedFnNode, fclos, modSym, roleKey, isMultiRole)
  }

  /**
   * Record a verified Feathers handler's exact 4-coord span, role key, and flow-sensitive role spans.
   * @param handlerFile Handler source file path
   * @param handler Collected Feathers handler descriptor
   * @param resolvedFnNode Handler AST node
   * @param roleKey Canonical role key (`service:create`, `hook:before`, etc.)
   * @returns {FeathersHandlerScope | undefined} Registered scope entry or undefined when incomplete
   */
  private registerHandlerScope(
    handlerFile: string,
    handler: FeathersCollectedHandler,
    resolvedFnNode: FunctionDefinition | undefined,
    roleKey: string
  ): FeathersHandlerScope | undefined {
    const span = extractSpan(resolvedFnNode?.loc)
    if (!resolvedFnNode || !span) return undefined

    const validRootRoles = collectValidFeathersRootRoles(resolvedFnNode, handler.handlerKind, handler.methodName)
    const normalizedFilePath = normalizePath(handlerFile)
    const scopeEntry: FeathersHandlerScope = {
      filePath: handlerFile,
      normalizedFilePath,
      functionName: handler.handlerName || resolvedFnNode.name || ANONYMOUS_FUNC_NAME,
      handlerKind: handler.handlerKind,
      methodName: handler.methodName,
      roleKey,
      span,
      validRootRoles,
      fnNode: resolvedFnNode,
    }
    const existing = this.handlerScopesByFile.get(normalizedFilePath)
    if (existing) existing.push(scopeEntry)
    else this.handlerScopesByFile.set(normalizedFilePath, [scopeEntry])
    return scopeEntry
  }

  /**
   * Create and append a function-call EntryPoint for a verified Feathers handler symbol.
   * @param handlerFile Handler source file path
   * @param handler Collected Feathers handler descriptor
   * @param resolvedFnNode Handler AST node
   * @param fclos Verified function closure symbol
   * @param modSym Module symbol fallback for scopeVal
   * @param roleKey Canonical role key attached for active-entrypoint disambiguation
   * @param isMultiRole Whether the function node already has another registered role
   */
  private registerEntryPoint(
    handlerFile: string,
    handler: FeathersCollectedHandler,
    resolvedFnNode: FunctionDefinition | undefined,
    fclos: FuncSymbolLike,
    modSym: any,
    roleKey: string,
    isMultiRole: boolean
  ): void {
    const baseName = handler.handlerName || resolvedFnNode?.name || ANONYMOUS_FUNC_NAME
    const entryPoint = new EntryPoint(constValue.ENGIN_START_FUNCALL)
    entryPoint.scopeVal = fclos.parent ?? modSym?.parent ?? modSym
    entryPoint.argValues = []
    entryPoint.functionName =
      isMultiRole && handler.handlerKind === 'hook' ? `${baseName}#${handler.methodName}` : baseName
    entryPoint.filePath = handlerFile
    entryPoint.attribute = 'HTTP'
    entryPoint.framework = 'feathers'
    entryPoint.feathersRoleKey = roleKey
    entryPoint.funcLocStart = resolvedFnNode?.loc?.start?.line
    entryPoint.funcLocEnd = resolvedFnNode?.loc?.end?.line
    entryPoint.entryPointSymVal = fclos
    this.entryPoints.push(entryPoint)
  }

  /**
   * Locate the innermost registered Feathers handler scope enclosing `node`.
   * Disambiguates multi-role shared functions using the currently executing entrypoint's `feathersRoleKey`.
   * @param node AST node under evaluation
   * @returns {FeathersHandlerScope | undefined} Matching handler scope or undefined
   */
  private findMatchingHandlerScope(node: BaseNode | undefined): FeathersHandlerScope | undefined {
    const normalizedFile = normalizePath(getSourcefile(node))
    const nodeSpan = extractSpan(node?.loc)
    if (!normalizedFile || !nodeSpan) return undefined

    const scopes = this.handlerScopesByFile.get(normalizedFile)
    if (!scopes || scopes.length === 0) return undefined

    const matches: FeathersHandlerScope[] = []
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
    const currentRoleKey = entryPointConfig.getCurrentEntryPoint()?.feathersRoleKey
    if (currentRoleKey) {
      const exact = matches.find((hs) => hs.roleKey === currentRoleKey)
      if (exact) return exact
    }
    return matches[0]
  }

  /**
   * Mark `FEATHERS_INPUT` taint on verified Feathers member accesses inside registered handler scopes.
   * Covers `id.*`, `data.*`, `params.{query,headers,route,body,cookies}`, and method-scoped hook `context.*` sources.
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
    const handlerScope = this.findMatchingHandlerScope(node)
    if (!handlerScope) return
    const chain = extractAccessChain(node)
    if (!chain) return
    const roles = getScopedRootRole(chain.rootNode, handlerScope)
    if (shouldDeferAllHookArgSlot(node, chain, roles, handlerScope)) return
    if (hasAnyRole(roles) && matchesFeathersMemberSourceByRole(chain, roles, handlerScope.methodName)) {
      IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_NAME_FEATHERS })
    }
  }

  /**
   * Mark `FEATHERS_INPUT` taint on direct reads of `id` or `data` inside registered Feathers handler scopes
   * while keeping `triggerAtIdentifier` disabled.
   * @param _analyzer Analyzer instance (unused)
   * @param _scope Scope object (unused)
   * @param node Evaluated AST node
   * @param _state Execution state (unused)
   * @param info Trigger payload containing `val`
   */
  triggerAtEndOfNode(_analyzer: any, _scope: any, node: any, _state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer' || config.entryPointMode === 'ONLY_CUSTOM' || !info?.val?.taint) {
      return
    }
    if (!isIdentifier(node) || !extractSpan(node.loc) || isNonReadIdentifierPosition(node)) return
    const handlerScope = this.findMatchingHandlerScope(node)
    if (!handlerScope) return
    const roles = getScopedRootRole(node, handlerScope)
    if (isDirectFeathersIdentifierSource(roles)) {
      IntroduceTaint.markTaintSource(info.val, { path: node, kind: TAINT_TAG_NAME_FEATHERS })
    }
  }
}

export = FeathersTaintChecker
