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

const AstUtil = require('../../../../util/ast-util')
const IntroduceTaint = require('../../common-kit/source-util')
const EntryPoint = require('../../../../engine/analyzer/common/entrypoint/entrypoint')
const constValue = require('../../../../util/constant')
const config = require('../../../../config')
const { handleException } = require('../../../../engine/analyzer/common/exception-handler')
const logger = require('../../../../util/logger')(__filename)
const { FunctionValue } = require('../../../../engine/analyzer/common/value/function')
const { Scoped } = require('../../../../engine/analyzer/common/value/scoped')
const ExpressTaintChecker = require('../express/express-taint-checker')

const CHECKER_ID_ADONIS = 'taint_flow_adonis_input'
const TAINT_TAG_NAME_ADONIS = 'ADONIS_INPUT'
const ANONYMOUS_FUNC_NAME = '<anonymous>'

const KIND_TEMP_IMPORT = 'temp-import'
const KIND_ADONIS_ROUTER_MODULE = 'adonis-router-module'
const KIND_ADONIS_ROUTER = 'adonis-router'
const KIND_CLASS = 'class'

const ADONIS_ROUTER_MODULES = new Set(['@adonisjs/core/services/router', '@ioc:Adonis/Core/Route'])
const ADONIS_STD_HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'any'])
const METHOD_ROUTE = 'route'
const ADONIS_ALL_ROUTE_METHODS = new Set([...ADONIS_STD_HTTP_METHODS, METHOD_ROUTE])

const ADONIS_REQUEST_SOURCE_METHODS = new Set([
  'input',
  'qs',
  'body',
  'all',
  'only',
  'except',
  'param',
  'params',
  'header',
  'headers',
  'cookie',
  'plainCookie',
  'encryptedCookie',
  'cookiesList',
  'raw',
  'url',
  'completeUrl',
  'ip',
  'ips',
  'file',
  'files',
  'allFiles',
])

// Standard Node.js IncomingMessage input fields (`url`, `headers`, `rawHeaders`, `trailers`,
// `rawTrailers`) plus optional middleware/framework-extended fields (`originalUrl`, `body`).
const ADONIS_CTX_MEMBER_SOURCE_PREFIXES = [
  'params',
  'request.request.url',
  'request.request.headers',
  'request.request.rawHeaders',
  'request.request.originalUrl',
  'request.request.trailers',
  'request.request.rawTrailers',
  'request.request.body',
]
const ADONIS_REQUEST_MEMBER_SOURCE_PREFIXES = [
  'request.url',
  'request.headers',
  'request.rawHeaders',
  'request.originalUrl',
  'request.trailers',
  'request.rawTrailers',
  'request.body',
]

interface CtxRoles {
  ctx: boolean
  request: boolean
  params: boolean
}

const ROLE_NONE: CtxRoles = { ctx: false, request: false, params: false }
const ROLE_CTX: CtxRoles = { ctx: true, request: false, params: false }
const ROLE_REQUEST: CtxRoles = { ctx: false, request: true, params: false }
const ROLE_PARAMS: CtxRoles = { ctx: false, request: false, params: true }

/**
 * Combine two HttpContext role sets using union semantics.
 * @param a First role set
 * @param b Second role set
 * @returns {CtxRoles} Union of both role sets
 */
function unionRoles(a: CtxRoles, b: CtxRoles): CtxRoles {
  return {
    ctx: a.ctx || b.ctx,
    request: a.request || b.request,
    params: a.params || b.params,
  }
}

/**
 * Check whether two HttpContext role sets contain identical flags.
 * @param a First role set
 * @param b Second role set
 * @returns {boolean} True when both role sets match
 */
function sameRoles(a: CtxRoles, b: CtxRoles): boolean {
  return a.ctx === b.ctx && a.request === b.request && a.params === b.params
}

/**
 * Check whether an HttpContext role set has at least one active role.
 * @param roles Role set to inspect
 * @returns {boolean} True when any role flag is set
 */
function hasAnyRole(roles: CtxRoles): boolean {
  return roles.ctx || roles.request || roles.params
}

const AST_SKIP_KEYS = new Set(['parent', 'loc', '_meta', 'tokens', 'comments'])
const MAX_AST_WALK_DEPTH = 200

const BLOCK_LIKE_NODES = new Set(['ScopedStatement', 'BlockStatement'])

type BindingKind =
  | typeof KIND_TEMP_IMPORT
  | typeof KIND_ADONIS_ROUTER_MODULE
  | typeof KIND_ADONIS_ROUTER
  | typeof KIND_CLASS
  | 'function'
  | 'other'

interface ClassMethodInfo {
  fnNode: FunctionDefinition
  enclosingFnChain: FunctionDefinition[]
}

interface LexicalBinding {
  kind: BindingKind
  moduleSpec?: string
  fnNode?: FunctionDefinition
  classMethods?: Map<string, ClassMethodInfo>
  enclosingFnChain?: FunctionDefinition[]
  candidates?: LexicalBinding[]
}

interface ScopeFrame {
  parent: ScopeFrame | null
  bindings: Map<string, LexicalBinding>
  isFunctionBoundary: boolean
}

interface CtxScopeFrame {
  parent: CtxScopeFrame | null
  bindings: Map<string, CtxRoles>
  isFunctionBoundary: boolean
}

interface AstSpan {
  startLine: number
  startCol: number
  endLine: number
  endCol: number
}

interface AdonisHandlerScope {
  filePath: string
  normalizedFilePath: string
  functionName: string
  param0Name: string
  span: AstSpan
  validRootRoles: Map<string, CtxRoles>
  fnNode: FunctionDefinition
}

interface AdonisCollectedHandler {
  fnNode?: FunctionDefinition
  enclosingFnChain: FunctionDefinition[]
  handlerName?: string
  handlerNode: Node
  method: string
  sourcefile: string
  skipModuleFallback?: boolean
}

interface AdonisCollectedFileResult {
  handlers: AdonisCollectedHandler[]
}

interface AccessChain {
  rootName: string
  rootNode: Identifier
  segments: string[]
}

interface CollectionState {
  hasAdonisImport: boolean
  handlers: AdonisCollectedHandler[]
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
 * Check whether a module specifier refers to an AdonisJS v5 or v6 router package.
 * @param spec Module specifier string
 * @returns {boolean} True for supported AdonisJS router packages
 */
function isAdonisRouterModule(spec: string | undefined): spec is string {
  return Boolean(spec && ADONIS_ROUTER_MODULES.has(spec))
}

/**
 * Extract string value from a Literal node.
 * @param node AST node
 * @returns {string | undefined} String value if node is a string literal
 */
function getStringLiteralValue(node: Node | undefined): string | undefined {
  if (!node || node.type !== 'Literal') return undefined
  const lit = node as unknown as { value?: unknown }
  return typeof lit.value === 'string' ? lit.value : undefined
}

/**
 * Extract property name from a MemberAccess property node (identifier or string literal).
 * @param propNode Property AST node
 * @param computed Whether the MemberAccess is computed (`obj[prop]`)
 * @returns {string | undefined} Static property name if determinable
 */
function getMemberPropertyName(propNode: Node | undefined, computed?: boolean): string | undefined {
  if (!propNode) return undefined
  if (!computed && isIdentifier(propNode)) return propNode.name
  if (computed) return getStringLiteralValue(propNode)
  return isIdentifier(propNode) ? propNode.name : getStringLiteralValue(propNode)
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
 * Check whether an identifier name is shadowed inside a non-root lexical scope.
 * @param scope Active lexical scope frame
 * @param name Identifier name
 * @returns {boolean} True when a local scope below module root binds `name`
 */
function isLocallyShadowed(scope: ScopeFrame, name: string): boolean {
  let cur: ScopeFrame | null = scope
  while (cur && cur.parent) {
    if (cur.bindings.has(name)) return true
    cur = cur.parent
  }
  return false
}

/**
 * Extract the module specifier from a CommonJS require(...) or ESM ImportExpression.
 * Rejects shadowed local `require` bindings when a lexical scope is supplied.
 * @param node AST node
 * @param scope Optional active lexical scope
 * @returns {string | undefined} Module specifier if present
 */
function getImportModuleSpecifier(node: Node | undefined, scope?: ScopeFrame): string | undefined {
  if (!node) return undefined
  if (isCallExpression(node) && isIdentifier(node.callee) && node.callee.name === 'require') {
    if (scope && lookupBinding(scope, 'require')) return undefined
    return getStringLiteralValue(node.arguments?.[0])
  }
  if (node.type === 'ImportExpression') {
    return getStringLiteralValue((node as ImportExpression).from as Node | undefined)
  }
  return undefined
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
 * Find the scope frame that owns a binding name without crossing a function/module boundary.
 * @param scope Starting lexical scope frame
 * @param name Identifier name
 * @returns {ScopeFrame | undefined} Owning scope frame within current function boundary if found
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
 * Check whether an identifier name matches the UAST parser's temporary variable pattern.
 * @param name Identifier name
 * @returns {boolean} True for `__tmpN__` identifiers
 */
function isTempVarName(name: string): boolean {
  return /^__tmp\d+__$/.test(name)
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
 * Extract the identifier name of parameter 0 from a function definition.
 * @param fnNode Function definition node
 * @returns {string | undefined} Name of parameter 0 if present
 */
function getParam0Name(fnNode: FunctionDefinition | undefined): string | undefined {
  return getDeclName(fnNode?.parameters?.[0] as Node | undefined)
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
 * @returns {boolean} True when value is a finite integer >= minVal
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
  if (comparePos(startLine, startCol, endLine, endCol) > 0) {
    return undefined
  }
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
 * @returns {boolean} True when both spans match exactly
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
 * Check whether an AST-like value is a traversable child node.
 * @param value Candidate property value
 * @returns {boolean} True if value looks like an AST node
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
 * Flatten a MemberAccess chain into its root identifier node, name, and property segments.
 * Respects `computed`: dynamic computed identifiers become `*` instead of leaking variable names.
 * Includes a visited-set guard against cyclic AST shapes.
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
    const staticProp = getMemberPropertyName(current.property, current.computed)
    if (staticProp !== undefined) {
      segments.unshift(staticProp)
    } else if (current.computed && current.property?.type === 'Literal') {
      const lit = current.property as unknown as { value?: unknown }
      segments.unshift(typeof lit.value === 'number' ? String(lit.value) : '*')
    } else {
      segments.unshift('*')
    }
    current = current.object
  }
  if (!isIdentifier(current)) return undefined
  return { rootName: current.name, rootNode: current, segments }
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
 * Collect direct method FunctionDefinitions inside a ClassDefinition body.
 * @param cls ClassDefinition AST node
 * @param enclosingFnChain Enclosing function chain at class declaration site
 * @returns {Map<string, ClassMethodInfo>} Map from method name to its AST node and closure chain
 */
function extractClassMethods(
  cls: ClassDefinition,
  enclosingFnChain: FunctionDefinition[]
): Map<string, ClassMethodInfo> {
  const methods = new Map<string, ClassMethodInfo>()
  for (const member of (cls.body || []) as Node[]) {
    if (!isFunctionDefinition(member)) continue
    const methodName = isIdentifier(member.id as Node | undefined) ? (member.id as Identifier).name : member.name
    if (methodName) {
      methods.set(methodName, { fnNode: member, enclosingFnChain: [...enclosingFnChain] })
    }
  }
  return methods
}

/**
 * Classify an export accessed from an AdonisJS router module namespace binding.
 * Only the `default` export yields a verified router instance; unbound named route
 * methods (`get`, `post`, etc.) are not exported as standalone functions in AdonisJS v5/v6.
 * @param exportName Exported member name
 * @param moduleSpec Module specifier string
 * @returns {LexicalBinding} Classified lexical binding
 */
function classifyAdonisRouterExport(exportName: string, moduleSpec: string): LexicalBinding {
  if (exportName === 'default') return { kind: KIND_ADONIS_ROUTER, moduleSpec }
  return { kind: 'other' }
}

const NODE_IDENTITY_IDS = new WeakMap<object, number>()
let nextNodeIdentityId = 1

/**
 * Return a stable deterministic identity token for a FunctionDefinition AST node.
 * Prefers sourcefile + 4-coord span; falls back to a process-local WeakMap id.
 * @param fnNode FunctionDefinition AST node or undefined
 * @returns {string} Stable identity token
 */
function getFnNodeIdentity(fnNode: FunctionDefinition | undefined): string {
  if (!fnNode) return 'none'
  const span = extractSpan(fnNode.loc)
  if (span) return `${normalizePath(getSourcefile(fnNode))}:${formatSpanKey(span)}`
  let id = NODE_IDENTITY_IDS.get(fnNode)
  if (!id) {
    id = nextNodeIdentityId++
    NODE_IDENTITY_IDS.set(fnNode, id)
  }
  return `ref#${id}`
}

/**
 * Compute a stable identity string for a single non-union LexicalBinding.
 * Includes function node, class method map, and declaration-site closure chain.
 * @param binding LexicalBinding instance
 * @returns {string} Deterministic binding identity key
 */
function bindingIdentityKey(binding: LexicalBinding): string {
  if (binding.kind === 'other') return 'other'
  if (binding.kind === 'function') {
    const chain = (binding.enclosingFnChain || []).map((fn) => getFnNodeIdentity(fn)).join('>')
    return `function|${getFnNodeIdentity(binding.fnNode)}|${chain}`
  }
  if (binding.kind === KIND_CLASS) {
    const entries = Array.from(binding.classMethods?.entries() || []).sort(([a], [b]) => a.localeCompare(b))
    const methodsKey = entries
      .map(([name, info]) => {
        const chain = info.enclosingFnChain.map((fn) => getFnNodeIdentity(fn)).join('>')
        return `${name}=${getFnNodeIdentity(info.fnNode)}@${chain}`
      })
      .join(',')
    return `class|${methodsKey}`
  }
  return `${binding.kind}|${binding.moduleSpec || ''}`
}

/**
 * Expand a LexicalBinding (including multi-candidate branch unions) into individual candidates.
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
 * Deduplicates identical candidates so dual-branch replacement updates cleanly.
 * @param rawCandidates Input binding candidates
 * @returns {LexicalBinding} Collapsed single binding or union binding with `candidates`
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
 * Check whether two LexicalBindings represent the exact same set of candidate identities.
 * @param a First binding
 * @param b Second binding
 * @returns {boolean} True when both bindings have identical candidate identity sets
 */
function sameBindingSet(a: LexicalBinding, b: LexicalBinding): boolean {
  const keysA = Array.from(new Set(expandBindingCandidates(a).map(bindingIdentityKey))).sort()
  const keysB = Array.from(new Set(expandBindingCandidates(b).map(bindingIdentityKey))).sort()
  if (keysA.length !== keysB.length) return false
  return keysA.every((key, idx) => key === keysB[idx])
}

/**
 * Resolve the module specifier if an AST node refers to an AdonisJS router module namespace.
 * @param objNode Object node of MemberAccess
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {string | undefined} Module specifier when rooted at an AdonisJS router module import
 */
function getAdonisImportRootSpec(
  objNode: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState
): string | undefined {
  if (isIdentifier(objNode)) {
    const objBinding = lookupBinding(scope, objNode.name)
    for (const candidate of expandBindingCandidates(objBinding)) {
      const isImportRoot = candidate.kind === KIND_TEMP_IMPORT || candidate.kind === KIND_ADONIS_ROUTER_MODULE
      if (isImportRoot && candidate.moduleSpec) return candidate.moduleSpec
    }
    return undefined
  }
  const directMod = getImportModuleSpecifier(objNode, scope)
  if (isAdonisRouterModule(directMod)) {
    state.hasAdonisImport = true
    return directMod
  }
  return undefined
}

/**
 * Check whether an AST node evaluates to a verified AdonisJS router instance (not a raw module namespace).
 * Requires default export access (e.g. `import router from ...` or `require(...).default`).
 * @param node Receiver AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {boolean} True when node resolves to an AdonisJS router instance
 */
function isAdonisRouterReceiver(node: Node | undefined, scope: ScopeFrame, state: CollectionState): boolean {
  if (!node) return false
  if (isIdentifier(node)) {
    return expandBindingCandidates(lookupBinding(scope, node.name)).some((c) => c.kind === KIND_ADONIS_ROUTER)
  }
  if (isMemberAccess(node) && getMemberPropertyName(node.property, node.computed) === 'default') {
    return Boolean(getAdonisImportRootSpec(node.object, scope, state))
  }
  return false
}

/**
 * Classify a direct require/import binding for an AdonisJS router module.
 * @param targetName Variable name being bound
 * @param modSpec Imported module specifier
 * @param state File-level collection state
 * @returns {LexicalBinding} Lexical binding for the import
 */
function classifyImportBinding(targetName: string, modSpec: string, state: CollectionState): LexicalBinding {
  if (!isAdonisRouterModule(modSpec)) return { kind: 'other' }
  state.hasAdonisImport = true
  if (isTempVarName(targetName)) {
    return { kind: KIND_TEMP_IMPORT, moduleSpec: modSpec }
  }
  return { kind: KIND_ADONIS_ROUTER_MODULE, moduleSpec: modSpec }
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
  const mapped = expandBindingCandidates(existing).map((candidate) => {
    if (candidate.kind === KIND_TEMP_IMPORT && candidate.moduleSpec) {
      return { kind: KIND_ADONIS_ROUTER_MODULE, moduleSpec: candidate.moduleSpec } as LexicalBinding
    }
    return { ...candidate, candidates: undefined }
  })
  return mergeBindingSet(mapped)
}

/**
 * Classify the RHS expression of a variable declaration or assignment in the active scope.
 * @param targetName Variable name being bound
 * @param init Initializer or RHS AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {LexicalBinding} Classified lexical binding
 */
function classifyInitBinding(
  targetName: string,
  init: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState
): LexicalBinding {
  if (!init) return { kind: 'other' }
  const directMod = getImportModuleSpecifier(init, scope)
  if (directMod) return classifyImportBinding(targetName, directMod, state)
  if (isMemberAccess(init)) {
    const propName = getMemberPropertyName(init.property, init.computed)
    if (propName) {
      const modSpec = getAdonisImportRootSpec(init.object, scope, state)
      if (modSpec) return classifyAdonisRouterExport(propName, modSpec)
    }
  }
  if (isIdentifier(init)) return classifyAliasBinding(init.name, scope)
  if (isFunctionDefinition(init)) {
    return { kind: 'function', fnNode: init, enclosingFnChain: [...state.enclosingFnStack] }
  }
  if (isClassDefinition(init)) {
    return { kind: KIND_CLASS, classMethods: extractClassMethods(init, state.enclosingFnStack) }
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
          classMethods: extractClassMethods(stmt, enclosingFnChain),
        })
      }
    }
  }
}

/**
 * Record an identifier handler reference using its declaration-site closure chain when known.
 * Supports multi-candidate unions produced by conditional branch merging.
 * @param arg Identifier AST node
 * @param method Route registration method name
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordIdentifierHandler(arg: Identifier, method: string, scope: ScopeFrame, state: CollectionState): void {
  const binding = lookupBinding(scope, arg.name)
  if (!binding) {
    state.handlers.push({
      enclosingFnChain: [...state.enclosingFnStack],
      handlerName: arg.name,
      handlerNode: arg,
      method,
      sourcefile: state.fileSource,
    })
    return
  }
  const fnCandidates = expandBindingCandidates(binding).filter((c) => c.kind === 'function')
  if (fnCandidates.length === 0) return
  for (const candidate of fnCandidates) {
    const enclosingFnChain = candidate.enclosingFnChain ? [...candidate.enclosingFnChain] : [...state.enclosingFnStack]
    const candIdName =
      candidate.fnNode && isIdentifier(candidate.fnNode.id as Node | undefined)
        ? (candidate.fnNode.id as Identifier).name
        : candidate.fnNode?.name
    const handlerName = fnCandidates.length > 1 && candIdName ? candIdName : arg.name
    state.handlers.push({
      fnNode: candidate.fnNode,
      enclosingFnChain,
      handlerName,
      handlerNode: arg,
      method,
      sourcefile: getSourcefile(candidate.fnNode) || state.fileSource,
    })
  }
}

/**
 * Record a same-file AdonisJS controller tuple binding `[ControllerClass, 'methodName']`.
 * Rejects shadowed non-class bindings and non-literal method names; supports branch unions.
 * @param tupleNode Array-like AST node containing `[ControllerClass, 'methodName']`
 * @param method Route registration method name
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordControllerTupleHandler(
  tupleNode: Node,
  method: string,
  scope: ScopeFrame,
  state: CollectionState
): void {
  const elems = getArrayLikeElements(tupleNode)
  if (elems.length < 2) return
  const [classNode, methodLitNode] = elems
  if (!isIdentifier(classNode)) return
  const methodName = getStringLiteralValue(methodLitNode)
  if (!methodName) return
  const binding = lookupBinding(scope, classNode.name)
  const classCandidates = expandBindingCandidates(binding).filter((c) => c.kind === KIND_CLASS && c.classMethods)
  for (const candidate of classCandidates) {
    const methodInfo = candidate.classMethods?.get(methodName)
    if (!methodInfo) continue
    state.handlers.push({
      fnNode: methodInfo.fnNode,
      enclosingFnChain: [...methodInfo.enclosingFnChain],
      handlerName: `${classNode.name}.${methodName}`,
      handlerNode: tupleNode,
      method,
      sourcefile: getSourcefile(methodInfo.fnNode) || state.fileSource,
    })
  }
}

/**
 * Record a single AdonisJS route handler AST node (function, identifier, member access, or controller tuple).
 * @param arg Handler argument AST node
 * @param method Route registration method name
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordHandlerNode(arg: Node | undefined, method: string, scope: ScopeFrame, state: CollectionState): void {
  if (!arg) return
  if (isFunctionDefinition(arg)) {
    state.handlers.push({
      fnNode: arg,
      enclosingFnChain: [...state.enclosingFnStack],
      handlerName: isIdentifier(arg.id as Node | undefined) ? (arg.id as Identifier).name : arg.name,
      handlerNode: arg,
      method,
      sourcefile: getSourcefile(arg) || state.fileSource,
    })
    return
  }
  if (isIdentifier(arg)) {
    recordIdentifierHandler(arg, method, scope, state)
    return
  }
  if (isArrayLikeNode(arg)) {
    recordControllerTupleHandler(arg, method, scope, state)
    return
  }
  if (isMemberAccess(arg)) {
    const printed = AstUtil.prettyPrintAST(arg)
    if (printed) {
      const chain = extractAccessChain(arg)
      state.handlers.push({
        enclosingFnChain: [...state.enclosingFnStack],
        handlerName: printed,
        handlerNode: arg,
        method,
        sourcefile: getSourcefile(arg) || state.fileSource,
        skipModuleFallback: Boolean(chain && isLocallyShadowed(scope, chain.rootName)),
      })
    }
  }
}

/**
 * Resolve the route registration method name if a call expression targets an AdonisJS router instance.
 * Uses `getMemberPropertyName` so static string keys work and dynamic computed identifiers fail closed.
 * @param call CallExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {string | undefined} Route method name (`get`, `post`, `route`, etc.) when matched
 */
function resolveAdonisRouteMethod(call: CallExpression, scope: ScopeFrame, state: CollectionState): string | undefined {
  if (!isMemberAccess(call.callee)) return undefined
  const methodName = getMemberPropertyName(call.callee.property, call.callee.computed)
  if (!methodName || !ADONIS_ALL_ROUTE_METHODS.has(methodName)) return undefined
  return isAdonisRouterReceiver(call.callee.object, scope, state) ? methodName : undefined
}

/**
 * Inspect a CallExpression for AdonisJS router imports and route registrations.
 * @param call CallExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function inspectCallExpression(call: CallExpression, scope: ScopeFrame, state: CollectionState): void {
  if (isAdonisRouterModule(getImportModuleSpecifier(call, scope))) {
    state.hasAdonisImport = true
  }
  const routeMethod = resolveAdonisRouteMethod(call, scope, state)
  if (!routeMethod) return
  const args = call.arguments || []
  const handlerArg = routeMethod === METHOD_ROUTE ? args[2] : args[1]
  recordHandlerNode(handlerArg, routeMethod, scope, state)
}

/**
 * Handle an ImportExpression node inside the active lexical scope.
 * @param imp ImportExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function handleImportNode(imp: ImportExpression, scope: ScopeFrame, state: CollectionState): void {
  const modSpec = getStringLiteralValue(imp.from as Node | undefined)
  if (!isAdonisRouterModule(modSpec)) return
  state.hasAdonisImport = true
  if (isIdentifier(imp.local as Node | undefined)) {
    scope.bindings.set((imp.local as Identifier).name, { kind: KIND_ADONIS_ROUTER_MODULE, moduleSpec: modSpec })
  }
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
      classMethods: extractClassMethods(cls, state.enclosingFnStack),
    })
  }
  const classScope = createScopeFrame(scope)
  for (const member of (cls.body || []) as Node[]) {
    recurse(member, classScope)
  }
}

/**
 * Walk a VariableDeclaration or AssignmentExpression node while updating lexical bindings.
 * Reassignments crossing a function boundary create a local override inside the current function
 * so outer bindings remain valid when that function is uncalled.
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
  const resolvedBinding = classifyInitBinding(targetNode.name, rhsNode, scope, state)
  if (isVarDecl) {
    scope.bindings.set(targetNode.name, resolvedBinding)
    return
  }
  const targetScope = findOwningScopeInFunction(scope, targetNode.name) ?? findCurrentFunctionScope(scope)
  targetScope.bindings.set(targetNode.name, resolvedBinding)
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
 * @returns {Map<string, LexicalBinding>} Map of visible binding names to current bindings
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
 * Compares full binding identity sets so same-kind replacements (`function -> function`,
 * `class -> class`) and multi-candidate unions update the outer frame accurately.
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

type CaseExitKind = 'fallthrough' | 'break' | 'abrupt'

/**
 * Determine guaranteed exit classification for an IfStatement inside a switch case.
 * Includes depth and path-level cycle guards against deep or cyclic AST inputs.
 * @param stmt IfStatement AST node
 * @param evalBody Recursive body evaluator
 * @param depth Current recursion depth
 * @param activeNodes Active AST nodes along the current recursion path
 * @returns {CaseExitKind} Exit kind if both branches terminate, else `fallthrough`
 */
function analyzeIfStmtExit(
  stmt: Node,
  evalBody: (body: Node | Node[] | undefined, depth: number, activeNodes: Set<Node>) => CaseExitKind,
  depth: number,
  activeNodes: Set<Node>
): CaseExitKind {
  if (depth > MAX_AST_WALK_DEPTH) return 'fallthrough'
  const ifNode = stmt as unknown as { consequent?: Node; alternative?: Node; alternate?: Node }
  const elseNode = ifNode.alternative ?? ifNode.alternate
  if (!ifNode.consequent || !elseNode) return 'fallthrough'
  const thenExit = evalBody(ifNode.consequent, depth + 1, activeNodes)
  const elseExit = evalBody(elseNode, depth + 1, activeNodes)
  if (thenExit === 'fallthrough' || elseExit === 'fallthrough') return 'fallthrough'
  return thenExit === 'break' || elseExit === 'break' ? 'break' : 'abrupt'
}

/**
 * Determine guaranteed exit classification for a single statement inside a switch case.
 * Treats `continue` as `'abrupt'` so it does not masquerade as a switch `break`.
 * @param stmt Statement AST node
 * @param evalBody Recursive body evaluator
 * @param depth Current recursion depth
 * @param activeNodes Active AST nodes along the current recursion path
 * @returns {CaseExitKind} Guaranteed exit mode for this statement
 */
function analyzeSingleStmtExit(
  stmt: Node,
  evalBody: (body: Node | Node[] | undefined, depth: number, activeNodes: Set<Node>) => CaseExitKind,
  depth: number,
  activeNodes: Set<Node>
): CaseExitKind {
  if (depth > MAX_AST_WALK_DEPTH || activeNodes.has(stmt)) return 'fallthrough'
  activeNodes.add(stmt)
  try {
    const stmtType: string = stmt.type
    if (stmtType === 'BreakStatement') return 'break'
    if (stmtType === 'ReturnStatement' || stmtType === 'ThrowStatement' || stmtType === 'ContinueStatement') {
      return 'abrupt'
    }
    if (BLOCK_LIKE_NODES.has(stmtType)) {
      return evalBody(((stmt as unknown as { body?: Node[] }).body || []) as Node[], depth + 1, activeNodes)
    }
    if (stmtType === 'IfStatement') {
      return analyzeIfStmtExit(stmt, evalBody, depth + 1, activeNodes)
    }
    return 'fallthrough'
  } finally {
    activeNodes.delete(stmt)
  }
}

/**
 * Determine whether a switch case body unconditionally breaks, abruptly exits, or may fall through.
 * Protected by `MAX_AST_WALK_DEPTH` and a path-level `activeNodes` cycle guard.
 * @param body CaseClause body node or array
 * @param depth Current recursion depth
 * @param activeNodes Active AST nodes along the current recursion path
 * @returns {CaseExitKind} Exit classification for fallthrough propagation
 */
function analyzeCaseBodyExit(body: Node | Node[] | undefined, depth = 0, activeNodes = new Set<Node>()): CaseExitKind {
  if (!body || depth > MAX_AST_WALK_DEPTH) return 'fallthrough'
  const stmts = Array.isArray(body) ? body : [body]
  for (const stmt of stmts) {
    const exitKind = analyzeSingleStmtExit(stmt, analyzeCaseBodyExit, depth + 1, activeNodes)
    if (exitKind !== 'fallthrough') return exitKind
  }
  return 'fallthrough'
}

/**
 * Check whether a switch case body contains a `BreakStatement` targeting the enclosing switch.
 * Stops at nested loops, switches, and functions; guarded by `MAX_AST_WALK_DEPTH` and `activeNodes`.
 * @param node Current AST node
 * @param activeNodes Cycle guard set
 * @param depth Current recursion depth
 * @returns {boolean} True when a reachable break targets the enclosing switch
 */
function hasSwitchBreak(node: Node | undefined, activeNodes = new Set<Node>(), depth = 0): boolean {
  if (!node || depth > MAX_AST_WALK_DEPTH || activeNodes.has(node)) return false
  const nodeType: string = node.type
  if (nodeType === 'BreakStatement') return true
  if (
    isFunctionDefinition(node) ||
    nodeType === 'SwitchStatement' ||
    nodeType === 'ForStatement' ||
    nodeType === 'WhileStatement' ||
    nodeType === 'DoWhileStatement'
  ) {
    return false
  }
  activeNodes.add(node)
  let found = false
  try {
    visitChildren(node, (child) => {
      if (!found && hasSwitchBreak(child, activeNodes, depth + 1)) found = true
    })
  } finally {
    activeNodes.delete(node)
  }
  return found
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
 * Unwinds past `blockDepth` inner blocks on `break` so block-local shadows cannot leak out.
 * `return`, `throw`, and `continue` terminate the continuation without adding to `exitFrames`.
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
    if (stmtType === 'ReturnStatement' || stmtType === 'ThrowStatement' || stmtType === 'ContinueStatement') {
      return true
    }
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
 * Walk an IfStatement in the route-collection phase with branch isolation and conservative merge.
 * @param node IfStatement AST node
 * @param scope Active lexical scope frame
 * @param recurse Recursive walk callback
 */
function walkScopeIfStatement(
  node: Node,
  scope: ScopeFrame,
  recurse: (child: Node, childScope: ScopeFrame) => void
): void {
  const ifNode = node as unknown as { test?: Node; consequent?: Node; alternative?: Node; alternate?: Node }
  if (ifNode.test) recurse(ifNode.test, scope)
  const thenScope = cloneScopeBranchFrame(scope)
  if (ifNode.consequent) recurse(ifNode.consequent, thenScope)
  const elseNode = ifNode.alternative ?? ifNode.alternate
  if (elseNode) {
    const elseScope = cloneScopeBranchFrame(scope)
    recurse(elseNode, elseScope)
    mergeScopeFrames(scope, [thenScope, elseScope], false)
    return
  }
  mergeScopeFrames(scope, [thenScope], true)
}

/**
 * Walk a SwitchStatement in the route-collection phase with path-sensitive break capture and fallthrough.
 * @param node SwitchStatement AST node
 * @param scope Active lexical scope frame
 * @param recurse Recursive walk callback
 */
function walkScopeSwitchStatement(
  node: Node,
  scope: ScopeFrame,
  recurse: (child: Node, childScope: ScopeFrame) => void
): void {
  walkSwitchWithBreakCapture(node, scope, {
    clone: cloneScopeBranchFrame,
    createBlock: (parent) => createScopeFrame(parent, false),
    getParent: (f) => f.parent,
    merge: mergeScopeFrames,
    walkNormal: recurse,
  })
}

/**
 * Walk a TryStatement in the route-collection phase with isolated try/catch states and post-merge finally.
 * @param node TryStatement AST node
 * @param scope Active lexical scope frame
 * @param recurse Recursive walk callback
 */
function walkScopeTryStatement(
  node: Node,
  scope: ScopeFrame,
  recurse: (child: Node, childScope: ScopeFrame) => void
): void {
  const tryNode = node as unknown as {
    body?: Node
    handlers?: Array<{ parameter?: Node; body?: Node }>
    finalizer?: Node
  }
  const tryScope = cloneScopeBranchFrame(scope)
  if (tryNode.body) recurse(tryNode.body, tryScope)
  const handlers = tryNode.handlers || []
  if (handlers.length > 0) {
    const catchBase = cloneScopeBranchFrame(scope)
    mergeScopeFrames(catchBase, [tryScope], true)
    const branchFrames: ScopeFrame[] = [tryScope]
    for (const handler of handlers) {
      const catchScope = cloneScopeBranchFrame(catchBase)
      if (handler.parameter && isIdentifier(handler.parameter)) {
        catchScope.bindings.set(handler.parameter.name, { kind: 'other' })
      }
      if (handler.body) recurse(handler.body, catchScope)
      branchFrames.push(catchScope)
    }
    mergeScopeFrames(scope, branchFrames, false)
  } else {
    mergeScopeFrames(scope, [tryScope], true)
  }
  if (tryNode.finalizer) recurse(tryNode.finalizer, scope)
}

/**
 * Walk a loop statement in the route-collection phase with conservative branch merge.
 * @param node ForStatement or WhileStatement AST node
 * @param scope Active lexical scope frame
 * @param recurse Recursive walk callback
 */
function walkScopeLoopStatement(
  node: Node,
  scope: ScopeFrame,
  recurse: (child: Node, childScope: ScopeFrame) => void
): void {
  const loopNode = node as unknown as {
    init?: Node
    test?: Node
    update?: Node
    body?: Node
    isPostTest?: boolean
  }
  if (loopNode.init) recurse(loopNode.init, scope)
  const bodyScope = cloneScopeBranchFrame(scope)
  if (loopNode.isPostTest) {
    if (loopNode.body) recurse(loopNode.body, bodyScope)
    if (loopNode.test) recurse(loopNode.test, bodyScope)
    mergeScopeFrames(scope, [bodyScope], false)
    return
  }
  if (loopNode.test) recurse(loopNode.test, bodyScope)
  if (loopNode.body) recurse(loopNode.body, bodyScope)
  if (loopNode.update) recurse(loopNode.update, bodyScope)
  mergeScopeFrames(scope, [bodyScope], true)
}

/**
 * Dispatch control-flow AST nodes (`If`, `Switch`, `Try`, loops) for route collection.
 * @param node Current AST node
 * @param scope Active lexical scope
 * @param recurse Recursive walk callback
 * @returns {boolean} True when the node was handled as a control-flow construct
 */
function dispatchScopeControlFlow(
  node: Node,
  scope: ScopeFrame,
  recurse: (child: Node, childScope: ScopeFrame) => void
): boolean {
  const nodeType: string = node.type
  if (nodeType === 'IfStatement') {
    walkScopeIfStatement(node, scope, recurse)
    return true
  }
  if (nodeType === 'SwitchStatement') {
    walkScopeSwitchStatement(node, scope, recurse)
    return true
  }
  if (nodeType === 'TryStatement') {
    walkScopeTryStatement(node, scope, recurse)
    return true
  }
  if (nodeType === 'ForStatement' || nodeType === 'WhileStatement' || nodeType === 'DoWhileStatement') {
    walkScopeLoopStatement(node, scope, recurse)
    return true
  }
  return false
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
  if (dispatchScopeControlFlow(node, scope, recurse)) {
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
 * Recursively walk an AST node while maintaining lexical scopes, shadowing, and AdonisJS bindings.
 * Includes cycle and depth guards against malformed AST inputs.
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
 * Collect AdonisJS v5/v6 route handlers from a file AST.
 * Returns empty results if the file does not explicitly import an AdonisJS router package.
 * @param ast Compiled unit AST
 * @param fallbackSourcefile Fallback source file path if AST nodes lack loc.sourcefile
 * @returns {AdonisCollectedFileResult} Collected route handlers
 */
function collectAdonisHandlersFromAst(ast: CompileUnit, fallbackSourcefile = ''): AdonisCollectedFileResult {
  const state: CollectionState = {
    hasAdonisImport: false,
    handlers: [],
    fileSource: getSourcefile(ast) || fallbackSourcefile,
    enclosingFnStack: [],
    activeNodes: new Set<Node>(),
  }
  const rootScope = createScopeFrame(null, true)
  walkNodeInScope(ast, rootScope, state)
  if (!state.hasAdonisImport) {
    return { handlers: [] }
  }
  return { handlers: state.handlers }
}

/**
 * Create a new lexical HttpContext role-tracking scope frame.
 * @param parent Parent context scope frame or null for handler root
 * @param isFunctionBoundary Whether this frame isolates reassignments from outer scopes
 * @returns {CtxScopeFrame} Newly initialized context scope frame
 */
function createCtxScopeFrame(parent: CtxScopeFrame | null, isFunctionBoundary = false): CtxScopeFrame {
  return { parent, bindings: new Map<string, CtxRoles>(), isFunctionBoundary }
}

/**
 * Look up the HttpContext role set for an identifier name in the active scope chain.
 * @param frame Starting context scope frame
 * @param name Identifier name
 * @returns {CtxRoles} Role set (ROLE_NONE when unbound or non-context)
 */
function lookupCtxRole(frame: CtxScopeFrame, name: string): CtxRoles {
  let cur: CtxScopeFrame | null = frame
  while (cur) {
    const val = cur.bindings.get(name)
    if (val) return val
    cur = cur.parent
  }
  return ROLE_NONE
}

/**
 * Find the scope frame owning `name` without crossing a function boundary.
 * @param frame Starting context scope frame
 * @param name Identifier name
 * @returns {CtxScopeFrame | undefined} Owning frame within current function boundary
 */
function findCtxOwnerInFunction(frame: CtxScopeFrame, name: string): CtxScopeFrame | undefined {
  let cur: CtxScopeFrame | null = frame
  while (cur) {
    if (cur.bindings.has(name)) return cur
    if (cur.isFunctionBoundary) return undefined
    cur = cur.parent
  }
  return undefined
}

/**
 * Return the nearest enclosing function-boundary context scope frame.
 * @param frame Starting context scope frame
 * @returns {CtxScopeFrame} Enclosing function or root context scope frame
 */
function findCurrentCtxFnScope(frame: CtxScopeFrame): CtxScopeFrame {
  let cur: CtxScopeFrame = frame
  while (!cur.isFunctionBoundary && cur.parent) {
    cur = cur.parent
  }
  return cur
}

/**
 * Clone context scope frames up to (and including) the nearest function boundary
 * so conditional branch reassignments do not leak into sibling branches or outer code.
 * @param frame Active context scope frame
 * @returns {CtxScopeFrame} Cloned branch frame
 */
function cloneCtxBranchFrame(frame: CtxScopeFrame): CtxScopeFrame {
  const cloned = createCtxScopeFrame(null, frame.isFunctionBoundary)
  for (const [k, v] of frame.bindings.entries()) {
    cloned.bindings.set(k, v)
  }
  if (!frame.isFunctionBoundary && frame.parent) {
    cloned.parent = cloneCtxBranchFrame(frame.parent)
  } else {
    cloned.parent = frame.parent
  }
  return cloned
}

/**
 * Collect all variable bindings visible up to the nearest function boundary.
 * @param frame Active context scope frame
 * @returns {Map<string, number>} Map of visible binding name to current role bitmask
 */
function collectVisibleCtxBindings(frame: CtxScopeFrame): Map<string, CtxRoles> {
  const visible = new Map<string, CtxRoles>()
  let cur: CtxScopeFrame | null = frame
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
 * Infer the HttpContext role set produced by an expression in `frame`.
 * Tracks `ctx` aliases, `ctx.request` / destructured `request`, and `ctx.params` / destructured `params`.
 * @param rhsNode Initializer or assignment RHS AST node
 * @param frame Active context scope frame
 * @returns {CtxRoles} Inferred role set
 */
function inferCtxRoleFromExpr(rhsNode: Node | undefined, frame: CtxScopeFrame): CtxRoles {
  if (!rhsNode) return ROLE_NONE
  if (isIdentifier(rhsNode)) {
    return lookupCtxRole(frame, rhsNode.name)
  }
  if (isMemberAccess(rhsNode) && isIdentifier(rhsNode.object)) {
    const objRole = lookupCtxRole(frame, rhsNode.object.name)
    if (!objRole.ctx) return ROLE_NONE
    const propName = getMemberPropertyName(rhsNode.property, rhsNode.computed)
    if (propName === 'request') return ROLE_REQUEST
    if (propName === 'params') return ROLE_PARAMS
  }
  return ROLE_NONE
}

/**
 * Record an identifier node's span and role set when it holds any live HttpContext role.
 * @param idNode Identifier AST node
 * @param frame Active context scope frame
 * @param validRootRoles Output map from span key to role set
 */
function recordCtxIdentifierIfValid(
  idNode: Identifier,
  frame: CtxScopeFrame,
  validRootRoles: Map<string, CtxRoles>
): void {
  const role = lookupCtxRole(frame, idNode.name)
  if (!hasAnyRole(role)) return
  const span = extractSpan(idNode.loc)
  if (!span) return
  const key = formatSpanKey(span)
  const prev = validRootRoles.get(key) ?? ROLE_NONE
  validRootRoles.set(key, unionRoles(prev, role))
}

/**
 * Merge branch context role bindings back into the pre-branch frame using may-role union.
 * With an `else` branch, merged role is `then U else`; without `else`, merged role is `before U then`.
 * @param target Pre-branch context scope frame
 * @param thenFrame Frame after then-branch
 * @param elseFrame Frame after else-branch, if present
 */
function mergeCtxBranches(target: CtxScopeFrame, thenFrame: CtxScopeFrame, elseFrame: CtxScopeFrame | null): void {
  for (const [name, beforeRole] of collectVisibleCtxBindings(target).entries()) {
    const thenRole = lookupCtxRole(thenFrame, name)
    const mergedRole = elseFrame
      ? unionRoles(thenRole, lookupCtxRole(elseFrame, name))
      : unionRoles(beforeRole, thenRole)
    if (!sameRoles(mergedRole, beforeRole)) {
      const owner = findCtxOwnerInFunction(target, name) ?? findCurrentCtxFnScope(target)
      owner.bindings.set(name, mergedRole)
    }
  }
}

interface CtxWalkContext {
  validRootRoles: Map<string, CtxRoles>
  activeNodes: Set<Node>
}

/**
 * Track HttpContext role creation, aliasing, and reassignment invalidation.
 * @param node Declaration or assignment node
 * @param frame Active context scope frame
 * @param walk Recursive context walk callback
 */
function walkCtxBindingNode(
  node: VariableDeclaration | AssignmentExpression,
  frame: CtxScopeFrame,
  walk: (child: Node, childFrame: CtxScopeFrame) => void
): void {
  const isVarDecl = node.type === 'VariableDeclaration'
  const targetNode = (isVarDecl ? node.id : node.left) as Node | undefined
  const rhsNode = (isVarDecl ? node.init : node.right) as Node | undefined
  if (rhsNode) walk(rhsNode, frame)
  if (targetNode && !isIdentifier(targetNode) && isMemberAccess(targetNode)) {
    walk(targetNode.object, frame)
  }
  if (!isIdentifier(targetNode)) return
  const newRole = inferCtxRoleFromExpr(rhsNode, frame)
  if (isVarDecl) {
    frame.bindings.set(targetNode.name, newRole)
    return
  }
  const owner = findCtxOwnerInFunction(frame, targetNode.name) ?? findCurrentCtxFnScope(frame)
  owner.bindings.set(targetNode.name, newRole)
}

/**
 * Walk a nested FunctionDefinition inside a route handler, shadowing its name and parameters.
 * @param fn Nested FunctionDefinition node
 * @param frame Active context scope frame
 * @param walk Recursive context walk callback
 */
function walkNestedCtxFunction(
  fn: FunctionDefinition,
  frame: CtxScopeFrame,
  walk: (child: Node, childFrame: CtxScopeFrame) => void
): void {
  const fnFrame = createCtxScopeFrame(frame, true)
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
 * Walk an IfStatement while isolating branch-local HttpContext reassignments.
 * @param node IfStatement AST node
 * @param frame Active context scope frame
 * @param walk Recursive context walk callback
 */
function walkCtxIfStatement(
  node: Node,
  frame: CtxScopeFrame,
  walk: (child: Node, childFrame: CtxScopeFrame) => void
): void {
  const ifNode = node as unknown as { test?: Node; consequent?: Node; alternative?: Node; alternate?: Node }
  if (ifNode.test) walk(ifNode.test, frame)
  const thenFrame = cloneCtxBranchFrame(frame)
  if (ifNode.consequent) walk(ifNode.consequent, thenFrame)
  const elseNode = ifNode.alternative ?? ifNode.alternate
  let elseFrame: CtxScopeFrame | null = null
  if (elseNode) {
    elseFrame = cloneCtxBranchFrame(frame)
    walk(elseNode, elseFrame)
  }
  mergeCtxBranches(frame, thenFrame, elseFrame)
}

/**
 * Walk a Sequence node in execution order so lowered destructuring assignments stay ordered.
 * @param node Sequence AST node
 * @param frame Active context scope frame
 * @param walk Recursive context walk callback
 */
function walkCtxSequence(
  node: Node,
  frame: CtxScopeFrame,
  walk: (child: Node, childFrame: CtxScopeFrame) => void
): void {
  const exprs = ((node as unknown as { expressions?: Node[] }).expressions || []) as Node[]
  for (const expr of exprs) {
    walk(expr, frame)
  }
}

/**
 * Walk a block-like node (`ScopedStatement` or `BlockStatement`) in a fresh child scope.
 * @param node Block-like AST node
 * @param frame Active context scope frame
 * @param walk Recursive context walk callback
 */
function walkCtxBlock(node: Node, frame: CtxScopeFrame, walk: (child: Node, childFrame: CtxScopeFrame) => void): void {
  const blockFrame = createCtxScopeFrame(frame, false)
  const body = ((node as unknown as { body?: Node[] }).body || []) as Node[]
  for (const stmt of body) {
    walk(stmt, blockFrame)
  }
}

/**
 * Merge one or more branch context role frames back into `target`.
 * When `includeTarget` is true, pre-branch roles remain in the union (e.g., optional branches or 0-trip loops).
 * @param target Pre-branch context scope frame
 * @param branchFrames Post-branch context scope frames
 * @param includeTarget Whether the pre-branch path may bypass all branches
 */
function mergeCtxFrameList(target: CtxScopeFrame, branchFrames: CtxScopeFrame[], includeTarget: boolean): void {
  if (branchFrames.length === 0) return
  for (const [name, beforeRole] of collectVisibleCtxBindings(target).entries()) {
    let merged = includeTarget ? beforeRole : ROLE_NONE
    for (const bf of branchFrames) {
      merged = unionRoles(merged, lookupCtxRole(bf, name))
    }
    if (!sameRoles(merged, beforeRole)) {
      const owner = findCtxOwnerInFunction(target, name) ?? findCurrentCtxFnScope(target)
      owner.bindings.set(name, merged)
    }
  }
}

/**
 * Walk a loop statement (`ForStatement`, `WhileStatement`, or `DoWhileStatement`) for HttpContext roles.
 * Treats `WhileStatement` with `isPostTest === true` as `do...while` (executes at least once).
 * @param node Loop AST node
 * @param frame Active context scope frame
 * @param walk Recursive context walk callback
 */
function walkCtxLoopStatement(
  node: Node,
  frame: CtxScopeFrame,
  walk: (child: Node, childFrame: CtxScopeFrame) => void
): void {
  const loopNode = node as unknown as {
    init?: Node
    test?: Node
    update?: Node
    body?: Node
    isPostTest?: boolean
  }
  if (loopNode.init) walk(loopNode.init, frame)
  const isDoWhile = (node.type as string) === 'DoWhileStatement' || Boolean(loopNode.isPostTest)
  const bodyFrame = cloneCtxBranchFrame(frame)
  if (isDoWhile) {
    if (loopNode.body) walk(loopNode.body, bodyFrame)
    if (loopNode.test) walk(loopNode.test, bodyFrame)
    mergeCtxFrameList(frame, [bodyFrame], false)
    return
  }
  if (loopNode.test) walk(loopNode.test, bodyFrame)
  if (loopNode.body) walk(loopNode.body, bodyFrame)
  if (loopNode.update) walk(loopNode.update, bodyFrame)
  mergeCtxFrameList(frame, [bodyFrame], true)
}

/**
 * Walk a SwitchStatement for HttpContext roles with path-sensitive break capture and fallthrough.
 * @param node SwitchStatement AST node
 * @param frame Active context scope frame
 * @param walk Recursive context walk callback
 */
function walkCtxSwitchStatement(
  node: Node,
  frame: CtxScopeFrame,
  walk: (child: Node, childFrame: CtxScopeFrame) => void
): void {
  walkSwitchWithBreakCapture(node, frame, {
    clone: cloneCtxBranchFrame,
    createBlock: (parent) => createCtxScopeFrame(parent, false),
    getParent: (f) => f.parent,
    merge: mergeCtxFrameList,
    walkNormal: walk,
  })
}

/**
 * Walk a TryStatement for HttpContext roles with isolated try/catch states and post-merge finally.
 * @param node TryStatement AST node
 * @param frame Active context scope frame
 * @param walk Recursive context walk callback
 */
function walkCtxTryStatement(
  node: Node,
  frame: CtxScopeFrame,
  walk: (child: Node, childFrame: CtxScopeFrame) => void
): void {
  const tryNode = node as unknown as {
    body?: Node
    handlers?: Array<{ parameter?: Node; body?: Node }>
    finalizer?: Node
  }
  const tryFrame = cloneCtxBranchFrame(frame)
  if (tryNode.body) walk(tryNode.body, tryFrame)
  const handlers = tryNode.handlers || []
  if (handlers.length > 0) {
    const catchBase = cloneCtxBranchFrame(frame)
    mergeCtxFrameList(catchBase, [tryFrame], true)
    const branchFrames: CtxScopeFrame[] = [tryFrame]
    for (const handler of handlers) {
      const catchFrame = cloneCtxBranchFrame(catchBase)
      if (handler.parameter && isIdentifier(handler.parameter)) {
        catchFrame.bindings.set(handler.parameter.name, ROLE_NONE)
      }
      if (handler.body) walk(handler.body, catchFrame)
      branchFrames.push(catchFrame)
    }
    mergeCtxFrameList(frame, branchFrames, false)
  } else {
    mergeCtxFrameList(frame, [tryFrame], true)
  }
  if (tryNode.finalizer) walk(tryNode.finalizer, frame)
}

/**
 * Dispatch control-flow AST nodes (`If`, `Switch`, `Try`, loops) for HttpContext role tracking.
 * @param node Current AST node
 * @param frame Active context scope frame
 * @param walk Recursive context walk callback
 * @returns {boolean} True when the node was handled as a control-flow construct
 */
function dispatchCtxControlFlow(
  node: Node,
  frame: CtxScopeFrame,
  walk: (child: Node, childFrame: CtxScopeFrame) => void
): boolean {
  const nodeType: string = node.type
  if (nodeType === 'IfStatement') {
    walkCtxIfStatement(node, frame, walk)
    return true
  }
  if (nodeType === 'SwitchStatement') {
    walkCtxSwitchStatement(node, frame, walk)
    return true
  }
  if (nodeType === 'TryStatement') {
    walkCtxTryStatement(node, frame, walk)
    return true
  }
  if (nodeType === 'ForStatement' || nodeType === 'WhileStatement' || nodeType === 'DoWhileStatement') {
    walkCtxLoopStatement(node, frame, walk)
    return true
  }
  return false
}

/**
 * Dispatch traversal for a single AST node while tracking valid HttpContext role identifier spans.
 * @param node Current AST node
 * @param frame Active context scope frame
 * @param ctx Context walk state
 * @param walk Recursive context walk callback
 */
function dispatchCtxWalk(
  node: Node,
  frame: CtxScopeFrame,
  ctx: CtxWalkContext,
  walk: (child: Node, childFrame: CtxScopeFrame) => void
): void {
  const nodeType: string = node.type
  if (isIdentifier(node)) {
    recordCtxIdentifierIfValid(node, frame, ctx.validRootRoles)
    return
  }
  if (isMemberAccess(node)) {
    walk(node.object, frame)
    if (node.computed && node.property) walk(node.property, frame)
    return
  }
  if (nodeType === 'VariableDeclaration' || nodeType === 'AssignmentExpression') {
    walkCtxBindingNode(node as VariableDeclaration | AssignmentExpression, frame, walk)
    return
  }
  if (nodeType === 'Sequence') {
    walkCtxSequence(node, frame, walk)
    return
  }
  if (BLOCK_LIKE_NODES.has(nodeType)) {
    walkCtxBlock(node, frame, walk)
    return
  }
  if (isFunctionDefinition(node)) {
    walkNestedCtxFunction(node, frame, walk)
    return
  }
  if (dispatchCtxControlFlow(node, frame, walk)) {
    return
  }
  visitChildren(node, (child) => walk(child, frame))
}

/**
 * Recursively collect exact AST spans and role bitmasks of identifiers referring to live HttpContext bindings.
 * @param node Current AST node
 * @param frame Active context scope frame
 * @param ctx Context walk state
 * @param depth Current recursion depth
 */
function walkCtxNode(node: Node, frame: CtxScopeFrame, ctx: CtxWalkContext, depth = 0): void {
  if (depth > MAX_AST_WALK_DEPTH || ctx.activeNodes.has(node)) return
  ctx.activeNodes.add(node)
  const walk = (child: Node, childFrame: CtxScopeFrame): void => walkCtxNode(child, childFrame, ctx, depth + 1)
  try {
    dispatchCtxWalk(node, frame, ctx, walk)
  } finally {
    ctx.activeNodes.delete(node)
  }
}

/**
 * Compute exact AST spans and role bitmasks for all live `ctx`, `request`, and `params` identifiers in `handlerFn`.
 * Handles lowered `__tmpN__` destructured parameters, aliases, branch merges, shadowing, and reassignment.
 * @param handlerFn Handler FunctionDefinition node
 * @param param0Name Handler parameter 0 name (e.g., `ctx` or `__tmp5__`)
 * @returns {Map<string, number>} Map from identifier span key to role bitmask
 */
function collectValidCtxRootRoles(handlerFn: FunctionDefinition, param0Name: string): Map<string, CtxRoles> {
  const ctx: CtxWalkContext = { validRootRoles: new Map<string, CtxRoles>(), activeNodes: new Set<Node>() }
  if (!handlerFn.body) return ctx.validRootRoles
  const rootFrame = createCtxScopeFrame(null, true)
  rootFrame.bindings.set(param0Name, ROLE_CTX)
  for (const stmt of unwrapFunctionBodyStatements(handlerFn.body as Node)) {
    walkCtxNode(stmt, rootFrame, ctx)
  }
  return ctx.validRootRoles
}

/**
 * Build a deduplication key for an AdonisJS handler using normalized file path and exact 4-coord AST span.
 * @param filePath Handler source file path
 * @param fnNode Handler AST node
 * @param fallbackName Fallback handler name
 * @returns {string} Deduplication key string
 */
function buildHandlerDedupKey(filePath: string, fnNode: FunctionDefinition | undefined, fallbackName?: string): string {
  const normalized = normalizePath(filePath)
  const span = extractSpan(fnNode?.loc)
  if (span) {
    return `${normalized}::${formatSpanKey(span)}`
  }
  return `${normalized}::name:${fallbackName || fnNode?.name || ANONYMOUS_FUNC_NAME}`
}

/**
 * Look up the tracked HttpContext role bitmask for an identifier AST node in `handlerScope`.
 * @param idNode Identifier AST node
 * @param handlerScope Enclosing AdonisHandlerScope
 * @returns {number} Role bitmask (ROLE_NONE when untracked or missing span)
 */
function getScopedRootRole(idNode: Identifier, handlerScope: AdonisHandlerScope): CtxRoles {
  const rootSpan = extractSpan(idNode.loc)
  if (!rootSpan) return ROLE_NONE
  return handlerScope.validRootRoles.get(formatSpanKey(rootSpan)) ?? ROLE_NONE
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
 * Check whether a MemberAccess chain matches an AdonisJS HttpContext member source for the given role set.
 * @param chain Flattened access chain
 * @param roles Tracked role set for `chain.rootNode`
 * @returns {boolean} True when the member chain is an AdonisJS taint source
 */
function matchesAdonisMemberSourceByRole(chain: AccessChain, roles: CtxRoles): boolean {
  if (roles.ctx && matchesPrefixList(chain.segments, ADONIS_CTX_MEMBER_SOURCE_PREFIXES)) {
    return true
  }
  if (roles.request && matchesPrefixList(chain.segments, ADONIS_REQUEST_MEMBER_SOURCE_PREFIXES)) {
    return true
  }
  return roles.params && chain.segments.length >= 1
}

/**
 * Check whether a MemberAccess node matches an AdonisJS HttpContext member taint source on `param0Name`.
 * @param node AST node
 * @param param0Name Handler context parameter name
 * @returns {boolean} True if node is an AdonisJS context member taint source
 */
function isAdonisCtxMemberSource(node: Node | undefined, param0Name: string): boolean {
  if (!param0Name || !isMemberAccess(node)) return false
  const chain = extractAccessChain(node)
  if (!chain || chain.rootName !== param0Name) return false
  return matchesPrefixList(chain.segments, ADONIS_CTX_MEMBER_SOURCE_PREFIXES)
}

/**
 * Check whether a CallExpression invokes a tracked AdonisJS request source method.
 * Matches `<ctx>.request.<method>(...)` and `<requestAlias>.<method>(...)`.
 * @param call CallExpression AST node
 * @param handlerScope Enclosing AdonisHandlerScope
 * @returns {boolean} True when call is a verified AdonisJS request source method invocation
 */
function isAdonisRequestSourceCall(call: CallExpression, handlerScope: AdonisHandlerScope): boolean {
  if (!isMemberAccess(call.callee)) return false
  const methodName = getMemberPropertyName(call.callee.property, call.callee.computed)
  if (!methodName || !ADONIS_REQUEST_SOURCE_METHODS.has(methodName)) return false

  const receiver = call.callee.object
  if (isIdentifier(receiver)) {
    const roles = getScopedRootRole(receiver, handlerScope)
    return roles.request
  }
  if (isMemberAccess(receiver) && isIdentifier(receiver.object)) {
    const propName = getMemberPropertyName(receiver.property, receiver.computed)
    if (propName !== 'request') return false
    const roles = getScopedRootRole(receiver.object, handlerScope)
    return roles.ctx
  }
  return false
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
 * @param fnNode Optional resolved AST function node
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
 * Resolve a dotted or direct handler symbol from a module scope object.
 * @param modScope Module scope symbol
 * @param targetName Identifier or dotted member path
 * @returns {FuncSymbolLike | undefined} Matched function closure symbol or undefined
 */
function lookupHandlerInModuleScope(modScope: any, targetName: string): FuncSymbolLike | undefined {
  if (!modScope?.members) return undefined
  const direct = modScope.members.get(targetName)
  if (direct?.vtype === 'fclos') return direct
  if (!targetName.includes('.')) return undefined
  let cur = modScope
  for (const part of targetName.split('.')) {
    cur = cur?.members?.get(part)
    if (!cur) return undefined
  }
  return cur?.vtype === 'fclos' ? cur : undefined
}

/**
 * Build a FunctionValue closure bound to `parentScope` with a span-qualified unique `qid`.
 * @param sid Symbol name
 * @param fnNode Backing FunctionDefinition AST node
 * @param parentScope Lexical parent scope symbol
 * @param sourcefile Fallback source file path for QID generation
 * @returns {FuncSymbolLike} Initialized FunctionValue closure symbol
 */
function buildFunctionClosure(
  sid: string,
  fnNode: FunctionDefinition,
  parentScope: any,
  sourcefile: string
): FuncSymbolLike {
  const parentQid = parentScope.qid || normalizePath(sourcefile)
  const span = extractSpan(fnNode.loc)
  const spanSuffix = span ? `_${span.startLine}_${span.startCol}_${span.endLine}_${span.endCol}` : ''
  const closure = new FunctionValue(parentQid, {
    sid,
    qid: `${parentQid}.${sid}${spanSuffix}`,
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
 * Resolve or build the chained lexical parent scope for an unindexed inline handler.
 * @param handler Collected AdonisJS handler descriptor
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object owning the file
 * @param enclosingScopeCache Per-analysis cache mapping enclosing function AST node to synthesized Scoped frame
 * @returns {any} Lexical parent scope symbol or undefined
 */
function getOrCreateEnclosingScope(
  handler: AdonisCollectedHandler,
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
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object
 * @param handler Collected AdonisJS handler descriptor
 * @param fnNode Handler FunctionDefinition node
 * @param enclosingScopeCache Per-analysis cache of synthesized enclosing scopes
 * @returns {FuncSymbolLike | undefined} Resolved or synthesized function closure symbol
 */
function resolveFnNodeSymbol(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  handler: AdonisCollectedHandler,
  fnNode: FunctionDefinition,
  enclosingScopeCache: Map<FunctionDefinition, any>
): FuncSymbolLike | undefined {
  const exactMatch = findSymbolInFileIndex(funcsByFile, handler.sourcefile, fnNode)
  const modBaseScope = modSym?.parent ?? modSym
  const parentScope = getOrCreateEnclosingScope(handler, funcsByFile, modSym, enclosingScopeCache)
  if (
    exactMatch &&
    (handler.enclosingFnChain.length === 0 ||
      !isMissingEnclosingLocalHelper(parentScope, modBaseScope, exactMatch.parent))
  ) {
    return exactMatch
  }
  if (!parentScope) return exactMatch
  const sid = handler.handlerName || (fnNode.id as Identifier | undefined)?.name || fnNode.name || ANONYMOUS_FUNC_NAME
  return buildFunctionClosure(sid, fnNode, parentScope, handler.sourcefile)
}

/**
 * Resolve a named handler symbol from module scope or module exports.
 * @param modSym Module symbol object
 * @param targetName Identifier or dotted member path
 * @returns {FuncSymbolLike | undefined} Matched function closure symbol or undefined
 */
function lookupNamedHandlerSymbol(modSym: any, targetName: string | undefined): FuncSymbolLike | undefined {
  if (!targetName) return undefined
  const inScope = lookupHandlerInModuleScope(modSym?.parent, targetName)
  if (inScope) return inScope
  const exported = modSym?.members?.get?.(targetName)
  return exported?.vtype === 'fclos' ? exported : undefined
}

/**
 * Resolve a collected handler's function closure symbol, prioritizing exact AST/span matches.
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object
 * @param handler Collected AdonisJS handler descriptor
 * @param enclosingScopeCache Per-analysis cache of synthesized enclosing scopes
 * @returns {FuncSymbolLike | undefined} Resolved function closure symbol or undefined
 */
function resolveHandlerSymbol(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  handler: AdonisCollectedHandler,
  enclosingScopeCache: Map<FunctionDefinition, any>
): FuncSymbolLike | undefined {
  if (handler.fnNode) {
    return resolveFnNodeSymbol(funcsByFile, modSym, handler, handler.fnNode, enclosingScopeCache)
  }
  if (handler.skipModuleFallback) return undefined
  return (
    lookupNamedHandlerSymbol(modSym, handler.handlerName) ??
    findSymbolInFileIndex(funcsByFile, handler.sourcefile, handler.fnNode)
  )
}

/**
 * Check whether an AST node is directly the callee of an enclosing CallExpression.
 * Prevents double-tainting method callees such as `request.headers` in `request.headers()`.
 * @param node Candidate MemberAccess AST node
 * @returns {boolean} True when node is the callee of a CallExpression
 */
function isCallCallee(node: Node): boolean {
  const { parent } = node as unknown as { parent?: Node }
  return Boolean(parent && isCallExpression(parent) && parent.callee === node)
}

/**
 * JavaScript/TypeScript AdonisJS (v5/v6) HTTP framework taint analysis checker.
 *
 * Supported contract and boundaries:
 * - Router imports: v6 ESM default import from `@adonisjs/core/services/router` and v5 ESM default
 *   import from `@ioc:Adonis/Core/Route`. Transpiled CJS interop requires explicit `.default` access;
 *   bare `require(...)` namespace objects and unbound destructured route methods (`get`, `post`, etc.)
 *   are rejected because AdonisJS router services do not export standalone route functions.
 * - Route registration: `get`, `post`, `put`, `patch`, `delete`, `any` (handler at arg 1),
 *   `route(path, methods, handler)` (handler at arg 2), and static/template/variable paths.
 *   `group(cb)` and chained `.prefix()` / `.middleware()` modifiers are handled via whole-file
 *   static candidate discovery (chained modifiers do not block collecting route calls inside `cb`;
 *   route registration calls inside uncalled local helper functions are also treated as candidates).
 * - Controller bindings: supports same-file `ControllerClass` tuple bindings `[UsersController, 'store']`.
 *   Cross-file controllers, dynamic `import()` lazy controllers, and string `'Controller.method'`
 *   bindings are outside the scope of this checker.
 * - Taint sources: 22 `ctx.request` methods (`input`, `qs`, `body`, `all`, `only`, `except`, `param`,
 *   `params`, `header`, `headers`, `cookie`, `plainCookie`, `encryptedCookie`, `cookiesList`, `raw`,
 *   `url`, `completeUrl`, `ip`, `ips`, `file`, `files`, `allFiles`), direct `ctx.params` / `ctx.params.*`,
 *   and narrowed raw request inputs on `ctx.request.request`: standard Node.js `IncomingMessage` fields
 *   (`url`, `headers`, `rawHeaders`, `trailers`, `rawTrailers`) plus optional framework/middleware-extended
 *   fields (`originalUrl`, `body`, not guaranteed by bare Node.js `IncomingMessage`). Bare `ctx.request.headers`
 *   function references and non-input raw request metadata (`socket`, `httpVersion`, `complete`, etc.) are excluded.
 * - Reuses sink matching and finding construction from `ExpressTaintChecker` with tag `ADONIS_INPUT`.
 */
class AdonisTaintChecker extends ExpressTaintChecker {
  static readonly CHECKER_ID_ADONIS = CHECKER_ID_ADONIS

  static readonly TAINT_TAG_NAME_ADONIS = TAINT_TAG_NAME_ADONIS

  static readonly ADONIS_REQUEST_SOURCE_METHODS = ADONIS_REQUEST_SOURCE_METHODS

  static readonly collectAdonisHandlersFromAst = collectAdonisHandlersFromAst

  static readonly isAdonisCtxMemberSource = isAdonisCtxMemberSource

  static readonly extractAccessChain = extractAccessChain

  static readonly getParam0Name = getParam0Name

  static readonly collectValidCtxRootRoles = collectValidCtxRootRoles

  static readonly analyzeCaseBodyExit = analyzeCaseBodyExit

  static readonly hasSwitchBreak = hasSwitchBreak

  readonly handlerScopesByFile: Map<string, AdonisHandlerScope[]>

  private readonly seenHandlerKeys: Set<string>

  /**
   * Initialize AdonisJS taint checker with `taint_flow_adonis_input` and `ADONIS_INPUT`.
   * @param resultManager Result manager instance
   */
  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID_ADONIS, TAINT_TAG_NAME_ADONIS)
    this.handlerScopesByFile = new Map<string, AdonisHandlerScope[]>()
    this.seenHandlerKeys = new Set<string>()
  }

  /**
   * Collect AdonisJS entrypoints at analysis start and append them to the analyzer queue idempotently.
   * Removes previously registered entries from this checker instance before re-collecting so repeated
   * calls against the same analyzer do not duplicate entrypoints.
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
    this.prepareEntryPoints(analyzer, analyzer.topScope, analyzer.fileManager)
    if (this.entryPoints.length > 0) {
      analyzer.entryPoints.push(...this.entryPoints)
    }
  }

  /**
   * Disabled to avoid applying unscoped global rules outside AdonisJS handlers.
   */
  triggerAtIdentifier(): void {
    // AdonisJS taint sources are strictly scoped via triggerAtMemberAccess and triggerAtFunctionCallAfter.
  }

  /**
   * Discover AdonisJS route handlers across all parsed files in `fileManager`.
   * @param analyzer JavaScript analyzer instance
   * @param topScope Analyzer top-level scope
   * @param fileManager Analyzer file manager map
   */
  prepareEntryPoints(analyzer: any, topScope: any, fileManager: any): void {
    if (config.entryPointMode === 'ONLY_CUSTOM' || !fileManager || typeof fileManager !== 'object') {
      return
    }
    logger.info('YASA collecting adonis source and entrypoint...')
    const funcsByFile = buildFuncsByFileIndex(analyzer)

    for (const filePath of Object.getOwnPropertyNames(fileManager)) {
      try {
        this.collectEntryPointsForFile(filePath, fileManager[filePath], analyzer, topScope, funcsByFile)
      } catch (e: any) {
        handleException(
          e,
          '[adonis-taint-checker] An error occurred while collecting adonis entrypoints',
          '[adonis-taint-checker] An error occurred while collecting adonis entrypoints'
        )
      }
    }
  }

  /**
   * Collect and register AdonisJS entrypoints and scoped taint ranges for a single file.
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
    const { handlers } = collectAdonisHandlersFromAst(astNode, sourcefile)
    if (handlers.length === 0) return

    const modSym = topScope?.context?.modules?.members?.get?.(filePath)
    const enclosingScopeCache = new Map<FunctionDefinition, any>()
    for (const handler of handlers) {
      this.processCollectedHandler(handler, sourcefile, funcsByFile, modSym, enclosingScopeCache)
    }
  }

  /**
   * Resolve, deduplicate, and register a single collected AdonisJS route handler.
   * @param handler Collected AdonisJS handler descriptor
   * @param sourcefile Fallback source file path for the compile unit
   * @param funcsByFile Pre-indexed function symbols grouped by normalized file path
   * @param modSym Module symbol owning the file
   * @param enclosingScopeCache Per-analysis cache of synthesized enclosing scopes
   */
  private processCollectedHandler(
    handler: AdonisCollectedHandler,
    sourcefile: string,
    funcsByFile: Map<string, FuncSymbolLike[]>,
    modSym: any,
    enclosingScopeCache: Map<FunctionDefinition, any>
  ): void {
    const fclos = resolveHandlerSymbol(funcsByFile, modSym, handler, enclosingScopeCache)
    if (!fclos || fclos.vtype !== 'fclos') return

    const resolvedFnNode = handler.fnNode || fclos.ast?.node
    const handlerFile = getSourcefile(resolvedFnNode) || handler.sourcefile || sourcefile
    const dedupKey = buildHandlerDedupKey(handlerFile, resolvedFnNode, handler.handlerName)
    if (this.seenHandlerKeys.has(dedupKey)) return

    const scopeEntry = this.registerHandlerScope(handlerFile, handler, resolvedFnNode)
    if (!scopeEntry) return
    this.seenHandlerKeys.add(dedupKey)
    this.registerEntryPoint(handlerFile, handler, resolvedFnNode, fclos, modSym)
  }

  /**
   * Record a verified AdonisJS handler's exact 4-coord span and flow-sensitive HttpContext role spans.
   * @param handlerFile Handler source file path
   * @param handler Collected AdonisJS handler descriptor
   * @param resolvedFnNode Handler AST node
   * @returns {AdonisHandlerScope | undefined} Registered scope entry or undefined when incomplete
   */
  private registerHandlerScope(
    handlerFile: string,
    handler: AdonisCollectedHandler,
    resolvedFnNode: FunctionDefinition | undefined
  ): AdonisHandlerScope | undefined {
    const param0Name = getParam0Name(resolvedFnNode)
    const span = extractSpan(resolvedFnNode?.loc)
    if (!param0Name || !resolvedFnNode || !span) return undefined

    const validRootRoles = collectValidCtxRootRoles(resolvedFnNode, param0Name)
    const normalizedFilePath = normalizePath(handlerFile)
    const scopeEntry: AdonisHandlerScope = {
      filePath: handlerFile,
      normalizedFilePath,
      functionName: handler.handlerName || resolvedFnNode.name || ANONYMOUS_FUNC_NAME,
      param0Name,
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
   * Create and append a function-call EntryPoint for a verified AdonisJS handler symbol.
   * @param handlerFile Handler source file path
   * @param handler Collected AdonisJS handler descriptor
   * @param resolvedFnNode Handler AST node
   * @param fclos Verified function closure symbol
   * @param modSym Module symbol fallback for scopeVal
   */
  private registerEntryPoint(
    handlerFile: string,
    handler: AdonisCollectedHandler,
    resolvedFnNode: FunctionDefinition | undefined,
    fclos: FuncSymbolLike,
    modSym: any
  ): void {
    const entryPoint = new EntryPoint(constValue.ENGIN_START_FUNCALL)
    entryPoint.scopeVal = fclos.parent ?? modSym?.parent ?? modSym
    entryPoint.argValues = []
    entryPoint.functionName = handler.handlerName || resolvedFnNode?.name || ANONYMOUS_FUNC_NAME
    entryPoint.filePath = handlerFile
    entryPoint.attribute = 'HTTP'
    entryPoint.framework = 'adonis'
    entryPoint.funcLocStart = resolvedFnNode?.loc?.start?.line
    entryPoint.funcLocEnd = resolvedFnNode?.loc?.end?.line
    entryPoint.entryPointSymVal = fclos
    this.entryPoints.push(entryPoint)
  }

  /**
   * Locate the innermost registered AdonisJS handler scope enclosing `node`.
   * Fails closed when location metadata is missing.
   * @param node AST node under evaluation
   * @returns {AdonisHandlerScope | undefined} Matching AdonisHandlerScope or undefined
   */
  private findMatchingHandlerScope(node: BaseNode | undefined): AdonisHandlerScope | undefined {
    const normalizedFile = normalizePath(getSourcefile(node))
    const nodeSpan = extractSpan(node?.loc)
    if (!normalizedFile || !nodeSpan) return undefined

    const scopes = this.handlerScopesByFile.get(normalizedFile)
    if (!scopes || scopes.length === 0) return undefined

    let best: AdonisHandlerScope | undefined
    for (const hs of scopes) {
      if (!isSpanWithin(nodeSpan, hs.span)) continue
      if (!best || compareSpanSize(hs.span, best.span) < 0) {
        best = hs
      }
    }
    return best
  }

  /**
   * Mark `ADONIS_INPUT` taint on direct HttpContext member accesses inside registered handler scopes.
   * Covers `ctx.params`, `ctx.request.request`, `ctx.request.headers`, and aliased/destructured equivalents.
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
    if (hasAnyRole(roles) && matchesAdonisMemberSourceByRole(chain, roles)) {
      IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_NAME_ADONIS })
    }
  }

  /**
   * Mark `ADONIS_INPUT` taint on return values of verified AdonisJS `request.*(...)` source method calls.
   * @param analyzer Analyzer instance
   * @param scope Execution scope
   * @param node CallExpression AST node
   * @param state Execution state
   * @param info Trigger payload containing `fclos` and `ret`
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    if (config.analyzer !== 'JavaScriptAnalyzer' || config.entryPointMode === 'ONLY_CUSTOM' || !info?.ret?.taint) {
      return
    }
    if (!isCallExpression(node) || !extractSpan(node.loc)) return
    const handlerScope = this.findMatchingHandlerScope(node)
    if (!handlerScope) return
    if (isAdonisRequestSourceCall(node, handlerScope)) {
      IntroduceTaint.markTaintSource(info.ret, { path: node, kind: TAINT_TAG_NAME_ADONIS })
    }
  }
}

export = AdonisTaintChecker
