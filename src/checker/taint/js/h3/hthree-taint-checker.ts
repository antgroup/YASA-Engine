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
const constValue = require('../../../../util/constant')
const config = require('../../../../config')
const { handleException } = require('../../../../engine/analyzer/common/exception-handler')
const logger = require('../../../../util/logger')(__filename)
const { FunctionValue } = require('../../../../engine/analyzer/common/value/function')
const { Scoped } = require('../../../../engine/analyzer/common/value/scoped')
const ExpressTaintChecker = require('../express/express-taint-checker')

const CHECKER_ID_H3 = 'taint_flow_h3_input'
const TAINT_TAG_NAME_H3 = 'H3_INPUT'
const ANONYMOUS_FUNC_NAME = '<anonymous>'

const KIND_TEMP_IMPORT = 'temp-import'
const KIND_H3_STAR = 'h3-star'
const KIND_H3_CREATE_APP = 'h3-create-app'
const KIND_H3_CREATE_ROUTER = 'h3-create-router'
const KIND_H3_EVENT_HANDLER = 'h3-event-handler'
const KIND_H3_SOURCE_HELPER = 'h3-source-helper'
const KIND_H3_NODE_MIDDLEWARE = 'h3-node-middleware'
const KIND_H3_APP = 'h3-app'
const KIND_H3_ROUTER = 'h3-router'
const KIND_H3_HANDLER = 'h3-handler'

const H3_MODULES = new Set(['h3'])
const METHOD_USE = 'use'
const PROP_HANDLER = 'handler'
const H3_ROUTER_HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options'])
const H3_ROUTER_METHODS = new Set([...H3_ROUTER_HTTP_METHODS, METHOD_USE])
const H3_OBJECT_HANDLER_KEYS = new Set(['handler', 'onRequest', 'onBeforeResponse'])
const H3_EVENT_HANDLER_FACTORIES = new Set(['defineEventHandler', 'eventHandler'])
const H3_SOURCE_HELPERS = new Set([
  'getQuery',
  'readBody',
  'readRawBody',
  'readMultipartFormData',
  'readFormData',
  'getRouterParam',
  'getRouterParams',
  'getValidatedQuery',
  'readValidatedBody',
  'getHeader',
  'getHeaders',
  'getRequestHeader',
  'getRequestHeaders',
  'getCookie',
  'parseCookies',
  'getRequestURL',
  'getRequestPath',
  'getRequestIP',
])

const H3_EVENT_MEMBER_SOURCE_PREFIXES = ['node.req.url', 'node.req.headers', 'path', 'headers', 'context.params']

const AST_SKIP_KEYS = new Set(['parent', 'loc', '_meta', 'tokens', 'comments'])
const MAX_AST_WALK_DEPTH = 200

type BindingKind =
  | typeof KIND_TEMP_IMPORT
  | typeof KIND_H3_STAR
  | typeof KIND_H3_CREATE_APP
  | typeof KIND_H3_CREATE_ROUTER
  | typeof KIND_H3_EVENT_HANDLER
  | typeof KIND_H3_SOURCE_HELPER
  | typeof KIND_H3_NODE_MIDDLEWARE
  | typeof KIND_H3_APP
  | typeof KIND_H3_ROUTER
  | typeof KIND_H3_HANDLER
  | 'function'
  | 'other'

interface LexicalBinding {
  kind: BindingKind
  moduleSpec?: string
  helperName?: string
  fnNode?: FunctionDefinition
  enclosingFnChain?: FunctionDefinition[]
}

interface ScopeFrame {
  parent: ScopeFrame | null
  bindings: Map<string, LexicalBinding>
  isFunctionBoundary: boolean
}

interface EventScopeFrame {
  parent: EventScopeFrame | null
  bindings: Map<string, boolean>
  isFunctionBoundary: boolean
}

interface AstSpan {
  startLine: number
  startCol: number
  endLine: number
  endCol: number
}

interface TempAliasRange {
  aliasName: string
  span: AstSpan
}

interface H3HandlerScope {
  filePath: string
  normalizedFilePath: string
  functionName: string
  param0Name: string
  span: AstSpan
  shadowedFnSpans: AstSpan[]
  destructuredAliases: TempAliasRange[]
  validEventRootSpans?: Set<string>
  fnNode: FunctionDefinition
}

interface H3CollectedHandler {
  fnNode?: FunctionDefinition
  enclosingFnChain: FunctionDefinition[]
  handlerName?: string
  handlerNode: Node
  method: string
  sourcefile: string
  skipModuleFallback?: boolean
}

interface H3CollectedFileResult {
  handlers: H3CollectedHandler[]
  verifiedHelperCalls: Map<string, string>
}

interface AccessChain {
  rootName: string
  rootNode: Identifier
  segments: string[]
}

interface CollectionState {
  hasH3Import: boolean
  handlers: H3CollectedHandler[]
  verifiedHelperCalls: Map<string, string>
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
 * Check whether a module specifier refers to `h3`.
 * @param spec Module specifier string
 * @returns {boolean} True for `h3`
 */
function isH3Module(spec: string | undefined): spec is string {
  return Boolean(spec && H3_MODULES.has(spec))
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
 * Check whether an AST node is a string or regex literal.
 * @param node AST node
 * @returns {boolean} True if node is a string or regex literal
 */
function isStringOrRegexLiteral(node: Node | undefined): boolean {
  if (!node || node.type !== 'Literal') return false
  const lit = node as unknown as { value?: unknown; literalType?: string }
  return typeof lit.value === 'string' || lit.literalType === 'regex' || lit.value instanceof RegExp
}

/**
 * Check whether an AST node is a string-concatenation or template-literal path expression.
 * @param node AST node
 * @returns {boolean} True for `+` BinaryExpression or TemplateLiteral nodes
 */
function isPathExpressionLike(node: Node | undefined): boolean {
  if (!node) return false
  const nodeType: string = node.type
  if (isStringOrRegexLiteral(node) || nodeType === 'TemplateLiteral') return true
  return nodeType === 'BinaryExpression' && (node as unknown as { operator?: string }).operator === '+'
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
 * @returns {boolean} True when a local scope (below module root) binds `name`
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
 * Extract a complete (startLine, startCol, endLine, endCol) AST span.
 * Fails closed by returning undefined if any coordinate is missing.
 * @param loc AST node location object
 * @returns {AstSpan | undefined} Complete AstSpan or undefined
 */
function extractSpan(loc: BaseNode['loc'] | undefined): AstSpan | undefined {
  const startLine = loc?.start?.line
  const startCol = loc?.start?.column
  const endLine = loc?.end?.line
  const endCol = loc?.end?.column
  if (
    typeof startLine !== 'number' ||
    typeof startCol !== 'number' ||
    typeof endLine !== 'number' ||
    typeof endCol !== 'number'
  ) {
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
 * Extract the static property key name from an ObjectProperty key node.
 * @param keyNode Property key AST node
 * @returns {string | undefined} Property key name if statically known
 */
function getObjectKeyName(keyNode: Node | undefined): string | undefined {
  if (isIdentifier(keyNode)) return keyNode.name
  return getStringLiteralValue(keyNode)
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
 * Check whether a node is a non-array options object literal.
 * @param node Candidate AST node
 * @returns {boolean} True for plain ObjectExpression nodes
 */
function isOptionsObjectArg(node: Node | undefined): boolean {
  return Boolean(node && node.type === 'ObjectExpression' && !isArrayLikeNode(node))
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
    if (isIdentifier(current.property)) {
      segments.unshift(current.property.name)
    } else if (current.property?.type === 'Literal') {
      const lit = current.property as unknown as { value?: unknown }
      segments.unshift(String(lit.value ?? '*'))
    } else {
      segments.unshift('*')
    }
    current = current.object
  }
  if (!isIdentifier(current)) return undefined
  return { rootName: current.name, rootNode: current, segments }
}

/**
 * Classify a named export imported from the `h3` module.
 * @param exportName Exported member name from `h3`
 * @param moduleSpec Module specifier string
 * @returns {LexicalBinding} Lexical binding describing the imported symbol
 */
function classifyH3ExportBinding(exportName: string, moduleSpec: string): LexicalBinding {
  if (exportName === 'createApp') return { kind: KIND_H3_CREATE_APP, moduleSpec }
  if (exportName === 'createRouter') return { kind: KIND_H3_CREATE_ROUTER, moduleSpec }
  if (H3_EVENT_HANDLER_FACTORIES.has(exportName)) return { kind: KIND_H3_EVENT_HANDLER, moduleSpec }
  if (exportName === 'fromNodeMiddleware') return { kind: KIND_H3_NODE_MIDDLEWARE, moduleSpec }
  if (H3_SOURCE_HELPERS.has(exportName)) {
    return { kind: KIND_H3_SOURCE_HELPER, moduleSpec, helperName: exportName }
  }
  return { kind: 'other' }
}

/**
 * Resolve the module specifier if a member-access root refers to an `h3` import.
 * @param objNode Object node of MemberAccess
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {string | undefined} Module specifier when rooted at `h3`
 */
function getH3ImportRootSpec(objNode: Node | undefined, scope: ScopeFrame, state: CollectionState): string | undefined {
  if (isIdentifier(objNode)) {
    const objBinding = lookupBinding(scope, objNode.name)
    const isImportRoot = objBinding?.kind === KIND_TEMP_IMPORT || objBinding?.kind === KIND_H3_STAR
    return isImportRoot && objBinding?.moduleSpec ? objBinding.moduleSpec : undefined
  }
  const directMod = getImportModuleSpecifier(objNode, scope)
  if (isH3Module(directMod)) {
    state.hasH3Import = true
    return directMod
  }
  return undefined
}

/**
 * Resolve the lexical binding kind of a call callee against `h3` imports.
 * @param callee Callee AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {LexicalBinding | undefined} Resolved `h3` export binding if matched
 */
function resolveH3CalleeBinding(
  callee: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState
): LexicalBinding | undefined {
  if (isIdentifier(callee)) {
    return lookupBinding(scope, callee.name)
  }
  if (isMemberAccess(callee) && isIdentifier(callee.property)) {
    const modSpec = getH3ImportRootSpec(callee.object, scope, state)
    if (modSpec) {
      return classifyH3ExportBinding(callee.property.name, modSpec)
    }
  }
  return undefined
}

/**
 * Check whether a call expression matches the constructor or a chainable method for `targetKind`.
 * @param call CallExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param targetKind Expected instance kind (`h3-app` or `h3-router`)
 * @returns {'match' | 'chain' | 'none'} Match result for instance receiver traversal
 */
function classifyH3ReceiverCall(
  call: CallExpression,
  scope: ScopeFrame,
  state: CollectionState,
  targetKind: typeof KIND_H3_APP | typeof KIND_H3_ROUTER
): 'match' | 'chain' | 'none' {
  const calleeBinding = resolveH3CalleeBinding(call.callee, scope, state)
  const expectedFactory = targetKind === KIND_H3_APP ? KIND_H3_CREATE_APP : KIND_H3_CREATE_ROUTER
  if (calleeBinding?.kind === expectedFactory) return 'match'
  if (!isMemberAccess(call.callee) || !isIdentifier(call.callee.property)) return 'none'
  const methodName = call.callee.property.name
  const isChainable = targetKind === KIND_H3_APP ? methodName === METHOD_USE : H3_ROUTER_METHODS.has(methodName)
  return isChainable ? 'chain' : 'none'
}

/**
 * Check whether an AST node evaluates to an `h3` app or router instance in the active scope.
 * Unwraps chainable `.use()` and router HTTP method calls.
 * @param node Receiver or expression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param targetKind Expected instance kind (`h3-app` or `h3-router`)
 * @returns {boolean} True when node evaluates to the requested `h3` instance kind
 */
function isH3InstanceReceiver(
  node: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState,
  targetKind: typeof KIND_H3_APP | typeof KIND_H3_ROUTER
): boolean {
  const visited = new Set<Node>()
  let cur = node
  while (cur && !visited.has(cur)) {
    visited.add(cur)
    if (isIdentifier(cur)) return lookupBinding(scope, cur.name)?.kind === targetKind
    if (!isCallExpression(cur)) return false
    const callKind = classifyH3ReceiverCall(cur, scope, state, targetKind)
    if (callKind === 'match') return true
    if (callKind === 'none') return false
    cur = (cur.callee as MemberAccess).object
  }
  return false
}

/**
 * Classify a direct require/import binding for `h3`.
 * @param targetName Variable name being bound
 * @param modSpec Imported module specifier
 * @param state File-level collection state
 * @returns {LexicalBinding} Lexical binding for the import
 */
function classifyImportBinding(targetName: string, modSpec: string, state: CollectionState): LexicalBinding {
  if (!isH3Module(modSpec)) return { kind: 'other' }
  state.hasH3Import = true
  if (isTempVarName(targetName)) {
    return { kind: KIND_TEMP_IMPORT, moduleSpec: modSpec }
  }
  return { kind: KIND_H3_STAR, moduleSpec: modSpec }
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
  if (existing.kind === KIND_TEMP_IMPORT && existing.moduleSpec) {
    return { kind: KIND_H3_STAR, moduleSpec: existing.moduleSpec }
  }
  return { ...existing }
}

/**
 * Classify a call expression RHS for `createApp()`, `createRouter()`, or `defineEventHandler(...)`.
 * @param init CallExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {LexicalBinding} Classified binding for the call return value
 */
function classifyCallInitBinding(init: CallExpression, scope: ScopeFrame, state: CollectionState): LexicalBinding {
  if (isH3InstanceReceiver(init, scope, state, KIND_H3_APP)) {
    return { kind: KIND_H3_APP }
  }
  if (isH3InstanceReceiver(init, scope, state, KIND_H3_ROUTER)) {
    return { kind: KIND_H3_ROUTER }
  }
  const calleeBinding = resolveH3CalleeBinding(init.callee, scope, state)
  if (calleeBinding?.kind === KIND_H3_EVENT_HANDLER) {
    return { kind: KIND_H3_HANDLER }
  }
  return { kind: 'other' }
}

/**
 * Classify the RHS expression of a binding inside the active lexical scope.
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
  if (isMemberAccess(init) && isIdentifier(init.property)) {
    const modSpec = getH3ImportRootSpec(init.object, scope, state)
    if (modSpec) return classifyH3ExportBinding(init.property.name, modSpec)
  }
  if (isIdentifier(init)) return classifyAliasBinding(init.name, scope)
  if (isFunctionDefinition(init)) {
    return { kind: 'function', fnNode: init, enclosingFnChain: [...state.enclosingFnStack] }
  }
  if (isCallExpression(init)) return classifyCallInitBinding(init, scope, state)
  return { kind: 'other' }
}

/**
 * Hoist direct named FunctionDefinition declarations inside a statement list into the given scope.
 * @param stmts Statement list belonging to the current block or CompileUnit
 * @param scope Active lexical scope frame
 * @param enclosingFnChain Enclosing function chain at declaration site
 */
function hoistNamedFunctions(stmts: Node[], scope: ScopeFrame, enclosingFnChain: FunctionDefinition[]): void {
  for (const stmt of stmts) {
    if (isFunctionDefinition(stmt) && isIdentifier(stmt.id as Node | undefined)) {
      scope.bindings.set((stmt.id as Identifier).name, {
        kind: 'function',
        fnNode: stmt,
        enclosingFnChain: [...enclosingFnChain],
      })
    }
  }
}

/**
 * Check whether a member access references `router.handler` on a verified `h3` router.
 * @param arg Candidate handler argument AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {boolean} True when node is `<h3Router>.handler`
 */
function isRouterHandlerRef(arg: MemberAccess, scope: ScopeFrame, state: CollectionState): boolean {
  return (
    isIdentifier(arg.property) &&
    arg.property.name === PROP_HANDLER &&
    isH3InstanceReceiver(arg.object, scope, state, KIND_H3_ROUTER)
  )
}

/**
 * Check whether an argument statically represents a handler function or wrapped `h3` handler.
 * @param arg Argument AST node
 * @param scope Active lexical scope
 * @returns {boolean} True when argument is a function, known function binding, or wrapped handler
 */
function isKnownHandlerArg(arg: Node | undefined, scope: ScopeFrame): boolean {
  if (!arg) return false
  if (isFunctionDefinition(arg)) return true
  if (isIdentifier(arg)) {
    const binding = lookupBinding(scope, arg.name)
    return binding?.kind === 'function' || binding?.kind === KIND_H3_HANDLER
  }
  return false
}

/**
 * Select the handler argument slot for `app.use(...)` or `router.use(...)`.
 * Handles `use(handler)`, `use(path, handler)`, `use(handler, options)`, and `use(path, handler, options)`.
 * @param args Call argument list
 * @param scope Active lexical scope
 * @returns {Node | undefined} Candidate handler AST node
 */
function selectUseHandlerArg(args: Node[], scope: ScopeFrame): Node | undefined {
  if (args.length === 1) return args[0]
  if (args.length >= 3) return args[1]
  if (isOptionsObjectArg(args[1])) return args[0]
  if (isPathExpressionLike(args[0])) return args[1]
  if (isKnownHandlerArg(args[0], scope) && !isKnownHandlerArg(args[1], scope)) return args[0]
  return args[1]
}

/**
 * Record an identifier handler reference if it is not shadowed by a non-function binding
 * or already registered via `defineEventHandler(...)`.
 * Uses the binding's declaration-site `enclosingFnChain` when available.
 * @param arg Identifier AST node
 * @param method Registration method name
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordIdentifierHandler(arg: Identifier, method: string, scope: ScopeFrame, state: CollectionState): void {
  const binding = lookupBinding(scope, arg.name)
  if (binding && binding.kind !== 'function') return
  const enclosingFnChain = binding?.enclosingFnChain ? [...binding.enclosingFnChain] : [...state.enclosingFnStack]
  state.handlers.push({
    fnNode: binding?.fnNode,
    enclosingFnChain,
    handlerName: arg.name,
    handlerNode: arg,
    method,
    sourcefile: getSourcefile(binding?.fnNode) || state.fileSource,
  })
}

/**
 * Record a single non-array handler AST node (function definition, identifier, or member access).
 * @param arg Handler argument AST node
 * @param method Registration method name
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordSingleHandlerNode(arg: Node, method: string, scope: ScopeFrame, state: CollectionState): void {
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
  if (isMemberAccess(arg) && !isRouterHandlerRef(arg, scope, state)) {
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
 * Record a handler argument (or an array of handlers) for `app.use` / `router.<method>` / `defineEventHandler`.
 * Skips literals, call expressions (e.g., nested `defineEventHandler(...)` handled directly during walk),
 * and plain options objects. Includes depth and visited guards for nested/cyclic array nodes.
 * @param arg Handler argument AST node
 * @param method Registration method name
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param depth Current recursion depth for nested arrays
 * @param visited Active array nodes along the current recursion path
 */
function recordHandlerArg(
  arg: Node | undefined,
  method: string,
  scope: ScopeFrame,
  state: CollectionState,
  depth = 0,
  visited = new Set<Node>()
): void {
  if (!arg || isStringOrRegexLiteral(arg) || isCallExpression(arg)) return
  if (isOptionsObjectArg(arg)) return
  if (isArrayLikeNode(arg)) {
    if (depth > MAX_AST_WALK_DEPTH || visited.has(arg)) return
    visited.add(arg)
    try {
      for (const elem of getArrayLikeElements(arg)) {
        recordHandlerArg(elem, method, scope, state, depth + 1, visited)
      }
    } finally {
      visited.delete(arg)
    }
    return
  }
  recordSingleHandlerNode(arg, method, scope, state)
}

/**
 * Record handlers from h3 object-syntax `defineEventHandler({ onRequest, onBeforeResponse, handler })`.
 * @param objNode ObjectExpression AST node
 * @param method Wrapper name (`defineEventHandler` or `eventHandler`)
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordObjectEventHandlers(objNode: Node, method: string, scope: ScopeFrame, state: CollectionState): void {
  for (const prop of getObjectProperties(objNode)) {
    const keyName = getObjectKeyName(prop.key)
    if (!keyName || !H3_OBJECT_HANDLER_KEYS.has(keyName) || !prop.value) continue
    recordHandlerArg(prop.value, `${method}.${keyName}`, scope, state)
  }
}

/**
 * Record a verified `h3` source helper call span for exact matching during `triggerAtFunctionCallAfter`.
 * @param call CallExpression AST node
 * @param helperName Canonical `h3` helper function name
 * @param state File-level collection state
 */
function recordVerifiedHelperCall(call: CallExpression, helperName: string, state: CollectionState): void {
  const span = extractSpan(call.loc)
  if (!span) return
  state.verifiedHelperCalls.set(formatSpanKey(span), helperName)
}

/**
 * Inspect an `app.use(...)` or `router.<method>(...)` call and record its handler argument(s).
 * @param callee MemberAccess callee node
 * @param args Call argument AST nodes
 * @param methodName Member method name
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function inspectInstanceMethodCall(
  callee: MemberAccess,
  args: Node[],
  methodName: string,
  scope: ScopeFrame,
  state: CollectionState
): void {
  if (args.length === 0) return
  const isAppUse = methodName === METHOD_USE && isH3InstanceReceiver(callee.object, scope, state, KIND_H3_APP)
  const isRouterMethod =
    H3_ROUTER_METHODS.has(methodName) && isH3InstanceReceiver(callee.object, scope, state, KIND_H3_ROUTER)
  if (!isAppUse && !isRouterMethod) return
  const handlerArg =
    isRouterMethod && H3_ROUTER_HTTP_METHODS.has(methodName) ? args[1] : selectUseHandlerArg(args, scope)
  recordHandlerArg(handlerArg, methodName, scope, state)
}

/**
 * Inspect a CallExpression for `h3` imports, `defineEventHandler`/`eventHandler` registrations,
 * `app.use(...)` / `router.<method>(...)` registrations, and verified `h3` source helper calls.
 * @param call CallExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function inspectCallExpression(call: CallExpression, scope: ScopeFrame, state: CollectionState): void {
  if (isH3Module(getImportModuleSpecifier(call, scope))) {
    state.hasH3Import = true
  }
  const calleeBinding = resolveH3CalleeBinding(call.callee, scope, state)
  if (calleeBinding?.kind === KIND_H3_EVENT_HANDLER) {
    const firstArg = call.arguments?.[0]
    const methodLabel = isIdentifier(call.callee) ? call.callee.name : 'defineEventHandler'
    if (isOptionsObjectArg(firstArg)) {
      recordObjectEventHandlers(firstArg as Node, methodLabel, scope, state)
    } else {
      recordHandlerArg(firstArg, methodLabel, scope, state)
    }
    return
  }
  if (calleeBinding?.kind === KIND_H3_SOURCE_HELPER && calleeBinding.helperName) {
    recordVerifiedHelperCall(call, calleeBinding.helperName, state)
    return
  }
  if (isMemberAccess(call.callee) && isIdentifier(call.callee.property)) {
    inspectInstanceMethodCall(call.callee, call.arguments || [], call.callee.property.name, scope, state)
  }
}

/**
 * Handle an ImportExpression node inside the active lexical scope.
 * @param imp ImportExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function handleImportNode(imp: ImportExpression, scope: ScopeFrame, state: CollectionState): void {
  const modSpec = getStringLiteralValue(imp.from as Node | undefined)
  if (!isH3Module(modSpec)) return
  state.hasH3Import = true
  if (isIdentifier(imp.local as Node | undefined)) {
    scope.bindings.set((imp.local as Identifier).name, { kind: KIND_H3_STAR, moduleSpec: modSpec })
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
 * Walk a CompileUnit or ScopedStatement body after hoisting direct named function declarations.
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
  hoistNamedFunctions(body, blockScope, enclosingFnChain)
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
 * Recursively walk an AST node while maintaining lexical scopes, shadowing, and `h3` bindings.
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
 * Collect `h3` handlers and verified `h3` helper call spans from a file AST.
 * Targets `h3` v1 explicit ESM/CJS APIs; returns empty results if the file does not import `h3`.
 * @param ast Compiled unit AST
 * @param fallbackSourcefile Fallback source file path if AST nodes lack loc.sourcefile
 * @returns {H3CollectedFileResult} Collected handlers and verified source helper call spans
 */
function collectH3HandlersFromAst(ast: CompileUnit, fallbackSourcefile = ''): H3CollectedFileResult {
  const state: CollectionState = {
    hasH3Import: false,
    handlers: [],
    verifiedHelperCalls: new Map<string, string>(),
    fileSource: getSourcefile(ast) || fallbackSourcefile,
    enclosingFnStack: [],
    activeNodes: new Set<Node>(),
  }
  const rootScope = createScopeFrame(null, true)
  walkNodeInScope(ast, rootScope, state)
  if (!state.hasH3Import) {
    return { handlers: [], verifiedHelperCalls: new Map<string, string>() }
  }
  return { handlers: state.handlers, verifiedHelperCalls: state.verifiedHelperCalls }
}

/**
 * Create a new lexical event-identity scope frame.
 * @param parent Parent event scope frame or null for handler root
 * @param isFunctionBoundary Whether this frame isolates reassignments from outer scopes
 * @returns {EventScopeFrame} Newly initialized event scope frame
 */
function createEventScopeFrame(parent: EventScopeFrame | null, isFunctionBoundary = false): EventScopeFrame {
  return { parent, bindings: new Map<string, boolean>(), isFunctionBoundary }
}

/**
 * Look up whether a variable name currently carries the handler's `H3Event` identity.
 * @param frame Starting event scope frame
 * @param name Identifier name
 * @returns {boolean} True when the nearest binding refers to the handler's `H3Event`
 */
function lookupEventBinding(frame: EventScopeFrame, name: string): boolean {
  let cur: EventScopeFrame | null = frame
  while (cur) {
    const val = cur.bindings.get(name)
    if (typeof val === 'boolean') return val
    cur = cur.parent
  }
  return false
}

/**
 * Find the scope frame owning `name` without crossing a function boundary.
 * @param frame Starting event scope frame
 * @param name Identifier name
 * @returns {EventScopeFrame | undefined} Owning frame within current function boundary
 */
function findEventOwnerInFunction(frame: EventScopeFrame, name: string): EventScopeFrame | undefined {
  let cur: EventScopeFrame | null = frame
  while (cur) {
    if (cur.bindings.has(name)) return cur
    if (cur.isFunctionBoundary) return undefined
    cur = cur.parent
  }
  return undefined
}

/**
 * Return the nearest enclosing function-boundary event scope frame.
 * @param frame Starting event scope frame
 * @returns {EventScopeFrame} Enclosing function or root event scope frame
 */
function findCurrentEventFnScope(frame: EventScopeFrame): EventScopeFrame {
  let cur: EventScopeFrame = frame
  while (!cur.isFunctionBoundary && cur.parent) {
    cur = cur.parent
  }
  return cur
}

/**
 * Clone event scope frames back up to (and including) the nearest function boundary
 * so conditional branch reassignments do not leak into sibling branches or outer code.
 * @param frame Active event scope frame
 * @returns {EventScopeFrame} Cloned branch frame
 */
function cloneEventBranchFrame(frame: EventScopeFrame): EventScopeFrame {
  const cloned = createEventScopeFrame(null, frame.isFunctionBoundary)
  for (const [k, v] of frame.bindings.entries()) {
    cloned.bindings.set(k, v)
  }
  if (!frame.isFunctionBoundary && frame.parent) {
    cloned.parent = cloneEventBranchFrame(frame.parent)
  } else {
    cloned.parent = frame.parent
  }
  return cloned
}

/**
 * Collect all variable bindings visible up to the nearest function boundary.
 * @param frame Active event scope frame
 * @returns {Map<string, boolean>} Map of nearest visible binding name to current event-identity flag
 */
function collectVisibleEventBindings(frame: EventScopeFrame): Map<string, boolean> {
  const visible = new Map<string, boolean>()
  let cur: EventScopeFrame | null = frame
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
 * Record an identifier node's span when it refers to a valid `H3Event` binding.
 * @param idNode Identifier AST node
 * @param frame Active event scope frame
 * @param validSpans Output set of valid event root span keys
 */
function recordEventIdentifierIfValid(idNode: Identifier, frame: EventScopeFrame, validSpans: Set<string>): void {
  if (!lookupEventBinding(frame, idNode.name)) return
  const span = extractSpan(idNode.loc)
  if (span) validSpans.add(formatSpanKey(span))
}

/**
 * Merge branch event bindings back into the pre-branch frame using may-be-event union semantics.
 * For bindings visible before the branch: if `else` exists, the merged value is `then || else`;
 * without `else`, the merged value is `before || then`. Block-local declarations do not leak out.
 * @param target Pre-branch event scope frame
 * @param thenFrame Frame after then-branch
 * @param elseFrame Frame after else-branch, if present
 */
function mergeEventBranches(
  target: EventScopeFrame,
  thenFrame: EventScopeFrame,
  elseFrame: EventScopeFrame | null
): void {
  for (const [name, beforeVal] of collectVisibleEventBindings(target).entries()) {
    const thenVal = lookupEventBinding(thenFrame, name)
    const mergedVal = elseFrame ? thenVal || lookupEventBinding(elseFrame, name) : beforeVal || thenVal
    if (mergedVal !== beforeVal) {
      const owner = findEventOwnerInFunction(target, name) ?? findCurrentEventFnScope(target)
      owner.bindings.set(name, mergedVal)
    }
  }
}

interface EventWalkContext {
  validSpans: Set<string>
  activeNodes: Set<Node>
}

/**
 * Track `H3Event` alias creation and reassignment for VariableDeclaration and AssignmentExpression nodes.
 * @param node Declaration or assignment node
 * @param frame Active event scope frame
 * @param ctx Event walk context
 * @param walk Recursive event walk callback
 */
function walkEventBindingNode(
  node: VariableDeclaration | AssignmentExpression,
  frame: EventScopeFrame,
  ctx: EventWalkContext,
  walk: (child: Node, childFrame: EventScopeFrame) => void
): void {
  const isVarDecl = node.type === 'VariableDeclaration'
  const targetNode = (isVarDecl ? node.id : node.left) as Node | undefined
  const rhsNode = (isVarDecl ? node.init : node.right) as Node | undefined
  if (rhsNode) walk(rhsNode, frame)
  if (targetNode && !isIdentifier(targetNode) && isMemberAccess(targetNode)) {
    walk(targetNode.object, frame)
  }
  if (!isIdentifier(targetNode)) return
  const inheritsEvent = Boolean(rhsNode && isIdentifier(rhsNode) && lookupEventBinding(frame, rhsNode.name))
  if (isVarDecl) {
    frame.bindings.set(targetNode.name, inheritsEvent)
    return
  }
  const owner = findEventOwnerInFunction(frame, targetNode.name) ?? findCurrentEventFnScope(frame)
  owner.bindings.set(targetNode.name, inheritsEvent)
}

/**
 * Walk a nested FunctionDefinition inside an event handler, shadowing its name and parameters.
 * @param fn Nested FunctionDefinition node
 * @param frame Active event scope frame
 * @param walk Recursive event walk callback
 */
function walkNestedEventFunction(
  fn: FunctionDefinition,
  frame: EventScopeFrame,
  walk: (child: Node, childFrame: EventScopeFrame) => void
): void {
  const fnFrame = createEventScopeFrame(frame, true)
  if (isIdentifier(fn.id as Node | undefined)) {
    fnFrame.bindings.set((fn.id as Identifier).name, false)
  }
  for (const param of fn.parameters || []) {
    const paramName = getDeclName(param as Node)
    if (paramName) fnFrame.bindings.set(paramName, false)
  }
  for (const stmt of unwrapFunctionBodyStatements(fn.body as Node | undefined)) {
    walk(stmt, fnFrame)
  }
}

/**
 * Walk an IfStatement while isolating branch-local event reassignments.
 * @param node IfStatement AST node
 * @param frame Active event scope frame
 * @param walk Recursive event walk callback
 */
function walkEventIfStatement(
  node: Node,
  frame: EventScopeFrame,
  walk: (child: Node, childFrame: EventScopeFrame) => void
): void {
  const ifNode = node as unknown as { test?: Node; consequent?: Node; alternative?: Node; alternate?: Node }
  if (ifNode.test) walk(ifNode.test, frame)
  const thenFrame = cloneEventBranchFrame(frame)
  if (ifNode.consequent) walk(ifNode.consequent, thenFrame)
  const elseNode = ifNode.alternative ?? ifNode.alternate
  let elseFrame: EventScopeFrame | null = null
  if (elseNode) {
    elseFrame = cloneEventBranchFrame(frame)
    walk(elseNode, elseFrame)
  }
  mergeEventBranches(frame, thenFrame, elseFrame)
}

/**
 * Walk a Sequence node in execution order so inline declarations and reassignments stay ordered.
 * @param node Sequence AST node
 * @param frame Active event scope frame
 * @param walk Recursive event walk callback
 */
function walkEventSequence(
  node: Node,
  frame: EventScopeFrame,
  walk: (child: Node, childFrame: EventScopeFrame) => void
): void {
  const exprs = ((node as unknown as { expressions?: Node[] }).expressions || []) as Node[]
  for (const expr of exprs) {
    walk(expr, frame)
  }
}

/**
 * Walk a block-like node (`ScopedStatement` or `BlockStatement`) in a fresh child scope.
 * @param node Block-like AST node
 * @param frame Active event scope frame
 * @param walk Recursive event walk callback
 */
function walkEventBlock(
  node: Node,
  frame: EventScopeFrame,
  walk: (child: Node, childFrame: EventScopeFrame) => void
): void {
  const blockFrame = createEventScopeFrame(frame, false)
  const body = ((node as unknown as { body?: Node[] }).body || []) as Node[]
  for (const stmt of body) {
    walk(stmt, blockFrame)
  }
}

const BRANCH_ISOLATED_EVENT_NODES = new Set(['ForStatement', 'WhileStatement', 'DoWhileStatement', 'SwitchStatement'])
const BLOCK_LIKE_EVENT_NODES = new Set(['ScopedStatement', 'BlockStatement'])

/**
 * Dispatch traversal for a single AST node while tracking valid `H3Event` identifier spans.
 * @param node Current AST node
 * @param frame Active event scope frame
 * @param ctx Event walk context
 * @param walk Recursive event walk callback
 */
function dispatchEventWalk(
  node: Node,
  frame: EventScopeFrame,
  ctx: EventWalkContext,
  walk: (child: Node, childFrame: EventScopeFrame) => void
): void {
  const nodeType: string = node.type
  if (isIdentifier(node)) {
    recordEventIdentifierIfValid(node, frame, ctx.validSpans)
    return
  }
  if (isMemberAccess(node)) {
    walk(node.object, frame)
    if (node.computed && node.property) walk(node.property, frame)
    return
  }
  if (nodeType === 'VariableDeclaration' || nodeType === 'AssignmentExpression') {
    walkEventBindingNode(node as VariableDeclaration | AssignmentExpression, frame, ctx, walk)
    return
  }
  if (nodeType === 'Sequence') {
    walkEventSequence(node, frame, walk)
    return
  }
  if (BLOCK_LIKE_EVENT_NODES.has(nodeType)) {
    walkEventBlock(node, frame, walk)
    return
  }
  if (isFunctionDefinition(node)) {
    walkNestedEventFunction(node, frame, walk)
    return
  }
  if (nodeType === 'IfStatement') {
    walkEventIfStatement(node, frame, walk)
    return
  }
  if (BRANCH_ISOLATED_EVENT_NODES.has(nodeType)) {
    visitChildren(node, (child) => walk(child, cloneEventBranchFrame(frame)))
    return
  }
  visitChildren(node, (child) => walk(child, frame))
}

/**
 * Recursively collect exact AST spans of identifiers referring to a valid `H3Event` binding.
 * @param node Current AST node
 * @param frame Active event scope frame
 * @param ctx Event walk context
 * @param depth Current recursion depth
 */
function walkEventNode(node: Node, frame: EventScopeFrame, ctx: EventWalkContext, depth = 0): void {
  if (depth > MAX_AST_WALK_DEPTH || ctx.activeNodes.has(node)) return
  ctx.activeNodes.add(node)
  const walk = (child: Node, childFrame: EventScopeFrame): void => walkEventNode(child, childFrame, ctx, depth + 1)
  try {
    dispatchEventWalk(node, frame, ctx, walk)
  } finally {
    ctx.activeNodes.delete(node)
  }
}

/**
 * Compute the set of identifier AST spans inside `handlerFn` that refer to its live `H3Event`
 * parameter or a direct alias (`const e = event`, `const e2 = e`, or lowered `__tmpN__`).
 * @param handlerFn Handler FunctionDefinition node
 * @param param0Name Handler's event parameter name
 * @returns {Set<string>} Set of span keys for valid event root identifiers
 */
function collectValidEventRootSpans(handlerFn: FunctionDefinition, param0Name: string): Set<string> {
  const ctx: EventWalkContext = { validSpans: new Set<string>(), activeNodes: new Set<Node>() }
  if (!handlerFn.body) return ctx.validSpans
  const rootFrame = createEventScopeFrame(null, true)
  rootFrame.bindings.set(param0Name, true)
  for (const stmt of unwrapFunctionBodyStatements(handlerFn.body as Node)) {
    walkEventNode(stmt, rootFrame, ctx)
  }
  return ctx.validSpans
}

/**
 * Build a deduplication key for an `h3` handler based on normalized file path and exact AST span.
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
 * Check whether an access chain root refers to a live `H3Event` binding in `handlerScope`.
 * Uses exact `validEventRootSpans` when available; falls back to `param0Name`/aliases for minimal mock scopes.
 * @param chain Flattened access chain
 * @param nodeSpan Complete span of the access node
 * @param handlerScope Enclosing H3HandlerScope
 * @returns {boolean} True when root resolves to the handler's live `H3Event`
 */
function matchesScopedEventRoot(chain: AccessChain, nodeSpan: AstSpan, handlerScope: H3HandlerScope): boolean {
  if (handlerScope.validEventRootSpans) {
    const rootSpan = extractSpan(chain.rootNode.loc)
    return Boolean(rootSpan && handlerScope.validEventRootSpans.has(formatSpanKey(rootSpan)))
  }
  return (
    chain.rootName === handlerScope.param0Name ||
    handlerScope.destructuredAliases.some(
      (alias) => alias.aliasName === chain.rootName && isSpanWithin(nodeSpan, alias.span)
    )
  )
}

/**
 * Check whether a call's first argument refers to a live `H3Event` binding in `handlerScope`.
 * @param arg0 First argument node of an `h3` helper call
 * @param handlerScope Enclosing H3HandlerScope
 * @returns {boolean} True when `arg0` is a live `H3Event` identifier
 */
function matchesScopedEventArg0(arg0: Node | undefined, handlerScope: H3HandlerScope): boolean {
  if (!isIdentifier(arg0)) return false
  if (handlerScope.validEventRootSpans) {
    const argSpan = extractSpan(arg0.loc)
    return Boolean(argSpan && handlerScope.validEventRootSpans.has(formatSpanKey(argSpan)))
  }
  return arg0.name === handlerScope.param0Name
}

/**
 * Check whether a MemberAccess chain matches an `h3` event taint source prefix.
 * @param chain Flattened access chain
 * @returns {boolean} True when segments match an allowed `h3` event source prefix
 */
function matchesH3SourcePrefix(chain: AccessChain): boolean {
  if (chain.segments.length === 0) return false
  const joined = chain.segments.join('.')
  return H3_EVENT_MEMBER_SOURCE_PREFIXES.some((prefix) => joined === prefix || joined.startsWith(`${prefix}.`))
}

/**
 * Check whether a MemberAccess node matches an `h3` event taint source on `param0Name`.
 * @param node AST node
 * @param param0Name Handler's event parameter name
 * @returns {boolean} True if node is an `h3` event member taint source
 */
function isH3EventMemberSource(node: Node | undefined, param0Name: string): boolean {
  if (!param0Name || !isMemberAccess(node)) return false
  const chain = extractAccessChain(node)
  if (!chain || chain.rootName !== param0Name) return false
  return matchesH3SourcePrefix(chain)
}

/**
 * Check whether a MemberAccess node matches an `h3` event taint source inside a handler scope.
 * @param node AST node
 * @param nodeSpan Complete span of `node`
 * @param handlerScope Enclosing H3HandlerScope
 * @returns {boolean} True if node is an `h3` event member taint source
 */
function isH3ScopedMemberSource(node: Node, nodeSpan: AstSpan, handlerScope: H3HandlerScope): boolean {
  if (!isMemberAccess(node)) return false
  const chain = extractAccessChain(node)
  if (!chain || !matchesScopedEventRoot(chain, nodeSpan, handlerScope)) return false
  return matchesH3SourcePrefix(chain)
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
 * @param handler Collected `h3` handler descriptor
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object owning the file
 * @param enclosingScopeCache Per-analysis cache mapping enclosing function AST node to synthesized Scoped frame
 * @returns {any} Lexical parent scope symbol or undefined
 */
function getOrCreateEnclosingScope(
  handler: H3CollectedHandler,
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
 * Stops immediately at the nearest shadowing binding so outer matches cannot bypass shadowing.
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
 * @param handler Collected `h3` handler descriptor
 * @param fnNode Handler FunctionDefinition node
 * @param enclosingScopeCache Per-analysis cache of synthesized enclosing scopes
 * @returns {FuncSymbolLike | undefined} Resolved or synthesized function closure symbol
 */
function resolveFnNodeSymbol(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  handler: H3CollectedHandler,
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
 * @param handler Collected `h3` handler descriptor
 * @param enclosingScopeCache Per-analysis cache of synthesized enclosing scopes
 * @returns {FuncSymbolLike | undefined} Resolved function closure symbol or undefined
 */
function resolveHandlerSymbol(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  handler: H3CollectedHandler,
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
 * JavaScript/TypeScript `h3` v1 (UnJS) HTTP framework taint analysis checker.
 * Targets explicit ESM/CJS `h3` v1 APIs (`createApp`, `createRouter`, `defineEventHandler`,
 * `eventHandler`, `fromNodeMiddleware`, and the 18 v1 request helpers). Nuxt/Nitro auto-imports
 * without explicit `from 'h3'` imports are outside the scope of this checker.
 * Reuses sink matching and finding construction from ExpressTaintChecker with tag `H3_INPUT`.
 */
class H3TaintChecker extends ExpressTaintChecker {
  static readonly CHECKER_ID_H3 = CHECKER_ID_H3

  static readonly TAINT_TAG_NAME_H3 = TAINT_TAG_NAME_H3

  static readonly H3_SOURCE_HELPERS = H3_SOURCE_HELPERS

  static readonly collectH3HandlersFromAst = collectH3HandlersFromAst

  static readonly isH3EventMemberSource = isH3EventMemberSource

  static readonly extractAccessChain = extractAccessChain

  static readonly getParam0Name = getParam0Name

  readonly handlerScopesByFile: Map<string, H3HandlerScope[]>

  readonly verifiedHelperCallsByFile: Map<string, Map<string, string>>

  private readonly seenHandlerKeys: Set<string>

  /**
   * Initialize `h3` taint checker with `taint_flow_h3_input` and `H3_INPUT`.
   * @param resultManager Result manager instance
   */
  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID_H3, TAINT_TAG_NAME_H3)
    this.handlerScopesByFile = new Map<string, H3HandlerScope[]>()
    this.verifiedHelperCallsByFile = new Map<string, Map<string, string>>()
    this.seenHandlerKeys = new Set<string>()
  }

  /**
   * Collect `h3` entrypoints at analysis start and append them to the analyzer queue.
   * @param analyzer JavaScript analyzer instance
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    this.entryPoints = []
    this.handlerScopesByFile.clear()
    this.verifiedHelperCallsByFile.clear()
    this.seenHandlerKeys.clear()
    this.prepareEntryPoints(analyzer, analyzer.topScope, analyzer.fileManager)
    if (this.entryPoints.length > 0) {
      analyzer.entryPoints.push(...this.entryPoints)
    }
  }

  /**
   * Disabled to avoid applying unscoped global rules outside `h3` handlers.
   */
  triggerAtIdentifier(): void {
    // h3 taint sources are strictly scoped via triggerAtMemberAccess and triggerAtFunctionCallAfter.
  }

  /**
   * Discover `h3` event handlers across all parsed files in `fileManager`.
   * @param analyzer JavaScript analyzer instance
   * @param topScope Analyzer top-level scope
   * @param fileManager Analyzer file manager map
   */
  prepareEntryPoints(analyzer: any, topScope: any, fileManager: any): void {
    if (config.entryPointMode === 'ONLY_CUSTOM' || !fileManager || typeof fileManager !== 'object') {
      return
    }
    logger.info('YASA collecting h3 source and entrypoint...')
    const funcsByFile = buildFuncsByFileIndex(analyzer)

    for (const filePath of Object.getOwnPropertyNames(fileManager)) {
      try {
        this.collectEntryPointsForFile(filePath, fileManager[filePath], analyzer, topScope, funcsByFile)
      } catch (e: any) {
        handleException(
          e,
          '[h3-taint-checker] An error occurred while collecting h3 entrypoints',
          '[h3-taint-checker] An error occurred while collecting h3 entrypoints'
        )
      }
    }
  }

  /**
   * Collect and register `h3` entrypoints, scoped taint ranges, and verified helper calls for a single file.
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
    const { handlers, verifiedHelperCalls } = collectH3HandlersFromAst(astNode, sourcefile)
    if (verifiedHelperCalls.size > 0) {
      this.verifiedHelperCallsByFile.set(normalizePath(sourcefile), verifiedHelperCalls)
    }
    if (handlers.length === 0) return

    const modSym = topScope?.context?.modules?.members?.get?.(filePath)
    const enclosingScopeCache = new Map<FunctionDefinition, any>()
    for (const handler of handlers) {
      this.processCollectedHandler(handler, sourcefile, funcsByFile, modSym, enclosingScopeCache)
    }
  }

  /**
   * Resolve, deduplicate, and register a single collected `h3` handler.
   * Only records `dedupKey` after scope registration succeeds so invalid candidates never block valid ones.
   * @param handler Collected `h3` handler descriptor
   * @param sourcefile Fallback source file path for the compile unit
   * @param funcsByFile Pre-indexed function symbols grouped by normalized file path
   * @param modSym Module symbol owning the file
   * @param enclosingScopeCache Per-analysis cache of synthesized enclosing scopes
   */
  private processCollectedHandler(
    handler: H3CollectedHandler,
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
   * Record a verified `h3` handler's exact source span and flow-sensitive `H3Event` root spans.
   * Returns undefined when the handler lacks a complete AST span or event parameter name.
   * @param handlerFile Handler source file path
   * @param handler Collected `h3` handler descriptor
   * @param resolvedFnNode Handler AST node
   * @returns {H3HandlerScope | undefined} Registered scope entry or undefined when incomplete
   */
  private registerHandlerScope(
    handlerFile: string,
    handler: H3CollectedHandler,
    resolvedFnNode: FunctionDefinition | undefined
  ): H3HandlerScope | undefined {
    const param0Name = getParam0Name(resolvedFnNode)
    const span = extractSpan(resolvedFnNode?.loc)
    if (!param0Name || !resolvedFnNode || !span) return undefined

    const validEventRootSpans = collectValidEventRootSpans(resolvedFnNode, param0Name)
    const normalizedFilePath = normalizePath(handlerFile)
    const scopeEntry: H3HandlerScope = {
      filePath: handlerFile,
      normalizedFilePath,
      functionName: handler.handlerName || resolvedFnNode.name || ANONYMOUS_FUNC_NAME,
      param0Name,
      span,
      shadowedFnSpans: [],
      destructuredAliases: [],
      validEventRootSpans,
      fnNode: resolvedFnNode,
    }
    const existing = this.handlerScopesByFile.get(normalizedFilePath)
    if (existing) existing.push(scopeEntry)
    else this.handlerScopesByFile.set(normalizedFilePath, [scopeEntry])
    return scopeEntry
  }

  /**
   * Create and append a function-call EntryPoint for a verified `h3` handler symbol.
   * @param handlerFile Handler source file path
   * @param handler Collected `h3` handler descriptor
   * @param resolvedFnNode Handler AST node
   * @param fclos Verified function closure symbol
   * @param modSym Module symbol fallback for scopeVal
   */
  private registerEntryPoint(
    handlerFile: string,
    handler: H3CollectedHandler,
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
    entryPoint.framework = 'h3'
    entryPoint.funcLocStart = resolvedFnNode?.loc?.start?.line
    entryPoint.funcLocEnd = resolvedFnNode?.loc?.end?.line
    entryPoint.entryPointSymVal = fclos
    this.entryPoints.push(entryPoint)
  }

  /**
   * Locate the innermost registered `h3` handler scope enclosing `node`.
   * Fails closed when location metadata is missing or when legacy `shadowedFnSpans` exclude `node`.
   * @param node AST node under evaluation
   * @returns {H3HandlerScope | undefined} Matching H3HandlerScope or undefined
   */
  private findMatchingHandlerScope(node: BaseNode | undefined): H3HandlerScope | undefined {
    const normalizedFile = normalizePath(getSourcefile(node))
    const nodeSpan = extractSpan(node?.loc)
    if (!normalizedFile || !nodeSpan) return undefined

    const scopes = this.handlerScopesByFile.get(normalizedFile)
    if (!scopes || scopes.length === 0) return undefined

    let best: H3HandlerScope | undefined
    for (const hs of scopes) {
      if (!isSpanWithin(nodeSpan, hs.span)) continue
      if (!best || compareSpanSize(hs.span, best.span) < 0) {
        best = hs
      }
    }
    if (!best) return undefined
    if (best.shadowedFnSpans.some((shadowSpan) => isSpanWithin(nodeSpan, shadowSpan))) {
      return undefined
    }
    return best
  }

  /**
   * Mark `H3_INPUT` taint on direct `h3` event member accesses inside registered handler scopes.
   * Covers `event.node.req.url`, `event.node.req.headers`, `event.path`, `event.headers`, and `event.context.params`.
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
    const nodeSpan = extractSpan(node?.loc)
    if (!nodeSpan) return
    const handlerScope = this.findMatchingHandlerScope(node)
    if (handlerScope && isH3ScopedMemberSource(node, nodeSpan, handlerScope)) {
      IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_NAME_H3 })
    }
  }

  /**
   * Mark `H3_INPUT` taint on return values of verified `h3` request helper calls taking a live `H3Event` binding.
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
    const normalizedFile = normalizePath(getSourcefile(node))
    const nodeSpan = extractSpan(node?.loc)
    if (!normalizedFile || !nodeSpan) return
    const fileHelpers = this.verifiedHelperCallsByFile.get(normalizedFile)
    if (!fileHelpers || !fileHelpers.has(formatSpanKey(nodeSpan))) return

    const handlerScope = this.findMatchingHandlerScope(node)
    if (!handlerScope) return
    if (!matchesScopedEventArg0((node as CallExpression).arguments?.[0], handlerScope)) return
    IntroduceTaint.markTaintSource(info.ret, { path: node, kind: TAINT_TAG_NAME_H3 })
  }
}

export = H3TaintChecker
