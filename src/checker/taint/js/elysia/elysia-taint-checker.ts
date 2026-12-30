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

const CHECKER_ID_ELYSIA = 'taint_flow_elysia_input'
const TAINT_TAG_NAME_ELYSIA = 'ELYSIA_INPUT'
const ANONYMOUS_FUNC_NAME = '<anonymous>'

const PROP_DEFAULT = 'default'
const PROP_ELYSIA = 'Elysia'
const METHOD_GROUP = 'group'
const METHOD_USE = 'use'

const KIND_TEMP_IMPORT = 'temp-import'
const KIND_ELYSIA_CLASS = 'elysia-class'
const KIND_ELYSIA_STAR = 'elysia-star'
const KIND_ELYSIA_INSTANCE = 'elysia-instance'
const KIND_ELYSIA_USER_FACTORY = 'elysia-user-factory'

const ELYSIA_MODULES = new Set(['elysia'])
const ELYSIA_HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'all', 'head', 'options'])
const ELYSIA_LIFECYCLE_HOOKS = new Set(['onBeforeHandle', 'onParse', 'onTransform', 'onAfterHandle'])
const ELYSIA_BUILDER_CHAINABLE_METHODS = new Set([
  'state',
  'decorate',
  'derive',
  'resolve',
  'model',
  'guard',
  'error',
  'onError',
  'onRequest',
  'onAfterResponse',
  'onStart',
  'onStop',
])

const ELYSIA_CHAINABLE_METHODS = new Set([
  ...ELYSIA_HTTP_METHODS,
  ...ELYSIA_LIFECYCLE_HOOKS,
  ...ELYSIA_BUILDER_CHAINABLE_METHODS,
  METHOD_GROUP,
  METHOD_USE,
])

const ELYSIA_CONTEXT_MEMBER_SOURCE_PREFIXES = ['query', 'body', 'params', 'headers', 'cookie', 'request', 'path', 'url']

const METHOD_ON_PARSE = 'onParse'
const ELYSIA_LIFECYCLE_EXCLUDED_SOURCES = new Map<string, Set<string>>([[METHOD_ON_PARSE, new Set(['body'])]])

const AST_SKIP_KEYS = new Set(['parent', 'loc', '_meta', 'tokens', 'comments'])

type BindingKind =
  | typeof KIND_ELYSIA_CLASS
  | typeof KIND_ELYSIA_STAR
  | typeof KIND_ELYSIA_INSTANCE
  | typeof KIND_ELYSIA_USER_FACTORY
  | 'function'
  | typeof KIND_TEMP_IMPORT
  | 'other'

interface LexicalBinding {
  kind: BindingKind
  moduleSpec?: string
  fnNode?: FunctionDefinition
  declScope?: ScopeFrame
}

interface ScopeFrame {
  parent: ScopeFrame | null
  bindings: Map<string, LexicalBinding>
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

interface ElysiaHandlerScope {
  filePath: string
  normalizedFilePath: string
  functionName: string
  param0Name: string
  excludedSources: Set<string>
  span: AstSpan
  shadowedFnSpans: AstSpan[]
  destructuredAliases: TempAliasRange[]
  fnNode: FunctionDefinition
}

interface ElysiaCollectedHandler {
  fnNode?: FunctionDefinition
  enclosingFnChain: FunctionDefinition[]
  handlerName?: string
  handlerNode: Node
  kind: 'route' | 'lifecycle'
  method: string
  sourcefile: string
  skipModuleFallback?: boolean
}

interface AccessChain {
  rootName: string
  segments: string[]
}

interface ReturnTrackingFrame {
  hasInstanceReturn: boolean
  hasNonInstanceReturn: boolean
}

interface CollectionState {
  hasElysiaImport: boolean
  handlers: ElysiaCollectedHandler[]
  fileSource: string
  enclosingFnStack: FunctionDefinition[]
  returnStack: ReturnTrackingFrame[]
  evaluatingFactories: Set<FunctionDefinition>
  evaluatingPlugins: Set<FunctionDefinition>
  probedFactoryResults: Map<FunctionDefinition, boolean>
  handledCallbackFns: WeakSet<FunctionDefinition>
  walkNode?: (node: Node, scope: ScopeFrame, state: CollectionState) => void
}

interface NewExpressionLike {
  type: 'NewExpression'
  callee?: Node
  arguments?: Node[]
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
 * Check whether an AST node is a NewExpression.
 * @param node AST node
 * @returns {boolean} True when node type is NewExpression
 */
function isNewExpression(node: Node | undefined): node is Node & NewExpressionLike {
  return (node?.type as string | undefined) === 'NewExpression'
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
 * Check whether a module specifier refers to `elysia`.
 * @param spec Module specifier string
 * @returns {boolean} True for `elysia`
 */
function isElysiaModule(spec: string | undefined): spec is string {
  return Boolean(spec && ELYSIA_MODULES.has(spec))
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
 * Lazily classify a hoisted named function declaration as an Elysia factory using an isolated probe walk.
 * Uses a fresh per-probe `probeResults` map so earlier negative classifications never suppress later calls.
 * @param binding Candidate function binding from lexical scope
 * @param state File-level collection state
 * @returns {boolean} True when the hoisted function consistently returns an Elysia instance
 */
function probeHoistedFactory(binding: LexicalBinding, state: CollectionState): boolean {
  const { fnNode, declScope } = binding
  if (!fnNode || !declScope || !state.walkNode || state.evaluatingFactories.has(fnNode)) return false
  state.evaluatingFactories.add(fnNode)
  const isolatedDeclScope: ScopeFrame = {
    parent: declScope.parent,
    bindings: new Map(declScope.bindings),
    isFunctionBoundary: declScope.isFunctionBoundary,
  }
  const probeResults = new Map<FunctionDefinition, boolean>()
  const probeState: CollectionState = {
    hasElysiaImport: state.hasElysiaImport,
    handlers: [],
    fileSource: state.fileSource,
    enclosingFnStack: [],
    returnStack: [],
    evaluatingFactories: state.evaluatingFactories,
    evaluatingPlugins: state.evaluatingPlugins,
    probedFactoryResults: probeResults,
    handledCallbackFns: new WeakSet<FunctionDefinition>(),
    walkNode: state.walkNode,
  }
  try {
    state.walkNode(fnNode, isolatedDeclScope, probeState)
  } finally {
    state.evaluatingFactories.delete(fnNode)
  }
  return probeResults.get(fnNode) === true
}

/**
 * Check whether a member access references the `Elysia` constructor or default export from `elysia`.
 * @param node MemberAccess AST node
 * @param scope Active lexical scope
 * @returns {boolean} True when node resolves to the Elysia constructor
 */
function isElysiaConstructorMember(node: MemberAccess, scope: ScopeFrame): boolean {
  if (!isIdentifier(node.property)) return false
  if (node.property.name !== PROP_ELYSIA && node.property.name !== PROP_DEFAULT) return false
  if (isIdentifier(node.object)) {
    const binding = lookupBinding(scope, node.object.name)
    return binding?.kind === KIND_ELYSIA_STAR || binding?.kind === KIND_TEMP_IMPORT
  }
  return isElysiaModule(getImportModuleSpecifier(node.object, scope))
}

/**
 * Check whether a `new` expression callee resolves to the `Elysia` class.
 * @param node Callee AST node
 * @param scope Active lexical scope
 * @returns {boolean} True when callee is the Elysia constructor
 */
function isElysiaConstructor(node: Node | undefined, scope: ScopeFrame): boolean {
  if (!node) return false
  if (isIdentifier(node)) {
    return lookupBinding(scope, node.name)?.kind === KIND_ELYSIA_CLASS
  }
  if (isMemberAccess(node)) {
    return isElysiaConstructorMember(node, scope)
  }
  return false
}

/**
 * Check whether a call expression callee resolves to a local factory returning an Elysia instance.
 * @param node Callee AST node
 * @param scope Active lexical scope
 * @param state Optional file-level collection state for hoisted factory resolution
 * @returns {boolean} True when callee is an Elysia user factory
 */
function isElysiaUserFactoryCall(node: Node | undefined, scope: ScopeFrame, state?: CollectionState): boolean {
  if (!isIdentifier(node)) return false
  const binding = lookupBinding(scope, node.name)
  if (binding?.kind === KIND_ELYSIA_USER_FACTORY) return true
  if (binding?.kind === 'function' && state) {
    return probeHoistedFactory(binding, state)
  }
  return false
}

/**
 * Check whether an AST node evaluates to an Elysia instance in the active lexical scope.
 * Unwraps chainable Elysia builder, route, group, plugin, and lifecycle calls.
 * @param node Receiver or expression AST node
 * @param scope Active lexical scope
 * @param state Optional file-level collection state for hoisted factory resolution
 * @returns {boolean} True when node is an Elysia instance
 */
function isElysiaInstanceReceiver(node: Node | undefined, scope: ScopeFrame, state?: CollectionState): boolean {
  const visited = new Set<Node>()
  let cur = node
  while (cur && !visited.has(cur)) {
    visited.add(cur)
    if (isIdentifier(cur)) return lookupBinding(scope, cur.name)?.kind === KIND_ELYSIA_INSTANCE
    if (isNewExpression(cur)) return isElysiaConstructor(cur.callee, scope)
    if (!isCallExpression(cur)) return false
    if (isElysiaUserFactoryCall(cur.callee, scope, state)) return true
    if (
      isMemberAccess(cur.callee) &&
      isIdentifier(cur.callee.property) &&
      ELYSIA_CHAINABLE_METHODS.has(cur.callee.property.name)
    ) {
      cur = cur.callee.object
      continue
    }
    return false
  }
  return false
}

/**
 * Check whether an expression creates or returns an Elysia instance.
 * @param node AST node
 * @param scope Active lexical scope
 * @param state Optional file-level collection state for hoisted factory resolution
 * @returns {boolean} True for `new Elysia(...)`, local factories, and chainable Elysia calls
 */
function isElysiaInstanceExpression(node: Node | undefined, scope: ScopeFrame, state?: CollectionState): boolean {
  return Boolean(
    node && (isNewExpression(node) || isCallExpression(node)) && isElysiaInstanceReceiver(node, scope, state)
  )
}

/**
 * Classify a direct require/import binding for `elysia`.
 * @param targetName Variable name being bound
 * @param modSpec Imported module specifier
 * @param state File-level collection state
 * @returns {LexicalBinding} Lexical binding for the import
 */
function classifyImportBinding(targetName: string, modSpec: string, state: CollectionState): LexicalBinding {
  if (!isElysiaModule(modSpec)) return { kind: 'other' }
  state.hasElysiaImport = true
  if (isTempVarName(targetName)) {
    return { kind: KIND_TEMP_IMPORT, moduleSpec: modSpec }
  }
  return { kind: KIND_ELYSIA_STAR, moduleSpec: modSpec }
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
    return { kind: KIND_ELYSIA_STAR, moduleSpec: existing.moduleSpec }
  }
  return {
    kind: existing.kind,
    moduleSpec: existing.moduleSpec,
    fnNode: existing.fnNode,
    declScope: existing.declScope,
  }
}

/**
 * Resolve the module specifier if a member-access root refers to an `elysia` import.
 * @param objNode Object node of MemberAccess
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {string | undefined} Module specifier when rooted at `elysia`
 */
function getElysiaImportRootSpec(
  objNode: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState
): string | undefined {
  if (isIdentifier(objNode)) {
    const objBinding = lookupBinding(scope, objNode.name)
    const isImportRoot = objBinding?.kind === KIND_TEMP_IMPORT || objBinding?.kind === KIND_ELYSIA_STAR
    return isImportRoot && objBinding?.moduleSpec ? objBinding.moduleSpec : undefined
  }
  const directMod = getImportModuleSpecifier(objNode, scope)
  if (isElysiaModule(directMod)) {
    state.hasElysiaImport = true
    return directMod
  }
  return undefined
}

/**
 * Classify a member-access initializer rooted at an `elysia` import.
 * @param init MemberAccess node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @returns {LexicalBinding | undefined} Classified `Elysia` class binding if matched
 */
function classifyMemberImportBinding(
  init: MemberAccess,
  scope: ScopeFrame,
  state: CollectionState
): LexicalBinding | undefined {
  if (!isIdentifier(init.property)) return undefined
  const moduleSpec = getElysiaImportRootSpec(init.object, scope, state)
  if (!moduleSpec) return undefined
  if (init.property.name === PROP_ELYSIA || init.property.name === PROP_DEFAULT) {
    return { kind: KIND_ELYSIA_CLASS, moduleSpec }
  }
  return undefined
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
 * Record the return-value classification of a ReturnStatement using the active scope snapshot.
 * Empty returns and non-instance expressions conservatively disqualify a function as an Elysia factory.
 * @param retNode ReturnStatement AST node
 * @param scope Active lexical scope at the return statement site
 * @param state File-level collection state
 */
function recordReturnSnapshot(retNode: Node, scope: ScopeFrame, state: CollectionState): void {
  const frame = state.returnStack[state.returnStack.length - 1]
  if (!frame) return
  const arg = (retNode as unknown as { argument?: Node }).argument
  if (arg && isElysiaInstanceReceiver(arg, scope, state)) {
    frame.hasInstanceReturn = true
  } else {
    frame.hasNonInstanceReturn = true
  }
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
  if (directMod) {
    return classifyImportBinding(targetName, directMod, state)
  }
  if (isMemberAccess(init)) {
    const memberBinding = classifyMemberImportBinding(init, scope, state)
    if (memberBinding) return memberBinding
  }
  if (isIdentifier(init)) {
    return classifyAliasBinding(init.name, scope)
  }
  if (isFunctionDefinition(init)) {
    return { kind: 'function', fnNode: init, declScope: scope }
  }
  if (isElysiaInstanceExpression(init, scope, state)) {
    return { kind: KIND_ELYSIA_INSTANCE }
  }
  return { kind: 'other' }
}

/**
 * Hoist direct named FunctionDefinition declarations inside a statement list into the given scope.
 * @param stmts Statement list belonging to the current block or CompileUnit
 * @param scope Active lexical scope frame
 */
function hoistNamedFunctions(stmts: Node[], scope: ScopeFrame): void {
  for (const stmt of stmts) {
    if (isFunctionDefinition(stmt) && isIdentifier(stmt.id as Node | undefined)) {
      scope.bindings.set((stmt.id as Identifier).name, { kind: 'function', fnNode: stmt, declScope: scope })
    }
  }
}

/**
 * Record an identifier handler reference if it is not explicitly shadowed by a non-function binding.
 * @param arg Identifier AST node
 * @param kind Handler classification (`route` or `lifecycle`)
 * @param method Elysia method name
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordIdentifierHandler(
  arg: Identifier,
  kind: 'route' | 'lifecycle',
  method: string,
  scope: ScopeFrame,
  state: CollectionState
): void {
  const binding = lookupBinding(scope, arg.name)
  if (binding && binding.kind !== 'function' && binding.kind !== KIND_ELYSIA_USER_FACTORY) {
    return
  }
  state.handlers.push({
    fnNode: binding?.fnNode,
    enclosingFnChain: [...state.enclosingFnStack],
    handlerName: arg.name,
    handlerNode: arg,
    kind,
    method,
    sourcefile: getSourcefile(binding?.fnNode) || state.fileSource,
  })
}

/**
 * Flatten a MemberAccess chain into its root identifier name and property segments.
 * @param node AST node
 * @returns {AccessChain | undefined} Flattened access chain or undefined
 */
function extractAccessChain(node: Node | undefined): AccessChain | undefined {
  const segments: string[] = []
  let current: Node | undefined = node
  while (current && isMemberAccess(current)) {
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
  return { rootName: current.name, segments }
}

/**
 * Record a single non-array handler AST node (function definition, identifier, or member access).
 * @param arg Handler argument AST node
 * @param kind Handler classification (`route` or `lifecycle`)
 * @param method Elysia method name
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordSingleHandlerNode(
  arg: Node,
  kind: 'route' | 'lifecycle',
  method: string,
  scope: ScopeFrame,
  state: CollectionState
): void {
  if (isFunctionDefinition(arg)) {
    state.handlers.push({
      fnNode: arg,
      enclosingFnChain: [...state.enclosingFnStack],
      handlerName: isIdentifier(arg.id as Node | undefined) ? (arg.id as Identifier).name : arg.name,
      handlerNode: arg,
      kind,
      method,
      sourcefile: getSourcefile(arg) || state.fileSource,
    })
    return
  }
  if (isIdentifier(arg)) {
    recordIdentifierHandler(arg, kind, method, scope, state)
    return
  }
  if (isMemberAccess(arg)) {
    const printed = AstUtil.prettyPrintAST(arg)
    if (printed) {
      const chain = extractAccessChain(arg)
      const receiverShadowed = Boolean(chain && isLocallyShadowed(scope, chain.rootName))
      state.handlers.push({
        enclosingFnChain: [...state.enclosingFnStack],
        handlerName: printed,
        handlerNode: arg,
        kind,
        method,
        sourcefile: getSourcefile(arg) || state.fileSource,
        skipModuleFallback: receiverShadowed,
      })
    }
  }
}

/**
 * Record a single Elysia route or lifecycle handler argument (or an array of handlers).
 * @param arg Handler argument AST node
 * @param kind Handler classification (`route` or `lifecycle`)
 * @param method Elysia method name
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordHandlerArg(
  arg: Node | undefined,
  kind: 'route' | 'lifecycle',
  method: string,
  scope: ScopeFrame,
  state: CollectionState
): void {
  if (!arg || isStringOrRegexLiteral(arg) || isCallExpression(arg)) return
  if (isOptionsObjectArg(arg)) return
  if (isArrayLikeNode(arg)) {
    for (const elem of getArrayLikeElements(arg)) {
      recordHandlerArg(elem, kind, method, scope, state)
    }
    return
  }
  recordSingleHandlerNode(arg, kind, method, scope, state)
}

/**
 * Populate a fresh child scope for a FunctionDefinition with parameter bindings.
 * @param fn FunctionDefinition node
 * @param parentScope Enclosing lexical scope
 * @param param0Binding Optional explicit binding for parameter 0 (used for group/use plugin callbacks)
 * @returns {ScopeFrame} Fresh child scope for the function body
 */
function createFunctionScope(
  fn: FunctionDefinition,
  parentScope: ScopeFrame,
  param0Binding?: LexicalBinding
): ScopeFrame {
  const fnScope = createScopeFrame(parentScope, true)
  if (isIdentifier(fn.id as Node | undefined)) {
    fnScope.bindings.set((fn.id as Identifier).name, { kind: 'function', fnNode: fn, declScope: parentScope })
  }
  const params = fn.parameters || []
  for (let i = 0; i < params.length; i++) {
    const paramName = getDeclName(params[i] as Node)
    if (paramName) {
      fnScope.bindings.set(paramName, i === 0 && param0Binding ? param0Binding : { kind: 'other' })
    }
  }
  return fnScope
}

/**
 * Walk a CompileUnit or ScopedStatement body after hoisting direct named function declarations.
 * @param body Statement array
 * @param blockScope Scope frame for the statement list
 * @param walk Recursive walk callback
 */
function walkStatementList(
  body: Node[],
  blockScope: ScopeFrame,
  walk: (child: Node, childScope: ScopeFrame) => void
): void {
  hoistNamedFunctions(body, blockScope)
  for (const stmt of body) {
    walk(stmt, blockScope)
  }
}

/**
 * Walk a FunctionDefinition node and promote named functions returning an Elysia instance to user factories.
 * @param fn FunctionDefinition node
 * @param scope Enclosing lexical scope
 * @param state File-level collection state
 * @param recurse Recursive walk callback
 * @param param0Binding Optional explicit binding for parameter 0
 * @returns {LexicalBinding | undefined} User factory binding when the function returns an Elysia instance
 */
function walkFunctionNode(
  fn: FunctionDefinition,
  scope: ScopeFrame,
  state: CollectionState,
  recurse: (child: Node, childScope: ScopeFrame) => void,
  param0Binding?: LexicalBinding
): LexicalBinding | undefined {
  if (!fn.body) return undefined
  const fnScope = createFunctionScope(fn, scope, param0Binding)
  const returnFrame: ReturnTrackingFrame = { hasInstanceReturn: false, hasNonInstanceReturn: false }
  state.enclosingFnStack.push(fn)
  state.returnStack.push(returnFrame)
  try {
    walkStatementList(unwrapFunctionBodyStatements(fn.body as Node | undefined), fnScope, recurse)
  } finally {
    state.returnStack.pop()
    state.enclosingFnStack.pop()
  }
  if (param0Binding) return undefined
  const isFactory = returnFrame.hasInstanceReturn && !returnFrame.hasNonInstanceReturn
  state.probedFactoryResults.set(fn, isFactory)
  if (!isFactory) return undefined
  const factoryBinding: LexicalBinding = { kind: KIND_ELYSIA_USER_FACTORY, fnNode: fn, declScope: scope }
  if (isIdentifier(fn.id as Node | undefined)) {
    scope.bindings.set((fn.id as Identifier).name, factoryBinding)
  }
  return factoryBinding
}

/**
 * Walk a `.group()` or `.use()` callback with parameter 0 bound as an Elysia instance.
 * @param arg Callback argument node (inline FunctionDefinition or local function Identifier)
 * @param scope Active lexical scope at the call site
 * @param state File-level collection state
 * @param recurse Recursive walk callback
 */
function walkElysiaCallbackArg(
  arg: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState,
  recurse: (child: Node, childScope: ScopeFrame) => void
): void {
  if (!arg) return
  if (isFunctionDefinition(arg)) {
    if (state.evaluatingPlugins.has(arg)) return
    state.handledCallbackFns.add(arg)
    state.evaluatingPlugins.add(arg)
    try {
      walkFunctionNode(arg, scope, state, recurse, { kind: KIND_ELYSIA_INSTANCE })
    } finally {
      state.evaluatingPlugins.delete(arg)
    }
    return
  }
  if (!isIdentifier(arg)) return
  const binding = lookupBinding(scope, arg.name)
  if (!binding?.fnNode || !binding.declScope || binding.kind !== 'function') return
  if (state.evaluatingPlugins.has(binding.fnNode)) return
  state.evaluatingPlugins.add(binding.fnNode)
  const savedStack = state.enclosingFnStack
  if (!binding.declScope.parent) {
    state.enclosingFnStack = []
  }
  try {
    walkFunctionNode(binding.fnNode, binding.declScope, state, recurse, { kind: KIND_ELYSIA_INSTANCE })
  } finally {
    state.enclosingFnStack = savedStack
    state.evaluatingPlugins.delete(binding.fnNode)
  }
}

/**
 * Select the callback argument for `.group(prefix, callback)` or `.group(prefix, options, callback)`.
 * @param args Arguments passed to `.group(...)`
 * @returns {Node | undefined} Group callback AST node if present
 */
function getGroupCallbackArg(args: Node[]): Node | undefined {
  if (args.length >= 3) return args[2]
  if (args.length === 2) return args[1]
  return undefined
}

/**
 * Inspect a CallExpression for Elysia imports, route handlers, lifecycle hooks, `.group()`, and `.use()`.
 * @param call CallExpression node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param recurse Recursive walk callback
 */
function inspectCallExpression(
  call: CallExpression,
  scope: ScopeFrame,
  state: CollectionState,
  recurse: (child: Node, childScope: ScopeFrame) => void
): void {
  if (isElysiaModule(getImportModuleSpecifier(call, scope))) {
    state.hasElysiaImport = true
  }
  if (!isMemberAccess(call.callee) || !isIdentifier(call.callee.property)) return
  const methodName = call.callee.property.name
  const args = call.arguments || []
  if (args.length === 0 || !isElysiaInstanceReceiver(call.callee.object, scope, state)) return

  if (methodName === METHOD_GROUP) {
    walkElysiaCallbackArg(getGroupCallbackArg(args), scope, state, recurse)
    return
  }
  if (methodName === METHOD_USE) {
    walkElysiaCallbackArg(args[0], scope, state, recurse)
    return
  }
  if (ELYSIA_HTTP_METHODS.has(methodName)) {
    recordHandlerArg(args[1], 'route', methodName, scope, state)
    return
  }
  if (ELYSIA_LIFECYCLE_HOOKS.has(methodName)) {
    const startIdx = isOptionsObjectArg(args[0]) ? 1 : 0
    for (let i = startIdx; i < args.length; i++) {
      recordHandlerArg(args[i], 'lifecycle', methodName, scope, state)
    }
  }
}

/**
 * Inspect a NewExpression for direct `new (require('elysia').Elysia)()` import usage.
 * @param newExpr NewExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function inspectNewExpression(newExpr: Node & NewExpressionLike, scope: ScopeFrame, state: CollectionState): void {
  if (isMemberAccess(newExpr.callee)) {
    const mod = getImportModuleSpecifier(newExpr.callee.object, scope)
    if (isElysiaModule(mod)) state.hasElysiaImport = true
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
  if (!isElysiaModule(modSpec)) return
  state.hasElysiaImport = true
  if (isIdentifier(imp.local as Node | undefined)) {
    scope.bindings.set((imp.local as Identifier).name, { kind: KIND_ELYSIA_STAR, moduleSpec: modSpec })
  }
}

/**
 * Walk a VariableDeclaration or AssignmentExpression node while updating lexical bindings.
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
  let promotedFactory: LexicalBinding | undefined
  if (rhsNode) {
    if (isFunctionDefinition(rhsNode)) {
      promotedFactory = walkFunctionNode(rhsNode, scope, state, walk)
    } else {
      walk(rhsNode, scope)
    }
  }
  if (!isIdentifier(targetNode)) return
  const resolvedBinding = promotedFactory ?? classifyInitBinding(targetNode.name, rhsNode, scope, state)
  if (isVarDecl) {
    scope.bindings.set(targetNode.name, resolvedBinding)
    return
  }
  const targetScope = findOwningScopeInFunction(scope, targetNode.name)
  if (targetScope) {
    targetScope.bindings.set(targetNode.name, resolvedBinding)
  } else if (!scope.parent) {
    scope.bindings.set(targetNode.name, resolvedBinding)
  }
}

/**
 * Recursively walk an AST node while maintaining lexical scopes, shadowing, and Elysia instance bindings.
 * @param node Current AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function walkNodeInScope(node: Node, scope: ScopeFrame, state: CollectionState): void {
  const recurse = (child: Node, childScope: ScopeFrame): void => walkNodeInScope(child, childScope, state)
  if (node.type === 'ImportExpression') {
    handleImportNode(node as ImportExpression, scope, state)
    return
  }
  if (isCompileUnit(node)) {
    walkStatementList((node.body || []) as Node[], scope, recurse)
    return
  }
  if (node.type === 'ScopedStatement') {
    walkStatementList(((node as unknown as { body?: Node[] }).body || []) as Node[], createScopeFrame(scope), recurse)
    return
  }
  if (isFunctionDefinition(node)) {
    if (!state.handledCallbackFns.has(node)) {
      walkFunctionNode(node, scope, state, recurse)
    }
    return
  }
  if (node.type === 'ReturnStatement') {
    visitChildren(node, (child) => recurse(child, scope))
    recordReturnSnapshot(node, scope, state)
    return
  }
  if (node.type === 'VariableDeclaration' || node.type === 'AssignmentExpression') {
    walkBindingNode(node as VariableDeclaration | AssignmentExpression, scope, state, recurse)
    return
  }
  if (isNewExpression(node)) {
    inspectNewExpression(node, scope, state)
    visitChildren(node, (child) => recurse(child, scope))
    return
  }
  if (isCallExpression(node)) {
    inspectCallExpression(node, scope, state, recurse)
    visitChildren(node, (child) => recurse(child, scope))
    return
  }
  visitChildren(node, (child) => recurse(child, scope))
}

/**
 * Collect Elysia route and lifecycle handlers from a file AST.
 * Returns an empty list if the file does not import `elysia`.
 * @param ast Compiled unit AST
 * @param fallbackSourcefile Fallback source file path if AST nodes lack loc.sourcefile
 * @returns {ElysiaCollectedHandler[]} Collected Elysia handler descriptors
 */
function collectElysiaHandlersFromAst(ast: CompileUnit, fallbackSourcefile = ''): ElysiaCollectedHandler[] {
  const state: CollectionState = {
    hasElysiaImport: false,
    handlers: [],
    fileSource: getSourcefile(ast) || fallbackSourcefile,
    enclosingFnStack: [],
    returnStack: [],
    evaluatingFactories: new Set<FunctionDefinition>(),
    evaluatingPlugins: new Set<FunctionDefinition>(),
    probedFactoryResults: new Map<FunctionDefinition, boolean>(),
    handledCallbackFns: new WeakSet<FunctionDefinition>(),
    walkNode: walkNodeInScope,
  }
  const rootScope = createScopeFrame(null, true)
  walkNodeInScope(ast, rootScope, state)
  if (!state.hasElysiaImport) return []
  return state.handlers
}

/**
 * Check whether a statement directly declares a function-level binding matching `paramName`.
 * @param stmt Direct statement node inside a function's top-level body
 * @param paramName Target identifier name
 * @returns {boolean} True when `stmt` directly declares `paramName`
 */
function statementDirectlyDeclaresName(stmt: Node, paramName: string): boolean {
  if (stmt.type === 'VariableDeclaration') {
    return getDeclName((stmt as VariableDeclaration).id as Node) === paramName
  }
  if (isFunctionDefinition(stmt)) {
    return isIdentifier(stmt.id as Node | undefined) && (stmt.id as Identifier).name === paramName
  }
  if (stmt.type === 'Sequence') {
    const exprs = ((stmt as unknown as { expressions?: Node[] }).expressions || []) as Node[]
    return exprs.some(
      (expr) =>
        expr.type === 'VariableDeclaration' && getDeclName((expr as VariableDeclaration).id as Node) === paramName
    )
  }
  return false
}

/**
 * Check whether a nested function rebinds `paramName` at function scope.
 * @param fn Nested FunctionDefinition node
 * @param paramName Outer Elysia context parameter name
 * @returns {boolean} True if the nested function rebinds `paramName` across its body
 */
function functionRebindsName(fn: FunctionDefinition, paramName: string): boolean {
  if (isIdentifier(fn.id as Node | undefined) && (fn.id as Identifier).name === paramName) return true
  if ((fn.parameters || []).some((param) => getDeclName(param as Node) === paramName)) return true
  return unwrapFunctionBodyStatements(fn.body as Node | undefined).some((stmt) =>
    statementDirectlyDeclaresName(stmt, paramName)
  )
}

/**
 * Check whether a block statement directly declares a VariableDeclaration matching `paramName`.
 * @param block BlockStatement or ScopedStatement node
 * @param paramName Outer Elysia context parameter name
 * @returns {boolean} True if this block directly declares `paramName`
 */
function blockDirectlyDeclaresName(block: Node, paramName: string): boolean {
  const body = ((block as unknown as { body?: Node[] }).body || []) as Node[]
  return body.some((stmt) => statementDirectlyDeclaresName(stmt, paramName))
}

/**
 * Unwrap a single ExpressionStatement wrapper when inspecting direct assignment statements.
 * @param stmt Candidate statement node
 * @returns {Node} Inner expression node or original node
 */
function unwrapExpressionStatement(stmt: Node): Node {
  if (stmt.type === 'ExpressionStatement') {
    const inner = (stmt as unknown as { expression?: Node }).expression
    if (inner) return inner
  }
  return stmt
}

/**
 * Check whether a statement node directly reassigns `paramName` to another value.
 * @param stmt Statement or expression node
 * @param paramName Target parameter name
 * @returns {boolean} True when `stmt` directly assigns to `paramName`
 */
function isDirectParamAssignment(stmt: Node, paramName: string): boolean {
  const target = unwrapExpressionStatement(stmt)
  return (
    target.type === 'AssignmentExpression' &&
    isIdentifier((target as AssignmentExpression).left as Node | undefined) &&
    ((target as AssignmentExpression).left as Identifier).name === paramName
  )
}

/**
 * Record span from the statement following a direct reassignment until the end of its enclosing list.
 * Keeps the assignment RHS itself outside the shadowed span so `ctx = wrap(ctx.query.cmd)` preserves RHS taint.
 * @param stmts Statement list belonging to a single block or function body
 * @param idx Index of the statement containing the reassignment
 * @param spans Output list of shadowed AST spans
 */
function pushTrailingSpan(stmts: Node[], idx: number, spans: AstSpan[]): void {
  const nextSpan = extractSpan(stmts[idx + 1]?.loc)
  const listEndSpan = extractSpan(stmts[stmts.length - 1]?.loc)
  if (!nextSpan || !listEndSpan) return
  spans.push({
    startLine: nextSpan.startLine,
    startCol: nextSpan.startCol,
    endLine: listEndSpan.endLine,
    endCol: listEndSpan.endCol,
  })
}

/**
 * Check a Sequence node for direct assignments to `paramName` and record any trailing range within the sequence.
 * @param seqNode Sequence AST node
 * @param paramName Target parameter name
 * @param spans Output list of shadowed AST spans
 * @returns {boolean} True when the sequence unconditionally reassigns `paramName`
 */
function recordSequenceRebind(seqNode: Node, paramName: string, spans: AstSpan[]): boolean {
  const exprs = ((seqNode as unknown as { expressions?: Node[] }).expressions || []) as Node[]
  for (let i = 0; i < exprs.length; i++) {
    if (isDirectParamAssignment(exprs[i], paramName)) {
      pushTrailingSpan(exprs, i, spans)
      return true
    }
  }
  return false
}

/**
 * Check whether an AST node is a block-like statement container.
 * @param node AST node
 * @returns {boolean} True for `ScopedStatement` or `BlockStatement`
 */
function isBlockLikeNode(node: Node): boolean {
  const nodeType: string = node.type
  return nodeType === 'ScopedStatement' || nodeType === 'BlockStatement'
}

/**
 * Collect nested block statement lists inside a control-flow statement without entering nested functions.
 * @param stmt Control-flow statement node
 * @param onBlock Callback invoked for each child block's statement list
 */
function visitChildBlocks(stmt: Node, onBlock: (body: Node[]) => void): void {
  visitChildren(stmt, (child) => {
    if (isFunctionDefinition(child)) return
    if (isBlockLikeNode(child)) {
      onBlock(((child as unknown as { body?: Node[] }).body || []) as Node[])
    }
  })
}

/**
 * Check whether a single statement unconditionally reassigns outer `param0Name`.
 * @param stmt Statement node
 * @param param0Name Handler's context parameter name
 * @param spans Output list of shadowed AST spans
 * @returns {boolean} True when `stmt` unconditionally reassigns `param0Name`
 */
function stmtRebindsParam(stmt: Node, param0Name: string, spans: AstSpan[]): boolean {
  if (isDirectParamAssignment(stmt, param0Name)) return true
  return stmt.type === 'Sequence' && recordSequenceRebind(stmt, param0Name, spans)
}

/**
 * Visit a statement list in execution order to collect trailing spans after direct reassignments of `param0Name`.
 * Stops at function boundaries, isolates conditional branches, and propagates reassignments out of unconditional bare blocks.
 * @param stmts Statement list
 * @param param0Name Handler's context parameter name
 * @param spans Output list of shadowed AST spans
 * @returns {boolean} True when this statement list unconditionally reassigns the outer `param0Name`
 */
function collectRebindSpansInList(stmts: Node[], param0Name: string, spans: AstSpan[]): boolean {
  const recurseBlock = (body: Node[]): boolean => collectRebindSpansInList(body, param0Name, spans)
  for (let i = 0; i < stmts.length; i++) {
    const stmt = stmts[i]
    if (isFunctionDefinition(stmt)) continue
    if (stmtRebindsParam(stmt, param0Name, spans)) {
      pushTrailingSpan(stmts, i, spans)
      return true
    }
    if (!isBlockLikeNode(stmt)) {
      visitChildBlocks(stmt, recurseBlock)
      continue
    }
    const rebindsInBlock =
      !blockDirectlyDeclaresName(stmt, param0Name) &&
      recurseBlock(((stmt as unknown as { body?: Node[] }).body || []) as Node[])
    if (rebindsInBlock) {
      pushTrailingSpan(stmts, i, spans)
      return true
    }
  }
  return false
}

/**
 * Entry helper to collect sequential parameter reassignment spans inside a handler function body.
 * @param body Handler body node
 * @param param0Name Handler's context parameter name
 * @param spans Output list of shadowed AST spans
 */
function collectReboundParamSpans(body: Node, param0Name: string, spans: AstSpan[]): void {
  collectRebindSpansInList(unwrapFunctionBodyStatements(body), param0Name, spans)
}

/**
 * Collect AST spans where `param0Name` is shadowed by nested functions, redeclaring blocks,
 * or sequential reassignments within the same block/handler body.
 * @param handlerFn Elysia handler FunctionDefinition node
 * @param param0Name Handler's context parameter name
 * @returns {AstSpan[]} Array of spans where `param0Name` is shadowed or rebound
 */
function collectShadowedFnSpans(handlerFn: FunctionDefinition, param0Name: string): AstSpan[] {
  const spans: AstSpan[] = []
  const visitNested = (node: Node): void => {
    if (
      (isFunctionDefinition(node) && functionRebindsName(node, param0Name)) ||
      (isBlockLikeNode(node) && blockDirectlyDeclaresName(node, param0Name))
    ) {
      const span = extractSpan(node.loc)
      if (span) spans.push(span)
    }
    visitChildren(node, visitNested)
  }
  if (handlerFn.body) {
    visitNested(handlerFn.body as Node)
    collectReboundParamSpans(handlerFn.body as Node, param0Name, spans)
  }
  return spans
}

/**
 * Extract temporary alias bindings initialized directly from `param0Name` inside a Sequence node.
 * @param seqNode Sequence AST node
 * @param seqSpan Complete span of the Sequence node
 * @param param0Name Handler's context parameter name
 * @param aliases Output list of temporary alias ranges
 */
function recordSequenceTempAliases(
  seqNode: Node,
  seqSpan: AstSpan,
  param0Name: string,
  aliases: TempAliasRange[]
): void {
  const exprs = ((seqNode as unknown as { expressions?: Node[] }).expressions || []) as Node[]
  for (const expr of exprs) {
    if (expr.type !== 'VariableDeclaration') continue
    const decl = expr as VariableDeclaration
    const declId = decl.id as Node | undefined
    const declInit = decl.init as Node | undefined
    if (isIdentifier(declId) && isTempVarName(declId.name) && isIdentifier(declInit) && declInit.name === param0Name) {
      aliases.push({ aliasName: declId.name, span: seqSpan })
    }
  }
}

/**
 * Collect Sequence-scoped temporary variables created when destructuring `param0Name` inside handler body.
 * @param handlerFn Elysia handler FunctionDefinition node
 * @param param0Name Handler's context parameter name
 * @param shadowedFnSpans Spans where `param0Name` is shadowed
 * @returns {TempAliasRange[]} Recorded temporary alias ranges
 */
function collectDestructuredTempAliases(
  handlerFn: FunctionDefinition,
  param0Name: string,
  shadowedFnSpans: AstSpan[]
): TempAliasRange[] {
  const aliases: TempAliasRange[] = []
  const visit = (node: Node): void => {
    const nodeSpan = extractSpan(node.loc)
    if (nodeSpan && shadowedFnSpans.some((shadowSpan) => isSpanWithin(nodeSpan, shadowSpan))) {
      return
    }
    if (node.type === 'Sequence' && nodeSpan) {
      recordSequenceTempAliases(node, nodeSpan, param0Name, aliases)
      return
    }
    visitChildren(node, visit)
  }
  if (handlerFn.body) {
    visit(handlerFn.body as Node)
  }
  return aliases
}

/**
 * Build a deduplication key for an Elysia handler based on normalized file path and exact AST span.
 * @param filePath Handler source file path
 * @param fnNode Handler AST node
 * @param fallbackName Fallback handler name
 * @returns {string} Deduplication key string
 */
function buildHandlerDedupKey(filePath: string, fnNode: FunctionDefinition | undefined, fallbackName?: string): string {
  const normalized = normalizePath(filePath)
  const span = extractSpan(fnNode?.loc)
  if (span) {
    return `${normalized}::${span.startLine}:${span.startCol}-${span.endLine}:${span.endCol}`
  }
  return `${normalized}::name:${fallbackName || fnNode?.name || ANONYMOUS_FUNC_NAME}`
}

/**
 * Check whether an access chain root matches the handler's context parameter or a destructured temp alias.
 * @param chain Flattened access chain
 * @param nodeSpan Complete span of the access node
 * @param handlerScope Enclosing ElysiaHandlerScope
 * @returns {boolean} True when root resolves to the handler's context parameter
 */
function matchesScopedContextRoot(chain: AccessChain, nodeSpan: AstSpan, handlerScope: ElysiaHandlerScope): boolean {
  return (
    chain.rootName === handlerScope.param0Name ||
    handlerScope.destructuredAliases.some(
      (alias) => alias.aliasName === chain.rootName && isSpanWithin(nodeSpan, alias.span)
    )
  )
}

/**
 * Compute the set of context source prefixes excluded for a single registration stage.
 * @param kind Handler kind (`route` or `lifecycle`)
 * @param method Route or lifecycle method name
 * @returns {Set<string>} Excluded context source prefixes for this stage
 */
function getStageExcludedSources(kind: 'route' | 'lifecycle', method: string): Set<string> {
  if (kind !== 'lifecycle') return new Set<string>()
  return new Set(ELYSIA_LIFECYCLE_EXCLUDED_SOURCES.get(method) ?? [])
}

/**
 * Intersect a handler's existing excluded sources with a new registration stage so allowed sources are unioned.
 * @param existing Previously registered handler scope
 * @param handler Newly observed registration for the same handler function
 */
function mergeHandlerScopeStage(existing: ElysiaHandlerScope, handler: ElysiaCollectedHandler): void {
  const nextExcluded = getStageExcludedSources(handler.kind, handler.method)
  for (const src of Array.from(existing.excludedSources)) {
    if (!nextExcluded.has(src)) existing.excludedSources.delete(src)
  }
}

/**
 * Check whether a MemberAccess chain matches an Elysia context taint source prefix given excluded sources.
 * @param chain Flattened access chain
 * @param excludedSources Optional set of context source prefixes excluded across all registered stages
 * @returns {boolean} True when segments match an allowed Elysia context source prefix
 */
function matchesElysiaSourcePrefix(chain: AccessChain, excludedSources?: Set<string>): boolean {
  if (chain.segments.length === 0) return false
  if (excludedSources?.has(chain.segments[0])) return false
  const joined = chain.segments.join('.')
  return ELYSIA_CONTEXT_MEMBER_SOURCE_PREFIXES.some((prefix) => joined === prefix || joined.startsWith(`${prefix}.`))
}

/**
 * Check whether a MemberAccess node matches an Elysia context taint source on `param0Name`.
 * @param node AST node
 * @param param0Name Elysia context parameter name
 * @param method Optional lifecycle or route method name for stage-aware filtering
 * @returns {boolean} True if node is an Elysia context member taint source
 */
function isElysiaMemberSource(node: Node | undefined, param0Name: string, method?: string): boolean {
  if (!param0Name || !isMemberAccess(node)) return false
  const chain = extractAccessChain(node)
  if (!chain || chain.rootName !== param0Name) return false
  return matchesElysiaSourcePrefix(chain, method ? ELYSIA_LIFECYCLE_EXCLUDED_SOURCES.get(method) : undefined)
}

/**
 * Check whether a MemberAccess node matches an Elysia context taint source inside a handler scope.
 * @param node AST node
 * @param nodeSpan Complete span of `node`
 * @param handlerScope Enclosing ElysiaHandlerScope
 * @returns {boolean} True if node is an Elysia context member taint source
 */
function isElysiaScopedMemberSource(node: Node, nodeSpan: AstSpan, handlerScope: ElysiaHandlerScope): boolean {
  if (!isMemberAccess(node)) return false
  const chain = extractAccessChain(node)
  if (!chain || !matchesScopedContextRoot(chain, nodeSpan, handlerScope)) return false
  return matchesElysiaSourcePrefix(chain, handlerScope.excludedSources)
}

/**
 * Index `topScope.context.funcs` once per normalized source file path for fast handler lookup.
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
 * Match a handler's AST node or exact start/end span inside the pre-indexed file function symbols.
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
    if (
      targetSpan &&
      fSpan &&
      fSpan.startLine === targetSpan.startLine &&
      fSpan.startCol === targetSpan.startCol &&
      fSpan.endLine === targetSpan.endLine &&
      fSpan.endCol === targetSpan.endCol
    ) {
      return fclos
    }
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
 * Preserves local helper functions across outer factories and nested `.group()` / `.use()` callbacks.
 * @param handler Collected Elysia handler descriptor
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object owning the file
 * @param enclosingScopeCache Per-analysis cache mapping enclosing function AST node to synthesized Scoped frame
 * @returns {any} Lexical parent scope symbol or undefined
 */
function getOrCreateEnclosingScope(
  handler: ElysiaCollectedHandler,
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
 * Check whether a runtime scope chain contains the exact helper symbol (matching AST node or span).
 * @param scope Starting symbol scope
 * @param name Helper member name
 * @param expectedSym Synthesized helper symbol from the enclosing function scope
 * @returns {boolean} True when the matching helper identity exists on `scope` or an ancestor scope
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
      if (expectedSpan && actualSpan && spansEqual(expectedSpan, actualSpan)) return true
    }
    cur = cur.parent
  }
  return false
}

/**
 * Check whether any helper declared along a synthesized enclosing scope chain is missing or mismatched on `existingParent`.
 * @param enclosingScope Synthesized innermost enclosing scope
 * @param modBaseScope Module base scope where traversal stops
 * @param existingParent Existing parent scope of a pre-indexed handler symbol
 * @returns {boolean} True when at least one enclosing local helper is missing or shadowed by a different symbol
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
 * Resolve a handler function node either from the file symbol index (when enclosing helpers match)
 * or by synthesizing a lexically scoped FunctionValue closure.
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object
 * @param handler Collected Elysia handler descriptor
 * @param fnNode Handler FunctionDefinition node
 * @param enclosingScopeCache Per-analysis cache of synthesized enclosing scopes
 * @returns {FuncSymbolLike | undefined} Resolved or synthesized function closure symbol
 */
function resolveFnNodeSymbol(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  handler: ElysiaCollectedHandler,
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
 * Resolve a collected handler's function closure symbol, prioritizing exact AST/span matches
 * and synthesizing a lexically scoped closure before falling back to module-scope name lookup.
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object
 * @param handler Collected Elysia handler descriptor
 * @param enclosingScopeCache Per-analysis cache of synthesized enclosing scopes
 * @returns {FuncSymbolLike | undefined} Resolved function closure symbol or undefined
 */
function resolveHandlerSymbol(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  handler: ElysiaCollectedHandler,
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
 * JavaScript/TypeScript Elysia framework taint analysis checker.
 * Reuses sink matching and finding construction from ExpressTaintChecker with tag `ELYSIA_INPUT`.
 */
class ElysiaTaintChecker extends ExpressTaintChecker {
  static readonly CHECKER_ID_ELYSIA = CHECKER_ID_ELYSIA

  static readonly TAINT_TAG_NAME_ELYSIA = TAINT_TAG_NAME_ELYSIA

  static readonly collectElysiaHandlersFromAst = collectElysiaHandlersFromAst

  static readonly isElysiaMemberSource = isElysiaMemberSource

  static readonly extractAccessChain = extractAccessChain

  static readonly getParam0Name = getParam0Name

  readonly handlerScopesByFile: Map<string, ElysiaHandlerScope[]>

  private readonly seenHandlerKeys: Set<string>

  private readonly handlerScopeByKey: Map<string, ElysiaHandlerScope>

  /**
   * Initialize Elysia taint checker with `taint_flow_elysia_input` and `ELYSIA_INPUT`.
   * @param resultManager Result manager instance
   */
  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID_ELYSIA, TAINT_TAG_NAME_ELYSIA)
    this.handlerScopesByFile = new Map<string, ElysiaHandlerScope[]>()
    this.seenHandlerKeys = new Set<string>()
    this.handlerScopeByKey = new Map<string, ElysiaHandlerScope>()
  }

  /**
   * Collect Elysia entrypoints at analysis start and append them to the analyzer queue.
   * @param analyzer JavaScript analyzer instance
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    this.entryPoints = []
    this.handlerScopesByFile.clear()
    this.seenHandlerKeys.clear()
    this.handlerScopeByKey.clear()
    this.prepareEntryPoints(analyzer, analyzer.topScope, analyzer.fileManager)
    if (this.entryPoints.length > 0) {
      analyzer.entryPoints.push(...this.entryPoints)
    }
  }

  /**
   * Disabled to avoid applying unscoped global context rules outside Elysia handlers
   * and to prevent false positives on safe properties such as `ctx.set` or `ctx.store`.
   */
  triggerAtIdentifier(): void {
    // Elysia taint sources are strictly scoped via triggerAtMemberAccess.
  }

  /**
   * Discover Elysia route and lifecycle handlers across all parsed files in `fileManager`.
   * @param analyzer JavaScript analyzer instance
   * @param topScope Analyzer top-level scope
   * @param fileManager Analyzer file manager map
   */
  prepareEntryPoints(analyzer: any, topScope: any, fileManager: any): void {
    if (config.entryPointMode === 'ONLY_CUSTOM' || !fileManager || typeof fileManager !== 'object') {
      return
    }
    logger.info('YASA collecting elysia source and entrypoint...')
    const funcsByFile = buildFuncsByFileIndex(analyzer)

    for (const filePath of Object.getOwnPropertyNames(fileManager)) {
      try {
        this.collectEntryPointsForFile(filePath, fileManager[filePath], analyzer, topScope, funcsByFile)
      } catch (e: any) {
        handleException(
          e,
          '[elysia-taint-checker] An error occurred while collecting Elysia entrypoints',
          '[elysia-taint-checker] An error occurred while collecting Elysia entrypoints'
        )
      }
    }
  }

  /**
   * Collect and register Elysia entrypoints and scoped taint ranges for a single file.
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
    const collectedHandlers = collectElysiaHandlersFromAst(astNode, sourcefile)
    if (collectedHandlers.length === 0) return

    const modSym = topScope?.context?.modules?.members?.get?.(filePath)
    const enclosingScopeCache = new Map<FunctionDefinition, any>()
    for (const handler of collectedHandlers) {
      this.processCollectedHandler(handler, sourcefile, funcsByFile, modSym, enclosingScopeCache)
    }
  }

  /**
   * Resolve, deduplicate, stage-merge, and register a single collected Elysia handler.
   * @param handler Collected Elysia handler descriptor
   * @param sourcefile Fallback source file path for the compile unit
   * @param funcsByFile Pre-indexed function symbols grouped by normalized file path
   * @param modSym Module symbol owning the file
   * @param enclosingScopeCache Per-analysis cache of synthesized enclosing scopes
   */
  private processCollectedHandler(
    handler: ElysiaCollectedHandler,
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
    if (this.seenHandlerKeys.has(dedupKey)) {
      const existingScope = this.handlerScopeByKey.get(dedupKey)
      if (existingScope) mergeHandlerScopeStage(existingScope, handler)
      return
    }
    this.seenHandlerKeys.add(dedupKey)

    const scopeEntry = this.registerHandlerScope(handlerFile, handler, resolvedFnNode)
    if (!scopeEntry) return
    this.handlerScopeByKey.set(dedupKey, scopeEntry)
    this.registerEntryPoint(handlerFile, handler, resolvedFnNode, fclos, modSym)
  }

  /**
   * Record a verified Elysia handler's exact source span, shadowed nested/block spans, and destructuring aliases.
   * Returns undefined when the handler lacks a complete AST span or context parameter name so entrypoint registration stays aligned.
   * @param handlerFile Handler source file path
   * @param handler Collected Elysia handler descriptor
   * @param resolvedFnNode Handler AST node
   * @returns {ElysiaHandlerScope | undefined} Registered scope entry or undefined when incomplete
   */
  private registerHandlerScope(
    handlerFile: string,
    handler: ElysiaCollectedHandler,
    resolvedFnNode: FunctionDefinition | undefined
  ): ElysiaHandlerScope | undefined {
    const param0Name = getParam0Name(resolvedFnNode)
    const span = extractSpan(resolvedFnNode?.loc)
    if (!param0Name || !resolvedFnNode || !span) return undefined

    const shadowedFnSpans = collectShadowedFnSpans(resolvedFnNode, param0Name)
    const destructuredAliases = collectDestructuredTempAliases(resolvedFnNode, param0Name, shadowedFnSpans)
    const normalizedFilePath = normalizePath(handlerFile)
    const scopeEntry: ElysiaHandlerScope = {
      filePath: handlerFile,
      normalizedFilePath,
      functionName: handler.handlerName || resolvedFnNode.name || ANONYMOUS_FUNC_NAME,
      param0Name,
      excludedSources: getStageExcludedSources(handler.kind, handler.method),
      span,
      shadowedFnSpans,
      destructuredAliases,
      fnNode: resolvedFnNode,
    }
    const existing = this.handlerScopesByFile.get(normalizedFilePath)
    if (existing) existing.push(scopeEntry)
    else this.handlerScopesByFile.set(normalizedFilePath, [scopeEntry])
    return scopeEntry
  }

  /**
   * Create and append a function-call EntryPoint for a verified Elysia handler symbol.
   * @param handlerFile Handler source file path
   * @param handler Collected Elysia handler descriptor
   * @param resolvedFnNode Handler AST node
   * @param fclos Verified function closure symbol
   * @param modSym Module symbol fallback for scopeVal
   */
  private registerEntryPoint(
    handlerFile: string,
    handler: ElysiaCollectedHandler,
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
    entryPoint.framework = 'elysia'
    entryPoint.funcLocStart = resolvedFnNode?.loc?.start?.line
    entryPoint.funcLocEnd = resolvedFnNode?.loc?.end?.line
    entryPoint.entryPointSymVal = fclos
    this.entryPoints.push(entryPoint)
  }

  /**
   * Locate the innermost registered Elysia handler scope enclosing `node`.
   * Fails closed when location metadata is missing or when a nested function/block shadows `param0Name`.
   * @param node AST node under evaluation
   * @returns {ElysiaHandlerScope | undefined} Matching ElysiaHandlerScope or undefined
   */
  private findMatchingHandlerScope(node: BaseNode | undefined): ElysiaHandlerScope | undefined {
    const normalizedFile = normalizePath(getSourcefile(node))
    const nodeSpan = extractSpan(node?.loc)
    if (!normalizedFile || !nodeSpan) return undefined

    const scopes = this.handlerScopesByFile.get(normalizedFile)
    if (!scopes || scopes.length === 0) return undefined

    let best: ElysiaHandlerScope | undefined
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
   * Mark `ELYSIA_INPUT` taint on Elysia context property accesses inside registered handler scopes.
   * Handles both direct `ctx.*` accesses and lowered destructured parameter reads (`__tmpN__.query`, etc.).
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
    if (handlerScope && isElysiaScopedMemberSource(node, nodeSpan, handlerScope)) {
      IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_NAME_ELYSIA })
    }
  }
}

export = ElysiaTaintChecker
