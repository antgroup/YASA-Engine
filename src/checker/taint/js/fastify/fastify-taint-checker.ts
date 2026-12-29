import type {
  AssignmentExpression,
  BaseNode,
  CallExpression,
  CompileUnit,
  FunctionDefinition,
  Identifier,
  ImportExpression,
  MemberAccess,
  NewExpression,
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
const ExpressTaintChecker = require('../express/express-taint-checker')

const CHECKER_ID_FASTIFY = 'taint_flow_fastify_input'
const TAINT_TAG_NAME_FASTIFY = 'FASTIFY_INPUT'
const ANONYMOUS_FUNC_NAME = '<anonymous>'

const PROP_DEFAULT = 'default'
const PROP_FASTIFY = 'fastify'
const KIND_TEMP_IMPORT = 'temp-import'
const KIND_FASTIFY_CTOR = 'fastify-ctor'
const KIND_FASTIFY_STAR = 'fastify-star'
const KIND_FASTIFY_INSTANCE = 'fastify-instance'

const FASTIFY_MODULES = new Set(['fastify'])
const FASTIFY_HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'all'])
const FASTIFY_LIFECYCLE_HOOKS = new Set(['onRequest', 'preParsing', 'preValidation', 'preHandler'])
const FASTIFY_ROUTE_HANDLER_PROPS = new Set(['handler', 'preHandler', 'onRequest', 'preValidation', 'preParsing'])
const FASTIFY_CHAINABLE_METHODS = new Set([...FASTIFY_HTTP_METHODS, 'route', 'addHook', 'register'])

const FASTIFY_REQUEST_MEMBER_SOURCE_PREFIXES = [
  'query',
  'body',
  'params',
  'headers',
  'raw.url',
  'raw.headers',
  'cookies',
  'url',
  'originalUrl',
  'hostname',
  'ip',
  'ips',
  'protocol',
]

const AST_SKIP_KEYS = new Set(['parent', 'loc', '_meta', 'tokens', 'comments'])

type BindingKind =
  | typeof KIND_FASTIFY_CTOR
  | typeof KIND_FASTIFY_STAR
  | typeof KIND_FASTIFY_INSTANCE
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

interface FastifyHandlerScope {
  filePath: string
  normalizedFilePath: string
  functionName: string
  param0Name: string
  span: AstSpan
  shadowedFnSpans: AstSpan[]
  fnNode: FunctionDefinition
}

interface FastifyCollectedHandler {
  fnNode?: FunctionDefinition
  handlerName?: string
  handlerNode: Node
  kind: 'hook' | 'route'
  method: string
  sourcefile: string
}

interface PendingPlugin {
  fnNode: FunctionDefinition
  declScope: ScopeFrame
}

interface AccessChain {
  rootName: string
  segments: string[]
}

interface CollectionState {
  hasFastifyImport: boolean
  handlers: FastifyCollectedHandler[]
  fileSource: string
  pendingPlugins: PendingPlugin[]
  visitedPluginFns: Set<FunctionDefinition>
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
function isNewExpression(node: Node | undefined): node is NewExpression {
  return node?.type === 'NewExpression'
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
 * Check whether a module specifier belongs to Fastify.
 * @param spec Module specifier string
 * @returns {boolean} True for `fastify`
 */
function isFastifyModule(spec: string | undefined): spec is string {
  return Boolean(spec && FASTIFY_MODULES.has(spec))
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
 * Extract the module specifier from a CommonJS require(...) or ESM ImportExpression.
 * @param node AST node
 * @returns {string | undefined} Module specifier if present
 */
function getImportModuleSpecifier(node: Node | undefined): string | undefined {
  if (!node) return undefined
  if (isCallExpression(node) && isIdentifier(node.callee) && node.callee.name === 'require') {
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
 * Find the scope frame that owns a binding name without crossing a function/module boundary.
 * Prevents assignments inside uncalled nested functions from mutating outer bindings.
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
 * Check whether an identifier name matches the UAST parser's temporary import variable pattern.
 * @param name Identifier name
 * @returns {boolean} True for __tmpN__ identifiers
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
 * Check whether a property name selects the Fastify factory function from a module namespace.
 * @param propName Member property name
 * @returns {boolean} True for `default` or `fastify`
 */
function isFastifyFactoryMember(propName: string): boolean {
  return propName === PROP_DEFAULT || propName === PROP_FASTIFY
}

/**
 * Check whether a callee AST node resolves to the Fastify factory/constructor.
 * @param node Callee AST node
 * @param scope Active lexical scope
 * @returns {boolean} True when callee resolves to Fastify
 */
function isFastifyCtorMatching(node: Node | undefined, scope: ScopeFrame): boolean {
  if (!node) return false
  if (isIdentifier(node)) {
    const binding = lookupBinding(scope, node.name)
    return binding?.kind === KIND_FASTIFY_CTOR || binding?.kind === KIND_FASTIFY_STAR
  }
  if (isMemberAccess(node) && isIdentifier(node.object) && isIdentifier(node.property)) {
    const binding = lookupBinding(scope, node.object.name)
    return binding?.kind === KIND_FASTIFY_STAR && isFastifyFactoryMember(node.property.name)
  }
  return isFastifyModule(getImportModuleSpecifier(node))
}

/**
 * Check whether an expression instantiates a Fastify server instance.
 * @param node AST node
 * @param scope Active lexical scope
 * @returns {boolean} True for `fastify(...)`, `Fastify(...)`, or `new Fastify(...)`
 */
function isFastifyInstanceExpression(node: Node | undefined, scope: ScopeFrame): boolean {
  if (!node || (!isNewExpression(node) && !isCallExpression(node))) return false
  return isFastifyCtorMatching(node.callee, scope)
}

/**
 * Check whether a call receiver refers to a Fastify instance in the active lexical scope.
 * @param node Receiver AST node
 * @param scope Active lexical scope
 * @returns {boolean} True when receiver is a Fastify instance
 */
function isFastifyInstanceReceiver(node: Node | undefined, scope: ScopeFrame): boolean {
  if (!node) return false
  if (isIdentifier(node)) return lookupBinding(scope, node.name)?.kind === KIND_FASTIFY_INSTANCE
  if (isFastifyInstanceExpression(node, scope)) return true
  if (
    isCallExpression(node) &&
    isMemberAccess(node.callee) &&
    isIdentifier(node.callee.property) &&
    FASTIFY_CHAINABLE_METHODS.has(node.callee.property.name)
  ) {
    return isFastifyInstanceReceiver(node.callee.object, scope)
  }
  return false
}

/**
 * Classify a direct require/import binding.
 * @param targetName Variable name being bound
 * @param modSpec Imported module specifier
 * @param state File-level collection state
 * @returns {LexicalBinding} Lexical binding for the import
 */
function classifyImportBinding(targetName: string, modSpec: string, state: CollectionState): LexicalBinding {
  if (!isFastifyModule(modSpec)) return { kind: 'other' }
  state.hasFastifyImport = true
  if (isTempVarName(targetName)) {
    return { kind: KIND_TEMP_IMPORT, moduleSpec: modSpec }
  }
  return { kind: KIND_FASTIFY_CTOR, moduleSpec: modSpec }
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
    return { kind: KIND_FASTIFY_STAR, moduleSpec: existing.moduleSpec }
  }
  return {
    kind: existing.kind,
    moduleSpec: existing.moduleSpec,
    fnNode: existing.fnNode,
    declScope: existing.declScope,
  }
}

/**
 * Classify a member-access initializer rooted at a temporary import or Fastify namespace.
 * @param init MemberAccess node
 * @param scope Active lexical scope
 * @returns {LexicalBinding | undefined} Classified constructor binding if matched
 */
function classifyMemberImportBinding(init: MemberAccess, scope: ScopeFrame): LexicalBinding | undefined {
  if (!isIdentifier(init.object) || !isIdentifier(init.property)) return undefined
  const objBinding = lookupBinding(scope, init.object.name)
  const isFastifyImportRoot =
    (objBinding?.kind === KIND_TEMP_IMPORT || objBinding?.kind === KIND_FASTIFY_STAR) && Boolean(objBinding.moduleSpec)
  if (isFastifyImportRoot && isFastifyFactoryMember(init.property.name)) {
    return { kind: KIND_FASTIFY_CTOR, moduleSpec: objBinding.moduleSpec }
  }
  return undefined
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
  const directMod = getImportModuleSpecifier(init)
  if (directMod) {
    return classifyImportBinding(targetName, directMod, state)
  }
  if (isMemberAccess(init)) {
    const memberBinding = classifyMemberImportBinding(init, scope)
    if (memberBinding) return memberBinding
  }
  if (isIdentifier(init)) {
    return classifyAliasBinding(init.name, scope)
  }
  if (isFunctionDefinition(init)) return { kind: 'function', fnNode: init, declScope: scope }
  if (isFastifyInstanceExpression(init, scope)) return { kind: KIND_FASTIFY_INSTANCE }
  return { kind: 'other' }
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
 * Record a single Fastify route or hook handler argument resolved inside the active lexical scope.
 * @param arg Handler argument AST node
 * @param kind Hook or route classification
 * @param method HTTP method name, `route`, or hook name
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordHandlerArg(
  arg: Node | undefined,
  kind: 'hook' | 'route',
  method: string,
  scope: ScopeFrame,
  state: CollectionState
): void {
  if (!arg || isStringOrRegexLiteral(arg)) return
  if (isFunctionDefinition(arg)) {
    state.handlers.push({
      fnNode: arg,
      handlerName: isIdentifier(arg.id as Node | undefined) ? (arg.id as Identifier).name : arg.name,
      handlerNode: arg,
      kind,
      method,
      sourcefile: getSourcefile(arg) || state.fileSource,
    })
    return
  }
  if (isIdentifier(arg)) {
    const binding = lookupBinding(scope, arg.name)
    state.handlers.push({
      fnNode: binding?.kind === 'function' ? binding.fnNode : undefined,
      handlerName: arg.name,
      handlerNode: arg,
      kind,
      method,
      sourcefile: getSourcefile(binding?.fnNode) || state.fileSource,
    })
    return
  }
  if (isMemberAccess(arg)) {
    const printed = AstUtil.prettyPrintAST(arg)
    if (printed) {
      state.handlers.push({
        handlerName: printed,
        handlerNode: arg,
        kind,
        method,
        sourcefile: getSourcefile(arg) || state.fileSource,
      })
    }
  }
}

/**
 * Extract the key name from an ObjectProperty node.
 * @param prop Property descriptor AST node
 * @returns {string | undefined} Property key name if statically known
 */
function getObjectPropertyName(prop: ObjectPropertyLike): string | undefined {
  if (isIdentifier(prop.key)) return prop.key.name
  return getStringLiteralValue(prop.key)
}

/**
 * Record a single handler value or an array (lowered ObjectExpression with numeric keys / ArrayExpression) of handlers.
 * @param value Property value AST node
 * @param kind Handler kind (`route` or `hook`)
 * @param method Route method or hook name
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordHandlerOrArray(
  value: Node | undefined,
  kind: 'hook' | 'route',
  method: string,
  scope: ScopeFrame,
  state: CollectionState
): void {
  if (!value) return
  const valueType: string = value.type
  if (valueType === 'ArrayExpression') {
    const elements = ((value as unknown as { elements?: Node[] }).elements || []) as Node[]
    for (const elem of elements) {
      recordHandlerArg(elem, kind, method, scope, state)
    }
    return
  }
  if (valueType === 'ObjectExpression') {
    const props = ((value as unknown as { properties?: ObjectPropertyLike[] }).properties || []) as ObjectPropertyLike[]
    for (const prop of props) {
      recordHandlerArg(prop.value, kind, method, scope, state)
    }
    return
  }
  recordHandlerArg(value, kind, method, scope, state)
}

/**
 * Extract handler and lifecycle hook callbacks from a Fastify route options ObjectExpression.
 * @param objNode ObjectExpression node
 * @param method Label used for recorded handlers
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function collectRouteOptionsHandlers(objNode: Node, method: string, scope: ScopeFrame, state: CollectionState): void {
  if (objNode.type !== 'ObjectExpression') return
  const props = ((objNode as unknown as { properties?: ObjectPropertyLike[] }).properties || []) as ObjectPropertyLike[]
  for (const prop of props) {
    const keyName = getObjectPropertyName(prop)
    if (!keyName || !FASTIFY_ROUTE_HANDLER_PROPS.has(keyName)) continue
    const handlerKind: 'hook' | 'route' = keyName === 'handler' ? 'route' : 'hook'
    recordHandlerOrArray(prop.value, handlerKind, keyName === 'handler' ? method : keyName, scope, state)
  }
}

/**
 * Queue a named plugin function passed to `app.register(userRoutes)` for deferred traversal
 * with its first parameter bound as a Fastify instance.
 * @param pluginArg First argument of `app.register(...)`
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function enqueueNamedPlugin(pluginArg: Node | undefined, scope: ScopeFrame, state: CollectionState): void {
  if (!isIdentifier(pluginArg)) return
  const binding = lookupBinding(scope, pluginArg.name)
  if (binding?.kind !== 'function' || !binding.fnNode || state.visitedPluginFns.has(binding.fnNode)) return
  state.visitedPluginFns.add(binding.fnNode)
  state.pendingPlugins.push({ fnNode: binding.fnNode, declScope: binding.declScope || scope })
}

/**
 * Return the inline FunctionDefinition callback when `call` is `fastifyInstance.register(fn, ...)`.
 * @param call CallExpression AST node
 * @param scope Active lexical scope
 * @returns {FunctionDefinition | undefined} Inline plugin callback or undefined
 */
function getInlinePluginCallback(call: CallExpression, scope: ScopeFrame): FunctionDefinition | undefined {
  if (!isMemberAccess(call.callee) || !isIdentifier(call.callee.property)) return undefined
  if (call.callee.property.name !== 'register') return undefined
  if (!isFastifyInstanceReceiver(call.callee.object, scope)) return undefined
  const firstArg = call.arguments?.[0]
  return isFunctionDefinition(firstArg) ? firstArg : undefined
}

/**
 * Inspect arguments of a Fastify shorthand route method (`get`, `post`, `put`, etc.).
 * Supports both `(url, handler)` and `(url, opts, handler)` forms.
 * @param args Call arguments
 * @param methodName HTTP method name
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function collectShorthandRouteArgs(args: Node[], methodName: string, scope: ScopeFrame, state: CollectionState): void {
  for (let i = 1; i < args.length; i++) {
    const arg = args[i]
    if (isStringOrRegexLiteral(arg)) continue
    if (arg.type === 'ObjectExpression') {
      collectRouteOptionsHandlers(arg, methodName, scope, state)
      continue
    }
    recordHandlerArg(arg, 'route', methodName, scope, state)
  }
}

/**
 * Inspect a CallExpression for Fastify imports, routes, hooks, or plugin registrations.
 * @param call CallExpression node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function inspectCallExpression(call: CallExpression, scope: ScopeFrame, state: CollectionState): void {
  if (isFastifyModule(getImportModuleSpecifier(call))) {
    state.hasFastifyImport = true
  }
  if (!isMemberAccess(call.callee) || !isIdentifier(call.callee.property)) return
  const methodName = call.callee.property.name
  const args = call.arguments || []
  if (args.length === 0 || !isFastifyInstanceReceiver(call.callee.object, scope)) return

  if (FASTIFY_HTTP_METHODS.has(methodName)) {
    collectShorthandRouteArgs(args, methodName, scope, state)
    return
  }
  if (methodName === 'route') {
    collectRouteOptionsHandlers(args[0], 'route', scope, state)
    return
  }
  if (methodName === 'addHook') {
    const hookName = getStringLiteralValue(args[0])
    if (hookName && FASTIFY_LIFECYCLE_HOOKS.has(hookName)) {
      recordHandlerArg(args[1], 'hook', hookName, scope, state)
    }
    return
  }
  if (methodName === 'register') {
    enqueueNamedPlugin(args[0], scope, state)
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
  if (!isFastifyModule(modSpec)) return
  state.hasFastifyImport = true
  if (isIdentifier(imp.local as Node | undefined)) {
    scope.bindings.set((imp.local as Identifier).name, { kind: KIND_FASTIFY_CTOR, moduleSpec: modSpec })
  }
}

/**
 * Populate a fresh child scope for a FunctionDefinition with parameter shadowing bindings.
 * When `firstParamIsInstance` is true, parameter 0 is marked as a Fastify plugin instance.
 * @param fn FunctionDefinition node
 * @param parentScope Enclosing lexical scope
 * @param firstParamIsInstance Whether parameter 0 represents a Fastify plugin instance
 * @returns {ScopeFrame} Fresh child scope for the function body
 */
function createFunctionScope(
  fn: FunctionDefinition,
  parentScope: ScopeFrame,
  firstParamIsInstance = false
): ScopeFrame {
  const fnScope = createScopeFrame(parentScope, true)
  if (isIdentifier(fn.id as Node | undefined)) {
    fnScope.bindings.set((fn.id as Identifier).name, { kind: 'function', fnNode: fn, declScope: parentScope })
  }
  const params = fn.parameters || []
  for (let i = 0; i < params.length; i++) {
    const paramName = getDeclName(params[i] as Node)
    if (!paramName) continue
    const kind: BindingKind = i === 0 && firstParamIsInstance ? KIND_FASTIFY_INSTANCE : 'other'
    fnScope.bindings.set(paramName, { kind })
  }
  return fnScope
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
  if (node.type === 'VariableDeclaration') {
    if (node.init) walk(node.init as Node, scope)
    if (isIdentifier(node.id as Node | undefined)) {
      const { name } = node.id as Identifier
      scope.bindings.set(name, classifyInitBinding(name, node.init as Node | undefined, scope, state))
    }
    return
  }
  if (node.right) walk(node.right as Node, scope)
  if (isIdentifier(node.left as Node | undefined)) {
    const { name } = node.left as Identifier
    const targetScope = findOwningScopeInFunction(scope, name)
    if (targetScope) {
      targetScope.bindings.set(name, classifyInitBinding(name, node.right as Node | undefined, scope, state))
    } else if (!scope.parent) {
      scope.bindings.set(name, classifyInitBinding(name, node.right as Node | undefined, scope, state))
    }
  }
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
 * Walk a `fastifyInstance.register(inlinePlugin, ...)` call, binding the plugin callback's
 * first parameter as a Fastify instance inside its body scope.
 * @param call CallExpression node
 * @param inlinePlugin Inline plugin FunctionDefinition argument
 * @param scope Active lexical scope
 * @param recurse Recursive walk callback
 */
function walkInlinePluginCall(
  call: CallExpression,
  inlinePlugin: FunctionDefinition,
  scope: ScopeFrame,
  recurse: (child: Node, childScope: ScopeFrame) => void
): void {
  recurse(call.callee, scope)
  for (const arg of call.arguments || []) {
    if (arg === inlinePlugin) {
      if (inlinePlugin.body) {
        recurse(inlinePlugin.body as Node, createFunctionScope(inlinePlugin, scope, true))
      }
    } else {
      recurse(arg, scope)
    }
  }
}

/**
 * Walk a CallExpression, handling inline `register(fn)` plugin callbacks specially.
 * @param call CallExpression node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param recurse Recursive walk callback
 */
function walkCallNode(
  call: CallExpression,
  scope: ScopeFrame,
  state: CollectionState,
  recurse: (child: Node, childScope: ScopeFrame) => void
): void {
  const inlinePlugin = getInlinePluginCallback(call, scope)
  if (inlinePlugin) {
    walkInlinePluginCall(call, inlinePlugin, scope, recurse)
    return
  }
  inspectCallExpression(call, scope, state)
  visitChildren(call, (child) => recurse(child, scope))
}

/**
 * Recursively walk an AST node while maintaining lexical scopes, shadowing, and plugin instances.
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
    if (node.body) recurse(node.body as Node, createFunctionScope(node, scope))
    return
  }
  if (node.type === 'VariableDeclaration' || node.type === 'AssignmentExpression') {
    walkBindingNode(node as VariableDeclaration | AssignmentExpression, scope, state, recurse)
    return
  }
  if (isCallExpression(node)) {
    walkCallNode(node, scope, state, recurse)
    return
  }
  visitChildren(node, (child) => recurse(child, scope))
}

/**
 * Collect Fastify routes, lifecycle hooks, and plugin-scoped handlers from a file AST.
 * Returns an empty list if the file does not import `fastify`.
 * @param ast Compiled unit AST
 * @param fallbackSourcefile Fallback source file path if AST nodes lack loc.sourcefile
 * @returns {FastifyCollectedHandler[]} Collected Fastify handler descriptors
 */
function collectFastifyHandlersFromAst(ast: CompileUnit, fallbackSourcefile = ''): FastifyCollectedHandler[] {
  const state: CollectionState = {
    hasFastifyImport: false,
    handlers: [],
    fileSource: getSourcefile(ast) || fallbackSourcefile,
    pendingPlugins: [],
    visitedPluginFns: new Set<FunctionDefinition>(),
  }
  const rootScope = createScopeFrame(null, true)
  walkNodeInScope(ast, rootScope, state)
  if (!state.hasFastifyImport) return []

  while (state.pendingPlugins.length > 0) {
    const plugin = state.pendingPlugins.shift()!
    if (plugin.fnNode.body) {
      walkNodeInScope(plugin.fnNode.body as Node, createFunctionScope(plugin.fnNode, plugin.declScope, true), state)
    }
  }
  return state.handlers
}

/**
 * Scan a nested function body node to determine whether it declares `paramName`.
 * @param cur Current AST node inside function body
 * @param paramName Target identifier name
 * @returns {boolean} True when `paramName` is declared in this subtree
 */
function bodyDeclaresName(cur: Node, paramName: string): boolean {
  if (cur.type === 'VariableDeclaration') {
    return getDeclName((cur as VariableDeclaration).id as Node) === paramName
  }
  if (isFunctionDefinition(cur)) {
    return isIdentifier(cur.id as Node | undefined) && (cur.id as Identifier).name === paramName
  }
  let found = false
  visitChildren(cur, (child) => {
    if (!found && bodyDeclaresName(child, paramName)) {
      found = true
    }
  })
  return found
}

/**
 * Check whether a nested function body declares a binding matching `paramName`.
 * @param fn Nested FunctionDefinition node
 * @param paramName Outer Fastify request parameter name
 * @returns {boolean} True if the nested function rebinds `paramName`
 */
function functionRebindsName(fn: FunctionDefinition, paramName: string): boolean {
  if (isIdentifier(fn.id as Node | undefined) && (fn.id as Identifier).name === paramName) return true
  if ((fn.parameters || []).some((param) => getDeclName(param as Node) === paramName)) return true
  return Boolean(fn.body && bodyDeclaresName(fn.body as Node, paramName))
}

/**
 * Check whether a block statement directly declares a VariableDeclaration matching `paramName`.
 * @param block BlockStatement or ScopedStatement node
 * @param paramName Outer Fastify request parameter name
 * @returns {boolean} True if this block directly declares `paramName`
 */
function blockDirectlyDeclaresName(block: Node, paramName: string): boolean {
  const body = ((block as unknown as { body?: Node[] }).body || []) as Node[]
  return body.some((stmt) => {
    if (stmt.type === 'VariableDeclaration') {
      return getDeclName((stmt as VariableDeclaration).id as Node) === paramName
    }
    if (stmt.type === 'Sequence') {
      const exprs = ((stmt as unknown as { expressions?: Node[] }).expressions || []) as Node[]
      return exprs.some(
        (expr) =>
          expr.type === 'VariableDeclaration' && getDeclName((expr as VariableDeclaration).id as Node) === paramName
      )
    }
    return false
  })
}

/**
 * Collect AST spans of nested functions or blocks inside a Fastify handler that rebind its request parameter name.
 * @param handlerFn Fastify handler FunctionDefinition node
 * @param param0Name Handler's request parameter name
 * @returns {AstSpan[]} Array of spans where `param0Name` is shadowed
 */
function collectShadowedFnSpans(handlerFn: FunctionDefinition, param0Name: string): AstSpan[] {
  const spans: AstSpan[] = []
  const isShadowBlock = (node: Node): boolean => {
    const nodeType: string = node.type
    return (
      (nodeType === 'ScopedStatement' || nodeType === 'BlockStatement') && blockDirectlyDeclaresName(node, param0Name)
    )
  }
  const visitNested = (node: Node): void => {
    if ((isFunctionDefinition(node) && functionRebindsName(node, param0Name)) || isShadowBlock(node)) {
      const span = extractSpan(node.loc)
      if (span) spans.push(span)
    }
    visitChildren(node, visitNested)
  }
  if (handlerFn.body) {
    visitNested(handlerFn.body as Node)
  }
  return spans
}

/**
 * Build a deduplication key for a Fastify handler based on normalized file path and exact AST span.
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
 * Check whether a MemberAccess node matches a Fastify request taint source on `param0Name`.
 * @param node AST node
 * @param param0Name Fastify request parameter name
 * @returns {boolean} True if node is a Fastify request member taint source
 */
function isFastifyMemberSource(node: Node | undefined, param0Name: string): boolean {
  if (!param0Name || !isMemberAccess(node)) return false
  const chain = extractAccessChain(node)
  if (!chain || chain.rootName !== param0Name || chain.segments.length === 0) return false
  const joined = chain.segments.join('.')
  return FASTIFY_REQUEST_MEMBER_SOURCE_PREFIXES.some((prefix) => joined === prefix || joined.startsWith(`${prefix}.`))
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
 * @param handler Collected Fastify handler descriptor
 * @param fnNode Optional resolved AST function node
 * @returns {FuncSymbolLike | undefined} Matched function closure symbol or undefined
 */
function findSymbolInFileIndex(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  handler: FastifyCollectedHandler,
  fnNode: FunctionDefinition | undefined
): FuncSymbolLike | undefined {
  const candidates = funcsByFile.get(normalizePath(handler.sourcefile))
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
 * Resolve a collected handler's function closure symbol, prioritizing exact AST/span matches
 * before falling back to module-level name lookup.
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object
 * @param handler Collected Fastify handler descriptor
 * @returns {FuncSymbolLike | undefined} Resolved function closure symbol or undefined
 */
function resolveHandlerSymbol(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  handler: FastifyCollectedHandler
): FuncSymbolLike | undefined {
  const { fnNode } = handler
  if (fnNode) {
    const exactMatch = findSymbolInFileIndex(funcsByFile, handler, fnNode)
    if (exactMatch) return exactMatch
  }
  const targetName = handler.handlerName || (fnNode?.id as Identifier | undefined)?.name || fnNode?.name
  const modScope = modSym?.parent

  if (targetName) {
    const inScope = lookupHandlerInModuleScope(modScope, targetName)
    if (inScope) return inScope
  }
  if (fnNode?.name && fnNode.name !== targetName) {
    const byAstName = lookupHandlerInModuleScope(modScope, fnNode.name)
    if (byAstName) return byAstName
  }
  if (targetName && modSym?.members) {
    const exported = modSym.members.get(targetName)
    if (exported?.vtype === 'fclos') return exported
  }
  return findSymbolInFileIndex(funcsByFile, handler, fnNode)
}

/**
 * JavaScript/TypeScript Fastify framework taint analysis checker.
 * Reuses sink matching and finding construction from ExpressTaintChecker with tag `FASTIFY_INPUT`.
 */
class FastifyTaintChecker extends ExpressTaintChecker {
  static readonly CHECKER_ID_FASTIFY = CHECKER_ID_FASTIFY

  static readonly TAINT_TAG_NAME_FASTIFY = TAINT_TAG_NAME_FASTIFY

  static readonly collectFastifyHandlersFromAst = collectFastifyHandlersFromAst

  static readonly isFastifyMemberSource = isFastifyMemberSource

  static readonly extractAccessChain = extractAccessChain

  static readonly getParam0Name = getParam0Name

  readonly handlerScopesByFile: Map<string, FastifyHandlerScope[]>

  private readonly seenHandlerKeys: Set<string>

  /**
   * Initialize Fastify taint checker with `taint_flow_fastify_input` and `FASTIFY_INPUT`.
   * @param resultManager Result manager instance
   */
  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID_FASTIFY, TAINT_TAG_NAME_FASTIFY)
    this.handlerScopesByFile = new Map<string, FastifyHandlerScope[]>()
    this.seenHandlerKeys = new Set<string>()
  }

  /**
   * Collect Fastify entrypoints at analysis start and append them to the analyzer queue.
   * @param analyzer JavaScript analyzer instance
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    this.prepareEntryPoints(analyzer, analyzer.topScope, analyzer.fileManager)
    if (this.entryPoints.length > 0) {
      analyzer.entryPoints.push(...this.entryPoints)
    }
  }

  /**
   * Disabled to avoid applying unscoped global `request.*` rules from rule_config_js.json outside Fastify handlers.
   */
  triggerAtIdentifier(): void {
    // Fastify taint sources are strictly scoped via triggerAtMemberAccess.
  }

  /**
   * Discover Fastify route and lifecycle hook handlers across all parsed files in `fileManager`.
   * @param analyzer JavaScript analyzer instance
   * @param topScope Analyzer top-level scope
   * @param fileManager Analyzer file manager map
   */
  prepareEntryPoints(analyzer: any, topScope: any, fileManager: any): void {
    if (config.entryPointMode === 'ONLY_CUSTOM' || !fileManager || typeof fileManager !== 'object') {
      return
    }
    logger.info('YASA collecting fastify source and entrypoint...')
    const funcsByFile = buildFuncsByFileIndex(analyzer)

    for (const filePath of Object.getOwnPropertyNames(fileManager)) {
      try {
        this.collectEntryPointsForFile(filePath, fileManager[filePath], analyzer, topScope, funcsByFile)
      } catch (e: any) {
        handleException(
          e,
          '[fastify-taint-checker] An error occurred while collecting Fastify entrypoints',
          '[fastify-taint-checker] An error occurred while collecting Fastify entrypoints'
        )
      }
    }
  }

  /**
   * Collect and register Fastify entrypoints and scoped taint ranges for a single file.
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
    const collectedHandlers = collectFastifyHandlersFromAst(astNode, sourcefile)
    if (collectedHandlers.length === 0) return

    const modSym = topScope?.context?.modules?.members?.get?.(filePath)
    for (const handler of collectedHandlers) {
      const fclos = resolveHandlerSymbol(funcsByFile, modSym, handler)
      if (!fclos || fclos.vtype !== 'fclos') continue

      const resolvedFnNode = handler.fnNode || fclos.ast?.node
      const handlerFile = getSourcefile(resolvedFnNode) || handler.sourcefile || sourcefile
      const dedupKey = buildHandlerDedupKey(handlerFile, resolvedFnNode, handler.handlerName)
      if (this.seenHandlerKeys.has(dedupKey)) continue
      this.seenHandlerKeys.add(dedupKey)

      this.registerHandlerScope(handlerFile, handler, resolvedFnNode)
      this.registerEntryPoint(handlerFile, handler, resolvedFnNode, fclos, modSym)
    }
  }

  /**
   * Record a verified Fastify handler's exact source span and shadowed nested/block spans.
   * @param handlerFile Handler source file path
   * @param handler Collected Fastify handler descriptor
   * @param resolvedFnNode Handler AST node
   */
  private registerHandlerScope(
    handlerFile: string,
    handler: FastifyCollectedHandler,
    resolvedFnNode: FunctionDefinition | undefined
  ): void {
    const param0Name = getParam0Name(resolvedFnNode)
    const span = extractSpan(resolvedFnNode?.loc)
    if (!param0Name || !resolvedFnNode || !span) return

    const normalizedFilePath = normalizePath(handlerFile)
    const scopeEntry: FastifyHandlerScope = {
      filePath: handlerFile,
      normalizedFilePath,
      functionName: handler.handlerName || resolvedFnNode.name || ANONYMOUS_FUNC_NAME,
      param0Name,
      span,
      shadowedFnSpans: collectShadowedFnSpans(resolvedFnNode, param0Name),
      fnNode: resolvedFnNode,
    }
    const existing = this.handlerScopesByFile.get(normalizedFilePath)
    if (existing) existing.push(scopeEntry)
    else this.handlerScopesByFile.set(normalizedFilePath, [scopeEntry])
  }

  /**
   * Create and append a function-call EntryPoint for a verified Fastify handler symbol.
   * @param handlerFile Handler source file path
   * @param handler Collected Fastify handler descriptor
   * @param resolvedFnNode Handler AST node
   * @param fclos Verified function closure symbol
   * @param modSym Module symbol fallback for scopeVal
   */
  private registerEntryPoint(
    handlerFile: string,
    handler: FastifyCollectedHandler,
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
    entryPoint.framework = 'fastify'
    entryPoint.funcLocStart = resolvedFnNode?.loc?.start?.line
    entryPoint.funcLocEnd = resolvedFnNode?.loc?.end?.line
    entryPoint.entryPointSymVal = fclos
    this.entryPoints.push(entryPoint)
  }

  /**
   * Locate the innermost registered Fastify handler scope enclosing `node`.
   * Fails closed when location metadata is missing or when a nested function/block shadows `param0Name`.
   * @param node AST node under evaluation
   * @returns {FastifyHandlerScope | undefined} Matching FastifyHandlerScope or undefined
   */
  private findMatchingHandlerScope(node: BaseNode | undefined): FastifyHandlerScope | undefined {
    const normalizedFile = normalizePath(getSourcefile(node))
    const nodeSpan = extractSpan(node?.loc)
    if (!normalizedFile || !nodeSpan) return undefined

    const scopes = this.handlerScopesByFile.get(normalizedFile)
    if (!scopes || scopes.length === 0) return undefined

    let best: FastifyHandlerScope | undefined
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
   * Mark `FASTIFY_INPUT` taint on Fastify request property accesses inside registered handler scopes.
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
    const handlerScope = this.findMatchingHandlerScope(node)
    if (handlerScope && isFastifyMemberSource(node, handlerScope.param0Name)) {
      IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_NAME_FASTIFY })
    }
  }
}

export = FastifyTaintChecker
