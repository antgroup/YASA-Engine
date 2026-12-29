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
const { FunctionValue } = require('../../../../engine/analyzer/common/value/function')
const { Scoped } = require('../../../../engine/analyzer/common/value/scoped')
const ExpressTaintChecker = require('../express/express-taint-checker')

const CHECKER_ID_HAPI = 'taint_flow_hapi_input'
const TAINT_TAG_NAME_HAPI = 'HAPI_INPUT'
const ANONYMOUS_FUNC_NAME = '<anonymous>'

const PROP_DEFAULT = 'default'
const PROP_SERVER = 'server'
const PROP_SERVER_CLASS = 'Server'
const KIND_TEMP_IMPORT = 'temp-import'
const KIND_HAPI_CTOR = 'hapi-ctor'
const KIND_HAPI_STAR = 'hapi-star'
const KIND_HAPI_INSTANCE = 'hapi-instance'
const KIND_HAPI_PLUGIN = 'hapi-plugin'

const HAPI_MODULES = new Set(['@hapi/hapi', 'hapi'])
const HAPI_LIFECYCLE_EVENTS = new Set([
  'onRequest',
  'onPreAuth',
  'onPostAuth',
  'onPreHandler',
  'onPostHandler',
  'onPreResponse',
])

const HAPI_REQUEST_MEMBER_SOURCE_PREFIXES = ['query', 'params', 'payload', 'headers', 'state', 'path', 'url', 'raw.req']

const AST_SKIP_KEYS = new Set(['parent', 'loc', '_meta', 'tokens', 'comments'])
const MAX_PRE_DEPTH = 4

type BindingKind =
  | typeof KIND_HAPI_CTOR
  | typeof KIND_HAPI_STAR
  | typeof KIND_HAPI_INSTANCE
  | typeof KIND_HAPI_PLUGIN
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

interface HapiHandlerScope {
  filePath: string
  normalizedFilePath: string
  functionName: string
  param0Name: string
  span: AstSpan
  shadowedFnSpans: AstSpan[]
  destructuredAliases: TempAliasRange[]
  fnNode: FunctionDefinition
}

interface HapiCollectedHandler {
  fnNode?: FunctionDefinition
  enclosingFnNode?: FunctionDefinition
  handlerName?: string
  handlerNode: Node
  kind: 'ext' | 'pre' | 'route'
  event: string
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
  hasHapiImport: boolean
  handlers: HapiCollectedHandler[]
  fileSource: string
  pendingPlugins: PendingPlugin[]
  visitedPluginFns: Set<FunctionDefinition>
  enclosingFnStack: FunctionDefinition[]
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
 * Check whether a module specifier belongs to @hapi/hapi or legacy hapi.
 * @param spec Module specifier string
 * @returns {boolean} True for `@hapi/hapi` or `hapi`
 */
function isHapiModule(spec: string | undefined): spec is string {
  return Boolean(spec && HAPI_MODULES.has(spec))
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
 * In `@ant-yasa/uast-parser-java-js`, every FunctionDefinition body wraps its own body block
 * in one outer ScopedStatement sharing the same end position (arrow functions may have a
 * different start column because the outer wrapper spans from the parameter list).
 * @param body FunctionDefinition body node
 * @returns {Node[]} Direct top-level statements inside the function body
 */
function unwrapFunctionBodyStatements(body: Node | undefined): Node[] {
  if (!body || body.type !== 'ScopedStatement') return body ? [body] : []
  const outerStmts = ((body as unknown as { body?: Node[] }).body || []) as Node[]
  const [firstStmt] = outerStmts
  if (outerStmts.length === 1 && firstStmt.type === 'ScopedStatement') {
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
 * Extract the key name from an ObjectProperty node.
 * @param prop Property descriptor AST node
 * @returns {string | undefined} Property key name if statically known
 */
function getObjectPropertyName(prop: ObjectPropertyLike): string | undefined {
  if (isIdentifier(prop.key)) return prop.key.name
  return getStringLiteralValue(prop.key)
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
 * Find a property value by key name on an ObjectExpression node.
 * @param objNode ObjectExpression AST node
 * @param targetKey Property name to match
 * @returns {Node | undefined} Property value node if found
 */
function findObjectPropertyValue(objNode: Node | undefined, targetKey: string): Node | undefined {
  for (const prop of getObjectProperties(objNode)) {
    if (getObjectPropertyName(prop) === targetKey) return prop.value
  }
  return undefined
}

/**
 * Check whether a property name selects a Hapi server factory or constructor.
 * @param propName Member property name
 * @returns {boolean} True for `server` or `Server`
 */
function isHapiFactoryMember(propName: string): boolean {
  return propName === PROP_SERVER || propName === PROP_SERVER_CLASS
}

/**
 * Check whether a callee AST node resolves to Hapi's `server()` or `new Server()`.
 * @param node Callee AST node
 * @param scope Active lexical scope
 * @returns {boolean} True when callee creates a Hapi server
 */
function isHapiServerCtorMatching(node: Node | undefined, scope: ScopeFrame): boolean {
  if (!node) return false
  if (isIdentifier(node)) {
    return lookupBinding(scope, node.name)?.kind === KIND_HAPI_CTOR
  }
  if (isMemberAccess(node) && isIdentifier(node.property) && isHapiFactoryMember(node.property.name)) {
    if (isIdentifier(node.object)) {
      const binding = lookupBinding(scope, node.object.name)
      return binding?.kind === KIND_HAPI_STAR || binding?.kind === KIND_TEMP_IMPORT
    }
    return isHapiModule(getImportModuleSpecifier(node.object))
  }
  return false
}

/**
 * Check whether an expression instantiates a Hapi server instance.
 * @param node AST node
 * @param scope Active lexical scope
 * @returns {boolean} True for `Hapi.server(...)`, `server(...)`, `new Hapi.Server(...)`, or `new Server(...)`
 */
function isHapiServerExpression(node: Node | undefined, scope: ScopeFrame): boolean {
  if (!node || (!isNewExpression(node) && !isCallExpression(node))) return false
  return isHapiServerCtorMatching(node.callee, scope)
}

/**
 * Check whether a call receiver refers to a Hapi server instance in the active lexical scope.
 * @param node Receiver AST node
 * @param scope Active lexical scope
 * @returns {boolean} True when receiver is a Hapi server instance
 */
function isHapiServerReceiver(node: Node | undefined, scope: ScopeFrame): boolean {
  if (!node) return false
  if (isIdentifier(node)) return lookupBinding(scope, node.name)?.kind === KIND_HAPI_INSTANCE
  return isHapiServerExpression(node, scope)
}

/**
 * Classify a direct require/import binding for `@hapi/hapi` or `hapi`.
 * @param targetName Variable name being bound
 * @param modSpec Imported module specifier
 * @param state File-level collection state
 * @returns {LexicalBinding} Lexical binding for the import
 */
function classifyImportBinding(targetName: string, modSpec: string, state: CollectionState): LexicalBinding {
  if (!isHapiModule(modSpec)) return { kind: 'other' }
  state.hasHapiImport = true
  if (isTempVarName(targetName)) {
    return { kind: KIND_TEMP_IMPORT, moduleSpec: modSpec }
  }
  return { kind: KIND_HAPI_STAR, moduleSpec: modSpec }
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
    return { kind: KIND_HAPI_STAR, moduleSpec: existing.moduleSpec }
  }
  return {
    kind: existing.kind,
    moduleSpec: existing.moduleSpec,
    fnNode: existing.fnNode,
    declScope: existing.declScope,
  }
}

/**
 * Classify a member-access initializer rooted at a temporary import or Hapi namespace.
 * @param init MemberAccess node
 * @param scope Active lexical scope
 * @returns {LexicalBinding | undefined} Classified namespace or constructor binding if matched
 */
function classifyMemberImportBinding(init: MemberAccess, scope: ScopeFrame): LexicalBinding | undefined {
  if (!isIdentifier(init.object) || !isIdentifier(init.property)) return undefined
  const objBinding = lookupBinding(scope, init.object.name)
  const isHapiImportRoot =
    (objBinding?.kind === KIND_TEMP_IMPORT || objBinding?.kind === KIND_HAPI_STAR) && Boolean(objBinding.moduleSpec)
  if (!isHapiImportRoot) return undefined
  if (init.property.name === PROP_DEFAULT) {
    return { kind: KIND_HAPI_STAR, moduleSpec: objBinding.moduleSpec }
  }
  if (isHapiFactoryMember(init.property.name)) {
    return { kind: KIND_HAPI_CTOR, moduleSpec: objBinding.moduleSpec }
  }
  return undefined
}

/**
 * Classify an ObjectExpression representing a Hapi plugin (`{ name?, register }`).
 * @param objNode ObjectExpression AST node
 * @param scope Active lexical scope
 * @returns {LexicalBinding | undefined} Plugin binding if `register` resolves to a function
 */
function classifyPluginObjectBinding(objNode: Node, scope: ScopeFrame): LexicalBinding | undefined {
  const registerVal = findObjectPropertyValue(objNode, 'register')
  if (!registerVal) return undefined
  if (isFunctionDefinition(registerVal)) {
    return { kind: KIND_HAPI_PLUGIN, fnNode: registerVal, declScope: scope }
  }
  if (isIdentifier(registerVal)) {
    const fnBinding = lookupBinding(scope, registerVal.name)
    if (fnBinding?.kind === 'function' && fnBinding.fnNode) {
      return { kind: KIND_HAPI_PLUGIN, fnNode: fnBinding.fnNode, declScope: fnBinding.declScope || scope }
    }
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
  if (isHapiServerExpression(init, scope)) return { kind: KIND_HAPI_INSTANCE }
  if (init.type === 'ObjectExpression' && !isArrayLikeNode(init)) {
    const pluginBinding = classifyPluginObjectBinding(init, scope)
    if (pluginBinding) return pluginBinding
  }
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
 * Record an identifier handler reference if it is not explicitly shadowed by a non-function binding.
 * @param arg Identifier AST node
 * @param kind Handler classification (`route`, `pre`, or `ext`)
 * @param event Label describing the route or lifecycle event
 * @param enclosingFnNode Enclosing plugin/outer function AST node if any
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordIdentifierHandler(
  arg: Identifier,
  kind: 'ext' | 'pre' | 'route',
  event: string,
  enclosingFnNode: FunctionDefinition | undefined,
  scope: ScopeFrame,
  state: CollectionState
): void {
  const binding = lookupBinding(scope, arg.name)
  if (binding && binding.kind !== 'function') {
    return
  }
  state.handlers.push({
    fnNode: binding?.kind === 'function' ? binding.fnNode : undefined,
    enclosingFnNode,
    handlerName: arg.name,
    handlerNode: arg,
    kind,
    event,
    sourcefile: getSourcefile(binding?.fnNode) || state.fileSource,
  })
}

/**
 * Record a single Hapi route, prerequisite, or extension handler argument.
 * @param arg Handler argument AST node
 * @param kind Handler classification (`route`, `pre`, or `ext`)
 * @param event Label describing the route or lifecycle event
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordHandlerArg(
  arg: Node | undefined,
  kind: 'ext' | 'pre' | 'route',
  event: string,
  scope: ScopeFrame,
  state: CollectionState
): void {
  if (!arg || isStringOrRegexLiteral(arg)) return
  const enclosingFnNode = state.enclosingFnStack[state.enclosingFnStack.length - 1]
  if (isFunctionDefinition(arg)) {
    state.handlers.push({
      fnNode: arg,
      enclosingFnNode,
      handlerName: isIdentifier(arg.id as Node | undefined) ? (arg.id as Identifier).name : arg.name,
      handlerNode: arg,
      kind,
      event,
      sourcefile: getSourcefile(arg) || state.fileSource,
    })
    return
  }
  if (isIdentifier(arg)) {
    recordIdentifierHandler(arg, kind, event, enclosingFnNode, scope, state)
    return
  }
  if (isMemberAccess(arg)) {
    const printed = AstUtil.prettyPrintAST(arg)
    if (printed) {
      state.handlers.push({
        enclosingFnNode,
        handlerName: printed,
        handlerNode: arg,
        kind,
        event,
        sourcefile: getSourcefile(arg) || state.fileSource,
      })
    }
  }
}

/**
 * Record a single handler node or an array of handler nodes.
 * @param value Handler or array-like AST node
 * @param kind Handler classification
 * @param event Route or lifecycle event label
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function recordHandlerOrArray(
  value: Node | undefined,
  kind: 'ext' | 'pre' | 'route',
  event: string,
  scope: ScopeFrame,
  state: CollectionState
): void {
  if (!value) return
  if (isArrayLikeNode(value)) {
    for (const elem of getArrayLikeElements(value)) {
      recordHandlerArg(elem, kind, event, scope, state)
    }
    return
  }
  recordHandlerArg(value, kind, event, scope, state)
}

/**
 * Recursively collect prerequisite handlers from a Hapi `options.pre` or `config.pre` entry.
 * Supports functions, identifier refs, `{ method }` objects, and nested parallel arrays.
 * @param entry Prerequisite AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param depth Current recursion depth guard
 */
function collectPreEntry(entry: Node | undefined, scope: ScopeFrame, state: CollectionState, depth = 0): void {
  if (!entry || depth > MAX_PRE_DEPTH) return
  if (isArrayLikeNode(entry)) {
    for (const elem of getArrayLikeElements(entry)) {
      collectPreEntry(elem, scope, state, depth + 1)
    }
    return
  }
  if (entry.type === 'ObjectExpression') {
    const methodVal = findObjectPropertyValue(entry, 'method')
    if (methodVal) {
      recordHandlerArg(methodVal, 'pre', 'pre', scope, state)
    }
    return
  }
  recordHandlerArg(entry, 'pre', 'pre', scope, state)
}

/**
 * Collect `handler` and `options.pre` / legacy `config.pre` callbacks from a single Hapi route config object.
 * @param routeObj Route configuration ObjectExpression
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function collectSingleRouteConfig(routeObj: Node | undefined, scope: ScopeFrame, state: CollectionState): void {
  if (!routeObj || routeObj.type !== 'ObjectExpression' || isArrayLikeNode(routeObj)) return
  const handlerVal = findObjectPropertyValue(routeObj, 'handler')
  if (handlerVal && handlerVal.type !== 'ObjectExpression') {
    recordHandlerArg(handlerVal, 'route', 'route', scope, state)
  }
  const optionsVal = findObjectPropertyValue(routeObj, 'options')
  if (optionsVal) {
    collectPreEntry(findObjectPropertyValue(optionsVal, 'pre'), scope, state)
  }
  const configVal = findObjectPropertyValue(routeObj, 'config')
  if (configVal) {
    collectPreEntry(findObjectPropertyValue(configVal, 'pre'), scope, state)
  }
}

/**
 * Collect handlers from `server.route(config)` or `server.route([config, ...])`.
 * @param arg First argument passed to `server.route(...)`
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function collectRouteArg(arg: Node | undefined, scope: ScopeFrame, state: CollectionState): void {
  if (!arg) return
  if (isArrayLikeNode(arg)) {
    for (const elem of getArrayLikeElements(arg)) {
      collectSingleRouteConfig(elem, scope, state)
    }
    return
  }
  collectSingleRouteConfig(arg, scope, state)
}

/**
 * Collect a request lifecycle extension handler from a single `{ type, method }` object.
 * @param extObj Extension configuration ObjectExpression
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function collectSingleExtObject(extObj: Node | undefined, scope: ScopeFrame, state: CollectionState): void {
  if (!extObj || extObj.type !== 'ObjectExpression' || isArrayLikeNode(extObj)) return
  const eventType = getStringLiteralValue(findObjectPropertyValue(extObj, 'type'))
  if (!eventType || !HAPI_LIFECYCLE_EVENTS.has(eventType)) return
  const methodVal = findObjectPropertyValue(extObj, 'method')
  recordHandlerOrArray(methodVal, 'ext', eventType, scope, state)
}

/**
 * Collect handlers from `server.ext(event, method)`, `server.ext({ type, method })`, or `server.ext([...])`.
 * @param args Arguments passed to `server.ext(...)`
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function collectExtArgs(args: Node[], scope: ScopeFrame, state: CollectionState): void {
  if (args.length === 0) return
  const first = args[0]
  const eventName = getStringLiteralValue(first)
  if (eventName) {
    if (HAPI_LIFECYCLE_EVENTS.has(eventName)) {
      recordHandlerOrArray(args[1], 'ext', eventName, scope, state)
    }
    return
  }
  if (isArrayLikeNode(first)) {
    for (const elem of getArrayLikeElements(first)) {
      collectSingleExtObject(elem, scope, state)
    }
    return
  }
  collectSingleExtObject(first, scope, state)
}

/**
 * Enqueue a plugin `register` function for deferred traversal with parameter 0 bound as a Hapi server.
 * @param fnNode Plugin `register` FunctionDefinition
 * @param declScope Lexical scope where `fnNode` was declared
 * @param state File-level collection state
 */
function enqueuePluginFn(fnNode: FunctionDefinition, declScope: ScopeFrame, state: CollectionState): void {
  if (state.visitedPluginFns.has(fnNode)) return
  state.visitedPluginFns.add(fnNode)
  state.pendingPlugins.push({ fnNode, declScope })
}

/**
 * Inspect an ObjectExpression passed to `server.register(...)` for a wrapped `plugin` or `register` callback.
 * @param objNode ObjectExpression AST node
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param inlineRegisterFns Set populated with inline `register` FunctionDefinitions to walk as plugin roots
 * @param recurse Callback invoked when encountering a wrapped `plugin` property
 */
function collectRegisterObjectPlugin(
  objNode: Node,
  scope: ScopeFrame,
  state: CollectionState,
  inlineRegisterFns: Set<FunctionDefinition>,
  recurse: (nested: Node | undefined) => void
): void {
  const wrappedPlugin = findObjectPropertyValue(objNode, 'plugin')
  if (wrappedPlugin) {
    recurse(wrappedPlugin)
    return
  }
  const registerVal = findObjectPropertyValue(objNode, 'register')
  if (isFunctionDefinition(registerVal)) {
    state.visitedPluginFns.add(registerVal)
    inlineRegisterFns.add(registerVal)
    return
  }
  if (isIdentifier(registerVal)) {
    const fnBinding = lookupBinding(scope, registerVal.name)
    if (fnBinding?.kind === 'function' && fnBinding.fnNode) {
      enqueuePluginFn(fnBinding.fnNode, fnBinding.declScope || scope, state)
    }
  }
}

/**
 * Inspect a `server.register(...)` argument for inline plugin `register` callbacks and named plugin refs.
 * @param arg Plugin entry AST node (plugin, `{ plugin, options }`, or array)
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param inlineRegisterFns Set populated with inline `register` FunctionDefinitions to walk as plugin roots
 */
function collectRegisterPlugins(
  arg: Node | undefined,
  scope: ScopeFrame,
  state: CollectionState,
  inlineRegisterFns: Set<FunctionDefinition>
): void {
  if (!arg) return
  if (isArrayLikeNode(arg)) {
    for (const elem of getArrayLikeElements(arg)) {
      collectRegisterPlugins(elem, scope, state, inlineRegisterFns)
    }
    return
  }
  if (isIdentifier(arg)) {
    const binding = lookupBinding(scope, arg.name)
    if (binding?.kind === KIND_HAPI_PLUGIN && binding.fnNode) {
      enqueuePluginFn(binding.fnNode, binding.declScope || scope, state)
    }
    return
  }
  if (arg.type !== 'ObjectExpression') return
  collectRegisterObjectPlugin(arg, scope, state, inlineRegisterFns, (nested) =>
    collectRegisterPlugins(nested, scope, state, inlineRegisterFns)
  )
}

/**
 * Inspect a CallExpression for Hapi imports, routes, extensions, or plugin registrations.
 * @param call CallExpression node
 * @param scope Active lexical scope
 * @param state File-level collection state
 */
function inspectCallExpression(call: CallExpression, scope: ScopeFrame, state: CollectionState): void {
  if (isHapiModule(getImportModuleSpecifier(call))) {
    state.hasHapiImport = true
  }
  if (!isMemberAccess(call.callee) || !isIdentifier(call.callee.property)) return
  const methodName = call.callee.property.name
  const args = call.arguments || []
  if (args.length === 0 || !isHapiServerReceiver(call.callee.object, scope)) return

  if (methodName === 'route') {
    collectRouteArg(args[0], scope, state)
    return
  }
  if (methodName === 'ext') {
    collectExtArgs(args, scope, state)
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
  if (!isHapiModule(modSpec)) return
  state.hasHapiImport = true
  if (isIdentifier(imp.local as Node | undefined)) {
    scope.bindings.set((imp.local as Identifier).name, { kind: KIND_HAPI_STAR, moduleSpec: modSpec })
  }
}

/**
 * Populate a fresh child scope for a FunctionDefinition with parameter shadowing bindings.
 * When `firstParamIsServer` is true, parameter 0 is marked as a Hapi server instance.
 * @param fn FunctionDefinition node
 * @param parentScope Enclosing lexical scope
 * @param firstParamIsServer Whether parameter 0 represents a Hapi plugin server instance
 * @returns {ScopeFrame} Fresh child scope for the function body
 */
function createFunctionScope(fn: FunctionDefinition, parentScope: ScopeFrame, firstParamIsServer = false): ScopeFrame {
  const fnScope = createScopeFrame(parentScope, true)
  if (isIdentifier(fn.id as Node | undefined)) {
    fnScope.bindings.set((fn.id as Identifier).name, { kind: 'function', fnNode: fn, declScope: parentScope })
  }
  const params = fn.parameters || []
  for (let i = 0; i < params.length; i++) {
    const paramName = getDeclName(params[i] as Node)
    if (!paramName) continue
    const kind: BindingKind = i === 0 && firstParamIsServer ? KIND_HAPI_INSTANCE : 'other'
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
 * Walk a `server.register(...)` argument subtree, entering inline plugin `register` callbacks
 * with parameter 0 bound as a Hapi server instance.
 * @param node Current AST node inside `server.register` argument
 * @param scope Active lexical scope
 * @param state File-level collection state
 * @param inlineRegisterFns Set of inline `register` FunctionDefinitions
 * @param recurse Recursive walk callback
 */
function walkRegisterArgNode(
  node: Node,
  scope: ScopeFrame,
  state: CollectionState,
  inlineRegisterFns: Set<FunctionDefinition>,
  recurse: (child: Node, childScope: ScopeFrame) => void
): void {
  if (isFunctionDefinition(node) && inlineRegisterFns.has(node)) {
    if (node.body) {
      state.enclosingFnStack.push(node)
      try {
        recurse(node.body as Node, createFunctionScope(node, scope, true))
      } finally {
        state.enclosingFnStack.pop()
      }
    }
    return
  }
  visitChildren(node, (child) => walkRegisterArgNode(child, scope, state, inlineRegisterFns, recurse))
}

/**
 * Walk a CallExpression, handling `server.register(...)` inline and named plugins specially.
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
  if (
    isMemberAccess(call.callee) &&
    isIdentifier(call.callee.property) &&
    call.callee.property.name === 'register' &&
    isHapiServerReceiver(call.callee.object, scope)
  ) {
    const inlineRegisterFns = new Set<FunctionDefinition>()
    collectRegisterPlugins(call.arguments?.[0], scope, state, inlineRegisterFns)
    if (inlineRegisterFns.size > 0) {
      recurse(call.callee, scope)
      for (const arg of call.arguments || []) {
        walkRegisterArgNode(arg, scope, state, inlineRegisterFns, recurse)
      }
      return
    }
  }
  inspectCallExpression(call, scope, state)
  visitChildren(call, (child) => recurse(child, scope))
}

/**
 * Recursively walk an AST node while maintaining lexical scopes, shadowing, and plugin server instances.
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
    if (node.body) {
      state.enclosingFnStack.push(node)
      try {
        recurse(node.body as Node, createFunctionScope(node, scope))
      } finally {
        state.enclosingFnStack.pop()
      }
    }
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
 * Collect Hapi route, prerequisite, lifecycle extension, and plugin-scoped handlers from a file AST.
 * Returns an empty list if the file does not import `@hapi/hapi` or `hapi`.
 * @param ast Compiled unit AST
 * @param fallbackSourcefile Fallback source file path if AST nodes lack loc.sourcefile
 * @returns {HapiCollectedHandler[]} Collected Hapi handler descriptors
 */
function collectHapiHandlersFromAst(ast: CompileUnit, fallbackSourcefile = ''): HapiCollectedHandler[] {
  const state: CollectionState = {
    hasHapiImport: false,
    handlers: [],
    fileSource: getSourcefile(ast) || fallbackSourcefile,
    pendingPlugins: [],
    visitedPluginFns: new Set<FunctionDefinition>(),
    enclosingFnStack: [],
  }
  const rootScope = createScopeFrame(null, true)
  walkNodeInScope(ast, rootScope, state)
  if (!state.hasHapiImport) return []

  while (state.pendingPlugins.length > 0) {
    const plugin = state.pendingPlugins.shift()!
    if (plugin.fnNode.body) {
      state.enclosingFnStack.push(plugin.fnNode)
      try {
        walkNodeInScope(plugin.fnNode.body as Node, createFunctionScope(plugin.fnNode, plugin.declScope, true), state)
      } finally {
        state.enclosingFnStack.pop()
      }
    }
  }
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
 * Check whether a nested function rebinds `paramName` at function scope (name, parameters,
 * or direct top-level body declarations). Child block declarations are tracked separately via
 * `isShadowBlock` so block-scoped `const`/`let` does not suppress code after the block.
 * Note: `@ant-yasa/uast-parser-java-js` omits `var`/`let`/`const` kind on `VariableDeclaration`,
 * so nested block `var` declarations are only detected when `kind === 'var'` is populated.
 * @param fn Nested FunctionDefinition node
 * @param paramName Outer Hapi request parameter name
 * @returns {boolean} True if the nested function rebinds `paramName` across its whole body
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
 * @param paramName Outer Hapi request parameter name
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
 * Collect AST spans of nested functions or blocks inside a Hapi handler that rebind its request parameter name.
 * @param handlerFn Hapi handler FunctionDefinition node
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
 * Extract temporary alias bindings initialized directly from `param0Name` inside a Sequence node.
 * @param seqNode Sequence AST node
 * @param seqSpan Complete span of the Sequence node
 * @param param0Name Handler's request parameter name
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
 * Collect Sequence-scoped temporary variables created when destructuring `param0Name`
 * (for example, `const { query, payload } = request;` lowers to `__tmp0__ = request; query = __tmp0__.query`).
 * Skips any AST subtree covered by `shadowedFnSpans`.
 * @param handlerFn Hapi handler FunctionDefinition node
 * @param param0Name Handler's request parameter name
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
 * Build a deduplication key for a Hapi handler based on normalized file path and exact AST span.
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
 * Check whether a MemberAccess chain matches a Hapi request taint source prefix.
 * @param chain Flattened access chain
 * @returns {boolean} True when segments match a known Hapi request source prefix
 */
function matchesHapiSourcePrefix(chain: AccessChain): boolean {
  if (chain.segments.length === 0) return false
  const joined = chain.segments.join('.')
  return HAPI_REQUEST_MEMBER_SOURCE_PREFIXES.some((prefix) => joined === prefix || joined.startsWith(`${prefix}.`))
}

/**
 * Check whether a MemberAccess node matches a Hapi request taint source on `param0Name`.
 * @param node AST node
 * @param param0Name Hapi request parameter name
 * @returns {boolean} True if node is a Hapi request member taint source
 */
function isHapiMemberSource(node: Node | undefined, param0Name: string): boolean {
  if (!param0Name || !isMemberAccess(node)) return false
  const chain = extractAccessChain(node)
  if (!chain || chain.rootName !== param0Name) return false
  return matchesHapiSourcePrefix(chain)
}

/**
 * Check whether a MemberAccess node matches a Hapi request taint source inside a handler scope,
 * including Sequence-scoped destructuring temporary aliases of `param0Name`.
 * @param node AST node
 * @param nodeSpan Complete span of `node`
 * @param handlerScope Enclosing HapiHandlerScope
 * @returns {boolean} True if node is a Hapi request member taint source
 */
function isHapiScopedMemberSource(node: Node, nodeSpan: AstSpan, handlerScope: HapiHandlerScope): boolean {
  if (!isMemberAccess(node)) return false
  const chain = extractAccessChain(node)
  if (!chain) return false
  const matchesRoot =
    chain.rootName === handlerScope.param0Name ||
    handlerScope.destructuredAliases.some(
      (alias) => alias.aliasName === chain.rootName && isSpanWithin(nodeSpan, alias.span)
    )
  if (!matchesRoot) return false
  return matchesHapiSourcePrefix(chain)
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
 * @param handler Collected Hapi handler descriptor
 * @param fnNode Optional resolved AST function node
 * @returns {FuncSymbolLike | undefined} Matched function closure symbol or undefined
 */
function findSymbolInFileIndex(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  handler: HapiCollectedHandler,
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
 * Register direct local helper functions declared inside a plugin `register` body onto `pluginScope`.
 * @param enclosingFnNode Enclosing plugin `register` FunctionDefinition
 * @param pluginScope Synthesized lexical scope for the plugin body
 * @param sourcefile Source file path for QID generation
 */
function populatePluginLocalHelpers(enclosingFnNode: FunctionDefinition, pluginScope: any, sourcefile: string): void {
  const registerNode = (node: Node): void => {
    const helper = extractDirectHelperDecl(node)
    if (helper) {
      pluginScope.members.set(helper.name, buildFunctionClosure(helper.name, helper.fnNode, pluginScope, sourcefile))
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
 * Resolve or build the lexical parent scope for an unindexed inline handler inside a plugin `register` body.
 * Chains to module scope and preserves plugin-local helper functions with isolated per-plugin QIDs.
 * @param handler Collected Hapi handler descriptor
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object owning the file
 * @param pluginScopeCache Per-analysis cache mapping plugin `register` AST node to synthesized Scoped frame
 * @returns {any} Lexical parent scope symbol or undefined
 */
function getOrCreateEnclosingScope(
  handler: HapiCollectedHandler,
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  pluginScopeCache: Map<FunctionDefinition, any>
): any {
  const baseModuleScope = modSym?.parent ?? modSym
  const { enclosingFnNode } = handler
  if (!enclosingFnNode) return baseModuleScope
  const cached = pluginScopeCache.get(enclosingFnNode)
  if (cached) return cached

  const enclosingSym = findSymbolInFileIndex(funcsByFile, handler, enclosingFnNode) as any
  const enclosingSpan = extractSpan(enclosingFnNode.loc)
  const fallbackTag = enclosingSpan
    ? `<plugin_${enclosingSpan.startLine}_${enclosingSpan.startCol}_${enclosingSpan.endLine}_${enclosingSpan.endCol}>`
    : `<plugin_${enclosingFnNode.name || ANONYMOUS_FUNC_NAME}>`
  const baseParentQid = baseModuleScope?.qid || normalizePath(handler.sourcefile)
  const scopeQid = enclosingSym?.qid || `${baseParentQid}.${fallbackTag}`
  const pluginScope = new Scoped(baseParentQid, {
    sid: enclosingSym?.sid || fallbackTag,
    qid: scopeQid,
    parent: baseModuleScope,
  })
  populatePluginLocalHelpers(enclosingFnNode, pluginScope, handler.sourcefile)
  pluginScopeCache.set(enclosingFnNode, pluginScope)
  return pluginScope
}

/**
 * Synthesize a FunctionValue closure for an inline handler AST node (for example inside a Hapi plugin `register`
 * body) that was not pre-indexed into `topScope.context.funcs` during module preprocessing.
 * @param fnNode Verified handler FunctionDefinition AST node
 * @param modSym Module symbol object owning the file
 * @param handler Collected Hapi handler descriptor
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param pluginScopeCache Per-analysis cache of synthesized plugin scopes
 * @returns {FuncSymbolLike | undefined} Newly created closure symbol or undefined when parent scope is unavailable
 */
function createInlineHandlerClosure(
  fnNode: FunctionDefinition,
  modSym: any,
  handler: HapiCollectedHandler,
  funcsByFile: Map<string, FuncSymbolLike[]>,
  pluginScopeCache: Map<FunctionDefinition, any>
): FuncSymbolLike | undefined {
  const parentScope = getOrCreateEnclosingScope(handler, funcsByFile, modSym, pluginScopeCache)
  if (!parentScope) return undefined
  const sid = handler.handlerName || (fnNode.id as Identifier | undefined)?.name || fnNode.name || ANONYMOUS_FUNC_NAME
  return buildFunctionClosure(sid, fnNode, parentScope, handler.sourcefile)
}

/**
 * Check whether an exact pre-indexed handler symbol is missing local helpers declared in its enclosing plugin scope.
 * @param handler Collected Hapi handler descriptor
 * @param exactMatch Pre-indexed function closure symbol
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object
 * @param pluginScopeCache Per-analysis cache of synthesized plugin scopes
 * @returns {boolean} True when the enclosing plugin declares local helpers absent from `exactMatch.parent`
 */
function isMissingEnclosingPluginHelper(
  handler: HapiCollectedHandler,
  exactMatch: FuncSymbolLike,
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  pluginScopeCache: Map<FunctionDefinition, any>
): boolean {
  if (!handler.enclosingFnNode) return false
  const pluginScope = getOrCreateEnclosingScope(handler, funcsByFile, modSym, pluginScopeCache)
  const existingParent = exactMatch.parent as { members?: Map<string, unknown> } | undefined
  if (!pluginScope?.members) return false
  return Array.from(pluginScope.members.keys() as Iterable<string>).some((name) => !existingParent?.members?.has(name))
}

/**
 * Resolve a collected handler's function closure symbol, prioritizing exact AST/span matches
 * and synthesizing a lexically scoped closure for inline plugin handlers before falling back to name lookup.
 * @param funcsByFile Pre-indexed map of normalized file path to function symbols
 * @param modSym Module symbol object
 * @param handler Collected Hapi handler descriptor
 * @param pluginScopeCache Per-analysis cache of synthesized plugin scopes
 * @returns {FuncSymbolLike | undefined} Resolved function closure symbol or undefined
 */
function resolveHandlerSymbol(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  handler: HapiCollectedHandler,
  pluginScopeCache: Map<FunctionDefinition, any>
): FuncSymbolLike | undefined {
  const { fnNode } = handler
  if (fnNode) {
    const exactMatch = findSymbolInFileIndex(funcsByFile, handler, fnNode)
    if (exactMatch && !isMissingEnclosingPluginHelper(handler, exactMatch, funcsByFile, modSym, pluginScopeCache)) {
      return exactMatch
    }
    return createInlineHandlerClosure(fnNode, modSym, handler, funcsByFile, pluginScopeCache)
  }
  const targetName = handler.handlerName
  const modScope = modSym?.parent

  if (targetName) {
    const inScope = lookupHandlerInModuleScope(modScope, targetName)
    if (inScope) return inScope
  }
  if (targetName && modSym?.members) {
    const exported = modSym.members.get(targetName)
    if (exported?.vtype === 'fclos') return exported
  }
  return findSymbolInFileIndex(funcsByFile, handler, fnNode)
}

/**
 * JavaScript/TypeScript @hapi/hapi framework taint analysis checker.
 * Reuses sink matching and finding construction from ExpressTaintChecker with tag `HAPI_INPUT`.
 */
class HapiTaintChecker extends ExpressTaintChecker {
  static readonly CHECKER_ID_HAPI = CHECKER_ID_HAPI

  static readonly TAINT_TAG_NAME_HAPI = TAINT_TAG_NAME_HAPI

  static readonly collectHapiHandlersFromAst = collectHapiHandlersFromAst

  static readonly isHapiMemberSource = isHapiMemberSource

  static readonly extractAccessChain = extractAccessChain

  static readonly getParam0Name = getParam0Name

  readonly handlerScopesByFile: Map<string, HapiHandlerScope[]>

  private readonly seenHandlerKeys: Set<string>

  /**
   * Initialize Hapi taint checker with `taint_flow_hapi_input` and `HAPI_INPUT`.
   * @param resultManager Result manager instance
   */
  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID_HAPI, TAINT_TAG_NAME_HAPI)
    this.handlerScopesByFile = new Map<string, HapiHandlerScope[]>()
    this.seenHandlerKeys = new Set<string>()
  }

  /**
   * Collect Hapi entrypoints at analysis start and append them to the analyzer queue.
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
   * Disabled to avoid applying unscoped global `request.*` rules from rule_config_js.json outside Hapi handlers.
   */
  triggerAtIdentifier(): void {
    // Hapi taint sources are strictly scoped via triggerAtMemberAccess.
  }

  /**
   * Discover Hapi route, prerequisite, extension, and plugin handlers across all parsed files in `fileManager`.
   * @param analyzer JavaScript analyzer instance
   * @param topScope Analyzer top-level scope
   * @param fileManager Analyzer file manager map
   */
  prepareEntryPoints(analyzer: any, topScope: any, fileManager: any): void {
    if (config.entryPointMode === 'ONLY_CUSTOM' || !fileManager || typeof fileManager !== 'object') {
      return
    }
    logger.info('YASA collecting hapi source and entrypoint...')
    const funcsByFile = buildFuncsByFileIndex(analyzer)

    for (const filePath of Object.getOwnPropertyNames(fileManager)) {
      try {
        this.collectEntryPointsForFile(filePath, fileManager[filePath], analyzer, topScope, funcsByFile)
      } catch (e: any) {
        handleException(
          e,
          '[hapi-taint-checker] An error occurred while collecting Hapi entrypoints',
          '[hapi-taint-checker] An error occurred while collecting Hapi entrypoints'
        )
      }
    }
  }

  /**
   * Collect and register Hapi entrypoints and scoped taint ranges for a single file.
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
    const collectedHandlers = collectHapiHandlersFromAst(astNode, sourcefile)
    if (collectedHandlers.length === 0) return

    const modSym = topScope?.context?.modules?.members?.get?.(filePath)
    const pluginScopeCache = new Map<FunctionDefinition, any>()
    for (const handler of collectedHandlers) {
      const fclos = resolveHandlerSymbol(funcsByFile, modSym, handler, pluginScopeCache)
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
   * Record a verified Hapi handler's exact source span, shadowed nested/block spans, and destructuring aliases.
   * @param handlerFile Handler source file path
   * @param handler Collected Hapi handler descriptor
   * @param resolvedFnNode Handler AST node
   */
  private registerHandlerScope(
    handlerFile: string,
    handler: HapiCollectedHandler,
    resolvedFnNode: FunctionDefinition | undefined
  ): void {
    const param0Name = getParam0Name(resolvedFnNode)
    const span = extractSpan(resolvedFnNode?.loc)
    if (!param0Name || !resolvedFnNode || !span) return

    const shadowedFnSpans = collectShadowedFnSpans(resolvedFnNode, param0Name)
    const destructuredAliases = collectDestructuredTempAliases(resolvedFnNode, param0Name, shadowedFnSpans)
    const normalizedFilePath = normalizePath(handlerFile)
    const scopeEntry: HapiHandlerScope = {
      filePath: handlerFile,
      normalizedFilePath,
      functionName: handler.handlerName || resolvedFnNode.name || ANONYMOUS_FUNC_NAME,
      param0Name,
      span,
      shadowedFnSpans,
      destructuredAliases,
      fnNode: resolvedFnNode,
    }
    const existing = this.handlerScopesByFile.get(normalizedFilePath)
    if (existing) existing.push(scopeEntry)
    else this.handlerScopesByFile.set(normalizedFilePath, [scopeEntry])
  }

  /**
   * Create and append a function-call EntryPoint for a verified Hapi handler symbol.
   * @param handlerFile Handler source file path
   * @param handler Collected Hapi handler descriptor
   * @param resolvedFnNode Handler AST node
   * @param fclos Verified function closure symbol
   * @param modSym Module symbol fallback for scopeVal
   */
  private registerEntryPoint(
    handlerFile: string,
    handler: HapiCollectedHandler,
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
    entryPoint.framework = 'hapi'
    entryPoint.funcLocStart = resolvedFnNode?.loc?.start?.line
    entryPoint.funcLocEnd = resolvedFnNode?.loc?.end?.line
    entryPoint.entryPointSymVal = fclos
    this.entryPoints.push(entryPoint)
  }

  /**
   * Locate the innermost registered Hapi handler scope enclosing `node`.
   * Fails closed when location metadata is missing or when a nested function/block shadows `param0Name`.
   * @param node AST node under evaluation
   * @returns {HapiHandlerScope | undefined} Matching HapiHandlerScope or undefined
   */
  private findMatchingHandlerScope(node: BaseNode | undefined): HapiHandlerScope | undefined {
    const normalizedFile = normalizePath(getSourcefile(node))
    const nodeSpan = extractSpan(node?.loc)
    if (!normalizedFile || !nodeSpan) return undefined

    const scopes = this.handlerScopesByFile.get(normalizedFile)
    if (!scopes || scopes.length === 0) return undefined

    let best: HapiHandlerScope | undefined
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
   * Mark `HAPI_INPUT` taint on Hapi request property accesses inside registered handler scopes.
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
    if (handlerScope && isHapiScopedMemberSource(node, nodeSpan, handlerScope)) {
      IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_NAME_HAPI })
    }
  }
}

export = HapiTaintChecker
