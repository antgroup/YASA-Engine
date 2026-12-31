interface CherryPyLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

interface CherryPySourceScopeEntry {
  introPoint?: number | string
  kind: string
  path: string
  scopeFunc: string
  scopeFile: string
  attribute?: string
  locStart?: number
  locEnd?: number
  locColumnStart?: number
  locColumnEnd?: number
}

interface CherryPyNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: CherryPyLoc
  insideNestedClass: boolean
  shadowedReceivers: Set<string>
}

interface RebindStep {
  kind: 'shadow' | 'unshadow'
  name: string
}

const {
  CHERRYPY_CHECKER_ID,
  CHERRYPY_PARAM_SOURCE_ATTR,
  CHERRYPY_REQUEST_SOURCE_ATTR,
  CHERRYPY_TAINT_TAG,
  getCherryPyCookieValueReceiver,
  getCherryPyRequestAttrReceiver,
  getCherryPyRequestCallReceiver,
  getCherryPyRequestSubscriptReceiver,
  getDottedReceiverPath,
  getParamName,
  isCherryPyModuleName,
  matchesEntryPointLoc,
  matchesScopedCherryPySource,
  normalizeSourcePath,
  resolveRuleFilePath,
  toRelativePosixPath,
} = require('./cherrypy-util')

const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const Config = require('../../../config')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const IntroduceTaint = require('../common-kit/source-util')
const { lodashCloneWithTag } = require('../../../util/clone-util')
const AstUtil = require('../../../util/ast-util')
const {
  findCherryPyEntryPointAndSource,
} = require('../../../engine/analyzer/python/cherrypy/entrypoint-collector/cherrypy-entrypoint')

const MAX_CONTEXT_WALK_DEPTH = 64

const CHERRYPY_SCOPED_ATTRS = new Set<string>([CHERRYPY_PARAM_SOURCE_ATTR, CHERRYPY_REQUEST_SOURCE_ATTR])

/**
 * Checks whether a value is a non-taintable literal primitive.
 * Prevents re-tainting a receiver or parameter after reassignment to a constant literal.
 * @param val Symbolic value returned for an expression
 * @returns {boolean} True if val is a primitive literal
 */
function isPrimitiveLiteralValue(val: any): boolean {
  if (!val || typeof val !== 'object') return false
  return val.vtype === 'primitive'
}

/**
 * Extracts a string name from a Literal or Identifier AST node.
 * @param node AST node
 * @returns {string | null} Extracted string or null
 */
function extractImportString(node: any): string | null {
  if (!node || typeof node !== 'object') return null
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value
  if (node.type === 'Identifier' && typeof node.name === 'string') return node.name
  return null
}

/**
 * Determines whether an ImportExpression variable declaration imports official cherrypy or cherrypy.request.
 * @param expr VariableDeclaration AST node whose init is an ImportExpression
 * @returns {boolean} True when the binding resolves to cherrypy or cherrypy.request
 */
function isCherryPyProxyImportDecl(expr: any): boolean {
  const fromVal = extractImportString(expr.init?.from)
  const impVal = extractImportString(expr.init?.imported)
  if (!impVal || impVal === '*') return false
  if (fromVal) {
    return isCherryPyModuleName(fromVal) && `${fromVal}.${impVal}` === 'cherrypy.request'
  }
  return impVal === 'cherrypy'
}

/**
 * Checks whether an AssignmentExpression target should invalidate a tracked receiver or parameter.
 * @param expr AssignmentExpression AST node
 * @returns {string | null} Rebound receiver name or null
 */
function getAssignmentReboundName(expr: any): string | null {
  if (expr.left?.type === 'Identifier' && typeof expr.left.name === 'string') {
    return expr.left.name
  }
  if (expr.left?.type === 'MemberAccess') {
    return getDottedReceiverPath(expr.left)
  }
  return null
}

/**
 * Computes a rebind directive for a VariableDeclaration AST node.
 * @param expr VariableDeclaration expression node
 * @returns {RebindStep | null} Rebind directive or null
 */
function getVarDeclRebindStep(expr: any): RebindStep | null {
  if (expr.init?.type === 'ThisExpression') return null
  if (expr.id?.type !== 'Identifier' || typeof expr.id.name !== 'string') return null
  if (expr.init?.type === 'ImportExpression' && isCherryPyProxyImportDecl(expr)) {
    return { kind: 'unshadow', name: expr.id.name }
  }
  return { kind: 'shadow', name: expr.id.name }
}

/**
 * Computes whether a statement shadows or unshadows a tracked receiver or parameter name.
 * Distinguishes real CherryPy proxy imports (unshadow) from ordinary assignments/imports (shadow).
 * @param stmt Candidate statement AST node
 * @returns {RebindStep | null} Rebind directive or null
 */
function getRebindStep(stmt: any): RebindStep | null {
  if (!stmt || typeof stmt !== 'object') return null
  const expr = stmt.type === 'ExpressionStatement' ? stmt.expression : stmt
  if (!expr || typeof expr !== 'object') return null
  if (expr.type === 'VariableDeclaration') {
    return getVarDeclRebindStep(expr)
  }
  if (expr.type === 'AssignmentExpression') {
    const name = getAssignmentReboundName(expr)
    return name ? { kind: 'shadow', name } : null
  }
  return null
}

/**
 * Returns a copy of context with an updated shadowed receiver set.
 * @param context Base enclosing context
 * @param step Shadow or unshadow directive
 * @returns {CherryPyNodeEnclosingContext} Updated context
 */
function applyRebindStep(context: CherryPyNodeEnclosingContext, step: RebindStep): CherryPyNodeEnclosingContext {
  const hasName = context.shadowedReceivers.has(step.name)
  if ((step.kind === 'shadow' && hasName) || (step.kind === 'unshadow' && !hasName)) {
    return context
  }
  const shadowedReceivers = new Set(context.shadowedReceivers)
  if (step.kind === 'shadow') shadowedReceivers.add(step.name)
  else shadowedReceivers.delete(step.name)
  return {
    enclosingFuncName: context.enclosingFuncName,
    enclosingFuncLoc: context.enclosingFuncLoc,
    insideNestedClass: context.insideNestedClass,
    shadowedReceivers,
  }
}

/**
 * Computes the intersection of two shadowed receiver sets.
 * Used at if/else join points so only names overwritten in both branches stay shadowed.
 * @param left Shadowed set after consequent branch
 * @param right Shadowed set after alternative branch
 * @returns {Set<string>} Intersection set
 */
function intersectSets(left: Set<string>, right: Set<string>): Set<string> {
  const result = new Set<string>()
  for (const item of left) {
    if (right.has(item)) result.add(item)
  }
  return result
}

/**
 * Extracts child statement arrays for compound control-flow nodes.
 * @param node Candidate AST node
 * @returns {any[]} Child statement nodes
 */
function getIfOrBlockChildren(node: any): any[] {
  const out: any[] = []
  if (Array.isArray(node.body)) out.push(...node.body)
  else if (node.body && typeof node.body === 'object') out.push(node.body)
  if (node.consequent) out.push(node.consequent)
  const alt = node.alternative ?? node.alternate
  if (alt) out.push(alt)
  if (node.block) out.push(node.block)
  if (Array.isArray(node.handlers)) out.push(...node.handlers)
  if (node.finalizer) out.push(node.finalizer)
  return out
}

/**
 * Returns a local identifier name when it is a valid string not shadowed by an exposed parameter.
 * @param name Candidate identifier name
 * @param paramNames Exposed parameter names
 * @returns {string | null} Valid local name or null
 */
function filterNonParamName(name: unknown, paramNames: Set<string>): string | null {
  return typeof name === 'string' && !paramNames.has(name) ? name : null
}

/**
 * Extracts a statically bound local identifier name (import, assignment, or local function def)
 * excluding synthetic `self = ThisExpression` and exposed parameter names.
 * @param stmt Candidate statement AST node
 * @param paramNames Exposed parameter names
 * @returns {string | null} Locally bound identifier name or null
 */
function getStaticLocalBindingName(stmt: any, paramNames: Set<string>): string | null {
  if (stmt?.type === 'FunctionDefinition') return filterNonParamName(stmt.id?.name, paramNames)
  const expr = stmt?.type === 'ExpressionStatement' ? stmt.expression : stmt
  if (!expr || typeof expr !== 'object') return null
  if (expr.type === 'VariableDeclaration' && expr.init?.type !== 'ThisExpression') {
    return expr.id?.type === 'Identifier' ? filterNonParamName(expr.id.name, paramNames) : null
  }
  if (expr.type === 'AssignmentExpression' && expr.left?.type === 'Identifier') {
    return filterNonParamName(expr.left.name, paramNames)
  }
  return null
}

/**
 * Collects statically bound local names (imports, assignments, local defs) inside a function body
 * so reads preceding a local binding are treated as shadowed (Python UnboundLocalError boundary).
 * @param stmts Statements inside a single function body (stops at nested FunctionDefinition/ClassDefinition)
 * @param paramNames Exposed parameter names (never pre-shadowed for parameter source reads)
 * @param localNames Output set of locally bound identifier names
 * @param depth Current traversal depth
 * @returns {void}
 */
function collectLocalBindingNames(
  stmts: any[],
  paramNames: Set<string>,
  localNames: Set<string>,
  depth: number = 0
): void {
  if (depth > MAX_CONTEXT_WALK_DEPTH || !Array.isArray(stmts)) return
  for (const stmt of stmts) {
    if (!stmt || typeof stmt !== 'object') continue
    if (stmt.type === 'ClassDefinition') continue
    const boundName = getStaticLocalBindingName(stmt, paramNames)
    if (boundName) localNames.add(boundName)
    if (stmt.type === 'FunctionDefinition') continue
    const nested = getIfOrBlockChildren(stmt)
    if (nested.length > 0) collectLocalBindingNames(nested, paramNames, localNames, depth + 1)
  }
}

/**
 * Builds the initial enclosing context for a FunctionDefinition node.
 * @param node FunctionDefinition AST node
 * @returns {CherryPyNodeEnclosingContext} Function enclosing context
 */
function buildFunctionEnclosingContext(node: any): CherryPyNodeEnclosingContext {
  const paramNames = new Set<string>()
  for (const p of Array.isArray(node.parameters) ? node.parameters : []) {
    const name = getParamName(p)
    if (name) paramNames.add(name)
  }
  const localNames = new Set<string>()
  const bodyStmts = Array.isArray(node.body) ? node.body : node.body?.body
  if (Array.isArray(bodyStmts)) {
    collectLocalBindingNames(bodyStmts, paramNames, localNames)
  }
  return {
    enclosingFuncName: node.id?.name,
    enclosingFuncLoc: node.loc as CherryPyLoc | undefined,
    insideNestedClass: false,
    shadowedReceivers: localNames,
  }
}

/**
 * Builds the child enclosing context for a Lambda expression, shadowing lambda parameter names.
 * @param node Lambda AST node
 * @param context Enclosing context
 * @returns {CherryPyNodeEnclosingContext} Updated context
 */
function buildLambdaEnclosingContext(node: any, context: CherryPyNodeEnclosingContext): CherryPyNodeEnclosingContext {
  const shadowedReceivers = new Set(context.shadowedReceivers)
  for (const param of Array.isArray(node.parameters) ? node.parameters : []) {
    const name = getParamName(param)
    if (name) shadowedReceivers.add(name)
  }
  return {
    enclosingFuncName: context.enclosingFuncName,
    enclosingFuncLoc: context.enclosingFuncLoc,
    insideNestedClass: context.insideNestedClass,
    shadowedReceivers,
  }
}

/**
 * Computes the child enclosing context when traversing into a function, class, or lambda node.
 * @param node Current AST node
 * @param context Active enclosing context
 * @returns {CherryPyNodeEnclosingContext} Updated context for child nodes
 */
function computeNextEnclosingContext(node: any, context: CherryPyNodeEnclosingContext): CherryPyNodeEnclosingContext {
  if (node.type === 'FunctionDefinition') return buildFunctionEnclosingContext(node)
  if (node.type === 'ClassDefinition') {
    return {
      enclosingFuncName: context.enclosingFuncName,
      enclosingFuncLoc: context.enclosingFuncLoc,
      insideNestedClass: true,
      shadowedReceivers: context.shadowedReceivers,
    }
  }
  if (node.type === 'Lambda' || node.type === 'LambdaExpression') {
    return buildLambdaEnclosingContext(node, context)
  }
  return context
}

/**
 * Checks whether a single statement array branch is guaranteed to exit via ReturnStatement or ThrowStatement.
 * @param node Statement or block node
 * @returns {boolean} True when branch unconditionally exits
 */
function isAlwaysExitingBranch(node: any): boolean {
  if (!node || typeof node !== 'object') return false
  let stmts: any[] = [node]
  if (Array.isArray(node)) stmts = node
  else if (Array.isArray(node.body)) stmts = node.body
  return stmts.some((s: any) => s?.type === 'ReturnStatement' || s?.type === 'ThrowStatement')
}

/**
 * Indexes an IfStatement and returns the post-if enclosing context joining both branches.
 * If both branches overwrite the same receiver/parameter, it remains shadowed after the if.
 * @param node IfStatement AST node
 * @param context Pre-if enclosing context
 * @param depth Current recursion depth
 * @param recurse Callback returning post-node enclosing context
 * @returns {CherryPyNodeEnclosingContext} Joined enclosing context after the if/else
 */
function indexIfStatement(
  node: any,
  context: CherryPyNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextContext: CherryPyNodeEnclosingContext, nextDepth: number) => CherryPyNodeEnclosingContext
): CherryPyNodeEnclosingContext {
  recurse(node.test, context, depth + 1)
  const altNode = node.alternative ?? node.alternate
  const thenCtx = node.consequent ? recurse(node.consequent, context, depth + 1) : context
  if (!altNode) {
    return context
  }
  const elseCtx = recurse(altNode, context, depth + 1)
  const thenExits = isAlwaysExitingBranch(node.consequent)
  const elseExits = isAlwaysExitingBranch(altNode)
  if (thenExits && !elseExits) return elseCtx
  if (elseExits && !thenExits) return thenCtx
  return {
    enclosingFuncName: context.enclosingFuncName,
    enclosingFuncLoc: context.enclosingFuncLoc,
    insideNestedClass: context.insideNestedClass,
    shadowedReceivers: intersectSets(thenCtx.shadowedReceivers, elseCtx.shadowedReceivers),
  }
}

/**
 * Indexes a sequential statement array, recording receiver/parameter reassignments after each statement.
 * Propagates both-branch overwrite joins from IfStatement nodes into subsequent statements.
 * @param items Statement array inside a block or function body
 * @param context Base enclosing context
 * @param depth Current recursion depth
 * @param recurse Callback returning post-node enclosing context
 * @returns {CherryPyNodeEnclosingContext} Resulting context after the statement list
 */
function indexStatementList(
  items: any[],
  context: CherryPyNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextContext: CherryPyNodeEnclosingContext, nextDepth: number) => CherryPyNodeEnclosingContext
): CherryPyNodeEnclosingContext {
  let seqContext = context
  for (const item of items) {
    if (item?.type === 'IfStatement' && seqContext.enclosingFuncName && !seqContext.insideNestedClass) {
      seqContext = indexIfStatement(item, seqContext, depth + 1, recurse)
      continue
    }
    recurse(item, seqContext, depth + 1)
    if (seqContext.enclosingFuncName && !seqContext.insideNestedClass) {
      const step = getRebindStep(item)
      if (step) {
        seqContext = applyRebindStep(seqContext, step)
      }
    }
  }
  return seqContext
}

/**
 * Traverses CallExpression callee and argument expressions while skipping Python kwarg key declarations.
 * @param node CallExpression AST node
 * @param context Active enclosing context
 * @param depth Current recursion depth
 * @param recurse Recursive context indexer
 * @returns {void}
 */
function indexCallExpressionChildren(
  node: any,
  context: CherryPyNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextContext: CherryPyNodeEnclosingContext, nextDepth: number) => CherryPyNodeEnclosingContext
): void {
  recurse(node.callee, context, depth + 1)
  if (!Array.isArray(node.arguments)) return
  for (const arg of node.arguments) {
    if (arg?.type === 'VariableDeclaration') {
      if (arg.init && typeof arg.init === 'object') recurse(arg.init, context, depth + 1)
      continue
    }
    recurse(arg, context, depth + 1)
  }
}

/**
 * Records direct Identifier assignment targets so reassigning a parameter to a safe call never taints it.
 * @param node Assignment or declaration AST node
 * @param targets WeakSet collecting LHS Identifier nodes
 * @returns {void}
 */
function recordAssignmentTarget(node: any, targets: WeakSet<object>): void {
  if (node.type === 'AssignmentExpression' && node.left?.type === 'Identifier') {
    targets.add(node.left)
  } else if (node.type === 'VariableDeclaration' && node.id?.type === 'Identifier') {
    targets.add(node.id)
  }
}

/**
 * Indexes AST nodes to their enclosing FunctionDefinition, class boundary, and shadowed receivers.
 * Returns the resulting sequential enclosing context for block/branch join tracking.
 * @param node Current AST node
 * @param context Active enclosing context
 * @param map WeakMap from AST node to enclosing context
 * @param assignTargets WeakSet of LHS Identifier nodes
 * @param depth Current recursion depth
 * @returns {CherryPyNodeEnclosingContext} Resulting context after traversing node
 */
function indexNodeContexts(
  node: any,
  context: CherryPyNodeEnclosingContext,
  map: WeakMap<object, CherryPyNodeEnclosingContext>,
  assignTargets: WeakSet<object>,
  depth: number
): CherryPyNodeEnclosingContext {
  if (!node || typeof node !== 'object' || depth > MAX_CONTEXT_WALK_DEPTH) {
    return context
  }
  const recurse = (
    child: any,
    nextCtx: CherryPyNodeEnclosingContext,
    nextDepth: number
  ): CherryPyNodeEnclosingContext => indexNodeContexts(child, nextCtx, map, assignTargets, nextDepth)
  if (Array.isArray(node)) {
    return indexStatementList(node, context, depth, recurse)
  }
  if (node.type) {
    map.set(node, context)
    recordAssignmentTarget(node, assignTargets)
  }
  if (node.type === 'CallExpression') {
    indexCallExpressionChildren(node, context, depth, recurse)
    return context
  }
  if (node.type === 'ScopedStatement' && Array.isArray(node.body)) {
    return indexStatementList(node.body, context, depth, recurse)
  }
  const nextContext = computeNextEnclosingContext(node, context)
  for (const [key, value] of Object.entries(node)) {
    if (key === 'loc' || key === '_meta' || key === 'parent') continue
    if (value && typeof value === 'object') recurse(value, nextContext, depth + 1)
  }
  return context
}

/**
 * Checks whether an object's prototype chain defines a setter for `ast` (e.g. YASA FunctionValue).
 * @param obj Candidate function closure object
 * @returns {boolean} True when a prototype setter exists for `ast`
 */
function hasAstSetter(obj: any): boolean {
  let proto = Object.getPrototypeOf(obj)
  while (proto && proto !== Object.prototype) {
    const desc = Object.getOwnPropertyDescriptor(proto, 'ast')
    if (desc) return Boolean(desc.set)
    proto = Object.getPrototypeOf(proto)
  }
  return false
}

/**
 * Expands a function closure with any redefined method nodes stored in its `overloaded` AstRefList
 * so last-definition-wins Python methods can be matched by exact 4-coordinate location.
 * @param fclos Base function closure symbol value
 * @returns {any[]} Base closure plus cloned overload closures with `overloaded` cleared
 */
function expandFclosWithOverloads(fclos: any): any[] {
  const result = [fclos]
  const overloaded = fclos?.overloaded
  if (!overloaded || typeof overloaded[Symbol.iterator] !== 'function') return result
  const useSetter = hasAstSetter(fclos)
  for (const overloadNode of overloaded) {
    if (!overloadNode || overloadNode === fclos?.ast?.node) continue
    const cloned = lodashCloneWithTag(fclos)
    const clonedDef = { ...overloadNode }
    if (useSetter) {
      cloned.ast = clonedDef
      if (cloned.ast && typeof cloned.ast === 'object') {
        cloned.ast.fdef = clonedDef
      }
    } else {
      cloned.ast = { ...fclos.ast, node: clonedDef, fdef: clonedDef }
    }
    cloned.overloaded = undefined
    result.push(cloned)
  }
  return result
}

/**
 * Builds an index of function closures keyed by normalized POSIX path and function name.
 * Avoids platform-specific leading-slash mismatches on Windows and expands `overloaded` methods.
 * @param moduleManager Analyzer module manager
 * @param baseDir Project root directory
 * @returns {Map<string, any[]>} Lookup map of filePath::funcName to candidate fclos values
 */
function buildNormalizedFclosIndex(moduleManager: any, baseDir: string): Map<string, any[]> {
  const allFclos = AstUtil.satisfy(
    moduleManager,
    (n: any) => n.vtype === 'fclos',
    (_node: any, prop: any) => prop === '_field',
    null,
    true
  )
  const index = new Map<string, any[]>()
  if (!Array.isArray(allFclos)) return index
  for (const baseFclos of allFclos) {
    for (const fclos of expandFclosWithOverloads(baseFclos)) {
      const sourcefile = fclos?.ast?.node?.loc?.sourcefile
      const funcName = fclos?.ast?.node?.id?.name
      if (typeof sourcefile !== 'string' || typeof funcName !== 'string') continue
      const key = `${toRelativePosixPath(sourcefile, baseDir)}::${funcName}`
      const existing = index.get(key)
      if (existing) existing.push(fclos)
      else index.set(key, [fclos])
    }
  }
  return index
}

/**
 * Standalone CherryPy web framework taint analysis checker.
 */
class CherryPyTaintChecker extends PythonTaintAbstractChecker {
  private nodeContextMap: WeakMap<object, CherryPyNodeEnclosingContext> = new WeakMap()

  private assignTargets: WeakSet<object> = new WeakSet()

  private cherryPySourceRules: CherryPySourceScopeEntry[] = []

  /**
   * Initializes CherryPyTaintChecker with the standalone CherryPy checker ID.
   * @param resultManager Result manager receiving findings
   */
  constructor(resultManager: any) {
    super(resultManager, CHERRYPY_CHECKER_ID)
  }

  /**
   * Collects CherryPy entrypoints, indexes AST enclosing scopes, and prepares scoped sources.
   * Clears previously appended CherryPy scoped rules so repeated lifecycle runs stay idempotent.
   * @param analyzer PythonAnalyzer instance
   * @returns {void}
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    this.nodeContextMap = new WeakMap()
    this.assignTargets = new WeakSet()
    this.cherryPySourceRules = []
    if (Array.isArray(this.sourceScope?.value)) {
      this.sourceScope.value = this.sourceScope.value.filter(
        (entry: CherryPySourceScopeEntry) => !entry?.attribute || !CHERRYPY_SCOPED_ATTRS.has(entry.attribute)
      )
    }

    const fileManager = analyzer?.topScope?.context?.files || {}
    const moduleManager = analyzer?.topScope?.context?.modules
    const filenameAstObj: Record<string, any> = {}
    for (const filename of Object.keys(fileManager)) {
      const fileEntry = fileManager[filename]
      const astNode = fileEntry?.astNode
      if (astNode && typeof astNode === 'object') {
        filenameAstObj[filename] = astNode
        indexNodeContexts(
          astNode,
          { insideNestedClass: false, shadowedReceivers: new Set() },
          this.nodeContextMap,
          this.assignTargets,
          0
        )
      }
    }

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const { cherryPyEntryPointArray, cherryPyEntryPointSourceArray } = findCherryPyEntryPointAndSource(
        filenameAstObj,
        Config.maindir
      )
      this.cherryPySourceRules = cherryPyEntryPointSourceArray
      if (Array.isArray(this.sourceScope?.value)) {
        this.sourceScope.value.push(...cherryPyEntryPointSourceArray)
      }
      this.registerCollectedEntryPoints(analyzer, moduleManager, cherryPyEntryPointArray)
    }

    this.addSourceTagForSourceScope(CHERRYPY_TAINT_TAG, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(CHERRYPY_TAINT_TAG, this.checkerRuleConfigContent)
  }

  /**
   * Builds a stable deduplication key for a function closure using normalized file path, name, and 4 coordinates.
   * Ensures cloned overload closures deduplicate identically across repeated triggerAtStartOfAnalyze runs.
   * @param valFunc Function closure symbol value
   * @returns {string | null} Stable identity key or null when metadata is incomplete
   */
  private buildStableEntryPointKey(valFunc: any): string | null {
    const node = valFunc?.ast?.node ?? valFunc?.ast?.fdef
    const sourcefile = node?.loc?.sourcefile
    const funcName = node?.id?.name
    const start = node?.loc?.start
    const end = node?.loc?.end
    if (
      typeof sourcefile !== 'string' ||
      typeof funcName !== 'string' ||
      typeof start?.line !== 'number' ||
      typeof start?.column !== 'number' ||
      typeof end?.line !== 'number' ||
      typeof end?.column !== 'number'
    ) {
      return null
    }
    return `${normalizeSourcePath(sourcefile)}::${funcName}::${start.line}:${start.column}-${end.line}:${end.column}`
  }

  /**
   * Collects stable identity keys for entrypoints already registered on analyzer.
   * @param analyzer PythonAnalyzer instance
   * @returns {Set<string>} Set of already-registered entrypoint identity keys
   */
  private collectExistingEntryPointKeys(analyzer: any): Set<string> {
    const seenKeys = new Set<string>()
    for (const existingEp of analyzer.entryPoints || []) {
      const key = this.buildStableEntryPointKey(existingEp?.entryPointSymVal)
      if (key) seenKeys.add(key)
    }
    return seenKeys
  }

  /**
   * Creates and appends a single EntryPoint for a matched function closure if not yet seen.
   * @param analyzer PythonAnalyzer instance
   * @param rawEp Raw EntryPoint metadata from collector
   * @param valFunc Matched function closure symbol value
   * @param seenKeys Deduplication set of already-registered stable entrypoint keys
   * @returns {void}
   */
  private appendMatchedEntryPoint(analyzer: any, rawEp: any, valFunc: any, seenKeys: Set<string>): void {
    const key = this.buildStableEntryPointKey(valFunc)
    if (!key || seenKeys.has(key)) return
    seenKeys.add(key)
    const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    ep.filePath = rawEp.filePath
    ep.functionName = rawEp.functionName
    ep.attribute = rawEp.attribute || 'HTTP'
    ep.funcReceiverType = rawEp.funcReceiverType
    ep.entryPointSymVal = valFunc
    ep.scopeVal = valFunc.parent
    analyzer.entryPoints.push(ep)
  }

  /**
   * Resolves collected CherryPy entrypoints to fclos values and registers them on analyzer.
   * Deduplicates against existing analyzer.entryPoints to preserve idempotency across reruns.
   * @param analyzer PythonAnalyzer instance
   * @param moduleManager Analyzer module manager
   * @param rawEntryPoints Raw EntryPoint metadata from collector
   * @returns {void}
   */
  private registerCollectedEntryPoints(analyzer: any, moduleManager: any, rawEntryPoints: any[]): void {
    if (!moduleManager || rawEntryPoints.length === 0) return
    const fclosIndex = buildNormalizedFclosIndex(moduleManager, Config.maindir)
    const seenKeys = this.collectExistingEntryPointKeys(analyzer)
    for (const rawEp of rawEntryPoints) {
      const relPath = resolveRuleFilePath(rawEp.filePath, Config.maindir)
      const key = `${toRelativePosixPath(relPath, Config.maindir)}::${rawEp.functionName}`
      const candidates = fclosIndex.get(key) || []
      const matched = candidates.filter((c: any) => matchesEntryPointLoc(c, rawEp))
      for (const valFunc of matched) {
        this.appendMatchedEntryPoint(analyzer, rawEp, valFunc, seenKeys)
      }
    }
  }

  /**
   * Finds a matching CherryPy scoped source entry for an AST node, source path, and attribute.
   * @param node AST node whose location is evaluated
   * @param sourcePath Parameter name or request receiver path
   * @param expectedAttr Expected source attribute tag
   * @returns {CherryPySourceScopeEntry | null} Matched source entry or null
   */
  private findMatchingCherryPyRule(
    node: any,
    sourcePath: string,
    expectedAttr: string
  ): CherryPySourceScopeEntry | null {
    if (this.cherryPySourceRules.length === 0) return null
    const context = this.nodeContextMap.get(node)
    for (const rule of this.cherryPySourceRules) {
      if (matchesScopedCherryPySource(node?.loc, sourcePath, rule, expectedAttr, Config.maindir, context)) {
        return rule
      }
    }
    return null
  }

  /**
   * Marks a symbolic value with taint from a matched rule when not already tagged.
   * @param target Symbolic value to taint
   * @param node AST node used as taint path location
   * @param rule Matched scoped source rule
   * @returns {void}
   */
  private applyMatchedTaint(target: any, node: any, rule: CherryPySourceScopeEntry | null): void {
    if (rule && target && !target.taint?.containsTag(rule.kind)) {
      IntroduceTaint.markTaintSource(target, { path: node, kind: rule.kind })
    }
  }

  /**
   * Marks exposed CherryPy handler parameters as tainted and delegates non-CherryPy rules.
   * Skips assignment target Identifiers and shadowed/reassigned parameters.
   * @param analyzer PythonAnalyzer instance
   * @param scope Current scope
   * @param node Identifier AST node
   * @param state Analysis state
   * @param info Hook info containing res
   * @returns {void}
   */
  triggerAtIdentifier(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const res = info?.res
    if (!res || !node?.name) return
    const nonCherryPyRules = this.sourceScope.value.filter(
      (entry: CherryPySourceScopeEntry) => !entry?.attribute || !CHERRYPY_SCOPED_ATTRS.has(entry.attribute)
    )
    if (nonCherryPyRules.length > 0) {
      const result = IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, res, nonCherryPyRules)
      if (result !== undefined) info.res = result
    }
    if (isPrimitiveLiteralValue(info.res) || this.assignTargets.has(node)) return
    const paramRule = this.findMatchingCherryPyRule(node, node.name, CHERRYPY_PARAM_SOURCE_ATTR)
    this.applyMatchedTaint(info.res, node, paramRule)
  }

  /**
   * Marks CherryPy request attribute, subscript, and cookie `.value` accesses as tainted.
   * @param analyzer PythonAnalyzer instance
   * @param scope Current scope
   * @param node MemberAccess AST node
   * @param state Analysis state
   * @param info Hook info containing res
   * @returns {void}
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!info?.res || node?.type !== 'MemberAccess' || isPrimitiveLiteralValue(info.res)) return
    const reqReceiver =
      getCherryPyRequestAttrReceiver(node) ??
      getCherryPyRequestSubscriptReceiver(node) ??
      getCherryPyCookieValueReceiver(node)
    if (!reqReceiver) return
    const reqRule = this.findMatchingCherryPyRule(node, reqReceiver, CHERRYPY_REQUEST_SOURCE_ATTR)
    this.applyMatchedTaint(info.res, node, reqRule)
  }

  /**
   * Marks dict getter calls on CherryPy request attributes and body read calls as tainted.
   * @param analyzer PythonAnalyzer instance
   * @param scope Current scope
   * @param node CallExpression AST node
   * @param state Analysis state
   * @param info Hook info containing fclos, ret, callInfo
   * @returns {void}
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    const ret = info?.ret
    if (!ret || !node || isPrimitiveLiteralValue(ret)) return
    const receiver = getCherryPyRequestCallReceiver(node)
    if (!receiver) return
    const reqRule = this.findMatchingCherryPyRule(node, receiver, CHERRYPY_REQUEST_SOURCE_ATTR)
    this.applyMatchedTaint(ret, node, reqRule)
  }
}

module.exports = CherryPyTaintChecker
