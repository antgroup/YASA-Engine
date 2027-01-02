interface RobynLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

interface RobynSourceScopeEntry {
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

interface RobynNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: RobynLoc
  insideNestedClass: boolean
  shadowedReceivers: Set<string>
  definiteLocals?: Set<string>
  localAndParamNames?: Set<string>
  parentContext?: RobynNodeEnclosingContext
}

const {
  ROBYN_CHECKER_ID,
  ROBYN_DI_SOURCE_ATTR,
  ROBYN_PARAM_SOURCE_ATTR,
  ROBYN_REQUEST_SOURCE_ATTR,
  ROBYN_TAINT_TAG,
  ROBYN_WS_LEGACY_SOURCE_ATTR,
  ROBYN_WS_MSG_SOURCE_ATTR,
  ROBYN_WS_SOURCE_ATTR,
  getDottedReceiverPath,
  getParamName,
  getRobynDiCallReceiver,
  getRobynDiMemberReceiver,
  getRobynRequestAttrReceiver,
  getRobynRequestCallReceiver,
  getRobynRequestSubscriptReceiver,
  getRobynWsAttrReceiver,
  getRobynWsCallReceiver,
  getRobynWsLegacyAttrReceiver,
  getRobynWsLegacyCallReceiver,
  getRobynWsLegacySubscriptReceiver,
  getRobynWsSubscriptReceiver,
  isValidCoordSpan,
  matchesEntryPointLoc,
  matchesScopedRobynSource,
  normalizeSourcePath,
  resolveRuleFilePath,
  toRelativePosixPath,
} = require('./robyn-util')

const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const Config = require('../../../config')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const IntroduceTaint = require('../common-kit/source-util')
const { lodashCloneWithTag } = require('../../../util/clone-util')
const AstUtil = require('../../../util/ast-util')
const {
  findRobynEntryPointAndSource,
} = require('../../../engine/analyzer/python/robyn/entrypoint-collector/robyn-entrypoint')

const MAX_CONTEXT_WALK_DEPTH = 64
const NON_THROWING_LITERALS = new Set<string>(['None', 'True', 'False'])

const ROBYN_SCOPED_ATTRS = new Set<string>([
  ROBYN_REQUEST_SOURCE_ATTR,
  ROBYN_PARAM_SOURCE_ATTR,
  ROBYN_DI_SOURCE_ATTR,
  ROBYN_WS_SOURCE_ATTR,
  ROBYN_WS_LEGACY_SOURCE_ATTR,
  ROBYN_WS_MSG_SOURCE_ATTR,
])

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
 * Extracts a rebound receiver or parameter name from an AssignmentExpression or VariableDeclaration.
 * Skips uast4py's synthetic `self = ThisExpression` declaration inserted at method entry.
 * @param stmt Candidate statement AST node
 * @returns {string | null} Rebound name or null
 */
function getReboundName(stmt: any): string | null {
  if (!stmt || typeof stmt !== 'object') return null
  const expr = stmt.type === 'ExpressionStatement' ? stmt.expression : stmt
  if (!expr || typeof expr !== 'object') return null
  if (expr.type === 'VariableDeclaration') {
    const isSyntheticSelf = expr.init?.type === 'ThisExpression'
    if (!isSyntheticSelf && expr.id?.type === 'Identifier' && typeof expr.id.name === 'string') {
      return expr.id.name
    }
    return null
  }
  if (expr.type === 'AssignmentExpression') {
    if (expr.left?.type === 'Identifier' && typeof expr.left.name === 'string') {
      return expr.left.name
    }
    if (expr.left?.type === 'MemberAccess') {
      return getDottedReceiverPath(expr.left)
    }
  }
  return null
}

/**
 * Computes the intersection of two shadowed receiver sets.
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
 * Computes the intersection across an array of shadowed receiver sets.
 * @param sets Non-empty array of shadowed receiver sets
 * @returns {Set<string>} Intersection set
 */
function intersectAllSets(sets: Array<Set<string>>): Set<string> {
  if (sets.length === 0) return new Set()
  let result = new Set(sets[0])
  for (let i = 1; i < sets.length; i++) {
    result = intersectSets(result, sets[i])
  }
  return result
}

/**
 * Extracts raw statement array from a TryStatement body block.
 * @param tryBody ScopedStatement or statement array
 * @returns {any[]} Flat array of body statements
 */
function extractTryBodyStmts(tryBody: any): any[] {
  if (Array.isArray(tryBody)) return tryBody
  if (tryBody && Array.isArray(tryBody.body)) return tryBody.body
  return tryBody ? [tryBody] : []
}

/**
 * Normalizes TryStatement exception handler nodes into an array.
 * @param node TryStatement AST node
 * @returns {any[]} Exception handler nodes
 */
function getTryHandlerList(node: any): any[] {
  if (Array.isArray(node.handlers)) return node.handlers
  return node.handler ? [node.handler] : []
}

/**
 * Checks whether an assignment RHS is guaranteed non-throwing (literal or definitely bound identifier).
 * Calls (even zero-arg CallExpressions) are conservatively treated as potentially throwing.
 * @param rhs RHS AST expression node
 * @param definiteLocals Identifiers guaranteed bound before this statement executes
 * @returns {boolean} True when rhs cannot raise at runtime
 */
function isSimpleNonThrowingRhs(rhs: any, definiteLocals: Set<string>): boolean {
  if (!rhs || typeof rhs !== 'object') return false
  if (rhs.type === 'Literal') return true
  if (rhs.type !== 'Identifier' || typeof rhs.name !== 'string') return false
  return NON_THROWING_LITERALS.has(rhs.name) || definiteLocals.has(rhs.name)
}

/**
 * Checks whether a statement is a deterministic non-throwing simple local assignment.
 * @param stmt Candidate statement AST node
 * @param definiteLocals Identifiers guaranteed bound before this statement executes
 * @returns {boolean} True when stmt cannot raise before overwriting its target
 */
function isDeterministicOverwriteStmt(stmt: any, definiteLocals: Set<string>): boolean {
  const expr = stmt?.type === 'ExpressionStatement' ? stmt.expression : stmt
  if (!expr || typeof expr !== 'object') return false
  if (expr.type === 'AssignmentExpression' && expr.left?.type === 'Identifier') {
    return isSimpleNonThrowingRhs(expr.right, definiteLocals)
  }
  if (expr.type === 'VariableDeclaration' && expr.id?.type === 'Identifier') {
    return isSimpleNonThrowingRhs(expr.init, definiteLocals)
  }
  return false
}

/**
 * Extracts definitely bound local names introduced by a statement list (ignoring nested scopes).
 * Used to apply unconditional `finally` overwrites to normal continuation flow without mutating node maps.
 * @param node Block node or statement array
 * @param baseShadowed Initial shadowed receiver set
 * @returns {Set<string>} Updated shadowed receiver set after unconditional overwrites
 */
function applyUnconditionalOverwrites(node: any, baseShadowed: Set<string>): Set<string> {
  const stmts = extractTryBodyStmts(node)
  let current = new Set(baseShadowed)
  for (const stmt of stmts) {
    if (stmt?.type === 'IfStatement') {
      const altNode = stmt.alternative ?? stmt.alternate
      if (stmt.consequent && altNode) {
        const thenSet = applyUnconditionalOverwrites(stmt.consequent, current)
        const elseSet = applyUnconditionalOverwrites(altNode, current)
        current = intersectSets(thenSet, elseSet)
      }
      continue
    }
    const rebound = getReboundName(stmt)
    if (rebound) current.add(rebound)
  }
  return current
}

/**
 * Adds all items from `names` into `target`.
 * @param target Destination set mutated in place
 * @param names Source set of identifier names
 * @returns {void}
 */
function addAll(target: Set<string>, names: Set<string>): void {
  for (const name of names) target.add(name)
}

/**
 * Updates definitely bound local names for a TryStatement without crossing nested function/class boundaries.
 * @param stmt TryStatement AST node
 * @param current Active definitely bound set mutated in place
 * @param recurseBlock Recursive collector for compound statement blocks
 * @returns {void}
 */
function applyTryDefiniteBindings(
  stmt: any,
  current: Set<string>,
  recurseBlock: (node: any, base: Set<string>) => Set<string>
): void {
  const trySet = recurseBlock(stmt.block ?? stmt.body, current)
  const branchSets = [trySet, ...getTryHandlerList(stmt).map((h) => recurseBlock(h?.body ?? h, current))]
  addAll(current, intersectAllSets(branchSets))
  if (stmt.finalizer) addAll(current, recurseBlock(stmt.finalizer, current))
}

/**
 * Updates definitely bound local names for a single statement without crossing nested function/class boundaries.
 * @param stmt Statement AST node
 * @param current Active definitely bound set mutated in place
 * @param recurseBlock Recursive collector for compound statement blocks
 * @returns {void}
 */
function applyDefiniteBindingStmt(
  stmt: any,
  current: Set<string>,
  recurseBlock: (node: any, base: Set<string>) => Set<string>
): void {
  if (stmt?.type === 'IfStatement') {
    const altNode = stmt.alternative ?? stmt.alternate
    if (stmt.consequent && altNode) {
      addAll(current, intersectSets(recurseBlock(stmt.consequent, current), recurseBlock(altNode, current)))
    }
    return
  }
  if (stmt?.type === 'TryStatement') {
    applyTryDefiniteBindings(stmt, current, recurseBlock)
    return
  }
  const rebound = getReboundName(stmt)
  if (rebound && !rebound.includes('.')) current.add(rebound)
}

/**
 * Collects names guaranteed assigned by a statement list without crossing nested function/class boundaries.
 * @param node Block node or statement array
 * @param baseDefinite Initial definitely bound identifier set
 * @returns {Set<string>} Updated definitely bound set
 */
function applyDefiniteBindings(node: any, baseDefinite: Set<string>): Set<string> {
  const current = new Set(baseDefinite)
  for (const stmt of extractTryBodyStmts(node)) {
    applyDefiniteBindingStmt(stmt, current, applyDefiniteBindings)
  }
  return current
}

/**
 * Returns a copy of context with an additional shadowed or rebound name.
 * @param context Base enclosing context
 * @param name Receiver identifier or dotted path rebound by assignment
 * @returns {RobynNodeEnclosingContext} Updated context
 */
function withShadowedReceiver(context: RobynNodeEnclosingContext, name: string): RobynNodeEnclosingContext {
  if (context.shadowedReceivers.has(name)) return context
  const shadowedReceivers = new Set(context.shadowedReceivers)
  shadowedReceivers.add(name)
  return {
    enclosingFuncName: context.enclosingFuncName,
    enclosingFuncLoc: context.enclosingFuncLoc,
    insideNestedClass: context.insideNestedClass,
    shadowedReceivers,
    definiteLocals: context.definiteLocals,
    localAndParamNames: context.localAndParamNames,
    parentContext: context.parentContext,
  }
}

/**
 * Extracts child statement arrays for compound control-flow nodes.
 * @param node Candidate AST node
 * @returns {any[]} Child statement nodes
 */
function getCompoundChildren(node: any): any[] {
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
 * Returns a local identifier name when it is a valid string not shadowed by a handler parameter.
 * @param name Candidate identifier name
 * @param paramNames Handler parameter names
 * @returns {string | null} Valid local name or null
 */
function filterNonParamName(name: unknown, paramNames: Set<string>): string | null {
  return typeof name === 'string' && !paramNames.has(name) ? name : null
}

/**
 * Extracts a statically bound local identifier name excluding synthetic `self = ThisExpression` and params.
 * @param stmt Candidate statement AST node
 * @param paramNames Handler parameter names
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
 * Collects statically bound local names inside a function body to model Python's UnboundLocalError boundary.
 * @param stmts Statements inside a single function body
 * @param paramNames Handler parameter names (never pre-shadowed for the function itself)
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
    const nested = getCompoundChildren(stmt)
    if (nested.length > 0) collectLocalBindingNames(nested, paramNames, localNames, depth + 1)
  }
}

/**
 * Builds the initial enclosing context for a FunctionDefinition node, linking to its outer lexical context.
 * @param node FunctionDefinition AST node
 * @param parentContext Outer enclosing context when nested inside another function
 * @returns {RobynNodeEnclosingContext} Function enclosing context
 */
function buildFunctionEnclosingContext(node: any, parentContext: RobynNodeEnclosingContext): RobynNodeEnclosingContext {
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
  const localAndParamNames = new Set<string>([...paramNames, ...localNames])
  return {
    enclosingFuncName: node.id?.name,
    enclosingFuncLoc: node.loc as RobynLoc | undefined,
    insideNestedClass: false,
    shadowedReceivers: localNames,
    definiteLocals: new Set(paramNames),
    localAndParamNames,
    parentContext: parentContext.enclosingFuncName ? parentContext : undefined,
  }
}

/**
 * Builds the child enclosing context for a Lambda expression, shadowing lambda parameter names.
 * @param node Lambda AST node
 * @param context Enclosing context
 * @returns {RobynNodeEnclosingContext} Updated context
 */
function buildLambdaEnclosingContext(node: any, context: RobynNodeEnclosingContext): RobynNodeEnclosingContext {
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
    definiteLocals: context.definiteLocals,
    localAndParamNames: context.localAndParamNames,
    parentContext: context.parentContext,
  }
}

/**
 * Computes the child enclosing context when traversing into a function, class, or lambda node.
 * @param node Current AST node
 * @param context Active enclosing context
 * @returns {RobynNodeEnclosingContext} Updated context for child nodes
 */
function computeNextEnclosingContext(node: any, context: RobynNodeEnclosingContext): RobynNodeEnclosingContext {
  if (node.type === 'FunctionDefinition') return buildFunctionEnclosingContext(node, context)
  if (node.type === 'ClassDefinition') {
    return {
      enclosingFuncName: context.enclosingFuncName,
      enclosingFuncLoc: context.enclosingFuncLoc,
      insideNestedClass: true,
      shadowedReceivers: context.shadowedReceivers,
      definiteLocals: context.definiteLocals,
      localAndParamNames: context.localAndParamNames,
      parentContext: context.parentContext,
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
 * @param node IfStatement AST node
 * @param context Pre-if enclosing context
 * @param depth Current recursion depth
 * @param recurse Callback returning post-node enclosing context
 * @returns {RobynNodeEnclosingContext} Joined enclosing context after the if/else
 */
function indexIfStatement(
  node: any,
  context: RobynNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextContext: RobynNodeEnclosingContext, nextDepth: number) => RobynNodeEnclosingContext
): RobynNodeEnclosingContext {
  recurse(node.test, context, depth + 1)
  const altNode = node.alternative ?? node.alternate
  const thenCtx = node.consequent ? recurse(node.consequent, context, depth + 1) : context
  if (!altNode) return context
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
    localAndParamNames: context.localAndParamNames,
    parentContext: context.parentContext,
  }
}

/**
 * Returns a copy of context carrying the given shadowed receiver set.
 * @param context Base enclosing context
 * @param shadowedReceivers Replacement shadowed receiver set
 * @param definiteLocals Optional replacement definitely bound identifier set
 * @returns {RobynNodeEnclosingContext} Updated context
 */
function withShadowedSet(
  context: RobynNodeEnclosingContext,
  shadowedReceivers: Set<string>,
  definiteLocals?: Set<string>
): RobynNodeEnclosingContext {
  return {
    enclosingFuncName: context.enclosingFuncName,
    enclosingFuncLoc: context.enclosingFuncLoc,
    insideNestedClass: context.insideNestedClass,
    shadowedReceivers,
    definiteLocals: definiteLocals ?? context.definiteLocals,
    localAndParamNames: context.localAndParamNames,
    parentContext: context.parentContext,
  }
}

/**
 * Returns a copy of context carrying the given definitely bound identifier set.
 * @param context Base enclosing context
 * @param definiteLocals Updated definitely bound identifier set
 * @returns {RobynNodeEnclosingContext} Updated context
 */
function withDefiniteLocals(
  context: RobynNodeEnclosingContext,
  definiteLocals: Set<string>
): RobynNodeEnclosingContext {
  return withShadowedSet(context, context.shadowedReceivers, definiteLocals)
}

/**
 * Indexes a TryStatement, skipping unreachable `except` handlers when no statement in `try` can throw,
 * separating `finally` entry state from normal post-`try/finally` continuation flow.
 * @param node TryStatement AST node
 * @param context Pre-try enclosing context
 * @param depth Current recursion depth
 * @param recurse Callback returning post-node enclosing context
 * @param definiteLocals Identifiers guaranteed bound before this try statement
 * @returns {RobynNodeEnclosingContext} Normal continuation context after try/except/finally
 */
function indexTryStatement(
  node: any,
  context: RobynNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextContext: RobynNodeEnclosingContext, nextDepth: number) => RobynNodeEnclosingContext,
  definiteLocals: Set<string>
): RobynNodeEnclosingContext {
  const tryStmts = extractTryBodyStmts(node.block ?? node.body)
  let seqCtx = withDefiniteLocals(context, definiteLocals)
  let seqDefinite = new Set(definiteLocals)
  const throwSets: Array<Set<string>> = []
  for (const stmt of tryStmts) {
    if (!isDeterministicOverwriteStmt(stmt, seqDefinite)) {
      throwSets.push(seqCtx.shadowedReceivers)
    }
    seqCtx = recurse([stmt], withDefiniteLocals(seqCtx, seqDefinite), depth + 1)
    seqDefinite = applyDefiniteBindings([stmt], seqDefinite)
  }

  const normalBranches: Array<Set<string>> = [seqCtx.shadowedReceivers]
  if (throwSets.length > 0) {
    const handlerList = getTryHandlerList(node)
    const handlerEntryCtx = withShadowedSet(context, intersectAllSets(throwSets), definiteLocals)
    for (const handler of handlerList) {
      const hBody = handler?.body ?? handler
      const hCtx = recurse(hBody, handlerEntryCtx, depth + 1)
      normalBranches.push(hCtx.shadowedReceivers)
    }
  }

  const normalPostShadowed = intersectAllSets(normalBranches)
  const postDefinite = applyDefiniteBindings([node], definiteLocals)
  if (!node.finalizer) {
    return withShadowedSet(context, normalPostShadowed, postDefinite)
  }
  const finallyEntryCtx = withShadowedSet(context, intersectAllSets([...normalBranches, ...throwSets]), definiteLocals)
  recurse(node.finalizer, finallyEntryCtx, depth + 1)
  return withShadowedSet(context, applyUnconditionalOverwrites(node.finalizer, normalPostShadowed), postDefinite)
}

/**
 * Computes the initial set of definitely bound identifiers for a statement list.
 * @param context Active enclosing context
 * @param inherited Previously computed definite locals from enclosing block
 * @returns {Set<string>} Initial definitely bound identifier set
 */
function initialDefiniteLocals(context: RobynNodeEnclosingContext, inherited?: Set<string>): Set<string> {
  if (inherited) return new Set(inherited)
  if (context.definiteLocals) return new Set(context.definiteLocals)
  const out = new Set<string>()
  for (const p of context.localAndParamNames ?? []) {
    if (!context.shadowedReceivers.has(p)) out.add(p)
  }
  return out
}

/**
 * Advances context and definite locals across a single sequential statement.
 * @param item Current statement AST node
 * @param seqContext Active enclosing context
 * @param definiteLocals Active definitely bound identifier set
 * @param depth Current recursion depth
 * @param recurse Recursive context indexer
 * @returns {{ ctx: RobynNodeEnclosingContext; definite: Set<string> }} Updated context and definite locals
 */
function stepStatementItem(
  item: any,
  seqContext: RobynNodeEnclosingContext,
  definiteLocals: Set<string>,
  depth: number,
  recurse: (child: any, nextContext: RobynNodeEnclosingContext, nextDepth: number) => RobynNodeEnclosingContext
): { ctx: RobynNodeEnclosingContext; definite: Set<string> } {
  const trackBindings = Boolean(seqContext.enclosingFuncName) && !seqContext.insideNestedClass
  const ctxWithDefinite = withDefiniteLocals(seqContext, definiteLocals)
  if (trackBindings && item?.type === 'IfStatement') {
    const nextDefinite = applyDefiniteBindings([item], definiteLocals)
    return {
      ctx: withDefiniteLocals(indexIfStatement(item, ctxWithDefinite, depth + 1, recurse), nextDefinite),
      definite: nextDefinite,
    }
  }
  if (trackBindings && item?.type === 'TryStatement') {
    const nextDefinite = applyDefiniteBindings([item], definiteLocals)
    return {
      ctx: indexTryStatement(item, ctxWithDefinite, depth + 1, recurse, definiteLocals),
      definite: nextDefinite,
    }
  }
  recurse(item, ctxWithDefinite, depth + 1)
  if (!trackBindings) return { ctx: ctxWithDefinite, definite: definiteLocals }
  const rebound = getReboundName(item)
  if (!rebound) return { ctx: ctxWithDefinite, definite: definiteLocals }
  const nextDefinite = new Set(definiteLocals)
  if (!rebound.includes('.')) nextDefinite.add(rebound)
  const shadowed = withShadowedReceiver(ctxWithDefinite, rebound)
  return { ctx: withDefiniteLocals(shadowed, nextDefinite), definite: nextDefinite }
}

/**
 * Indexes a sequential statement array, recording reassignments, definite locals, if/else joins, and try/finally overwrites.
 * @param items Statement array inside a block or function body
 * @param context Base enclosing context
 * @param depth Current recursion depth
 * @param recurse Callback returning post-node enclosing context
 * @param inheritedDefinite Optional definitely bound locals propagated from enclosing block
 * @returns {RobynNodeEnclosingContext} Resulting context after the statement list
 */
function indexStatementList(
  items: any[],
  context: RobynNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextContext: RobynNodeEnclosingContext, nextDepth: number) => RobynNodeEnclosingContext,
  inheritedDefinite?: Set<string>
): RobynNodeEnclosingContext {
  let seqContext = context
  let definiteLocals = initialDefiniteLocals(context, inheritedDefinite)
  for (const item of items) {
    const next = stepStatementItem(item, seqContext, definiteLocals, depth, recurse)
    seqContext = next.ctx
    definiteLocals = next.definite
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
  context: RobynNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextContext: RobynNodeEnclosingContext, nextDepth: number) => RobynNodeEnclosingContext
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
 * @param node Current AST node
 * @param context Active enclosing context
 * @param map WeakMap from AST node to enclosing context
 * @param assignTargets WeakSet of LHS Identifier nodes
 * @param depth Current recursion depth
 * @returns {RobynNodeEnclosingContext} Resulting context after traversing node
 */
function indexNodeContexts(
  node: any,
  context: RobynNodeEnclosingContext,
  map: WeakMap<object, RobynNodeEnclosingContext>,
  assignTargets: WeakSet<object>,
  depth: number
): RobynNodeEnclosingContext {
  if (!node || typeof node !== 'object' || depth > MAX_CONTEXT_WALK_DEPTH) {
    return context
  }
  const recurse = (child: any, nextCtx: RobynNodeEnclosingContext, nextDepth: number): RobynNodeEnclosingContext =>
    indexNodeContexts(child, nextCtx, map, assignTargets, nextDepth)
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
 * Expands a function closure with any redefined method nodes stored in its `overloaded` AstRefList.
 * @param fclos Base function closure symbol value
 * @returns {any[]} Base closure plus cloned overload closures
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
      if (cloned.ast && typeof cloned.ast === 'object') cloned.ast.fdef = clonedDef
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
 * Standalone Robyn web framework taint analysis checker.
 */
class RobynTaintChecker extends PythonTaintAbstractChecker {
  private nodeContextMap: WeakMap<object, RobynNodeEnclosingContext> = new WeakMap()

  private assignTargets: WeakSet<object> = new WeakSet()

  private robynSourceRules: RobynSourceScopeEntry[] = []

  /**
   * Initializes RobynTaintChecker with the standalone Robyn checker ID.
   * @param resultManager Result manager receiving findings
   */
  constructor(resultManager: any) {
    super(resultManager, ROBYN_CHECKER_ID)
  }

  /**
   * Collects Robyn entrypoints, indexes AST enclosing scopes, and prepares scoped sources.
   * Clears previously appended Robyn scoped rules so repeated lifecycle runs stay idempotent.
   * @param analyzer PythonAnalyzer instance
   * @returns {void}
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    this.nodeContextMap = new WeakMap()
    this.assignTargets = new WeakSet()
    this.robynSourceRules = []
    if (Array.isArray(this.sourceScope?.value)) {
      this.sourceScope.value = this.sourceScope.value.filter(
        (entry: RobynSourceScopeEntry) => !entry?.attribute || !ROBYN_SCOPED_ATTRS.has(entry.attribute)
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
      const { robynEntryPointArray, robynEntryPointSourceArray } = findRobynEntryPointAndSource(
        filenameAstObj,
        Config.maindir
      )
      this.robynSourceRules = robynEntryPointSourceArray
      if (Array.isArray(this.sourceScope?.value)) {
        this.sourceScope.value.push(...robynEntryPointSourceArray)
      }
      this.registerCollectedEntryPoints(analyzer, moduleManager, robynEntryPointArray)
    }

    this.addSourceTagForSourceScope(ROBYN_TAINT_TAG, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(ROBYN_TAINT_TAG, this.checkerRuleConfigContent)
  }

  /**
   * Builds a stable deduplication key for a function closure using normalized file path, name, and 4 coordinates.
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
      !isValidCoordSpan(start?.line, start?.column, end?.line, end?.column)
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
   * Resolves collected Robyn entrypoints to fclos values and registers them on analyzer.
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
   * Finds a matching Robyn scoped source entry for an AST node, source path, and attribute.
   * @param node AST node whose location is evaluated
   * @param sourcePath Parameter name or receiver path
   * @param expectedAttr Expected source attribute tag
   * @returns {RobynSourceScopeEntry | null} Matched source entry or null
   */
  private findMatchingRobynRule(node: any, sourcePath: string, expectedAttr: string): RobynSourceScopeEntry | null {
    if (this.robynSourceRules.length === 0) return null
    const context = this.nodeContextMap.get(node)
    for (const rule of this.robynSourceRules) {
      if (matchesScopedRobynSource(node?.loc, sourcePath, rule, expectedAttr, Config.maindir, context)) {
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
  private applyMatchedTaint(target: any, node: any, rule: RobynSourceScopeEntry | null): void {
    if (rule && target && !target.taint?.containsTag(rule.kind)) {
      IntroduceTaint.markTaintSource(target, { path: node, kind: rule.kind })
    }
  }

  /**
   * Attempts to taint a target symbolic value against a receiver/attribute rule pair.
   * @param target Symbolic value to taint
   * @param node AST node used as taint path location
   * @param receiver Candidate receiver name or null
   * @param attr Expected scoped source attribute tag
   * @returns {boolean} True when a matching rule was found
   */
  private tryApplyReceiverRule(target: any, node: any, receiver: string | null, attr: string): boolean {
    if (!receiver) return false
    const rule = this.findMatchingRobynRule(node, receiver, attr)
    if (!rule) return false
    this.applyMatchedTaint(target, node, rule)
    return true
  }

  /**
   * Marks route path parameters, DI parameters, and WebSocket message parameters as tainted.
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
    const nonRobynRules = this.sourceScope.value.filter(
      (entry: RobynSourceScopeEntry) => !entry?.attribute || !ROBYN_SCOPED_ATTRS.has(entry.attribute)
    )
    if (nonRobynRules.length > 0) {
      const result = IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, res, nonRobynRules)
      if (result !== undefined) info.res = result
    }
    if (isPrimitiveLiteralValue(info.res) || this.assignTargets.has(node)) return
    const paramRule =
      this.findMatchingRobynRule(node, node.name, ROBYN_PARAM_SOURCE_ATTR) ??
      this.findMatchingRobynRule(node, node.name, ROBYN_DI_SOURCE_ATTR) ??
      this.findMatchingRobynRule(node, node.name, ROBYN_WS_MSG_SOURCE_ATTR)
    this.applyMatchedTaint(info.res, node, paramRule)
  }

  /**
   * Marks Robyn Request, modern WebSocket, legacy WebSocketConnector, and DI attribute/subscript accesses as tainted.
   * @param analyzer PythonAnalyzer instance
   * @param scope Current scope
   * @param node MemberAccess AST node
   * @param state Analysis state
   * @param info Hook info containing res
   * @returns {void}
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!info?.res || node?.type !== 'MemberAccess' || isPrimitiveLiteralValue(info.res)) return
    const reqReceiver = getRobynRequestAttrReceiver(node) ?? getRobynRequestSubscriptReceiver(node)
    if (this.tryApplyReceiverRule(info.res, node, reqReceiver, ROBYN_REQUEST_SOURCE_ATTR)) return
    const wsReceiver = getRobynWsAttrReceiver(node) ?? getRobynWsSubscriptReceiver(node)
    if (this.tryApplyReceiverRule(info.res, node, wsReceiver, ROBYN_WS_SOURCE_ATTR)) return
    const legacyWs = getRobynWsLegacyAttrReceiver(node) ?? getRobynWsLegacySubscriptReceiver(node)
    if (this.tryApplyReceiverRule(info.res, node, legacyWs, ROBYN_WS_LEGACY_SOURCE_ATTR)) return
    this.tryApplyReceiverRule(info.res, node, getRobynDiMemberReceiver(node), ROBYN_DI_SOURCE_ATTR)
  }

  /**
   * Marks Robyn Request, modern WebSocket, legacy WebSocketConnector, and DI method/getter calls as tainted.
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
    if (this.tryApplyReceiverRule(ret, node, getRobynRequestCallReceiver(node), ROBYN_REQUEST_SOURCE_ATTR)) return
    if (this.tryApplyReceiverRule(ret, node, getRobynWsCallReceiver(node), ROBYN_WS_SOURCE_ATTR)) return
    if (this.tryApplyReceiverRule(ret, node, getRobynWsLegacyCallReceiver(node), ROBYN_WS_LEGACY_SOURCE_ATTR)) return
    this.tryApplyReceiverRule(ret, node, getRobynDiCallReceiver(node), ROBYN_DI_SOURCE_ATTR)
  }
}

module.exports = RobynTaintChecker
