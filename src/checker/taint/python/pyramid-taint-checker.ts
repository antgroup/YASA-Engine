interface PyramidLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

interface PyramidSourceScopeEntry {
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

interface PyramidNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: PyramidLoc
  insideNestedClass: boolean
  shadowedReceivers: Set<string>
}

const {
  PYRAMID_CHECKER_ID,
  PYRAMID_REQUEST_SOURCE_ATTR,
  PYRAMID_TAINT_TAG,
  getDottedReceiverPath,
  getParamName,
  getPyramidDictCallReceiver,
  getPyramidRequestAttrReceiver,
  getPyramidRequestSubscriptReceiver,
  matchesEntryPointLoc,
  matchesScopedPyramidSource,
  resolveRuleFilePath,
  toRelativePosixPath,
} = require('./pyramid-util')

const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const Config = require('../../../config')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const IntroduceTaint = require('../common-kit/source-util')
const AstUtil = require('../../../util/ast-util')
const {
  findPyramidEntryPointAndSource,
} = require('../../../engine/analyzer/python/pyramid/entrypoint-collector/pyramid-entrypoint')

const MAX_CONTEXT_WALK_DEPTH = 64

const PYRAMID_SCOPED_ATTRS = new Set<string>([PYRAMID_REQUEST_SOURCE_ATTR])

/**
 * Checks whether a value is a non-taintable literal primitive.
 * Prevents re-tainting a receiver after reassignment to a constant literal.
 * @param val Symbolic value returned for an expression
 * @returns {boolean} True if val is a primitive literal
 */
function isPrimitiveLiteralValue(val: any): boolean {
  if (!val || typeof val !== 'object') return false
  return val.vtype === 'primitive'
}

/**
 * Checks whether an AssignmentExpression target should invalidate a tracked receiver.
 * @param expr AssignmentExpression AST node
 * @param funcName Enclosing function name
 * @returns {string | null} Rebound receiver name or null
 */
function getAssignmentReboundName(expr: any, funcName?: string): string | null {
  if (expr.left?.type === 'Identifier' && typeof expr.left.name === 'string') {
    return expr.left.name
  }
  if (funcName !== '__init__' && expr.left?.type === 'MemberAccess') {
    return getDottedReceiverPath(expr.left)
  }
  return null
}

/**
 * Extracts a rebound receiver name from an AssignmentExpression or VariableDeclaration.
 * Skips uast4py's synthetic `self = ThisExpression` declaration inserted at method entry.
 * Also tracks direct `self.request = ...` reassignments outside __init__.
 * @param stmt Candidate statement AST node
 * @param funcName Enclosing function name
 * @returns {string | null} Rebound receiver name or null
 */
function getReboundReceiverName(stmt: any, funcName?: string): string | null {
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
  return expr.type === 'AssignmentExpression' ? getAssignmentReboundName(expr, funcName) : null
}

/**
 * Computes the child enclosing context when traversing into a function, class, or lambda node.
 * @param node Current AST node
 * @param context Active enclosing context
 * @returns {PyramidNodeEnclosingContext} Updated context for child nodes
 */
function computeNextEnclosingContext(node: any, context: PyramidNodeEnclosingContext): PyramidNodeEnclosingContext {
  if (node.type === 'FunctionDefinition') {
    return {
      enclosingFuncName: node.id?.name,
      enclosingFuncLoc: node.loc as PyramidLoc | undefined,
      insideNestedClass: false,
      shadowedReceivers: new Set(),
    }
  }
  if (node.type === 'ClassDefinition') {
    return {
      enclosingFuncName: context.enclosingFuncName,
      enclosingFuncLoc: context.enclosingFuncLoc,
      insideNestedClass: true,
      shadowedReceivers: context.shadowedReceivers,
    }
  }
  if (node.type === 'Lambda' || node.type === 'LambdaExpression') {
    const shadowedReceivers = new Set(context.shadowedReceivers)
    const params = Array.isArray(node.parameters) ? node.parameters : []
    for (const param of params) {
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
  return context
}

/**
 * Returns a copy of context with an additional shadowed or rebound receiver path.
 * @param context Base enclosing context
 * @param name Receiver identifier or dotted path rebound by assignment
 * @returns {PyramidNodeEnclosingContext} Updated context
 */
function withShadowedReceiver(context: PyramidNodeEnclosingContext, name: string): PyramidNodeEnclosingContext {
  if (context.shadowedReceivers.has(name)) return context
  const shadowedReceivers = new Set(context.shadowedReceivers)
  shadowedReceivers.add(name)
  return {
    enclosingFuncName: context.enclosingFuncName,
    enclosingFuncLoc: context.enclosingFuncLoc,
    insideNestedClass: context.insideNestedClass,
    shadowedReceivers,
  }
}

/**
 * Indexes a sequential statement array, recording receiver reassignments after each statement.
 * Skips CallExpression keyword argument VariableDeclarations when traversing call arguments.
 * @param items Statement array inside a block or function body
 * @param context Base enclosing context
 * @param depth Current recursion depth
 * @param recurse Callback that indexes a single child AST node
 * @returns {void}
 */
function indexStatementList(
  items: any[],
  context: PyramidNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextContext: PyramidNodeEnclosingContext, nextDepth: number) => void
): void {
  let seqContext = context
  for (const item of items) {
    recurse(item, seqContext, depth + 1)
    if (seqContext.enclosingFuncName && !seqContext.insideNestedClass) {
      const rebound = getReboundReceiverName(item, seqContext.enclosingFuncName)
      if (rebound) {
        seqContext = withShadowedReceiver(seqContext, rebound)
      }
    }
  }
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
  context: PyramidNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextContext: PyramidNodeEnclosingContext, nextDepth: number) => void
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
 * Indexes AST nodes to their enclosing FunctionDefinition, class boundary, and shadowed receivers.
 * @param node Current AST node
 * @param context Active enclosing context
 * @param map WeakMap from AST node to enclosing context
 * @param depth Current recursion depth
 * @returns {void}
 */
function indexNodeContexts(
  node: any,
  context: PyramidNodeEnclosingContext,
  map: WeakMap<object, PyramidNodeEnclosingContext>,
  depth: number
): void {
  if (!node || typeof node !== 'object' || depth > MAX_CONTEXT_WALK_DEPTH) {
    return
  }
  const recurse = (child: any, nextCtx: PyramidNodeEnclosingContext, nextDepth: number): void => {
    indexNodeContexts(child, nextCtx, map, nextDepth)
  }
  if (Array.isArray(node)) {
    indexStatementList(node, context, depth, recurse)
    return
  }
  if (node.type) map.set(node, context)
  if (node.type === 'CallExpression') {
    indexCallExpressionChildren(node, context, depth, recurse)
    return
  }
  const nextContext = computeNextEnclosingContext(node, context)
  for (const [key, value] of Object.entries(node)) {
    if (key === 'loc' || key === '_meta' || key === 'parent') continue
    if (value && typeof value === 'object') recurse(value, nextContext, depth + 1)
  }
}

/**
 * Builds an index of function closures keyed by normalized POSIX path and function name.
 * Avoids platform-specific leading-slash mismatches on Windows.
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
  for (const fclos of allFclos) {
    const sourcefile = fclos?.ast?.node?.loc?.sourcefile
    const funcName = fclos?.ast?.node?.id?.name
    if (typeof sourcefile !== 'string' || typeof funcName !== 'string') continue
    const key = `${toRelativePosixPath(sourcefile, baseDir)}::${funcName}`
    const existing = index.get(key)
    if (existing) existing.push(fclos)
    else index.set(key, [fclos])
  }
  return index
}

/**
 * Standalone Pyramid web framework taint analysis checker.
 */
class PyramidTaintChecker extends PythonTaintAbstractChecker {
  private nodeContextMap: WeakMap<object, PyramidNodeEnclosingContext> = new WeakMap()

  private pyramidSourceRules: PyramidSourceScopeEntry[] = []

  /**
   * Initializes PyramidTaintChecker with the standalone Pyramid checker ID.
   * @param resultManager Result manager receiving findings
   */
  constructor(resultManager: any) {
    super(resultManager, PYRAMID_CHECKER_ID)
  }

  /**
   * Collects Pyramid entrypoints, indexes AST enclosing scopes, and prepares scoped sources.
   * Clears previously appended Pyramid scoped rules so repeated lifecycle runs stay idempotent.
   * @param analyzer PythonAnalyzer instance
   * @returns {void}
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    this.nodeContextMap = new WeakMap()
    this.pyramidSourceRules = []
    if (Array.isArray(this.sourceScope?.value)) {
      this.sourceScope.value = this.sourceScope.value.filter(
        (entry: PyramidSourceScopeEntry) => !entry?.attribute || !PYRAMID_SCOPED_ATTRS.has(entry.attribute)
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
        indexNodeContexts(astNode, { insideNestedClass: false, shadowedReceivers: new Set() }, this.nodeContextMap, 0)
      }
    }

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const { pyramidEntryPointArray, pyramidEntryPointSourceArray } = findPyramidEntryPointAndSource(
        filenameAstObj,
        Config.maindir
      )
      this.pyramidSourceRules = pyramidEntryPointSourceArray
      if (Array.isArray(this.sourceScope?.value)) {
        this.sourceScope.value.push(...pyramidEntryPointSourceArray)
      }
      this.registerCollectedEntryPoints(analyzer, moduleManager, pyramidEntryPointArray)
    }

    this.addSourceTagForSourceScope(PYRAMID_TAINT_TAG, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(PYRAMID_TAINT_TAG, this.checkerRuleConfigContent)
  }

  /**
   * Collects fdef AST nodes for entrypoints already registered on analyzer.
   * @param analyzer PythonAnalyzer instance
   * @returns {Set<any>} Set of already-registered fdef nodes
   */
  private collectExistingEntryPointFdefs(analyzer: any): Set<any> {
    const seenFdefs = new Set<any>()
    for (const existingEp of analyzer.entryPoints || []) {
      const existingFdef = existingEp?.entryPointSymVal?.ast?.fdef ?? existingEp?.entryPointSymVal?.ast?.node
      if (existingFdef) seenFdefs.add(existingFdef)
    }
    return seenFdefs
  }

  /**
   * Creates and appends a single EntryPoint for a matched function closure if not yet seen.
   * @param analyzer PythonAnalyzer instance
   * @param rawEp Raw EntryPoint metadata from collector
   * @param valFunc Matched function closure symbol value
   * @param seenFdefs Deduplication set of already-registered fdef nodes
   * @returns {void}
   */
  private appendMatchedEntryPoint(analyzer: any, rawEp: any, valFunc: any, seenFdefs: Set<any>): void {
    const fdef = valFunc?.ast?.fdef ?? valFunc?.ast?.node
    if (!fdef || seenFdefs.has(fdef)) return
    seenFdefs.add(fdef)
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
   * Resolves collected Pyramid entrypoints to fclos values and registers them on analyzer.
   * Deduplicates against existing analyzer.entryPoints to preserve idempotency across reruns.
   * @param analyzer PythonAnalyzer instance
   * @param moduleManager Analyzer module manager
   * @param rawEntryPoints Raw EntryPoint metadata from collector
   * @returns {void}
   */
  private registerCollectedEntryPoints(analyzer: any, moduleManager: any, rawEntryPoints: any[]): void {
    if (!moduleManager || rawEntryPoints.length === 0) return
    const fclosIndex = buildNormalizedFclosIndex(moduleManager, Config.maindir)
    const seenFdefs = this.collectExistingEntryPointFdefs(analyzer)
    for (const rawEp of rawEntryPoints) {
      const relPath = resolveRuleFilePath(rawEp.filePath, Config.maindir)
      const key = `${toRelativePosixPath(relPath, Config.maindir)}::${rawEp.functionName}`
      const candidates = fclosIndex.get(key) || []
      const matched = candidates.filter((c: any) => matchesEntryPointLoc(c, rawEp))
      for (const valFunc of matched) {
        this.appendMatchedEntryPoint(analyzer, rawEp, valFunc, seenFdefs)
      }
    }
  }

  /**
   * Finds a matching Pyramid scoped source entry for an AST node and receiver path.
   * @param node AST node whose location is evaluated
   * @param receiverPath Request receiver path (e.g. "request", "self.request")
   * @returns {PyramidSourceScopeEntry | null} Matched source entry or null
   */
  private findMatchingPyramidRule(node: any, receiverPath: string): PyramidSourceScopeEntry | null {
    if (this.pyramidSourceRules.length === 0) return null
    const context = this.nodeContextMap.get(node)
    for (const rule of this.pyramidSourceRules) {
      if (
        matchesScopedPyramidSource(node?.loc, receiverPath, rule, PYRAMID_REQUEST_SOURCE_ATTR, Config.maindir, context)
      ) {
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
  private applyMatchedTaint(target: any, node: any, rule: PyramidSourceScopeEntry | null): void {
    if (rule && target && !target.taint?.containsTag(rule.kind)) {
      IntroduceTaint.markTaintSource(target, { path: node, kind: rule.kind })
    }
  }

  /**
   * Delegates non-Pyramid identifier taint rules to the base source utility.
   * Pyramid request taint is introduced precisely at request attribute/subscript/getter reads.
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
    const nonPyramidRules = this.sourceScope.value.filter(
      (entry: PyramidSourceScopeEntry) => !entry?.attribute || !PYRAMID_SCOPED_ATTRS.has(entry.attribute)
    )
    if (nonPyramidRules.length > 0) {
      const result = IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, res, nonPyramidRules)
      if (result !== undefined) info.res = result
    }
  }

  /**
   * Marks Pyramid request attribute and subscript accesses as tainted.
   * @param analyzer PythonAnalyzer instance
   * @param scope Current scope
   * @param node MemberAccess AST node
   * @param state Analysis state
   * @param info Hook info containing res
   * @returns {void}
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!info?.res || node?.type !== 'MemberAccess' || isPrimitiveLiteralValue(info.res)) return
    const reqReceiver = getPyramidRequestAttrReceiver(node) ?? getPyramidRequestSubscriptReceiver(node)
    if (!reqReceiver) return
    const reqRule = this.findMatchingPyramidRule(node, reqReceiver)
    this.applyMatchedTaint(info.res, node, reqRule)
  }

  /**
   * Marks WebOb MultiDict/dict getter calls on Pyramid request attributes as tainted.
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
    const receiver = getPyramidDictCallReceiver(node)
    if (!receiver) return
    const reqRule = this.findMatchingPyramidRule(node, receiver)
    this.applyMatchedTaint(ret, node, reqRule)
  }
}

module.exports = PyramidTaintChecker
