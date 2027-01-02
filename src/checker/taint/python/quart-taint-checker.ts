interface QuartLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

interface QuartSourceScopeEntry {
  introPoint?: number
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

interface QuartNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: QuartLoc
  insideNestedClass: boolean
  shadowedParams: Set<string>
  shadowedProxies: Set<string>
}

const {
  QUART_CHECKER_ID,
  QUART_PATH_PARAM_SOURCE_ATTR,
  QUART_REQUEST_SOURCE_ATTR,
  QUART_TAINT_TAG,
  QUART_WEBSOCKET_SOURCE_ATTR,
  getParamName,
  getQuartDictCallInfo,
  getQuartRequestAttrReceiver,
  getQuartRequestCallReceiver,
  getQuartWebsocketAttrReceiver,
  getQuartWebsocketRecvReceiver,
  matchesEntryPointLoc,
  matchesScopedQuartSource,
  resolveRuleFilePath,
  toRelativePosixPath,
} = require('./quart-util')

const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const Config = require('../../../config')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const IntroduceTaint = require('../common-kit/source-util')
const AstUtil = require('../../../util/ast-util')
const {
  findQuartEntryPointAndSource,
} = require('../../../engine/analyzer/python/quart/entrypoint-collector/quart-entrypoint')

const MAX_CONTEXT_WALK_DEPTH = 64

const QUART_SCOPED_ATTRS = new Set<string>([
  QUART_REQUEST_SOURCE_ATTR,
  QUART_PATH_PARAM_SOURCE_ATTR,
  QUART_WEBSOCKET_SOURCE_ATTR,
])

/**
 * Checks whether a value is a non-taintable literal primitive.
 * Prevents re-tainting a parameter variable after reassignment to a constant literal.
 * @param val Symbolic value returned for an Identifier
 * @returns {boolean} True if val is a primitive literal
 */
function isPrimitiveLiteralValue(val: any): boolean {
  if (!val || typeof val !== 'object') return false
  return val.vtype === 'primitive'
}

/**
 * Extracts a simple assigned identifier name from an AssignmentExpression or VariableDeclaration.
 * Returns null for attribute writes (e.g. req.foo = bar) or destructuring targets.
 * @param stmt Candidate statement AST node
 * @returns {string | null} Assigned identifier name or null
 */
function getReboundIdentifierName(stmt: any): string | null {
  if (!stmt || typeof stmt !== 'object') return null
  if (stmt.type === 'AssignmentExpression' && stmt.left?.type === 'Identifier' && typeof stmt.left.name === 'string') {
    return stmt.left.name
  }
  if (stmt.type === 'VariableDeclaration' && stmt.id?.type === 'Identifier' && typeof stmt.id.name === 'string') {
    return stmt.id.name
  }
  return null
}

/**
 * Records a single locally bound identifier name for a statement node inside a function body.
 * @param node Candidate AST node
 * @param bound Set accumulating statically bound local names
 * @returns {boolean} True when node starts a nested scope boundary that must not be entered
 */
function recordLocalBindingNode(node: any, bound: Set<string>): boolean {
  if (node.type === 'FunctionDefinition' || node.type === 'ClassDefinition') {
    if (typeof node.id?.name === 'string') bound.add(node.id.name)
    return true
  }
  if (node.type === 'Lambda' || node.type === 'LambdaExpression') return true
  const rebound = getReboundIdentifierName(node)
  if (rebound) bound.add(rebound)
  if (node.type === 'RangeStatement' && node.value?.type === 'Identifier' && typeof node.value.name === 'string') {
    bound.add(node.value.name)
  }
  return false
}

/**
 * Recurses into CallExpression arguments while skipping Python keyword argument names
 * (which uast4py wraps as VariableDeclaration nodes inside arguments).
 * @param args CallExpression argument array
 * @param bound Set accumulating statically bound local names
 * @param depth Current recursion depth
 * @param recurse Recursive body-binding collector
 * @returns {void}
 */
function collectCallArgBoundNames(
  args: any,
  bound: Set<string>,
  depth: number,
  recurse: (child: any, nextDepth: number) => void
): void {
  if (!Array.isArray(args)) return
  for (const arg of args) {
    if (arg?.type === 'VariableDeclaration') {
      if (arg.init && typeof arg.init === 'object') recurse(arg.init, depth + 1)
      continue
    }
    recurse(arg, depth + 1)
  }
}

/**
 * Collects Python local variable names bound directly inside a function body.
 * Mirrors Python static local scoping: any local binding makes the name local
 * for the entire function body (so pre-assignment reads cannot resolve module proxies).
 * Does not descend into nested FunctionDefinition, ClassDefinition, or Lambda bodies.
 * @param node Current AST node inside a function body
 * @param bound Set accumulating statically bound local names
 * @param depth Current recursion depth
 * @returns {void}
 */
function collectBodyBoundNames(node: any, bound: Set<string>, depth: number): void {
  if (!node || typeof node !== 'object' || depth > MAX_CONTEXT_WALK_DEPTH) return
  if (Array.isArray(node)) {
    for (const item of node) collectBodyBoundNames(item, bound, depth + 1)
    return
  }
  if (node.type === 'CallExpression') {
    collectBodyBoundNames(node.callee, bound, depth + 1)
    collectCallArgBoundNames(node.arguments, bound, depth, (child, nextDepth) => {
      collectBodyBoundNames(child, bound, nextDepth)
    })
    return
  }
  if (recordLocalBindingNode(node, bound)) return
  for (const [key, value] of Object.entries(node)) {
    if (key === 'loc' || key === '_meta' || key === 'parent') continue
    if (value && typeof value === 'object') collectBodyBoundNames(value, bound, depth + 1)
  }
}

/**
 * Collects parameter names and statically bound local names for a FunctionDefinition.
 * @param funcNode FunctionDefinition AST node
 * @returns {Set<string>} Names that shadow module-level Quart proxies throughout the function
 */
function collectStaticLocalProxyShadows(funcNode: any): Set<string> {
  const shadowed = new Set<string>()
  const params = Array.isArray(funcNode.parameters) ? funcNode.parameters : []
  for (const param of params) {
    const name = getParamName(param)
    if (name) shadowed.add(name)
  }
  if (funcNode.body && typeof funcNode.body === 'object') {
    collectBodyBoundNames(funcNode.body, shadowed, 0)
  }
  return shadowed
}

/**
 * Computes the child enclosing context when traversing into a function, class, or lambda node.
 * @param node Current AST node
 * @param context Active enclosing context
 * @returns {QuartNodeEnclosingContext} Updated context for child nodes
 */
function computeNextEnclosingContext(node: any, context: QuartNodeEnclosingContext): QuartNodeEnclosingContext {
  if (node.type === 'FunctionDefinition') {
    return {
      enclosingFuncName: node.id?.name,
      enclosingFuncLoc: node.loc as QuartLoc | undefined,
      insideNestedClass: false,
      shadowedParams: new Set(),
      shadowedProxies: collectStaticLocalProxyShadows(node),
    }
  }
  if (node.type === 'ClassDefinition') {
    return {
      enclosingFuncName: context.enclosingFuncName,
      enclosingFuncLoc: context.enclosingFuncLoc,
      insideNestedClass: true,
      shadowedParams: context.shadowedParams,
      shadowedProxies: context.shadowedProxies,
    }
  }
  if (node.type === 'Lambda' || node.type === 'LambdaExpression') {
    const shadowedParams = new Set(context.shadowedParams)
    const shadowedProxies = new Set(context.shadowedProxies)
    const params = Array.isArray(node.parameters) ? node.parameters : []
    for (const param of params) {
      const name = getParamName(param)
      if (name) {
        shadowedParams.add(name)
        shadowedProxies.add(name)
      }
    }
    return {
      enclosingFuncName: context.enclosingFuncName,
      enclosingFuncLoc: context.enclosingFuncLoc,
      insideNestedClass: context.insideNestedClass,
      shadowedParams,
      shadowedProxies,
    }
  }
  return context
}

/**
 * Returns a copy of context with an additional shadowed or rebound identifier name.
 * @param context Base enclosing context
 * @param name Identifier name rebound by assignment
 * @returns {QuartNodeEnclosingContext} Updated context containing name in shadowedParams
 */
function withShadowedParam(context: QuartNodeEnclosingContext, name: string): QuartNodeEnclosingContext {
  if (context.shadowedParams.has(name)) return context
  const shadowed = new Set(context.shadowedParams)
  shadowed.add(name)
  return {
    enclosingFuncName: context.enclosingFuncName,
    enclosingFuncLoc: context.enclosingFuncLoc,
    insideNestedClass: context.insideNestedClass,
    shadowedParams: shadowed,
    shadowedProxies: context.shadowedProxies,
  }
}

/**
 * Indexes a sequential array of AST statements, updating shadowed names after assignments.
 * @param items Statement array inside a block or function body
 * @param context Base enclosing context
 * @param depth Current recursion depth
 * @param recurse Callback that indexes a single child AST node
 * @returns {void}
 */
function indexStatementList(
  items: any[],
  context: QuartNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextContext: QuartNodeEnclosingContext, nextDepth: number) => void
): void {
  let seqContext = context
  for (const item of items) {
    recurse(item, seqContext, depth + 1)
    if (seqContext.enclosingFuncName && !seqContext.insideNestedClass) {
      const rebound = getReboundIdentifierName(item)
      if (rebound) {
        seqContext = withShadowedParam(seqContext, rebound)
      }
    }
  }
}

/**
 * Indexes AST nodes to their enclosing FunctionDefinition, class boundary, and shadowed names.
 * Tracks sequential reassignments within statement lists without leaking across sibling branches.
 * @param node Current AST node
 * @param context Active enclosing context
 * @param map WeakMap from AST node to enclosing context
 * @param depth Current recursion depth
 * @returns {void}
 */
function indexNodeContexts(
  node: any,
  context: QuartNodeEnclosingContext,
  map: WeakMap<object, QuartNodeEnclosingContext>,
  depth: number
): void {
  if (!node || typeof node !== 'object' || depth > MAX_CONTEXT_WALK_DEPTH) {
    return
  }
  if (Array.isArray(node)) {
    indexStatementList(node, context, depth, (child, nextCtx, nextDepth) => {
      indexNodeContexts(child, nextCtx, map, nextDepth)
    })
    return
  }
  if (node.type) {
    map.set(node, context)
  }
  const nextContext = computeNextEnclosingContext(node, context)
  for (const [key, value] of Object.entries(node)) {
    if (key === 'loc' || key === '_meta' || key === 'parent') continue
    if (value && typeof value === 'object') {
      indexNodeContexts(value, nextContext, map, depth + 1)
    }
  }
}

/**
 * Builds an index of function closures keyed by normalized POSIX path and function name.
 * Avoids platform-specific leading-slash mismatches from extractRelativePath on Windows.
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
 * Standalone Quart ASGI web framework taint analysis checker.
 */
class QuartTaintChecker extends PythonTaintAbstractChecker {
  private nodeContextMap: WeakMap<object, QuartNodeEnclosingContext> = new WeakMap()

  private quartSourceRules: QuartSourceScopeEntry[] = []

  /**
   * Initializes QuartTaintChecker with the standalone Quart checker ID.
   * @param resultManager Result manager receiving findings
   */
  constructor(resultManager: any) {
    super(resultManager, QUART_CHECKER_ID)
  }

  /**
   * Collects Quart entrypoints, indexes AST enclosing scopes, and prepares scoped sources.
   * Clears previously appended Quart scoped rules so repeated lifecycle runs stay idempotent.
   * @param analyzer PythonAnalyzer instance
   * @returns {void}
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    this.nodeContextMap = new WeakMap()
    this.quartSourceRules = []
    if (Array.isArray(this.sourceScope?.value)) {
      this.sourceScope.value = this.sourceScope.value.filter(
        (entry: QuartSourceScopeEntry) => !entry?.attribute || !QUART_SCOPED_ATTRS.has(entry.attribute)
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
          { insideNestedClass: false, shadowedParams: new Set(), shadowedProxies: new Set() },
          this.nodeContextMap,
          0
        )
      }
    }

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const { quartEntryPointArray, quartEntryPointSourceArray } = findQuartEntryPointAndSource(
        filenameAstObj,
        Config.maindir
      )
      this.quartSourceRules = quartEntryPointSourceArray
      if (Array.isArray(this.sourceScope?.value)) {
        this.sourceScope.value.push(...quartEntryPointSourceArray)
      }
      this.registerCollectedEntryPoints(analyzer, moduleManager, quartEntryPointArray)
    }

    this.addSourceTagForSourceScope(QUART_TAINT_TAG, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(QUART_TAINT_TAG, this.checkerRuleConfigContent)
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
   * Resolves collected Quart entrypoints to fclos values and registers them on analyzer.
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
   * Finds a matching Quart scoped source entry for an AST node and receiver/identifier name.
   * @param node AST node whose location is evaluated
   * @param identName Identifier or dotted receiver path to match
   * @param expectedAttr Quart source attribute tag
   * @returns {QuartSourceScopeEntry | null} Matched source entry or null
   */
  private findMatchingQuartRule(node: any, identName: string, expectedAttr: string): QuartSourceScopeEntry | null {
    if (this.quartSourceRules.length === 0) return null
    const context = this.nodeContextMap.get(node)
    for (const rule of this.quartSourceRules) {
      if (matchesScopedQuartSource(node?.loc, identName, rule, expectedAttr, Config.maindir, context)) {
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
  private applyMatchedTaint(target: any, node: any, rule: QuartSourceScopeEntry | null): void {
    if (rule && target && !target.taint?.containsTag(rule.kind)) {
      IntroduceTaint.markTaintSource(target, { path: node, kind: rule.kind })
    }
  }

  /**
   * Introduces taint on scoped Quart route path parameters at identifier reads.
   * Non-Quart explicit rule sources still delegate to the base source utility.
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

    const nonQuartRules = this.sourceScope.value.filter(
      (entry: QuartSourceScopeEntry) => !entry?.attribute || !QUART_SCOPED_ATTRS.has(entry.attribute)
    )
    if (nonQuartRules.length > 0) {
      const result = IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, res, nonQuartRules)
      if (result !== undefined) info.res = result
    }

    if (isPrimitiveLiteralValue(info.res)) return
    const matched = this.findMatchingQuartRule(node, node.name, QUART_PATH_PARAM_SOURCE_ATTR)
    this.applyMatchedTaint(info.res, node, matched)
  }

  /**
   * Marks Quart global request and websocket attribute accesses as tainted.
   * @param analyzer PythonAnalyzer instance
   * @param scope Current scope
   * @param node MemberAccess AST node
   * @param state Analysis state
   * @param info Hook info containing res
   * @returns {void}
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!info?.res || node?.type !== 'MemberAccess') return
    const reqReceiver = getQuartRequestAttrReceiver(node)
    if (reqReceiver) {
      const reqRule = this.findMatchingQuartRule(node, reqReceiver, QUART_REQUEST_SOURCE_ATTR)
      if (reqRule) {
        this.applyMatchedTaint(info.res, node, reqRule)
        return
      }
    }
    const wsReceiver = getQuartWebsocketAttrReceiver(node)
    if (wsReceiver) {
      const wsRule = this.findMatchingQuartRule(node, wsReceiver, QUART_WEBSOCKET_SOURCE_ATTR)
      this.applyMatchedTaint(info.res, node, wsRule)
    }
  }

  /**
   * Marks request get_json/get_data calls, websocket receive/receive_json calls, and dict getters as tainted.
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
    if (!ret || !node) return

    const wsReceiver = getQuartWebsocketRecvReceiver(node)
    if (wsReceiver) {
      const wsRule = this.findMatchingQuartRule(node, wsReceiver, QUART_WEBSOCKET_SOURCE_ATTR)
      this.applyMatchedTaint(ret, node, wsRule)
      return
    }

    const reqCallReceiver = getQuartRequestCallReceiver(node)
    if (reqCallReceiver) {
      const reqRule = this.findMatchingQuartRule(node, reqCallReceiver, QUART_REQUEST_SOURCE_ATTR)
      this.applyMatchedTaint(ret, node, reqRule)
      return
    }

    const dictInfo = getQuartDictCallInfo(node)
    if (!dictInfo) return
    const reqRule = this.findMatchingQuartRule(node, dictInfo.receiver, QUART_REQUEST_SOURCE_ATTR)
    if (reqRule) {
      this.applyMatchedTaint(ret, node, reqRule)
      return
    }
    if (dictInfo.isWebsocketEligible) {
      const wsRule = this.findMatchingQuartRule(node, dictInfo.receiver, QUART_WEBSOCKET_SOURCE_ATTR)
      this.applyMatchedTaint(ret, node, wsRule)
    }
  }
}

module.exports = QuartTaintChecker
