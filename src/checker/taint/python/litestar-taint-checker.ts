interface LitestarLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

interface LitestarSourceScopeEntry {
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

interface LitestarNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: LitestarLoc
  insideNestedClass: boolean
  shadowedParams: Set<string>
}

const {
  LITESTAR_CHECKER_ID,
  LITESTAR_PARAM_SOURCE_ATTR,
  LITESTAR_REQUEST_SOURCE_ATTR,
  LITESTAR_TAINT_TAG,
  LITESTAR_WEBSOCKET_SOURCE_ATTR,
  getLitestarDictCallReceiver,
  getLitestarRequestAttrReceiver,
  getLitestarRequestCallReceiver,
  getLitestarWebsocketAttrReceiver,
  getLitestarWebsocketRecvReceiver,
  getParamName,
  matchesEntryPointLoc,
  matchesScopedLitestarSource,
  resolveRuleFilePath,
  toRelativePosixPath,
} = require('./litestar-util')

const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const Config = require('../../../config')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const IntroduceTaint = require('../common-kit/source-util')
const AstUtil = require('../../../util/ast-util')
const {
  findLitestarEntryPointAndSource,
} = require('../../../engine/analyzer/python/litestar/entrypoint-collector/litestar-entrypoint')

const MAX_CONTEXT_WALK_DEPTH = 64

const LITESTAR_SCOPED_ATTRS = new Set<string>([
  LITESTAR_REQUEST_SOURCE_ATTR,
  LITESTAR_PARAM_SOURCE_ATTR,
  LITESTAR_WEBSOCKET_SOURCE_ATTR,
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
 * Computes the child enclosing context when traversing into a function, class, or lambda node.
 * @param node Current AST node
 * @param context Active enclosing context
 * @returns {LitestarNodeEnclosingContext} Updated context for child nodes
 */
function computeNextEnclosingContext(node: any, context: LitestarNodeEnclosingContext): LitestarNodeEnclosingContext {
  if (node.type === 'FunctionDefinition') {
    return {
      enclosingFuncName: node.id?.name,
      enclosingFuncLoc: node.loc as LitestarLoc | undefined,
      insideNestedClass: false,
      shadowedParams: new Set(),
    }
  }
  if (node.type === 'ClassDefinition') {
    return {
      enclosingFuncName: context.enclosingFuncName,
      enclosingFuncLoc: context.enclosingFuncLoc,
      insideNestedClass: true,
      shadowedParams: context.shadowedParams,
    }
  }
  if (node.type === 'Lambda' || node.type === 'LambdaExpression') {
    const shadowed = new Set(context.shadowedParams)
    const params = Array.isArray(node.parameters) ? node.parameters : []
    for (const param of params) {
      const name = getParamName(param)
      if (name) shadowed.add(name)
    }
    return {
      enclosingFuncName: context.enclosingFuncName,
      enclosingFuncLoc: context.enclosingFuncLoc,
      insideNestedClass: context.insideNestedClass,
      shadowedParams: shadowed,
    }
  }
  return context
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
 * Returns a copy of context with an additional shadowed or rebound parameter name.
 * @param context Base enclosing context
 * @param name Identifier name rebound by assignment
 * @returns {LitestarNodeEnclosingContext} Updated context containing name in shadowedParams
 */
function withShadowedParam(context: LitestarNodeEnclosingContext, name: string): LitestarNodeEnclosingContext {
  if (context.shadowedParams.has(name)) return context
  const shadowed = new Set(context.shadowedParams)
  shadowed.add(name)
  return {
    enclosingFuncName: context.enclosingFuncName,
    enclosingFuncLoc: context.enclosingFuncLoc,
    insideNestedClass: context.insideNestedClass,
    shadowedParams: shadowed,
  }
}

/**
 * Indexes a sequential array of AST statements, updating shadowed params after assignments.
 * @param items Statement array inside a block or function body
 * @param context Base enclosing context
 * @param depth Current recursion depth
 * @param recurse Callback that indexes a single child AST node
 * @returns {void}
 */
function indexStatementList(
  items: any[],
  context: LitestarNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextContext: LitestarNodeEnclosingContext, nextDepth: number) => void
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
 * Indexes AST nodes to their enclosing FunctionDefinition, class boundary, and shadowed/rebound names.
 * Tracks sequential reassignments within statement lists without leaking across sibling branches.
 * Works regardless of whether uast4py attaches parent pointers to AST nodes.
 * @param node Current AST node
 * @param context Active enclosing context
 * @param map WeakMap from AST node to enclosing context
 * @param depth Current recursion depth
 * @returns {void}
 */
function indexNodeContexts(
  node: any,
  context: LitestarNodeEnclosingContext,
  map: WeakMap<object, LitestarNodeEnclosingContext>,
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
 * Standalone Litestar ASGI web framework taint analysis checker.
 */
class LitestarTaintChecker extends PythonTaintAbstractChecker {
  private nodeContextMap: WeakMap<object, LitestarNodeEnclosingContext> = new WeakMap()

  private litestarSourceRules: LitestarSourceScopeEntry[] = []

  /**
   * Initializes LitestarTaintChecker with the standalone Litestar checker ID.
   * @param resultManager Result manager receiving findings
   */
  constructor(resultManager: any) {
    super(resultManager, LITESTAR_CHECKER_ID)
  }

  /**
   * Collects Litestar entrypoints, indexes AST enclosing scopes, and prepares scoped sources.
   * Clears any previously appended Litestar scoped rules so repeated lifecycle runs stay idempotent.
   * @param analyzer PythonAnalyzer instance
   * @returns {void}
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    this.nodeContextMap = new WeakMap()
    this.litestarSourceRules = []
    if (Array.isArray(this.sourceScope?.value)) {
      this.sourceScope.value = this.sourceScope.value.filter(
        (entry: LitestarSourceScopeEntry) => !entry?.attribute || !LITESTAR_SCOPED_ATTRS.has(entry.attribute)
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
        indexNodeContexts(astNode, { insideNestedClass: false, shadowedParams: new Set() }, this.nodeContextMap, 0)
      }
    }

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const { litestarEntryPointArray, litestarEntryPointSourceArray } = findLitestarEntryPointAndSource(
        filenameAstObj,
        Config.maindir
      )
      this.litestarSourceRules = litestarEntryPointSourceArray
      this.sourceScope.value.push(...litestarEntryPointSourceArray)
      this.registerCollectedEntryPoints(analyzer, moduleManager, litestarEntryPointArray)
    }

    this.addSourceTagForSourceScope(LITESTAR_TAINT_TAG, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(LITESTAR_TAINT_TAG, this.checkerRuleConfigContent)
  }

  /**
   * Resolves collected Litestar entrypoints to fclos values and registers them on analyzer.
   * @param analyzer PythonAnalyzer instance
   * @param moduleManager Analyzer module manager
   * @param rawEntryPoints Raw EntryPoint metadata from collector
   * @returns {void}
   */
  private registerCollectedEntryPoints(analyzer: any, moduleManager: any, rawEntryPoints: any[]): void {
    if (!moduleManager || rawEntryPoints.length === 0) return
    const fclosIndex = buildNormalizedFclosIndex(moduleManager, Config.maindir)
    const seenFdefs = new Set<any>()
    for (const rawEp of rawEntryPoints) {
      const relPath = resolveRuleFilePath(rawEp.filePath, Config.maindir)
      const key = `${toRelativePosixPath(relPath, Config.maindir)}::${rawEp.functionName}`
      const candidates = fclosIndex.get(key) || []
      const matched = candidates.filter((c: any) => matchesEntryPointLoc(c, rawEp))
      for (const valFunc of matched) {
        const fdef = valFunc?.ast?.fdef ?? valFunc?.ast?.node
        if (!fdef || seenFdefs.has(fdef)) continue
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
    }
  }

  /**
   * Finds a matching Litestar scoped source entry for an AST node and identifier.
   * @param node AST node whose location is evaluated
   * @param identName Identifier name to match
   * @param expectedAttr Litestar source attribute tag
   * @returns {LitestarSourceScopeEntry | null} Matched source entry or null
   */
  private findMatchingLitestarRule(
    node: any,
    identName: string,
    expectedAttr: string
  ): LitestarSourceScopeEntry | null {
    if (this.litestarSourceRules.length === 0) return null
    const context = this.nodeContextMap.get(node)
    for (const rule of this.litestarSourceRules) {
      if (matchesScopedLitestarSource(node?.loc, identName, rule, expectedAttr, Config.maindir, context)) {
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
  private applyMatchedTaint(target: any, node: any, rule: LitestarSourceScopeEntry | null): void {
    if (rule && target && !target.taint?.containsTag(rule.kind)) {
      IntroduceTaint.markTaintSource(target, { path: node, kind: rule.kind })
    }
  }

  /**
   * Introduces taint on scoped Litestar path, query, and body parameters at identifier reads.
   * Non-Litestar explicit rule sources still delegate to the base source utility.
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

    const nonLitestarRules = this.sourceScope.value.filter(
      (entry: LitestarSourceScopeEntry) => !entry?.attribute || !LITESTAR_SCOPED_ATTRS.has(entry.attribute)
    )
    if (nonLitestarRules.length > 0) {
      const result = IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, res, nonLitestarRules)
      if (result !== undefined) info.res = result
    }

    if (isPrimitiveLiteralValue(info.res)) return
    const matched = this.findMatchingLitestarRule(node, node.name, LITESTAR_PARAM_SOURCE_ATTR)
    this.applyMatchedTaint(info.res, node, matched)
  }

  /**
   * Marks Litestar Request and WebSocket attribute accesses (query_params, headers, etc.) as tainted.
   * @param analyzer PythonAnalyzer instance
   * @param scope Current scope
   * @param node MemberAccess AST node
   * @param state Analysis state
   * @param info Hook info containing res
   * @returns {void}
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!info?.res || node?.type !== 'MemberAccess') return
    const reqName = getLitestarRequestAttrReceiver(node)
    if (reqName) {
      const reqRule = this.findMatchingLitestarRule(node, reqName, LITESTAR_REQUEST_SOURCE_ATTR)
      if (reqRule) {
        this.applyMatchedTaint(info.res, node, reqRule)
        return
      }
    }
    const wsName = getLitestarWebsocketAttrReceiver(node)
    if (wsName) {
      const wsRule = this.findMatchingLitestarRule(node, wsName, LITESTAR_WEBSOCKET_SOURCE_ATTR)
      this.applyMatchedTaint(info.res, node, wsRule)
    }
  }

  /**
   * Marks Request body/json/form calls, WebSocket receive/iter calls, and dict getters as tainted.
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

    const wsName = getLitestarWebsocketRecvReceiver(node)
    if (wsName) {
      const wsRule = this.findMatchingLitestarRule(node, wsName, LITESTAR_WEBSOCKET_SOURCE_ATTR)
      this.applyMatchedTaint(ret, node, wsRule)
      return
    }

    const reqCallName = getLitestarRequestCallReceiver(node)
    if (reqCallName) {
      const reqRule = this.findMatchingLitestarRule(node, reqCallName, LITESTAR_REQUEST_SOURCE_ATTR)
      this.applyMatchedTaint(ret, node, reqRule)
      return
    }

    const dictReceiver = getLitestarDictCallReceiver(node)
    if (dictReceiver) {
      const reqRule = this.findMatchingLitestarRule(node, dictReceiver, LITESTAR_REQUEST_SOURCE_ATTR)
      if (reqRule) {
        this.applyMatchedTaint(ret, node, reqRule)
        return
      }
      const wsRule = this.findMatchingLitestarRule(node, dictReceiver, LITESTAR_WEBSOCKET_SOURCE_ATTR)
      this.applyMatchedTaint(ret, node, wsRule)
    }
  }
}

module.exports = LitestarTaintChecker
