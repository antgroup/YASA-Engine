interface SanicLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

interface SanicSourceScopeEntry {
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

interface SanicNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: SanicLoc
  insideNestedClass: boolean
  shadowedParams: Set<string>
}

const {
  SANIC_CHECKER_ID,
  SANIC_PATH_PARAM_SOURCE_ATTR,
  SANIC_REQUEST_SOURCE_ATTR,
  SANIC_TAINT_TAG,
  SANIC_WEBSOCKET_SOURCE_ATTR,
  getParamName,
  getSanicRequestAttrReceiver,
  getSanicRequestDictCallReceiver,
  getSanicWebsocketRecvReceiver,
  matchesScopedSanicSource,
  resolveRuleFilePath,
  toRelativePosixPath,
} = require('./sanic-util')

const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const Config = require('../../../config')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const IntroduceTaint = require('../common-kit/source-util')
const AstUtil = require('../../../util/ast-util')
const {
  findSanicEntryPointAndSource,
} = require('../../../engine/analyzer/python/sanic/entrypoint-collector/sanic-entrypoint')

const MAX_CONTEXT_WALK_DEPTH = 64

const SANIC_SCOPED_ATTRS = new Set<string>([
  SANIC_REQUEST_SOURCE_ATTR,
  SANIC_PATH_PARAM_SOURCE_ATTR,
  SANIC_WEBSOCKET_SOURCE_ATTR,
])

/**
 * Checks whether a value is a non-taintable literal primitive.
 * Prevents re-tainting a parameter variable after it has been reassigned to a constant literal.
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
 * @returns {SanicNodeEnclosingContext} Updated context for child nodes
 */
function computeNextEnclosingContext(node: any, context: SanicNodeEnclosingContext): SanicNodeEnclosingContext {
  if (node.type === 'FunctionDefinition') {
    return {
      enclosingFuncName: node.id?.name,
      enclosingFuncLoc: node.loc as SanicLoc | undefined,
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
 * Indexes AST nodes to their enclosing FunctionDefinition, class boundary, and shadowed parameter names.
 * Works regardless of whether uast4py attaches parent pointers to AST nodes.
 * @param node Current AST node
 * @param context Active enclosing context
 * @param map WeakMap from AST node to enclosing context
 * @param depth Current recursion depth
 * @returns {void}
 */
function indexNodeContexts(
  node: any,
  context: SanicNodeEnclosingContext,
  map: WeakMap<object, SanicNodeEnclosingContext>,
  depth: number
): void {
  if (!node || typeof node !== 'object' || depth > MAX_CONTEXT_WALK_DEPTH) {
    return
  }
  if (Array.isArray(node)) {
    for (const item of node) indexNodeContexts(item, context, map, depth + 1)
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
 * Checks whether a FunctionClosure matches the exact location recorded on an EntryPoint.
 * @param fclos Candidate function closure
 * @param entryPoint Sanic EntryPoint metadata
 * @returns {boolean} True when line/column bounds match
 */
function matchesEntryPointLoc(fclos: any, entryPoint: any): boolean {
  const loc = fclos?.ast?.node?.loc
  if (typeof entryPoint.funcLocStart === 'number' && loc?.start?.line !== entryPoint.funcLocStart) {
    return false
  }
  if (typeof entryPoint.funcLocEnd === 'number' && loc?.end?.line !== entryPoint.funcLocEnd) {
    return false
  }
  if (
    typeof entryPoint.funcColStart === 'number' &&
    typeof loc?.start?.column === 'number' &&
    loc.start.column !== entryPoint.funcColStart
  ) {
    return false
  }
  return !(
    typeof entryPoint.funcColEnd === 'number' &&
    typeof loc?.end?.column === 'number' &&
    loc.end.column !== entryPoint.funcColEnd
  )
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
 * Standalone Sanic web framework taint analysis checker.
 */
class SanicTaintChecker extends PythonTaintAbstractChecker {
  private nodeContextMap: WeakMap<object, SanicNodeEnclosingContext> = new WeakMap()

  private sanicSourceRules: SanicSourceScopeEntry[] = []

  /**
   * Initializes SanicTaintChecker with the standalone Sanic checker ID.
   * @param resultManager Result manager receiving findings
   */
  constructor(resultManager: any) {
    super(resultManager, SANIC_CHECKER_ID)
  }

  /**
   * Collects Sanic entrypoints, indexes AST enclosing scopes, and prepares scoped sources.
   * @param analyzer PythonAnalyzer instance
   * @param scope Global scope
   * @param node Start node
   * @param state Analysis state
   * @param info Hook metadata
   * @returns {void}
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    this.nodeContextMap = new WeakMap()
    this.sanicSourceRules = []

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
      const { sanicEntryPointArray, sanicEntryPointSourceArray } = findSanicEntryPointAndSource(
        filenameAstObj,
        Config.maindir
      )
      this.sanicSourceRules = sanicEntryPointSourceArray
      this.sourceScope.value.push(...sanicEntryPointSourceArray)
      this.registerCollectedEntryPoints(analyzer, moduleManager, sanicEntryPointArray)
    }

    this.addSourceTagForSourceScope(SANIC_TAINT_TAG, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(SANIC_TAINT_TAG, this.checkerRuleConfigContent)
  }

  /**
   * Resolves collected Sanic entrypoints to fclos values and registers them on analyzer.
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
   * Finds a matching Sanic scoped source entry for an AST node and identifier.
   * @param node AST node whose location is evaluated
   * @param identName Identifier name to match
   * @param expectedAttr Sanic source attribute tag
   * @returns {SanicSourceScopeEntry | null} Matched source entry or null
   */
  private findMatchingSanicRule(node: any, identName: string, expectedAttr: string): SanicSourceScopeEntry | null {
    if (this.sanicSourceRules.length === 0) return null
    const context = this.nodeContextMap.get(node)
    for (const rule of this.sanicSourceRules) {
      if (matchesScopedSanicSource(node?.loc, identName, rule, expectedAttr, Config.maindir, context)) {
        return rule
      }
    }
    return null
  }

  /**
   * Introduces taint on scoped Sanic request and path parameters at identifier reads.
   * Non-Sanic explicit rule sources still delegate to the base source utility.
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

    const nonSanicRules = this.sourceScope.value.filter(
      (entry: SanicSourceScopeEntry) => !entry?.attribute || !SANIC_SCOPED_ATTRS.has(entry.attribute)
    )
    if (nonSanicRules.length > 0) {
      const result = IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, res, nonSanicRules)
      if (result !== undefined) info.res = result
    }

    if (isPrimitiveLiteralValue(info.res)) return
    const matched = this.findMatchingSanicRule(node, node.name, SANIC_PATH_PARAM_SOURCE_ATTR)
    if (matched && !info.res.taint?.containsTag(matched.kind)) {
      IntroduceTaint.markTaintSource(info.res, {
        path: node,
        kind: matched.kind,
      })
    }
  }

  /**
   * Marks Sanic request attribute accesses (args, json, form, headers, etc.) as tainted.
   * @param analyzer PythonAnalyzer instance
   * @param scope Current scope
   * @param node MemberAccess AST node
   * @param state Analysis state
   * @param info Hook info containing res
   * @returns {void}
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!info?.res || node?.type !== 'MemberAccess') return
    const reqName = getSanicRequestAttrReceiver(node)
    if (!reqName) return
    const matched = this.findMatchingSanicRule(node, reqName, SANIC_REQUEST_SOURCE_ATTR)
    if (matched && !info.res.taint?.containsTag(matched.kind)) {
      IntroduceTaint.markTaintSource(info.res, {
        path: node,
        kind: matched.kind,
      })
    }
  }

  /**
   * Marks websocket recv/receive results and request dict getter calls as tainted.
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

    const wsName = getSanicWebsocketRecvReceiver(node)
    if (wsName) {
      const wsRule = this.findMatchingSanicRule(node, wsName, SANIC_WEBSOCKET_SOURCE_ATTR)
      if (wsRule && !ret.taint?.containsTag(wsRule.kind)) {
        IntroduceTaint.markTaintSource(ret, { path: node, kind: wsRule.kind })
      }
      return
    }

    const reqName = getSanicRequestDictCallReceiver(node)
    if (reqName) {
      const reqRule = this.findMatchingSanicRule(node, reqName, SANIC_REQUEST_SOURCE_ATTR)
      if (reqRule && !ret.taint?.containsTag(reqRule.kind)) {
        IntroduceTaint.markTaintSource(ret, { path: node, kind: reqRule.kind })
      }
    }
  }
}

module.exports = SanicTaintChecker
