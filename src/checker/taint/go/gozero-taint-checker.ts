import type { BaseAnalyzer } from '../../../engine/analyzer/common/base-analyzer'
import type { Scope, State, Value } from '../../../types/analyzer'
import type { Identifier } from '../../../types/uast'
import { getLegacyArgValues, type CallInfo } from '../../../engine/analyzer/common/call-args'
import { ObjectValue } from '../../../engine/analyzer/common/value/object'
import { PrimitiveValue } from '../../../engine/analyzer/common/value/primitive'
import * as GoZeroEntryPoint from '../../../engine/analyzer/golang/gozero/entrypoint-collector/gozero-default-entrypoint'

const lodash = require('lodash')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const FileUtil = require('../../../util/file-util')
const CommonUtil = require('../../../util/common-util')
const { matchSinkAtFuncCallWithCalleeType } = require('../common-kit/sink-util')
const IntroduceTaint = require('../common-kit/source-util')
const GoEntryPoint = require('../../../engine/analyzer/golang/common/entrypoint-collector/go-default-entrypoint')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const completeEntryPoint = require('../common-kit/entry-points-util')
const AstUtil = require('../../../util/ast-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const Config = require('../../../config')
const logger = require('../../../util/logger')(__filename)
const TaintChecker = require('../taint-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const SourceLine = require('../../../engine/analyzer/common/source-line')

const TAINT_TAG_NAME_GOZERO = 'GO_INPUT'

const GO_RULE_FALLBACK_CHECKER_IDS = new Set([
  'taint_flow_go_input',
  'taint_flow_go_http_input',
  'taint_flow_gin_input',
  'taint_flow_gin_input_inner',
])

const FMT_WRITE_FUNCS = new Set<string>(['Fprintf', 'Fprint', 'Fprintln'])
const MAX_STRUCT_PROPAGATION_DEPTH = 4

/**
 * Check whether a sink rule carries the context-insensitive `GoResponseWrite` attribute.
 * Go-zero delegates HTTP response writes (`w.Write`, `io.WriteString`, `fmt.Fprintf`) to context-sensitive
 * `checkGoZeroHtmlXssSink` to prevent false positives on JSON/non-HTML responses and duplicate XSS findings.
 * @param rule Sink rule object to inspect.
 * @returns {boolean} True when the rule is a `GoResponseWrite` sink rule.
 */
function isGoResponseWriteRule(rule: any): boolean {
  if (!rule) return false
  if (rule.attribute === 'GoResponseWrite') return true
  return Array.isArray(rule.attribute) && rule.attribute.includes('GoResponseWrite')
}

/**
 * Unwrap a Go pointer/dereference type AST node to its underlying type node.
 * @param rtypeNode Raw type AST node or wrapper `{ definiteType }`.
 * @returns {any} Unwrapped type node.
 */
function unwrapPointerTypeNode(rtypeNode: any): any {
  const effective = rtypeNode.definiteType ?? rtypeNode
  if (
    effective.type === 'PointerType' ||
    effective.type === 'StarExpression' ||
    effective.type === 'DereferenceExpression'
  ) {
    return effective.element || effective.argument
  }
  return effective
}

/**
 * Collect all currently materialized member keys on a struct runtime value.
 * @param item Runtime struct value.
 * @returns {Set<string>} Set of existing member property keys.
 */
function collectMaterializedMemberKeys(item: any): Set<string> {
  const memberKeys = new Set<string>()
  if (item.members?.keys) {
    for (const k of item.members.keys()) memberKeys.add(String(k))
  }
  if (item.value && typeof item.value === 'object' && !Array.isArray(item.value)) {
    for (const k of Object.keys(item.value)) memberKeys.add(k)
  }
  if (item._field && typeof item._field === 'object') {
    for (const k of Object.keys(item._field)) memberKeys.add(k)
  }
  return memberKeys
}

/**
 * Append source rules into a normalized array slot on `checkerRuleConfigContent.sources`.
 * @param ruleConfigContent Checker rule configuration object.
 * @param slotName Source list key (`TaintSource`, `FuncCallArgTaintSource`, or `FuncCallReturnValueTaintSource`).
 * @param newRules Additional source rule entries to append.
 */
function appendSourceRuleList(ruleConfigContent: any, slotName: string, newRules: any[]): void {
  if (lodash.isEmpty(newRules)) return
  ruleConfigContent.sources = ruleConfigContent.sources || {}
  const existing = ruleConfigContent.sources[slotName]
  let list: any[]
  if (!existing) {
    list = []
  } else if (Array.isArray(existing)) {
    list = existing
  } else {
    list = [existing]
  }
  list.push(...newRules)
  ruleConfigContent.sources[slotName] = list
}

/**
 * Go go-zero (`github.com/zeromicro/go-zero/rest` & legacy `github.com/tal-tech/go-zero/rest`) taint_flow checker.
 * Supports:
 * - Dynamic collection of `rest.MustNewServer` / `rest.NewServer` / `*rest.Server` routes (`AddRoute`, `AddRoutes`,
 *   `rest.WithMiddlewares`, `rest.WithMiddleware`, `rest.WithPrefix`, `server.Use`, `rest.ToMiddleware`)
 * - Higher-order factory closure tracking (`Handler: user.LoginHandler(svcCtx)`) with preserved `svcCtx` closure scope
 * - Strict package-verified `httpx.Parse` / `ParseJsonBody` / `ParseForm` / `ParsePath` / `ParseHeaders` out-param
 *   struct & nested-field taint propagation (`GO_INPUT`)
 * - Strict package-verified `pathvar.Vars(r)` taint source (`GO_INPUT`)
 * - Standard `*http.Request` sources (strictly excluding `r.Context()` to prevent false positives)
 * - Context-sensitive HTML XSS detection (`w.Write`, `io.WriteString`, `fmt.Fprintf`/`Fprint`/`Fprintln`) only when
 *   an HTML Content-Type is active on `w` (never flagging `httpx.OkJson*` / `httpx.WriteJson*` or non-HTML writes)
 * - Static fallback (`RegisterHandlers` + go-zero handler factories) scoped strictly to go-zero projects
 */
class GoZeroTaintChecker extends TaintChecker {
  private goZeroSinksInitialized = false

  private collectedDynamicRouteCount = 0

  private totalMainEntryPointCount = 0

  private completedMainEntryPointCount = 0

  private staticFallbackTriggered = false

  private registerHandlerFallbackCount = 0

  private completedRegisterHandlerCount = 0

  /**
   * Create a GoZeroTaintChecker bound to the given result manager.
   * @param resultManager Result manager collecting findings.
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_gozero_input')
  }

  /**
   * Initialize per-analysis state, entrypoints, sources, and sinks before symbolic execution begins.
   * @param analyzer Active Go analyzer instance.
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    const { topScope } = analyzer
    this.collectedDynamicRouteCount = 0
    this.totalMainEntryPointCount = 0
    this.completedMainEntryPointCount = 0
    this.staticFallbackTriggered = false
    this.registerHandlerFallbackCount = 0
    this.completedRegisterHandlerCount = 0
    GoZeroEntryPoint.clearProcessedRouteRegistry()

    this.prepareEntryPoints(analyzer, topScope)
    this.ensureGoZeroSinkRules()
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_GOZERO, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_GOZERO, this.checkerRuleConfigContent)
  }

  /**
   * MemberAccess trigger introducing taint on configured `*http.Request` fields.
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param node MemberAccess AST node.
   * @param state Current execution state.
   * @param info Trigger payload carrying resolved result value.
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const taintSource = this.checkerRuleConfigContent.sources?.TaintSource
    IntroduceTaint.introduceTaintAtMemberAccess(info.res, node, scope, taintSource)
  }

  /**
   * Identifier trigger introducing taint on configured source identifiers.
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param node Identifier AST node.
   * @param state Current execution state.
   * @param info Trigger payload carrying resolved result value.
   * @param info.res Resolved identifier runtime value.
   */
  triggerAtIdentifier(
    analyzer: BaseAnalyzer,
    scope: Scope,
    node: Identifier,
    state: State,
    info: { res: Value }
  ): void {
    const before = Boolean(info.res?.taint?.isTaintedRec)
    info.res = IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, info.res, this.sourceScope.value)
    if (!before && info.res?.taint?.isTaintedRec && node.loc?.sourcefile) {
      info.res = SourceLine.addSrcLineInfo(info.res, node, node.loc.sourcefile, 'SOURCE: ', node.name)
    }
  }

  /**
   * FunctionDefinition trigger populating sourceScope metadata for newly processed functions.
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param node FunctionDefinition AST node.
   * @param state Current execution state.
   * @param info Trigger payload carrying function closure.
   */
  triggerAtFunctionDefinition(analyzer: any, scope: any, node: any, state: any, info: any): void {
    CommonUtil.fillSourceScope(info.fclos, this.sourceScope)
  }

  /**
   * Locate matching function closure symbol(s) for a custom rule entrypoint specification.
   * @param packages Top-scope package manager tree.
   * @param entrypoint Custom entrypoint rule configuration.
   * @returns {any[]} Unique matching function closure values.
   */
  private findCustomEntryPointSymVals(packages: any, entrypoint: any): any[] {
    const predicate = entrypoint.funcReceiverType
      ? (n: any) =>
          n.vtype === 'fclos' &&
          FileUtil.extractAfterSubstring(n?.ast?.node?.loc?.sourcefile, Config.maindirPrefix) === entrypoint.filePath &&
          n?.parent?.ast?.node?.type === 'ClassDefinition' &&
          n?.parent?.ast?.node?.id?.name === entrypoint.funcReceiverType &&
          n?.ast?.node?.id?.name === entrypoint.functionName
      : (n: any) =>
          n.vtype === 'fclos' &&
          FileUtil.extractAfterSubstring(n?.ast?.node?.loc?.sourcefile, Config.maindirPrefix) === entrypoint.filePath &&
          n?.ast?.node?.id?.name === entrypoint.functionName

    const found = AstUtil.satisfy(packages, predicate, (_node: any, prop: any) => prop === '_field', null, false)
    if (lodash.isEmpty(found)) return []
    return Array.isArray(found) ? lodash.uniqBy(found, (value: any) => value.ast.fdef) : [found]
  }

  /**
   * Load custom rule-config entrypoints into `analyzer.ruleEntrypoints`.
   * @param analyzer Active Go analyzer instance.
   * @param topScope Top-level analyzer scope.
   * @param ruleConfigEntryPoints Configured custom entrypoints array.
   */
  private collectCustomRuleEntryPoints(analyzer: any, topScope: any, ruleConfigEntryPoints: any[]): void {
    if (Config.entryPointMode === 'SELF_COLLECT' || lodash.isEmpty(ruleConfigEntryPoints)) return
    for (const entrypoint of ruleConfigEntryPoints) {
      const symVals = this.findCustomEntryPointSymVals(topScope.context.packages, entrypoint)
      if (symVals.length === 0) continue

      const [firstSymVal] = symVals
      const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
      entryPoint.scopeVal = firstSymVal.parent
      entryPoint.argValues = []
      entryPoint.functionName = entrypoint.functionName
      entryPoint.filePath = entrypoint.filePath
      entryPoint.attribute = entrypoint.attribute
      entryPoint.packageName = entrypoint.packageName
      entryPoint.entryPointSymVal = firstSymVal
      analyzer.ruleEntrypoints.push(entryPoint)
    }
  }

  /**
   * Activate go-zero-scoped static fallback when the project has no `main()` entrypoints.
   * @param analyzer Active Go analyzer instance.
   * @param topScope Top-level analyzer scope.
   */
  private prepareGoZeroFallbackEntryPoints(analyzer: any, topScope: any): void {
    const rawMainEntryPoints = GoEntryPoint.getMainEntryPoints(topScope.context.packages)
    const uniqueMainEntryPoints = Array.isArray(rawMainEntryPoints)
      ? lodash.uniqBy(rawMainEntryPoints, (value: any) => value?.ast?.fdef || value?.ast?.node || value)
      : []
    this.totalMainEntryPointCount = uniqueMainEntryPoints.length

    if (this.totalMainEntryPointCount > 0 || !GoZeroEntryPoint.isGoZeroProject(topScope.context.packages)) {
      return
    }

    const regEntrypoints = GoZeroEntryPoint.getGoZeroRegisterHandlerEntrypoints(topScope.context.packages)
    if (!lodash.isEmpty(regEntrypoints)) {
      this.registerHandlerFallbackCount = regEntrypoints.length
      analyzer.ruleEntrypoints.push(...regEntrypoints)
      return
    }

    const fallbackState = typeof analyzer.initState === 'function' ? analyzer.initState(topScope) : undefined
    const staticHandlers = GoZeroEntryPoint.getGoZeroStaticFallbackHandlers(
      topScope.context.packages,
      analyzer,
      topScope,
      fallbackState
    )
    if (!lodash.isEmpty(staticHandlers)) {
      this.staticFallbackTriggered = true
      analyzer.ruleEntrypoints.push(...staticHandlers)
    }
  }

  /**
   * Merge default go-zero `*http.Request` / `*url.URL` / `http.Header` taint sources into checker config.
   * @param ruleConfigSources Existing configured sources object.
   */
  private mergeGoZeroDefaultSources(ruleConfigSources: any): void {
    const {
      TaintSource: ruleTaintSources,
      FuncCallArgTaintSource: ruleArgSources,
      FuncCallReturnValueTaintSource: ruleRetSources,
    } = ruleConfigSources || {}

    const { TaintSource, FuncCallArgTaintSource, FuncCallReturnValueTaintSource } =
      GoZeroEntryPoint.getGoZeroEntryPointAndSource()

    const hasAnySource =
      !lodash.isEmpty(TaintSource) ||
      !lodash.isEmpty(FuncCallArgTaintSource) ||
      !lodash.isEmpty(FuncCallReturnValueTaintSource) ||
      !lodash.isEmpty(ruleTaintSources) ||
      !lodash.isEmpty(ruleArgSources) ||
      !lodash.isEmpty(ruleRetSources)

    if (!hasAnySource) {
      logger.info('[gozero-taint-checker]TaintSource are not found')
      return
    }

    appendSourceRuleList(this.checkerRuleConfigContent, 'TaintSource', TaintSource)
    appendSourceRuleList(this.checkerRuleConfigContent, 'FuncCallArgTaintSource', FuncCallArgTaintSource)
    appendSourceRuleList(
      this.checkerRuleConfigContent,
      'FuncCallReturnValueTaintSource',
      FuncCallReturnValueTaintSource
    )
  }

  /**
   * Prepare entrypoints (custom + go-zero static fallback when no `main()` exists) and load go-zero default sources.
   * @param analyzer Active Go analyzer instance.
   * @param topScope Top-level analyzer scope.
   */
  prepareEntryPoints(analyzer: any, topScope: any): void {
    const { entrypoints: ruleConfigEntryPoints, sources: ruleConfigSources } = this.checkerRuleConfigContent || {}
    this.collectCustomRuleEntryPoints(analyzer, topScope, ruleConfigEntryPoints)

    if (analyzer.typeResolver?.findClassHierarchy && !analyzer.classHierarchyMap) {
      analyzer.classHierarchyMap = analyzer.typeResolver.findClassHierarchy(analyzer, null)
    }

    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    this.prepareGoZeroFallbackEntryPoints(analyzer, topScope)
    this.mergeGoZeroDefaultSources(ruleConfigSources)
  }

  /**
   * Ensure built-in go-zero sinks (and fallback Go sinks when rule_config lacks taint_flow_gozero_input) are loaded,
   * while stripping context-insensitive `GoResponseWrite` rules handled by `checkGoZeroHtmlXssSink`.
   */
  private ensureGoZeroSinkRules(): void {
    if (this.goZeroSinksInitialized) return
    this.goZeroSinksInitialized = true

    this.checkerRuleConfigContent.sinks = this.checkerRuleConfigContent.sinks || {}
    const rawSinks: any[] = Array.isArray(this.checkerRuleConfigContent.sinks.FuncCallTaintSink)
      ? this.checkerRuleConfigContent.sinks.FuncCallTaintSink
      : []

    const baseSinks = rawSinks.length > 0 ? rawSinks : this.collectFallbackGoSinks()
    const filteredSinks = baseSinks.filter((sink: any) => !isGoResponseWriteRule(sink))

    const existingKeys = new Set(
      filteredSinks.map((s: any) => `${s.calleeType || ''}|${s.fsig || ''}|${s.attribute || ''}`)
    )
    for (const sink of GoZeroEntryPoint.getGoZeroDefaultSinks()) {
      const key = `${sink.calleeType}|${sink.fsig}|${sink.attribute}`
      if (!existingKeys.has(key)) {
        existingKeys.add(key)
        filteredSinks.push(sink)
      }
    }

    this.checkerRuleConfigContent.sinks.FuncCallTaintSink = filteredSinks
  }

  /**
   * Collect Go FuncCallTaintSink fallback rules from loaded rule configs when `taint_flow_gozero_input` is not listed.
   * @returns {any[]} Fallback sink rule definitions.
   */
  private collectFallbackGoSinks(): any[] {
    const rules = BasicRuleHandler.getRules()
    if (!Array.isArray(rules)) return []
    return rules
      .filter((rule: { checkerIds?: string[] | string }) => {
        const ids = Array.isArray(rule.checkerIds) ? rule.checkerIds : [rule.checkerIds]
        return ids.some((id) => typeof id === 'string' && GO_RULE_FALLBACK_CHECKER_IDS.has(id))
      })
      .flatMap((rule: { sinks?: { FuncCallTaintSink?: any[] } }) => rule.sinks?.FuncCallTaintSink ?? [])
  }

  /**
   * FunctionCallBefore trigger:
   * 1. Match standard Go + go-zero sinks (`http.Redirect`, `sqlx.SqlConn`, `sqlc.CachedConn`, SSRF, CmdInj, etc.)
   * 2. Context-sensitive HTML XSS check (`w.Write`, `io.WriteString`, `fmt.Fprintf`/`Fprint`/`Fprintln`)
   * 3. Dynamic go-zero route & middleware collection (`AddRoute`, `AddRoutes`, `Use`)
   *
   * Note: Out-parameter parser sources (`httpx.Parse*`) are injected in `triggerAtFunctionCallAfter`
   * so all checkers complete sink checks before out-parameters are tainted.
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param node CallExpression AST node.
   * @param state Current execution state.
   * @param info Trigger payload carrying callee closure and call arguments.
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { fclos, callInfo } = info
    const calleeObject = fclos?.object
    const argvalues = getLegacyArgValues(callInfo)

    this.checkByNameAndClassMatch(node, fclos, callInfo, scope, state, analyzer)
    this.checkGoZeroHtmlXssSink(node, fclos, callInfo, scope, state, analyzer)

    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    this.collectRouteRegistry(node, calleeObject, argvalues, scope, state, analyzer)
  }

  /**
   * Resolve a cross-package qualified struct type such as `types.LoginReq`.
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param state Current execution state.
   * @param unwrapped Unwrapped type AST node.
   * @returns {any | null} Resolved ClassDefinition symbol or null.
   */
  private resolveQualifiedPackageClassDef(analyzer: any, scope: any, state: any, unwrapped: any): any | null {
    if (
      unwrapped?.type !== 'MemberAccess' ||
      !unwrapped.object ||
      !unwrapped.property?.name ||
      typeof analyzer.processInstruction !== 'function'
    ) {
      return null
    }
    try {
      const pkgVal = analyzer.processInstruction(scope, unwrapped.object, state)
      const cls = pkgVal?._field?.[unwrapped.property.name] ?? pkgVal?.value?.[unwrapped.property.name]
      return cls?.ast?.cdef ? cls : null
    } catch {
      return null
    }
  }

  /**
   * Resolve a Go struct ClassDefinition across both local scope and imported packages (e.g., `types.LoginReq`).
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param state Current execution state.
   * @param rtypeNode Raw type AST node or wrapper.
   * @returns {any | null} Resolved ClassDefinition symbol or null.
   */
  private resolveStructClassDef(analyzer: any, scope: any, state: any, rtypeNode: any): any | null {
    if (!analyzer || !rtypeNode) return null
    const unwrapped = unwrapPointerTypeNode(rtypeNode)
    const qualified = this.resolveQualifiedPackageClassDef(analyzer, scope, state, unwrapped)
    if (qualified) return qualified

    if (typeof analyzer._extractTypeName !== 'function') return null
    const typeName = analyzer._extractTypeName(unwrapped)
    if (!typeName) return null

    if (typeof analyzer._resolveClassDefByTypeNameInScope === 'function') {
      const localDef = analyzer._resolveClassDefByTypeNameInScope(scope, typeName, state)
      if (localDef?.ast?.cdef) return localDef
    }

    if (typeof analyzer._findAllClassDefsByName === 'function') {
      const candidates = analyzer._findAllClassDefsByName(typeName)
      if (Array.isArray(candidates)) {
        return candidates.find((c: any) => !c.isInterface && c.ast?.cdef) || null
      }
    }
    return null
  }

  /**
   * Propagate taint to all already-materialized fields on a struct runtime value.
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param state Current execution state.
   * @param node CallExpression AST node introducing taint.
   * @param item Struct runtime value.
   * @param depth Current recursion depth.
   * @param visited Visited values set preventing cycles.
   */
  private taintMaterializedStructFields(
    analyzer: any,
    scope: any,
    state: any,
    node: any,
    item: any,
    depth: number,
    visited: Set<any>
  ): void {
    for (const key of collectMaterializedMemberKeys(item)) {
      const fieldVal = item.members?.get?.(key) ?? item.value?.[key] ?? item._field?.[key]
      if (!fieldVal || typeof fieldVal !== 'object' || fieldVal.vtype === 'fclos') continue
      this.taintStructValueRecursive(analyzer, scope, state, node, fieldVal, depth + 1, visited)
    }
  }

  /**
   * Ensure a declared struct field is materialized on `item`, taint it, and recurse into nested structs.
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param state Current execution state.
   * @param node CallExpression AST node introducing taint.
   * @param item Owning struct runtime value.
   * @param stmt Declared field VariableDeclaration AST node.
   * @param currentDepth Current materialization depth.
   * @param visited Visited values set preventing cycles.
   */
  private materializeSingleDeclaredField(
    analyzer: any,
    scope: any,
    state: any,
    node: any,
    item: any,
    stmt: any,
    currentDepth: number,
    visited: Set<any>
  ): void {
    const fieldName = stmt.id.name
    let fieldVal = item.members?.get?.(fieldName) ?? item.value?.[fieldName] ?? item._field?.[fieldName]
    const nestedDef = stmt.varType ? this.resolveStructClassDef(analyzer, scope, state, stmt.varType) : null

    if (!fieldVal) {
      fieldVal = nestedDef
        ? new ObjectValue(scope.qid, { sid: fieldName, ast: stmt })
        : new PrimitiveValue(scope.qid, fieldName, undefined, null, 'Identifier', stmt.loc, stmt)
      fieldVal.parent = item
      fieldVal.rtype = stmt.varType
      item.members?.set?.(fieldName, fieldVal)
      item.setMemberValue?.(fieldName, fieldVal)
      if (item.value && typeof item.value === 'object' && !Array.isArray(item.value)) {
        item.value[fieldName] = fieldVal
      }
      if (item._field && typeof item._field === 'object') {
        item._field[fieldName] = fieldVal
      }
    }

    if (fieldVal?.taint) {
      IntroduceTaint.markTaintSource(fieldVal, { path: node, kind: TAINT_TAG_NAME_GOZERO })
    }
    if (nestedDef && currentDepth < MAX_STRUCT_PROPAGATION_DEPTH) {
      this.taintStructValueRecursive(analyzer, scope, state, node, fieldVal, currentDepth + 1, visited)
    }
  }

  /**
   * Materialize and taint declared and embedded struct fields from a Go ClassDefinition.
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param state Current execution state.
   * @param node CallExpression AST node introducing taint.
   * @param item Owning struct runtime value.
   * @param cdef Resolved struct ClassDefinition symbol.
   * @param currentDepth Current materialization depth.
   * @param visited Visited values set preventing cycles.
   */
  private materializeDeclaredStructFields(
    analyzer: any,
    scope: any,
    state: any,
    node: any,
    item: any,
    cdef: any,
    currentDepth: number,
    visited: Set<any>
  ): void {
    if (!cdef || currentDepth > MAX_STRUCT_PROPAGATION_DEPTH) return
    const stmts = analyzer._getClassDefBodyStmts(cdef)
    if (!Array.isArray(stmts)) return

    for (const stmt of stmts) {
      if (stmt?.type === 'SpreadElement' && stmt.argument) {
        const embeddedDef = this.resolveStructClassDef(analyzer, scope, state, stmt.argument)
        if (embeddedDef) {
          this.materializeDeclaredStructFields(
            analyzer,
            scope,
            state,
            node,
            item,
            embeddedDef,
            currentDepth + 1,
            visited
          )
        }
        continue
      }
      if (stmt?.type === 'VariableDeclaration' && stmt.id?.name) {
        this.materializeSingleDeclaredField(analyzer, scope, state, node, item, stmt, currentDepth, visited)
      }
    }
  }

  /**
   * Recursively mark a struct value and its declared/nested/embedded fields as tainted (`GO_INPUT`)
   * for go-zero `httpx.Parse` / `ParseJsonBody` / `ParseForm` / `ParsePath` / `ParseHeaders`.
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param state Current execution state.
   * @param node CallExpression AST node introducing taint.
   * @param item Struct or union value to taint.
   * @param depth Current recursion depth.
   * @param visited Visited values set preventing cycles.
   */
  private taintStructValueRecursive(
    analyzer: any,
    scope: any,
    state: any,
    node: any,
    item: any,
    depth: number,
    visited: Set<any>
  ): void {
    if (!item || typeof item !== 'object' || depth > MAX_STRUCT_PROPAGATION_DEPTH || visited.has(item)) return
    visited.add(item)

    if (item.vtype === 'union' && Array.isArray(item.value)) {
      for (const branch of item.value) {
        this.taintStructValueRecursive(analyzer, scope, state, node, branch, depth, visited)
      }
      return
    }

    if (item.taint) {
      IntroduceTaint.markTaintSource(item, { path: node, kind: TAINT_TAG_NAME_GOZERO })
    }
    this.taintMaterializedStructFields(analyzer, scope, state, node, item, depth, visited)

    if (typeof analyzer?._getClassDefBodyStmts !== 'function') return
    const classDef =
      this.resolveStructClassDef(analyzer, scope, state, item.rtype) ||
      this.resolveStructClassDef(analyzer, scope, state, item.definiteType) ||
      this.resolveStructClassDef(analyzer, scope, state, item._meta?.type)
    if (classDef) {
      this.materializeDeclaredStructFields(analyzer, scope, state, node, item, classDef, depth, visited)
    }
  }

  /**
   * Handle go-zero `httpx.Parse*` (`Parse`, `ParseJsonBody`, `ParseForm`, `ParsePath`, `ParseHeaders`).
   * Strictly checks that callee resolves to `github.com/zeromicro/go-zero/rest/httpx` (or `tal-tech/go-zero/rest/httpx`)
   * so unrelated `myutil.Parse(r, &cfg)` calls are never tainted.
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param state Current execution state.
   * @param node CallExpression AST node.
   * @param fclos Callee function closure.
   * @param argvalues Evaluated call argument values.
   */
  private handleGoZeroHttpxParse(analyzer: any, scope: any, state: any, node: any, fclos: any, argvalues: any[]): void {
    if (!BasicRuleHandler.getPreprocessReady()) return
    if (!Array.isArray(argvalues) || argvalues.length < 2) return
    if (!GoZeroEntryPoint.isGoZeroHttpxParseCall(fclos)) return

    const [, target] = argvalues
    if (!target) return
    this.taintStructValueRecursive(analyzer, scope, state, node, target, 0, new Set())
  }

  /**
   * Collect go-zero route handlers and middlewares on `*rest.Server`.
   * @param callExpNode CallExpression AST node.
   * @param calleeObject Receiver object of the registration call.
   * @param argValues Evaluated call argument values.
   * @param scope Current scope.
   * @param state Current execution state.
   * @param analyzer Active Go analyzer instance.
   */
  collectRouteRegistry(
    callExpNode: any,
    calleeObject: any,
    argValues: any[],
    scope: any,
    state: any,
    analyzer: any
  ): void {
    if (
      !callExpNode?.callee ||
      callExpNode.callee.type !== 'MemberAccess' ||
      !callExpNode.loc ||
      !calleeObject ||
      !argValues ||
      argValues.length <= 0
    ) {
      return
    }
    const collected = GoZeroEntryPoint.collectRouteRegistry(
      callExpNode,
      calleeObject,
      argValues,
      scope,
      state,
      analyzer
    )
    if (!collected || !Array.isArray(collected.entries) || collected.entries.length === 0) return

    for (const item of collected.entries) {
      const entryPoint = completeEntryPoint(item.fclos)
      if (!entryPoint.functionName && item.handlerName && item.handlerName !== 'main') {
        entryPoint.functionName = item.handlerName
      }
      analyzer.entryPoints.push(entryPoint)
      this.collectedDynamicRouteCount++
    }
  }

  /**
   * FunctionCallAfter trigger:
   * 1. Strict `httpx.Parse*` out-parameter struct/nested-field tainting (`args[1]`)
   * 2. Strict `pathvar.Vars(r)` return-value tainting
   * 3. Standard `*http.Request` / `*url.URL` / `url.Values` / `http.Header` return-value sources
   * 4. Chained `r.URL.Query().Get(...)` / `r.Header.Get(...)` compensation (strictly on `*http.Request`)
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param node CallExpression AST node.
   * @param state Current execution state.
   * @param info Trigger payload carrying callee, return value, and call info.
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { fclos, ret, callInfo } = info
    const argvalues = getLegacyArgValues(callInfo)

    this.handleGoZeroHttpxParse(analyzer, scope, state, node, fclos, argvalues)

    if (ret && BasicRuleHandler.getPreprocessReady() && GoZeroEntryPoint.isGoZeroPathvarVarsCall(fclos)) {
      IntroduceTaint.markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME_GOZERO, replaceInheritedSource: true })
    }

    const funcCallReturnValueTaintSource = this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource
    IntroduceTaint.introduceTaintAtFuncCallReturnValue(fclos, node, ret, funcCallReturnValueTaintSource)

    if (
      ret &&
      !ret.taint?.hasTraces?.() &&
      BasicRuleHandler.getPreprocessReady() &&
      node?.callee?.type === 'MemberAccess'
    ) {
      const propName = node.callee.property?.name
      const rootDefinite = AstUtil.prettyPrint(fclos?.rtype?.definiteType)
      if (
        (rootDefinite === '*http.Request' || rootDefinite === '*net/http.Request') &&
        (propName === 'Get' || propName === 'Values' || propName === 'FormValue' || propName === 'PostFormValue')
      ) {
        IntroduceTaint.markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME_GOZERO, replaceInheritedSource: true })
      }
    }
  }

  /**
   * Handle fallback progression after a `RegisterHandlers` pre-process entrypoint completes.
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param state Current execution state.
   */
  private handleRegisterHandlerFallbackComplete(analyzer: any, scope: any, state: any): void {
    this.completedRegisterHandlerCount++
    if (this.completedRegisterHandlerCount < this.registerHandlerFallbackCount || this.collectedDynamicRouteCount > 0) {
      return
    }
    this.staticFallbackTriggered = true
    const fallbackHandlers = GoZeroEntryPoint.getGoZeroStaticFallbackHandlers(
      analyzer.topScope.context.packages,
      analyzer,
      scope,
      state
    )
    if (!lodash.isEmpty(fallbackHandlers)) {
      analyzer.entryPoints.push(...fallbackHandlers)
    }
  }

  /**
   * Handle fallback activation after all `main()` entrypoints finish with 0 dynamically collected routes.
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param state Current execution state.
   */
  private handleMainEntryPointFallbackComplete(analyzer: any, scope: any, state: any): void {
    this.completedMainEntryPointCount++
    if (
      this.completedMainEntryPointCount < this.totalMainEntryPointCount ||
      this.collectedDynamicRouteCount > 0 ||
      this.staticFallbackTriggered ||
      !GoZeroEntryPoint.isGoZeroProject(analyzer.topScope.context.packages)
    ) {
      return
    }

    const { topScope } = analyzer
    const regEntrypoints = GoZeroEntryPoint.getGoZeroRegisterHandlerEntrypoints(topScope.context.packages)
    if (!lodash.isEmpty(regEntrypoints)) {
      this.registerHandlerFallbackCount = regEntrypoints.length
      analyzer.entryPoints.push(...regEntrypoints)
      logger.info(
        '[gozero-taint-checker] dynamic collection found 0 routes after main, fallback to RegisterHandlers: %d entrypoints',
        regEntrypoints.length
      )
      return
    }

    this.staticFallbackTriggered = true
    const fallbackHandlers = GoZeroEntryPoint.getGoZeroStaticFallbackHandlers(
      topScope.context.packages,
      analyzer,
      scope,
      state
    )
    if (!lodash.isEmpty(fallbackHandlers)) {
      analyzer.entryPoints.push(...fallbackHandlers)
      logger.info(
        '[gozero-taint-checker] dynamic collection found 0 routes after main, fallback to static handler scan: %d entrypoints',
        fallbackHandlers.length
      )
    }
  }

  /**
   * Handle static fallback after all `main()` entrypoints finish with 0 dynamically collected routes
   * (e.g., CLI-wrapped startup or DI container). Supports multi-main monorepos without double-execution.
   * @param analyzer Active Go analyzer instance.
   * @param scope Current scope.
   * @param node Entrypoint AST node.
   * @param state Current execution state.
   * @param info Trigger payload carrying the completed entrypoint.
   */
  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    const ep = info?.entryPoint
    if (!ep) return

    if (
      this.registerHandlerFallbackCount > 0 &&
      !this.staticFallbackTriggered &&
      GoZeroEntryPoint.isGoZeroRegisterHandlersFclos(ep.entryPointSymVal)
    ) {
      this.handleRegisterHandlerFallbackComplete(analyzer, scope, state)
      return
    }

    if (ep.functionName === 'main') {
      this.handleMainEntryPointFallbackComplete(analyzer, scope, state)
    }
  }

  /**
   * Resolve the `http.ResponseWriter` receiver for `w.Write(...)` even if `fclos.object` is unset.
   * @param node CallExpression AST node.
   * @param fclos Callee function closure.
   * @param scope Current scope.
   * @param state Current execution state.
   * @param analyzer Active Go analyzer instance.
   * @returns {any} Resolved writer runtime value or null.
   */
  private resolveWriterReceiver(node: any, fclos: any, scope: any, state: any, analyzer: any): any {
    if (fclos?.object) return fclos.object
    if (
      node?.callee?.type === 'MemberAccess' &&
      node.callee.object &&
      typeof analyzer?.processInstruction === 'function'
    ) {
      try {
        return analyzer.processInstruction(scope, node.callee.object, state)
      } catch {
        return null
      }
    }
    return null
  }

  /**
   * Resolve the target `http.ResponseWriter` and written payload arguments for an HTTP response write call.
   * @param methodName Called method or function name.
   * @param node CallExpression AST node.
   * @param fclos Callee function closure.
   * @param argvalues Evaluated call argument values.
   * @param scope Current scope.
   * @param state Current execution state.
   * @param analyzer Active Go analyzer instance.
   * @returns {{ writerVal: any; payloadArgs: any[] } | null} Target writer and payload args, or null if not an HTTP response write.
   */
  private resolveHtmlXssTarget(
    methodName: string,
    node: any,
    fclos: any,
    argvalues: any[],
    scope: any,
    state: any,
    analyzer: any
  ): { writerVal: any; payloadArgs: any[] } | null {
    const qid = GoZeroEntryPoint.getNormalizedQid(fclos)
    if (methodName === 'Write') {
      const receiver = this.resolveWriterReceiver(node, fclos, scope, state, analyzer)
      if (!GoZeroEntryPoint.isHttpResponseWriterValue(receiver)) return null
      return { writerVal: receiver, payloadArgs: [argvalues[0]] }
    }
    if (methodName === 'WriteString' && /(?:^|\.)io\.WriteString$/.test(qid)) {
      if (argvalues.length < 2) return null
      const [writerArg, payloadArg] = argvalues
      if (!GoZeroEntryPoint.isHttpResponseWriterValue(writerArg)) return null
      return { writerVal: writerArg, payloadArgs: [payloadArg] }
    }
    if (FMT_WRITE_FUNCS.has(methodName) && /(?:^|\.)fmt\.(?:Fprintf|Fprint|Fprintln)$/.test(qid)) {
      if (argvalues.length < 2) return null
      const [writerArg, ...payloadArgs] = argvalues
      if (!GoZeroEntryPoint.isHttpResponseWriterValue(writerArg)) return null
      return { writerVal: writerArg, payloadArgs }
    }
    return null
  }

  /**
   * Context-sensitive HTML XSS check:
   * Only flags `w.Write(tainted)`, `io.WriteString(w, tainted)`, and `fmt.Fprintf`/`Fprint`/`Fprintln(w, ...)`
   * when an HTML Content-Type (`text/html`, `application/xhtml+xml`, `image/svg+xml`) is active on `w`.
   * Never flags `httpx.OkJson` / `httpx.OkJsonCtx` / `httpx.WriteJson` / `httpx.WriteJsonCtx` or non-HTML responses.
   * @param node CallExpression AST node.
   * @param fclos Callee function closure.
   * @param callInfo Structured call argument info.
   * @param scope Current scope.
   * @param state Current execution state.
   * @param analyzer Active Go analyzer instance.
   */
  private checkGoZeroHtmlXssSink(
    node: any,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state: any,
    analyzer: any
  ): void {
    if (!fclos || !callInfo || node?.callee?.type !== 'MemberAccess') return
    const methodName = node.callee.property?.name
    if (!methodName || GoZeroEntryPoint.getGoZeroHttpxCallName(fclos)) return

    const argvalues = getLegacyArgValues(callInfo)
    if (!Array.isArray(argvalues) || argvalues.length === 0) return

    const target = this.resolveHtmlXssTarget(methodName, node, fclos, argvalues, scope, state, analyzer)
    if (!target || target.writerVal?.misc_?.goZeroHtmlContentType !== true) return

    const ndResults = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      target.payloadArgs,
      scope,
      TAINT_TAG_NAME_GOZERO,
      true,
      []
    )
    if (!ndResults || ndResults.length === 0) return

    const ruleName = `${methodName}\nSINK Attribute: GoZeroXSS`
    for (const item of ndResults) {
      const taintFlowFinding = this.buildTaintFinding(
        this.getCheckerId(),
        this.desc,
        node,
        item.nd,
        fclos,
        TAINT_TAG_NAME_GOZERO,
        ruleName,
        item.matchedSanitizerTags,
        state?.callstack,
        state?.callsites
      )
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, taintFlowFinding)) continue
      this.resultManager.newFinding(taintFlowFinding, TaintOutputStrategy.outputStrategyId)
    }
  }

  /**
   * Standard sink check iterating all matching sink rules while skipping `GoResponseWrite` rules
   * handled by context-sensitive `checkGoZeroHtmlXssSink`.
   * @param node CallExpression AST node.
   * @param fclos Callee function closure.
   * @param callInfo Structured call argument info.
   * @param scope Current scope.
   * @param state Optional execution state.
   * @param analyzer Optional active Go analyzer instance.
   * @returns {boolean} True when at least one sink rule produced a finding.
   */
  checkByNameAndClassMatch(
    node: any,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state?: any,
    analyzer?: any
  ): boolean {
    if (fclos === undefined) return false
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink
    if (!rules || !callInfo) return false

    const matchedRules = matchSinkAtFuncCallWithCalleeType(node, fclos, rules, scope, callInfo, analyzer)
    if (!matchedRules || matchedRules.length === 0) return false

    for (const rule of matchedRules) {
      if (isGoResponseWriteRule(rule)) continue
      const args = BasicRuleHandler.prepareArgs(callInfo, fclos, rule)
      const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
      const ndResultWithMatchedSanitizerTagsArray = SanitizerChecker.findTagAndMatchedSanitizer(
        node,
        fclos,
        args,
        scope,
        TAINT_TAG_NAME_GOZERO,
        true,
        sanitizers
      )
      if (!ndResultWithMatchedSanitizerTagsArray || ndResultWithMatchedSanitizerTagsArray.length === 0) continue

      if (this.emitMatchedSinkFindings(node, fclos, rule, ndResultWithMatchedSanitizerTagsArray, state)) {
        return true
      }
    }
    return false
  }

  /**
   * Build and register findings for a matched standard sink rule.
   * @param node CallExpression AST node.
   * @param fclos Callee function closure.
   * @param rule Matched sink rule configuration.
   * @param ndResults Sanitizer-checked tainted argument results.
   * @param state Optional execution state.
   * @returns {boolean} True when at least one new finding was emitted.
   */
  private emitMatchedSinkFindings(node: any, fclos: any, rule: any, ndResults: any[], state?: any): boolean {
    let ruleProducedFinding = false
    for (const ndResult of ndResults) {
      const { nd, matchedSanitizerTags } = ndResult
      let ruleName = rule.fsig
      if (typeof rule.attribute !== 'undefined') {
        const attrStr = Array.isArray(rule.attribute) ? rule.attribute.join(',') : rule.attribute
        ruleName += `\nSINK Attribute: ${attrStr}`
      }
      const taintFlowFinding = this.buildTaintFinding(
        this.getCheckerId(),
        this.desc,
        node,
        nd,
        fclos,
        TAINT_TAG_NAME_GOZERO,
        ruleName,
        matchedSanitizerTags,
        state?.callstack,
        state?.callsites
      )
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, taintFlowFinding)) continue
      this.resultManager.newFinding(taintFlowFinding, TaintOutputStrategy.outputStrategyId)
      ruleProducedFinding = true
    }
    return ruleProducedFinding
  }
}

export = GoZeroTaintChecker
