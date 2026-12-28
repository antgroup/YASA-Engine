import type { BaseAnalyzer } from '../../../engine/analyzer/common/base-analyzer'
import type { Scope, State, Value } from '../../../types/analyzer'
import type { Identifier } from '../../../types/uast'
import { getLegacyArgValues, type CallInfo } from '../../../engine/analyzer/common/call-args'
import { PrimitiveValue } from '../../../engine/analyzer/common/value/primitive'
import { SymbolValue } from '../../../engine/analyzer/common/value/symbolic'

const _ = require('lodash')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const FileUtil = require('../../../util/file-util')
const CommonUtil = require('../../../util/common-util')
const { matchSinkAtFuncCallWithCalleeType } = require('../common-kit/sink-util')
const IntroduceTaint = require('../common-kit/source-util')
const GoEntryPoint = require('../../../engine/analyzer/golang/common/entrypoint-collector/go-default-entrypoint')
const FiberEntryPoint = require('../../../engine/analyzer/golang/fiber/entrypoint-collector/fiber-default-entrypoint')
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

const TAINT_TAG_NAME_FIBER = 'GO_INPUT'

const GO_RULE_FALLBACK_CHECKER_IDS = new Set([
  'taint_flow_go_input',
  'taint_flow_go_http_input',
  'taint_flow_gin_input',
  'taint_flow_gin_input_inner',
])

const FIBER_PARSER_METHODS = new Set<string>(FiberEntryPoint.DEFAULT_FIBER_ARG_PARSER_SOURCES)
const FIBER_BIND_METHODS = new Set<string>(FiberEntryPoint.DEFAULT_FIBER_BIND_ARG_SOURCES)
const FIBER_HTML_XSS_SINK_METHODS = new Set<string>(['SendString', 'Send', 'WriteString', 'Write'])
const FIBER_V3_GENERIC_SOURCE_FUNCS = new Set<string>(['Query', 'Params'])

/**
 * Go Fiber (v2 & v3) taint_flow checker.
 * Supports:
 * - Dynamic route, route group, sub-router (`Route`), and middleware chain collection
 * - Static `*fiber.Ctx` / `fiber.Ctx` signature fallback
 * - Comprehensive Fiber v2/v3 request sources (return values + parser out-params + v3 `c.Bind().*`)
 * - Framework sinks (`SendFile`, `Download`, `SaveFile`, `Redirect`, `RedirectToRoute`, `RedirectBack`, `Redirect().To`, `Render`)
 * - Context-sensitive HTML Content-Type XSS detection on `SendString` / `Send` / `WriteString` / `Write`
 */
class FiberTaintChecker extends TaintChecker {
  private fiberSinksInitialized = false
  private collectedDynamicRouteCount = 0

  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_fiber_input')
  }

  /**
   * Starter trigger
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any) {
    const { topScope } = analyzer
    this.prepareEntryPoints(analyzer, topScope)
    this.ensureFiberSinkRules()
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_FIBER, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_FIBER, this.checkerRuleConfigContent)
  }

  /**
   * MemberAccess trigger
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any) {
    const taintSource = this.checkerRuleConfigContent.sources?.TaintSource
    IntroduceTaint.introduceTaintAtMemberAccess(info.res, node, scope, taintSource)
  }

  /**
   * Identifier trigger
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
   * FunctionDefinition trigger
   */
  triggerAtFunctionDefinition(analyzer: any, scope: any, node: any, state: any, info: any) {
    CommonUtil.fillSourceScope(info.fclos, this.sourceScope)
  }

  /**
   * Prepare entrypoints (custom + static `*fiber.Ctx` / `fiber.Ctx` fallback) and load Fiber default sources.
   */
  prepareEntryPoints(analyzer: any, topScope: any) {
    const { entrypoints: ruleConfigEntryPoints, sources: ruleConfigSources } = this.checkerRuleConfigContent || {}
    const {
      TaintSource: TaintSourceRules,
      FuncCallArgTaintSource: FuncCallArgTaintSourceRules,
      FuncCallReturnValueTaintSource: FuncCallReturnValueTaintSourceRules,
    } = ruleConfigSources || {}

    if (Config.entryPointMode !== 'SELF_COLLECT' && !_.isEmpty(ruleConfigEntryPoints)) {
      for (const entrypoint of ruleConfigEntryPoints) {
        let entryPointSymVal
        if (entrypoint.funcReceiverType) {
          entryPointSymVal = AstUtil.satisfy(
            topScope.context.packages,
            (n: any) =>
              n.vtype === 'fclos' &&
              FileUtil.extractAfterSubstring(n?.ast?.node?.loc?.sourcefile, Config.maindirPrefix) === entrypoint.filePath &&
              n?.parent?.ast?.node?.type === 'ClassDefinition' &&
              n?.parent?.ast?.node?.id?.name === entrypoint.funcReceiverType &&
              n?.ast?.node?.id?.name === entrypoint.functionName,
            (_node: any, prop: any) => prop === '_field',
            null,
            false
          )
        } else {
          entryPointSymVal = AstUtil.satisfy(
            topScope.context.packages,
            (n: any) =>
              n.vtype === 'fclos' &&
              FileUtil.extractAfterSubstring(n?.ast?.node?.loc?.sourcefile, Config.maindirPrefix) === entrypoint.filePath &&
              n?.ast?.node?.id?.name === entrypoint.functionName,
            (_node: any, prop: any) => prop === '_field',
            null,
            false
          )
        }
        if (_.isEmpty(entryPointSymVal)) continue
        if (Array.isArray(entryPointSymVal)) {
          entryPointSymVal = _.uniqBy(entryPointSymVal, (value: any) => value.ast.fdef)
        } else {
          entryPointSymVal = [entryPointSymVal]
        }

        const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        entryPoint.scopeVal = entryPointSymVal[0].parent
        entryPoint.argValues = []
        entryPoint.functionName = entrypoint.functionName
        entryPoint.filePath = entrypoint.filePath
        entryPoint.attribute = entrypoint.attribute
        entryPoint.packageName = entrypoint.packageName
        entryPoint.entryPointSymVal = entryPointSymVal[0]
        analyzer.ruleEntrypoints.push(entryPoint)
      }
    }

    if (analyzer.typeResolver?.findClassHierarchy && !analyzer.classHierarchyMap) {
      analyzer.classHierarchyMap = analyzer.typeResolver.findClassHierarchy(analyzer, null)
    }

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      this.collectedDynamicRouteCount = 0
      // Only preload static signature entrypoints into ruleEntrypoints when no main() exists (e.g. library/handler-only packages).
      // When main() exists, dynamic route collection runs first and static signature fallback triggers after main() only if 0 routes were collected.
      const mainEntryPoints = GoEntryPoint.getMainEntryPoints(topScope.context.packages)
      if (_.isEmpty(mainEntryPoints)) {
        const fiberDefaultEntrypoints = FiberEntryPoint.getFiberDefaultEntrypoint(topScope.context.packages)
        if (!_.isEmpty(fiberDefaultEntrypoints)) {
          analyzer.ruleEntrypoints.push(...fiberDefaultEntrypoints)
        }
      }

      const { TaintSource, FuncCallArgTaintSource, FuncCallReturnValueTaintSource } =
        FiberEntryPoint.getFiberEntryPointAndSource()

      if (
        _.isEmpty(TaintSource) &&
        _.isEmpty(FuncCallArgTaintSource) &&
        _.isEmpty(FuncCallReturnValueTaintSource) &&
        _.isEmpty(TaintSourceRules) &&
        _.isEmpty(FuncCallArgTaintSourceRules) &&
        _.isEmpty(FuncCallReturnValueTaintSourceRules)
      ) {
        logger.info('[fiber-taint-checker]TaintSource are not found')
        return
      }

      if (!_.isEmpty(TaintSource)) {
        this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
        this.checkerRuleConfigContent.sources.TaintSource = this.checkerRuleConfigContent.sources.TaintSource || []
        this.checkerRuleConfigContent.sources.TaintSource = Array.isArray(this.checkerRuleConfigContent.sources.TaintSource)
          ? this.checkerRuleConfigContent.sources.TaintSource
          : [this.checkerRuleConfigContent.sources.TaintSource]
        this.checkerRuleConfigContent.sources.TaintSource.push(...TaintSource)
      }

      if (!_.isEmpty(FuncCallArgTaintSource)) {
        this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
        this.checkerRuleConfigContent.sources.FuncCallArgTaintSource =
          this.checkerRuleConfigContent.sources.FuncCallArgTaintSource || []
        this.checkerRuleConfigContent.sources.FuncCallArgTaintSource = Array.isArray(
          this.checkerRuleConfigContent.sources.FuncCallArgTaintSource
        )
          ? this.checkerRuleConfigContent.sources.FuncCallArgTaintSource
          : [this.checkerRuleConfigContent.sources.FuncCallArgTaintSource]
        this.checkerRuleConfigContent.sources.FuncCallArgTaintSource.push(...FuncCallArgTaintSource)
      }

      if (!_.isEmpty(FuncCallReturnValueTaintSource)) {
        this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
        this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource =
          this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource || []
        this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource = Array.isArray(
          this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource
        )
          ? this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource
          : [this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource]
        this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource.push(...FuncCallReturnValueTaintSource)
      }
    }
  }

  /**
   * Ensure built-in Fiber sinks (and fallback Go sinks when rule_config lacks taint_flow_fiber_input) are loaded.
   */
  private ensureFiberSinkRules(): void {
    if (this.fiberSinksInitialized) return
    this.fiberSinksInitialized = true

    this.checkerRuleConfigContent.sinks = this.checkerRuleConfigContent.sinks || {}
    const existingSinks: any[] = Array.isArray(this.checkerRuleConfigContent.sinks.FuncCallTaintSink)
      ? this.checkerRuleConfigContent.sinks.FuncCallTaintSink
      : []

    if (existingSinks.length === 0) {
      const rules = BasicRuleHandler.getRules()
      if (Array.isArray(rules)) {
        const fallbackSinks = rules
          .filter((rule: { checkerIds?: string[] | string }) => {
            const ids = Array.isArray(rule.checkerIds) ? rule.checkerIds : [rule.checkerIds]
            return ids.some((id) => typeof id === 'string' && GO_RULE_FALLBACK_CHECKER_IDS.has(id))
          })
          .flatMap((rule: { sinks?: { FuncCallTaintSink?: any[] } }) => rule.sinks?.FuncCallTaintSink ?? [])
        existingSinks.push(...fallbackSinks)
      }
    }

    const existingKeys = new Set(
      existingSinks.map((s: any) => `${s.calleeType || ''}|${s.fsig || ''}|${s.attribute || ''}`)
    )
    for (const sink of FiberEntryPoint.getFiberDefaultSinks()) {
      const key = `${sink.calleeType}|${sink.fsig}|${sink.attribute}`
      if (!existingKeys.has(key)) {
        existingKeys.add(key)
        existingSinks.push(sink)
      }
    }

    this.checkerRuleConfigContent.sinks.FuncCallTaintSink = existingSinks
  }

  /**
   * FunctionCallBefore trigger:
   * 1. Match standard + Fiber sinks
   * 2. Match context-sensitive Fiber HTML Content-Type XSS sinks (SendString / Send / WriteString / Write)
   * 3. Collect Fiber routes, groups, sub-router callbacks, and middlewares
   *
   * Note: Out-parameter parser sources (`BodyParser`, `QueryParser`, `Bind().*`, etc.) are injected
   * in `triggerAtFunctionCallAfter` so all checkers finish sink checks before out-parameters are tainted.
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any) {
    const { fclos, callInfo } = info
    const calleeObject = fclos?.object
    const argvalues = getLegacyArgValues(callInfo)

    this.checkByNameAndClassMatch(node, fclos, callInfo, scope, state, analyzer)
    this.checkFiberHtmlXssSink(node, fclos, callInfo, scope, state)

    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    this.collectRouteRegistry(node, calleeObject, argvalues, scope, state, analyzer)
  }

  /**
   * Propagate taint into struct fields for Fiber parser calls (`c.BodyParser(&req)`, `c.Bind().Body(&req)`, etc.),
   * ensuring fields already materialized on `req := &MyReq{}` or `var req MyReq` carry `GO_INPUT`.
   */
  private propagateFiberParserStructFields(
    analyzer: any,
    scope: any,
    state: any,
    node: any,
    calleeObject: any,
    argvalues: any[]
  ): void {
    if (!BasicRuleHandler.getPreprocessReady()) return
    if (!node?.callee || node.callee.type !== 'MemberAccess' || !Array.isArray(argvalues) || argvalues.length === 0) return

    const methodName = node.callee.property?.name
    if (!methodName) return

    const isCtxParser = FIBER_PARSER_METHODS.has(methodName) && FiberEntryPoint.isFiberCtxValue(calleeObject)
    const isBindParser = FIBER_BIND_METHODS.has(methodName) && FiberEntryPoint.isFiberBindValue(calleeObject)
    if (!isCtxParser && !isBindParser) return

    const target = argvalues[0]
    if (!target) return
    const targets = target.vtype === 'union' && Array.isArray(target.value) ? target.value : [target]

    for (const item of targets) {
      if (!item || typeof item !== 'object') continue
      IntroduceTaint.markTaintSource(item, { path: node, kind: TAINT_TAG_NAME_FIBER })

      // Propagate to already-created member values on the struct instance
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
      for (const key of memberKeys) {
        const fieldVal = item.members?.get?.(key) ?? item.value?.[key] ?? item._field?.[key]
        if (fieldVal && typeof fieldVal === 'object' && fieldVal.taint) {
          IntroduceTaint.markTaintSource(fieldVal, { path: node, kind: TAINT_TAG_NAME_FIBER })
        }
      }

      // Also materialize declared struct fields from ClassDefinition if known so reads of untagged/uninitialized fields inherit taint
      if (
        typeof analyzer?._extractTypeName === 'function' &&
        typeof analyzer?._resolveClassDefByTypeNameInScope === 'function' &&
        typeof analyzer?._getClassDefBodyStmts === 'function'
      ) {
        const typeName =
          analyzer._extractTypeName(item.rtype) ||
          analyzer._extractTypeName(item.definiteType) ||
          analyzer._extractTypeName(item._meta?.type)
        if (typeName) {
          const classDef = analyzer._resolveClassDefByTypeNameInScope(scope, typeName, state)
          const stmts = classDef ? analyzer._getClassDefBodyStmts(classDef) : null
          if (Array.isArray(stmts)) {
            for (const stmt of stmts) {
              if (stmt?.type !== 'VariableDeclaration' || !stmt.id?.name) continue
              const fieldName = stmt.id.name
              let fieldVal = item.members?.get?.(fieldName) ?? item.value?.[fieldName] ?? item._field?.[fieldName]
              if (!fieldVal) {
                fieldVal = new PrimitiveValue(
                  scope.qid,
                  fieldName,
                  undefined,
                  null,
                  'Identifier',
                  stmt.loc,
                  stmt
                )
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
                IntroduceTaint.markTaintSource(fieldVal, { path: node, kind: TAINT_TAG_NAME_FIBER })
              }
            }
          }
        }
      }
    }
  }

  /**
   * Collect Fiber route registrations, middlewares, groups, and execute `app.Route(prefix, fn)` callbacks.
   */
  collectRouteRegistry(callExpNode: any, calleeObject: any, argValues: any[], scope: any, state: any, analyzer: any) {
    if (
      !callExpNode ||
      !callExpNode.callee ||
      callExpNode.callee.type !== 'MemberAccess' ||
      !callExpNode.loc ||
      !calleeObject ||
      !argValues ||
      argValues.length <= 0
    ) {
      return
    }
    const collected = FiberEntryPoint.collectRouteRegistry(callExpNode, calleeObject, argValues, scope)
    if (!collected) return

    for (const routeFClos of collected.routeFCloses) {
      const entryPoint = completeEntryPoint(routeFClos)
      analyzer.entryPoints.push(entryPoint)
      this.collectedDynamicRouteCount++
    }

    // Execute app.Route(prefix, func(router fiber.Router) { ... }) with a synthetic fiber.Router
    for (const cbFclos of collected.subRouterCallbacks) {
      const syntheticRouter = new SymbolValue(scope.qid, {
        sid: '<fiber_subrouter>',
        qid: `${calleeObject.qid || scope.qid}.Route()`,
        ast: callExpNode,
      })
      FiberEntryPoint.markAsFiberRouterValue(syntheticRouter)
      try {
        const cbCallInfo = {
          callArgs: analyzer.buildCallArgs(callExpNode, [syntheticRouter], cbFclos),
        }
        analyzer.executeCall(callExpNode, cbFclos, state, scope, cbCallInfo)
      } catch (e) {
        logger.debug('[fiber-taint-checker] sub-router callback execution failed: %s', String(e))
      }
    }
  }

  /**
   * FunctionCallAfter trigger:
   * 1. Propagate `fiber.Router` rtype for router chaining (`app.Group`, `api.Group`, `app.Route`, `app.Get`, etc.)
   * 2. Introduce Fiber out-parameter parser taint sources (`c.BodyParser(&req)`, `c.Bind().Body(&req)`, etc.)
   * 3. Introduce Fiber return-value taint sources (`c.Query`, `c.Params`, `c.Body`, etc.)
   * 4. Handle Fiber v3 package-level generic helpers (`fiber.Query[T](c, "q")`, `fiber.Params[T](c, "id")`)
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    const { fclos, ret, callInfo } = info
    const calleeObject = fclos?.object
    const argvalues = getLegacyArgValues(callInfo)

    // Propagate fiber.Router rtype onto return value of Group/Route/Use/Get/Post/... for chaining & sub-groups
    if (
      ret &&
      node?.callee?.type === 'MemberAccess' &&
      FiberEntryPoint.FIBER_ROUTER_CHAIN_METHODS.has(node.callee.property?.name) &&
      FiberEntryPoint.isFiberRouteRegistrar(calleeObject)
    ) {
      FiberEntryPoint.markAsFiberRouterValue(ret)
    }

    // Introduce out-parameter parser taint after all checkers have run sink matching in triggerAtFunctionCallBefore
    const funcCallArgTaintSource = this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(calleeObject, node, callInfo, funcCallArgTaintSource, fclos)
    this.propagateFiberParserStructFields(analyzer, scope, state, node, calleeObject, argvalues)

    const funcCallReturnValueTaintSource = this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource
    IntroduceTaint.introduceTaintAtFuncCallReturnValue(fclos, node, ret, funcCallReturnValueTaintSource)

    // Fiber v3 package-level generic helpers: fiber.Query[T](c, "key"), fiber.Params[T](c, "id")
    if (ret && !ret.taint?.hasTags?.() && BasicRuleHandler.getPreprocessReady()) {
      if (argvalues.length >= 2 && FiberEntryPoint.isFiberCtxValue(argvalues[0])) {
        const calleePrinted = AstUtil.prettyPrint(node?.callee)
        const fclosQid = typeof fclos?.qid === 'string' ? fclos.qid : ''
        const methodMatch = /(?:^|[./])fiber(?:\[[^\]]*\])?\.(\w+)/.exec(calleePrinted) ||
          /github\.com\/gofiber\/fiber(?:\/v[23])?\.(\w+)/.exec(fclosQid)
        const fnName = methodMatch?.[1]
        if (fnName && FIBER_V3_GENERIC_SOURCE_FUNCS.has(fnName)) {
          IntroduceTaint.markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME_FIBER, replaceInheritedSource: true })
        }
      }
    }
  }

  /**
   * Clear route registration deduplication state after main finishes.
   * If dynamic route collection found 0 Fiber routes during main (e.g. CLI wrapper / DI container),
   * fall back to static *fiber.Ctx / fiber.Ctx handler signature scan.
   */
  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (info?.entryPoint?.functionName === 'main') {
      FiberEntryPoint.clearProcessedRouteRegistry()
      if (Config.entryPointMode !== 'ONLY_CUSTOM' && this.collectedDynamicRouteCount === 0) {
        const { topScope } = analyzer
        const fallbackEntrypoints = FiberEntryPoint.getFiberDefaultEntrypoint(topScope.context.packages)
        if (!_.isEmpty(fallbackEntrypoints)) {
          analyzer.entryPoints.push(...fallbackEntrypoints)
          logger.info(
            '[fiber-taint-checker] route auto-collection found 0 Fiber routes after main, fallback to fiber.Ctx signature scan: %d entrypoints',
            fallbackEntrypoints.length
          )
        }
      }
    }
  }

  /**
   * Context-sensitive XSS sink check for Fiber `c.SendString`, `c.Send`, `c.WriteString`, `c.Write`:
   * Only flags XSS when an HTML Content-Type was set on the same `*fiber.Ctx` / `fiber.Ctx`
   * (e.g., via `c.Set("Content-Type", "text/html")`, `c.Set(fiber.HeaderContentType, fiber.MIMETextHTML)`, or `c.Type("html")`).
   */
  private checkFiberHtmlXssSink(node: any, fclos: any, callInfo: CallInfo | undefined, scope: any, state?: any) {
    if (!fclos || !callInfo || node?.callee?.type !== 'MemberAccess') return
    const methodName = node.callee.property?.name
    if (!methodName || !FIBER_HTML_XSS_SINK_METHODS.has(methodName)) return

    const calleeObject = fclos.object
    if (!FiberEntryPoint.isFiberCtxValue(calleeObject)) return
    if (calleeObject?.misc_?.fiberHtmlContentType !== true) return

    const argvalues = getLegacyArgValues(callInfo)
    if (!Array.isArray(argvalues) || argvalues.length === 0) return

    const ndResults = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      [argvalues[0]],
      scope,
      TAINT_TAG_NAME_FIBER,
      true,
      []
    )
    if (!ndResults || ndResults.length === 0) return

    const ruleName = `${methodName}\nSINK Attribute: GoFiberXSS`
    for (const item of ndResults) {
      const taintFlowFinding = this.buildTaintFinding(
        this.getCheckerId(),
        this.desc,
        node,
        item.nd,
        fclos,
        TAINT_TAG_NAME_FIBER,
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
   * Standard sink check iterating all matching sink rules.
   */
  checkByNameAndClassMatch(
    node: any,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state?: any,
    analyzer?: any
  ) {
    if (fclos === undefined) return
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink
    if (!rules || !callInfo) return

    const matchedRules = matchSinkAtFuncCallWithCalleeType(node, fclos, rules, scope, callInfo, analyzer)
    if (!matchedRules || matchedRules.length === 0) return

    for (const rule of matchedRules) {
      const args = BasicRuleHandler.prepareArgs(callInfo, fclos, rule)
      const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
      const ndResultWithMatchedSanitizerTagsArray = SanitizerChecker.findTagAndMatchedSanitizer(
        node,
        fclos,
        args,
        scope,
        TAINT_TAG_NAME_FIBER,
        true,
        sanitizers
      )
      if (!ndResultWithMatchedSanitizerTagsArray || ndResultWithMatchedSanitizerTagsArray.length === 0) continue

      let ruleProducedFinding = false
      for (const ndResultWithMatchedSanitizerTags of ndResultWithMatchedSanitizerTagsArray) {
        const { nd, matchedSanitizerTags } = ndResultWithMatchedSanitizerTags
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
          TAINT_TAG_NAME_FIBER,
          ruleName,
          matchedSanitizerTags,
          state?.callstack,
          state?.callsites
        )
        if (!TaintOutputStrategy.isNewFinding(this.resultManager, taintFlowFinding)) continue
        this.resultManager.newFinding(taintFlowFinding, TaintOutputStrategy.outputStrategyId)
        ruleProducedFinding = true
      }
      if (ruleProducedFinding) return true
    }
  }
}

module.exports = FiberTaintChecker
