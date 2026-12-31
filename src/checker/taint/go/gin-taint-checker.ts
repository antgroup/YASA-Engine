import type { BaseAnalyzer } from '../../../engine/analyzer/common/base-analyzer'
import type { Scope, State, Value } from '../../../types/analyzer'
import type { Identifier } from '../../../types/uast'
import { getLegacyArgValues, type CallInfo } from '../../../engine/analyzer/common/call-args'

const _ = require('lodash')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const FileUtil = require('../../../util/file-util')
const CommonUtil = require('../../../util/common-util')
const { matchSinkAtFuncCallWithCalleeType } = require('../common-kit/sink-util')
const IntroduceTaint = require('../common-kit/source-util')
const GinEntryPoint = require('../../../engine/analyzer/golang/gin/entrypoint-collector/gin-default-entrypoint')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const completeEntryPoint = require('../common-kit/entry-points-util')
const AstUtil = require('../../../util/ast-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const Config = require('../../../config')
const TaintChecker = require('../taint-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const SourceLine = require('../../../engine/analyzer/common/source-line')
const logger = require('../../../util/logger')(__filename)

const TAINT_TAG_NAME_GIN = 'GO_INPUT'

/**
 * Gin taint_flow checker
 */
class GinTaintChecker extends TaintChecker {
  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_gin_input_inner')
  }

  /**
   * starter trigger
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any) {
    const { topScope } = analyzer
    this.prepareEntryPoints(analyzer, topScope)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_GIN, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_GIN, this.checkerRuleConfigContent)
  }

  /**
   * MemberAccess trigger
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any) {
    const taintSource = this.checkerRuleConfigContent.sources?.TaintSource

    IntroduceTaint.introduceTaintAtMemberAccess(info.res, node, scope, taintSource)
  }


  /**
   * Identifier trigger（识别自定义配置中的形参 / 局部变量 source）
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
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
   * set entry-points and taint-source from rule-config.json
   * for Gin application's taint check
   * @param analyzer
   * @param topScope
   */
  prepareEntryPoints(analyzer: any, topScope: any) {
    const { entrypoints: ruleConfigEntryPoints, sources: ruleConfigSources } = this.checkerRuleConfigContent || {}

    const {
      TaintSource: TaintSourceRules,
      FuncCallArgTaintSource: FuncCallArgTaintSourceRules,
      FuncCallReturnValueTaintSource: FuncCallReturnValueTaintSourceRules,
    } = ruleConfigSources || {}

    // 添加rule_config中的route入口
    if (!_.isEmpty(ruleConfigEntryPoints) && Config.entryPointMode !== 'SELF_COLLECT') {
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
              n?.ast?.node?.id.name === entrypoint.functionName,
            (node: any, prop: any) => prop === '_field',
            null,
            false
          )
        } else {
          entryPointSymVal = AstUtil.satisfy(
            topScope.context.packages,
            (n: any) =>
              n.vtype === 'fclos' &&
              FileUtil.extractAfterSubstring(n?.ast?.node?.loc?.sourcefile, Config.maindirPrefix) === entrypoint.filePath &&
              n?.ast?.node?.id.name === entrypoint.functionName,
            (node: any, prop: any) => prop === '_field',
            null,
            false
          )
        }
        if (_.isEmpty(entryPointSymVal)) {
          continue
        }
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

    // CHA fallback 依赖接口层级；自定义入口同样需要穿透 interface 调用。
    if (analyzer.typeResolver?.findClassHierarchy) {
      analyzer.classHierarchyMap = analyzer.typeResolver.findClassHierarchy(analyzer, null)
    }

    const { TaintSource, FuncCallArgTaintSource, FuncCallReturnValueTaintSource } =
      GinEntryPoint.getGinEntryPointAndSource(topScope.context.packages)
    const shouldLoadAllDefaultSources = Config.entryPointMode !== 'ONLY_CUSTOM'

    if (
      shouldLoadAllDefaultSources &&
      _.isEmpty(TaintSource) &&
      _.isEmpty(FuncCallArgTaintSource) &&
      _.isEmpty(FuncCallReturnValueTaintSource) &&
      _.isEmpty(TaintSourceRules) &&
      _.isEmpty(FuncCallArgTaintSourceRules) &&
      _.isEmpty(FuncCallReturnValueTaintSourceRules)
    ) {
      logger.info('[gin-taint-checker]TaintSource are not found')
      return
    }

    if (shouldLoadAllDefaultSources && !_.isEmpty(TaintSource)) {
      this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
      this.checkerRuleConfigContent.sources.TaintSource = this.checkerRuleConfigContent.sources.TaintSource || []
      this.checkerRuleConfigContent.sources.TaintSource = Array.isArray(
        this.checkerRuleConfigContent.sources.TaintSource
      )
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

    if (shouldLoadAllDefaultSources && !_.isEmpty(FuncCallReturnValueTaintSource)) {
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

  /**
   * FunctionDefinition trigger
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionDefinition(analyzer: any, scope: any, node: any, state: any, info: any) {
    CommonUtil.fillSourceScope(info.fclos, this.sourceScope)
  }

  /**
   * FunctionCall trigger
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any) {
    const { fclos, callInfo } = info
    const calleeObject = fclos.object
    this.checkByNameAndClassMatch(node, fclos, callInfo, scope, state, analyzer)
    const funcCallArgTaintSource = this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(calleeObject, node, callInfo, funcCallArgTaintSource, fclos)

    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    const argvalues = getLegacyArgValues(callInfo)
    this.collectRouteRegistry(node, calleeObject, argvalues, scope, analyzer)
  }

  /**
   * 路由entryPoint自采集
   * @param callExpNode
   * @param calleeObject
   * @param argValues
   * @param scope
   * @param analyzer
   */
  collectRouteRegistry(callExpNode: any, calleeObject: any, argValues: any, scope: any, analyzer: any) {
    if (
      !callExpNode ||
      !callExpNode.callee ||
      callExpNode.callee.type !== 'MemberAccess' ||
      !callExpNode.loc ||
      !calleeObject ||
      !argValues ||
      argValues.length <= 0
    )
      return null
    const routeFCloses = GinEntryPoint.collectRouteRegistry(callExpNode, calleeObject, argValues, scope)
    if (routeFCloses) {
      for (const routeFClos of routeFCloses) {
        const entryPoint = completeEntryPoint(routeFClos)
        analyzer.entryPoints.push(entryPoint)
      }
    }
  }

  /**
   * FunctionCallAfter trigger
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    const { fclos, ret } = info
    const funcCallReturnValueTaintSource = this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource

    IntroduceTaint.introduceTaintAtFuncCallReturnValue(fclos, node, ret, funcCallReturnValueTaintSource)
  }

  /**
   * 每次运行完main后清空hash
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (info?.entryPoint.functionName === 'main') {
      GinEntryPoint.clearProcessedRouteRegistry()
      // main 执行完后，检查是否有自动采集到的 gin 路由 entrypoint
      // 若无（CLI 框架回调链导致路由注册代码不可达），使用 *gin.Context 参数签名全局搜索作为 fallback
      const autoCollectedCount = analyzer.entryPoints.filter(
        (ep: any) => ep.functionName !== 'main'
      ).length
      if (autoCollectedCount === 0) {
        const { topScope } = analyzer
        const fallbackEntrypoints = GinEntryPoint.getGinDefaultEntrypoint(topScope.context.packages)
        if (!_.isEmpty(fallbackEntrypoints)) {
          analyzer.entryPoints.push(...fallbackEntrypoints)
          logger.info('[gin-taint-checker] route auto-collection found 0 routes after main, fallback to gin.Context signature scan: %d entrypoints', fallbackEntrypoints.length)
        }
      }
    }
  }

  /**
   * check if sink or not by name and class
   * @param node
   * @param fclos
   * @param argvalues
   * @param scope
   * @param state
   */
  checkByNameAndClassMatch(node: any, fclos: any, callInfo: CallInfo | undefined, scope: any, state?: any, analyzer?: any) {
    if (fclos === undefined) {
      return
    }
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink

    if (!rules || !callInfo) return
    const matchedRules = matchSinkAtFuncCallWithCalleeType(node, fclos, rules, scope, callInfo, analyzer)
    if (matchedRules.length === 0) return

    // 遍历所有匹配的 sink 规则，不同规则可能检查不同参数位置（vague calleeType 可能遮蔽 specific 规则）
    for (const rule of matchedRules) {
      const args = BasicRuleHandler.prepareArgs(callInfo, fclos, rule)
      const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
      const ndResultWithMatchedSanitizerTagsArray = SanitizerChecker.findTagAndMatchedSanitizer(
        node,
        fclos,
        args,
        scope,
        TAINT_TAG_NAME_GIN,
        true,
        sanitizers
      )
      if (!ndResultWithMatchedSanitizerTagsArray || ndResultWithMatchedSanitizerTagsArray.length === 0) continue
      let ruleProducedFinding = false
      for (const ndResultWithMatchedSanitizerTags of ndResultWithMatchedSanitizerTagsArray) {
        const { nd } = ndResultWithMatchedSanitizerTags
        const { matchedSanitizerTags } = ndResultWithMatchedSanitizerTags
        // sanitizer 匹配成功时跳过 finding（sanitizer 消毒生效，仅在 sink 规则配置了 sanitizerIds 时抑制）
        if (rule.sanitizerIds?.length > 0 && matchedSanitizerTags && matchedSanitizerTags.length > 0) continue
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
          TAINT_TAG_NAME_GIN,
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

module.exports = GinTaintChecker
