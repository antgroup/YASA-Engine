import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { collectNextjsEntryPoints, nextjsLocationKey, normalizeNextjsPath, type NextjsModule } from './nextjs-entrypoint-collector'
const TaintChecker = require('../taint-checker')
const Source = require('../common-kit/source-util')
const Rules = require('../../common/rules-basic-handler')
const { matchSinkAtFuncCall } = require('../common-kit/sink-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const CurrentEntryPoint = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')
const Config = require('../../../config')
const TAG = 'NEXTJS_INPUT'

class NextjsTaintChecker extends TaintChecker {
  entryPoints: any[] = []
  modules = new Map<string, NextjsModule>()
  reportedSinks = new Set<string>()

  constructor(resultManager: any) { super(resultManager, 'taint_flow_nextjs_input') }

  triggerAtStartOfAnalyze(analyzer: any) {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    const collected = collectNextjsEntryPoints(analyzer)
    this.modules = collected.modules
    this.entryPoints = collected.entryPoints
    if (Config.entryPointMode === 'ONLY_CUSTOM') {
      this.entryPoints = this.entryPoints.filter(ep => (this.checkerRuleConfigContent.entrypoints || []).some((rule: any) =>
        ep.filePath.replace(/\\/g, '/').endsWith(`/${rule.filePath.replace(/\\/g, '/').replace(/^\/+/, '')}`)
        && ep.functionName === rule.functionName))
    }
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForcheckerRuleConfigContent(TAG, this.checkerRuleConfigContent)
  }

  triggerAtSymbolInterpretOfEntryPointBefore(analyzer: any) {
    const ep = CurrentEntryPoint.getCurrentEntryPoint()
    if (ep?.framework !== 'nextjs') return
    this.reportedSinks.clear()
    const parameters = ep.entryPointSymVal?.ast?.node?.parameters || []
    const state = analyzer.initState(ep.entryPointSymVal)
    for (const index of ep.nextjsEvidence.parameterIndexes) {
      const parameter = parameters[index]
      if (!parameter?.id) continue
      const value = analyzer.processInstruction(ep.entryPointSymVal, parameter.id, state)
      if (value?.taint) Source.markTaintSource(value, { path: parameter.id, kind: TAG })
    }
  }

  triggerAtIdentifier(_analyzer: any, _scope: any, node: any, _state: any, info: any) {
    const ep = CurrentEntryPoint.getCurrentEntryPoint()
    if (ep?.framework !== 'nextjs' || !info.res?.taint) return
    if (normalizeNextjsPath(node.loc?.sourcefile || '') === normalizeNextjsPath(ep.filePath)
      && ep.nextjsEvidence.parameterReferences.has(nextjsLocationKey(node)) && !info.res.taint.containsTag(TAG)) {
      Source.markTaintSource(info.res, { path: node, kind: TAG })
    }
  }

  triggerAtMemberAccess(_analyzer: any, _scope: any, node: any, _state: any, info: any) {
    const ep = CurrentEntryPoint.getCurrentEntryPoint()
    if (ep?.framework !== 'nextjs' || !info.res?.taint?.getSanitizerTags().length) return
    let root = node.object
    while (root?.type === 'MemberAccess') root = root.object
    if (root?.type === 'Identifier' && normalizeNextjsPath(node.loc?.sourcefile || '') === normalizeNextjsPath(ep.filePath)
      && ep.nextjsEvidence.parameterReferences.has(nextjsLocationKey(root))) {
      // A new request read remains external input even if a previous return value
      // was sanitized and the evaluator has merged their symbolic values.
      info.res.taint.clear()
      Source.markTaintSource(info.res, { path: node, kind: TAG })
    }
  }

  triggerAtFunctionCallAfter(_analyzer: any, scope: any, node: any, state: any, info: any) {
    if (Config.analyzer !== 'JavaScriptAnalyzer' || !Rules.getPreprocessReady()) return
    const ep = CurrentEntryPoint.getCurrentEntryPoint()
    if (ep?.framework !== 'nextjs') return
    const metadata = this.modules.get(normalizeNextjsPath(node.loc?.sourcefile || ''))
    const { fclos, ret, callInfo } = info
    if (ret?.taint && metadata?.headerCalls.has(nextjsLocationKey(node))
      && this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource?.some((rule: any) => rule.fsig === metadata.canonicalCalls.get(nextjsLocationKey(node)))) {
      Source.markTaintSource(ret, { path: node, kind: TAG })
    }
    Source.introduceTaintAtFuncCallReturnValue(fclos, node, ret, this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource)
    // Direct --checkerIds use has the same sanitizer behavior as the checker pack.
    SanitizerChecker.checkAddOrDeleteFunctionCallSanitizer(SanitizerChecker.findAllSanitizers(), node, fclos, ret, callInfo, scope, state?.callstack)
  }

  triggerAtFunctionCallBefore(_analyzer: any, scope: any, node: any, state: any, info: any) {
    if (Config.analyzer !== 'JavaScriptAnalyzer' || CurrentEntryPoint.getCurrentEntryPoint()?.framework !== 'nextjs') return
    this.checkSinks(scope, node, state, info.fclos, info.callInfo)
  }

  checkSinks(scope: any, node: any, state: any, fclos: any, callInfo: CallInfo | undefined) {
    const metadata = this.modules.get(normalizeNextjsPath(node.loc?.sourcefile || ''))
    const canonical = metadata?.canonicalCalls.get(nextjsLocationKey(node))
    let matchNode = node
    if (canonical) {
      const parts = canonical.split('.')
      let callee: any = { type: 'Identifier', name: parts.shift() }
      for (const name of parts) callee = { type: 'MemberAccess', object: callee, property: { type: 'Identifier', name } }
      matchNode = { ...node, callee }
    }
    const rules = matchSinkAtFuncCall(matchNode, fclos, this.checkerRuleConfigContent.sinks?.FuncCallTaintSink || [], callInfo)
    for (const rule of rules) {
      const sinkKey = `${node.loc?.sourcefile}:${nextjsLocationKey(node)}:${rule.fsig}:${rule.attribute}`
      if (this.reportedSinks.has(sinkKey)) continue
      const args = Rules.prepareArgs(callInfo, fclos, rule)
      const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
      const results = SanitizerChecker.findTagAndMatchedSanitizer(node, fclos, args, scope, TAG, true, sanitizers)
      for (const { nd, matchedSanitizerTags } of results || []) {
        if (matchedSanitizerTags?.length) continue
        const name = `${rule.fsig}\nSINK Attribute: ${rule.attribute}`
        const finding = this.buildTaintFinding(this.getCheckerId(), this.desc, node, nd, fclos, TAG, name, [], state?.callstack, state?.callsites)
        if (finding && TaintOutputStrategy.isNewFinding(this.resultManager, finding)) {
          this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
          this.reportedSinks.add(sinkKey)
          break
        }
      }
    }
  }
}
module.exports = NextjsTaintChecker
