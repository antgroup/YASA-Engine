import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { JavaZipSlipGuards, zipNodeKey, type ZipNode } from './java-zip-slip-guards'

const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const Source = require('../common-kit/source-util')
const Rules = require('../../common/rules-basic-handler')
const Sanitizer = require('../../sanitizer/sanitizer-checker')
const Output = require('../../common/output/taint-output-strategy')
const { matchSinkAtFuncCallWithCalleeType, addMatchedSinkCount } = require('../common-kit/sink-util')
const { getOrBuildCallInfo } = require('../common-kit/call-info-util')
const FindingUtil = require('../../../util/finding-util')
const SourceLine = require('../../../engine/analyzer/common/source-line')
const AstUtil = require('../../../util/ast-util')
const Config = require('../../../config')
const FullCallGraph = require('../../common/full-callgraph-file-entrypoint')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const DEFAULT_RULES = require('../../../../resource/example-rule-config/rule_config_java_zip_slip.json')[0]

const CHECKER_ID = 'taint_flow_java_zip_slip'
const TAG = 'JAVA_ZIP_ENTRY_INPUT'
interface ArgumentGuard { sources: Set<string>; protected: Set<string> }
interface CallGuard { method: string; args: ArgumentGuard[] }

/** Archive names are sources; path construction propagates taint, and only filesystem writes are sinks. */
class JavaZipSlipChecker extends JavaTaintAbstractChecker {
  private readonly plans = new Map<string, JavaZipSlipGuards>()
  private readonly sourceCalls = new Set<string>()
  private readonly callGuards = new Map<string, CallGuard>()

  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID)
    this.entryPoints = []
    // A direct --checkerIds scan has the same built-in write rules as the optional pack.
    this.checkerRuleConfigContent.sinks ??= JSON.parse(JSON.stringify(DEFAULT_RULES.sinks))
  }

  private registerMethod(method: ZipNode): JavaZipSlipGuards {
    const key = zipNodeKey(method)
    let plan = this.plans.get(key)
    if (!plan) {
      plan = new JavaZipSlipGuards(method)
      this.plans.set(key, plan)
      plan.sources.forEach((source) => this.sourceCalls.add(source))
    }
    return plan
  }

  private planFor(node: ZipNode): JavaZipSlipGuards | undefined {
    const visited = new Set<ZipNode>()
    for (let current: ZipNode | undefined = node; current && !visited.has(current); current = current.parent) {
      if (current.type === 'FunctionDefinition') return this.registerMethod(current)
      visited.add(current)
    }
    return undefined
  }

  prepareEntryPoints(analyzer: any, topScope: any): void {
    // JavaAnalyzer normally runs this prepass after checker startup. Run it before utility collection
    // so our import-aware library facts participate in its unchanged reachability pruning.
    if (analyzer.typeResolver) FullCallGraph.makeFullCallGraphByType(analyzer, analyzer.typeResolver)
    else FullCallGraph.makeFullCallGraph(analyzer)
    const methods: Array<{ closure: any; method: ZipNode; plan: JavaZipSlipGuards }> = []
    for (const closure of Object.values(analyzer.funcSymbolTable ?? {}) as any[]) {
      const nodes = [closure.ast?.node, ...(closure.overloaded ?? [])]
      for (const method of new Set<ZipNode>(nodes.filter((n) => n?.type === 'FunctionDefinition'))) {
        methods.push({ closure, method, plan: this.registerMethod(method) })
      }
    }

    if (Config.entryPointMode !== 'SELF_COLLECT') {
      for (const entrypoint of this.checkerRuleConfigContent.entrypoints ?? []) {
        if (typeof entrypoint.packageName !== 'string') continue
        const suffix = `${entrypoint.packageName.replace(/^\./, '')}.${entrypoint.functionName}`
        for (const { closure, method } of methods) {
          const qid = closure.logicalQid ?? closure.qid ?? ''
          if (!(qid === suffix || qid.endsWith(`.${suffix}`))) continue
          const file = String(method.loc?.sourcefile ?? '').replace(/\\/g, '/')
          const configured = String(entrypoint.filePath ?? '').replace(/\\/g, '/')
          if (configured && !(file === configured || file.endsWith(`/${configured.replace(/^\//, '')}`))) continue
          if (!this.matchEntrypointFunction(method, entrypoint)) continue
          const entry = new EntryPoint(Constant.ENGIN_START_FUNCALL)
          Object.assign(entry, entrypoint, { scopeVal: closure.parent, argValues: [], entryPointSymVal: this.resolveOverloadedEntryPoint(closure, entrypoint) })
          this.entryPoints.push(entry)
        }
      }
    }
    if (Config.entryPointMode === 'ONLY_CUSTOM') {
      this.enrichLibraryInvocations(analyzer)
      return
    }

    this.entryPoints.push(...FullCallGraph.getAllEntryPointsUsingCallGraph(analyzer.ainfo?.callgraph, analyzer))
    this.entryPoints.push(...FullCallGraph.getAllFileEntryPointsUsingFileManager(analyzer))
    this.enrichLibraryInvocations(analyzer)

    // Utilities can have incoming callgraph edges and no main/controller. Do not depend on graph roots.
    for (const { closure, method, plan } of methods) {
      if (!plan.sources.size || method.modifiers?.includes('private')) continue
      const entry = new EntryPoint(Constant.ENGIN_START_FUNCALL)
      entry.scopeVal = closure.parent
      entry.argValues = []
      entry.entryPointSymVal = this.resolveOverloadedEntryPoint(closure, {
        funcLocStart: method.loc?.start?.line, funcLocEnd: method.loc?.end?.line,
      })
      entry.filePath = method.loc?.sourcefile
      entry.functionName = method.id?.name
      this.entryPoints.push(entry)
    }
    const seen = new Set<string>()
    this.entryPoints = this.entryPoints.filter((entry: any) => {
      const key = zipNodeKey(entry.entryPointSymVal?.ast?.node)
      if (!key || seen.has(key)) return false
      seen.add(key)
      return true
    })
  }

  private enrichLibraryInvocations(analyzer: any): void {
    for (const closure of Object.values(analyzer.funcSymbolTable ?? {}) as any[]) {
      for (const invocations of closure.invocationMap?.values() ?? []) {
        for (const invocation of invocations) {
          const call = invocation.callSite
          if (!call) continue
          const callee = this.planFor(call)?.calleeInfo(call)
          // Supply precise imported API types to the existing reachability/pruning pass.
          if (callee && /^(java\.(io|nio\.file|util\.(zip|jar))\.|org\.apache\.commons\.(io|compress)\.)/.test(callee.owner)) {
            invocation.calleeType = callee.owner
            invocation.fsig = callee.method
          }
        }
      }
    }
  }

  triggerAtStartOfAnalyze(analyzer: any): void {
    this.prepareEntryPoints(analyzer, analyzer.topScope)
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAG, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAG, this.checkerRuleConfigContent)
  }

  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: ZipNode, state: any, info: any): void {
    Source.introduceFuncArgTaintByRuleConfig(info.fclos?.object, node, info.callInfo, this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource)
    const plan = this.planFor(node)
    const guards: ArgumentGuard[] = []
    for (const arg of info.callInfo?.callArgs?.args ?? []) {
      const flows = Sanitizer.findTagAndMatchedSanitizer(node, info.fclos, [arg.value], scope, TAG, true, [])
      const guard: ArgumentGuard = { sources: new Set(), protected: new Set() }
      for (const { nd } of flows) {
        const source = FindingUtil.getTrace(nd, TAG)?.find((step: any) => step.tag === 'SOURCE: ')?.node
        const key = zipNodeKey(source)
        guard.sources.add(key)
        if (plan?.protects(node, arg.index, source) || this.protectedByCaller(plan, node, arg.index, source, state)) guard.protected.add(key)
      }
      guards[arg.index] = guard
    }
    const target = info.fclos?.ast?.node
    if (target?.type === 'FunctionDefinition') this.callGuards.set(zipNodeKey(node), { method: zipNodeKey(target), args: guards })
    this.checkByNameAndClassMatch(node, info.fclos, info.callInfo, scope, state, info, analyzer)
  }

  triggerAtFunctionCallAfter(_analyzer: any, _scope: any, node: ZipNode, state: any, info: any): void {
    const plan = this.planFor(node)
    if (plan?.propagatesPath(node)) this.propagatePath(node, info)
    if (info.ret && this.sourceCalls.has(zipNodeKey(node))) {
      Source.markTaintSource(info.ret, { path: node, kind: TAG, replaceInheritedSource: true })
    }
  }

  triggerAtSymbolInterpretOfEntryPointBefore(): void { this.callGuards.clear() }

  private protectedByCaller(plan: JavaZipSlipGuards | undefined, node: ZipNode, index: number, source: ZipNode | undefined, state: any): boolean {
    if (!plan) return false
    const sourceKey = zipNodeKey(source)
    const dependencies = plan.parameterDependencies(node, index)
    for (const site of [...(state.callsites ?? [])].reverse() as any[]) {
      const call = this.callGuards.get(zipNodeKey({ type: 'CallExpression', loc: site.loc }))
      if (!call || call.method !== zipNodeKey(plan.method)) continue
      const relevant = [...dependencies].map((parameter) => call.args[parameter]).filter((arg) => arg?.sources.has(sourceKey))
      return relevant.length > 0 && relevant.every((arg) => arg.protected.has(sourceKey))
    }
    return false
  }

  triggerAtNewExprAfter(analyzer: any, scope: any, node: ZipNode, state: any, info: any): void {
    if (this.planFor(node)?.propagatesPath(node)) this.propagatePath(node, info)
    this.checkByNameAndClassMatch(node, info.fclos, getOrBuildCallInfo(info), scope, state, info, analyzer)
  }

  private propagatePath(node: ZipNode, info: any): void {
    const ret = info.ret
    if (!ret?.setMisc || !ret.taint) return
    const callInfo = getOrBuildCallInfo(info)
    const receiver = callInfo?.callArgs?.receiver ?? info.fclos?.getThisObj?.() ?? info.fclos?.object
    const donors = [receiver, ...(callInfo?.callArgs?.args.map((arg: any) => arg.value) ?? [])]
      .filter((v) => v && v !== ret && v.taint?.isTaintedRec)
      .map((v) => SourceLine.addSrcLineInfo(v, node, node.loc?.sourcefile, 'CALL: ', AstUtil.prettyPrint(node.callee)))
    if (!donors.length) return
    // Preserve separate paths through sanitized and raw arguments; do not union sanitizer tags on ret.
    ret.setMisc('buffer', donors)
    ret.taint.mergeFrom(donors)
  }

  checkByNameAndClassMatch(node: ZipNode, fclos: any, callInfo: CallInfo | undefined, scope: any, state: any, _info: any, analyzer: any): void {
    const effectiveCallInfo = callInfo ?? getOrBuildCallInfo(_info)
    const sinkRules = this.assembleFunctionCallSinkRule()
    const rules = matchSinkAtFuncCallWithCalleeType(node, fclos, sinkRules, scope, effectiveCallInfo, analyzer)
    const plan = this.planFor(node)
    for (const rule of sinkRules) {
      if (!rules.includes(rule) && plan?.matchesCallee(node, rule)) {
        rules.push(rule)
        addMatchedSinkCount(1)
      }
    }
    for (const rule of rules) {
      // Check each destination independently; e.g. Files.copy's input stream is not its destination.
      for (const position of rule.args ?? []) {
        if (!/^\d+$/.test(String(position))) continue
        const args = Rules.prepareArgs(effectiveCallInfo, fclos, { ...rule, args: [String(position)] })
        const sanitizers = Sanitizer.findSanitizerByIds(rule.sanitizerIds)
        const matches = Sanitizer.findTagAndMatchedSanitizer(node, fclos, args, scope, TAG, true, sanitizers)
        for (const { nd, matchedSanitizerTags } of matches ?? []) {
          if (matchedSanitizerTags.length) continue
          const trace = FindingUtil.getTrace(nd, TAG)
          const source = trace?.find((step: any) => step.tag === 'SOURCE: ')?.node
          if (plan?.protects(node, Number(position), source) || this.protectedByCaller(plan, node, Number(position), source, state)) continue
          const finding = this.buildTaintFinding(
            CHECKER_ID, 'Archive entry name reaches an unconfined filesystem write (CWE-22)',
            node, nd, fclos, TAG, `${rule.fsig}\nSINK Attribute: ${rule.attribute ?? 'JavaZipSlip,CWE-22'}`,
            matchedSanitizerTags, state.callstack, state.callsites,
          )
          if (finding && Output.isNewFinding(this.resultManager, finding)) this.resultManager.newFinding(finding, Output.outputStrategyId)
        }
      }
    }
  }
}

module.exports = JavaZipSlipChecker
