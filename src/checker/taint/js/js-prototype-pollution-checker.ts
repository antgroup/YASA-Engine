import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { inspectPollutionModule, ppFile, ppLocation, type PollutionModule } from './prototype-pollution-model'
const JsTaintChecker = require('./js-taint-checker')
const Source = require('../common-kit/source-util')
const JsSource = require('./source-util-for-egg')
const Rules = require('../../common/rules-basic-handler')
const { matchSinkAtFuncCall } = require('../common-kit/sink-util')
const Output = require('../../common/output/taint-output-strategy')
const Current = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const Config = require('../../../config')
const TAG = 'JS_INPUT'

/** CWE-1321: dangerous traversal requires tainted keys, not merely a tainted RHS. */
class JsPrototypePollutionChecker extends JsTaintChecker {
  modules = new Map<string, PollutionModule>()
  nodes = new Map<string, any>()
  reported = new Set<string>()
  reading = new Set<string>()
  traversed = new Map<string, any>()

  constructor(resultManager: any) { super(resultManager, 'taint_flow_js_prototype_pollution') }

  enabled(): boolean { return ['JavaScriptAnalyzer', 'EggAnalyzer'].includes(Config.analyzer) }

  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (!this.enabled()) return
    for (const [file, lines] of analyzer.sourceCodeCache || []) {
      if (!/\.[cm]?[jt]sx?$/.test(file)) continue
      this.modules.set(ppFile(file), inspectPollutionModule(Array.isArray(lines) ? lines.join('\n') : lines))
    }
    const seen = new Set<any>()
    const visit = (n: any) => {
      if (!n || typeof n !== 'object' || seen.has(n)) return
      seen.add(n)
      if (n.type && n.loc?.sourcefile) this.nodes.set(`${ppFile(n.loc.sourcefile)}:${ppLocation(n)}`, n)
      for (const key of Object.keys(n)) if (!['parent','loc','_meta'].includes(key)) {
        const child = n[key]
        if (Array.isArray(child)) child.forEach(visit)
        else if (child && typeof child === 'object') visit(child)
      }
    }
    for (const value of analyzer.symbolTable.getMap().values()) visit(value?.ast?.node)
    // Reuse custom, callgraph and file entrypoints and existing scoped JS sources.
    this.prepareEntryPoints(analyzer, analyzer.topScope, analyzer.fileManager)
    if (Config.entryPointMode !== 'SELF_COLLECT') {
      for (const rule of this.checkerRuleConfigContent.entrypoints || []) {
        for (const value of analyzer.symbolTable.getMap().values()) {
          const def = value?.ast?.node
          if (value?.vtype !== 'fclos' || def?.id?.name !== rule.functionName || !ppFile(def?.loc?.sourcefile || '').endsWith('/' + ppFile(rule.filePath).replace(/^\/+/, ''))) continue
          if (this.entryPoints.some((ep:any)=>ep.entryPointSymVal === value)) continue
          const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
          Object.assign(ep, { scopeVal: value.parent, entryPointSymVal: value, filePath: def.loc.sourcefile, functionName: rule.functionName, attribute: rule.attribute })
          this.entryPoints.push(ep)
        }
      }
    }
    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const existing = new Set(this.entryPoints.map((ep: any) => this.functionKey(ep.entryPointSymVal?.ast?.node)))
      for (const value of analyzer.symbolTable.getMap().values()) {
        const def = value?.ast?.node
        const model = this.modules.get(ppFile(def?.loc?.sourcefile || ''))
        const evidence = model?.functions.get(ppLocation(def))
        const key = this.functionKey(def)
        if (value?.vtype !== 'fclos' || !evidence || existing.has(key)) continue
        const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        Object.assign(ep, { scopeVal: value.parent, entryPointSymVal: value, filePath: def.loc.sourcefile,
          functionName: evidence.name, attribute: 'JavaScriptPublicBoundary' })
        this.entryPoints.push(ep)
        existing.add(key)
      }
    }
    this.entryPoints = [...new Map(this.entryPoints.map((ep:any)=>[`${ep.type}:${this.functionKey(ep.entryPointSymVal?.ast?.node)}`,ep])).values()]
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAG, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAG, this.checkerRuleConfigContent)
  }

  functionKey(node: any): string { return `${ppFile(node?.loc?.sourcefile || '')}:${ppLocation(node)}` }

  triggerAtSymbolInterpretOfEntryPointBefore(analyzer: any) {
    if (!this.enabled()) return
    this.reported.clear()
    this.traversed.clear()
    const ep = Current.getCurrentEntryPoint()
    const def = ep?.entryPointSymVal?.ast?.node
    const evidence = this.modules.get(ppFile(def?.loc?.sourcefile || ''))?.functions.get(ppLocation(def))
    if (!evidence || Config.entryPointMode === 'ONLY_CUSTOM') return
    const state = analyzer.initState(ep.entryPointSymVal)
    for (const index of evidence.indexes) {
      const id = def.parameters[index]?.id
      if (!id) continue
      const value = analyzer.processInstruction(ep.entryPointSymVal, id, state)
      if (value?.taint) Source.markTaintSource(value, { path: id, kind: TAG })
    }
  }

  triggerAtIdentifier(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (!this.enabled() || !Rules.getPreprocessReady()) return
    Source.introduceTaintAtIdentifier(analyzer, scope, node, info.res, this.sourceScope.value)
    const file = ppFile(node.loc?.sourcefile || '')
    const model = this.modules.get(file)
    const epDef = Current.getCurrentEntryPoint()?.entryPointSymVal?.ast?.node
    const evidence = this.modules.get(ppFile(epDef?.loc?.sourcefile || ''))?.functions.get(ppLocation(epDef))
    if (file === ppFile(epDef?.loc?.sourcefile || '') && evidence?.references.has(ppLocation(node)) && Config.entryPointMode !== 'ONLY_CUSTOM'
      && info.res?.taint && !info.res.taint.containsTag(TAG)) Source.markTaintSource(info.res, { path: node, kind: TAG })
    const origin = model?.keyOrigins.get(ppLocation(node))
    const originNode = origin && this.nodes.get(`${file}:${origin}`)
    const key = `${file}:${ppLocation(node)}`
    if (!originNode || this.reading.has(key)) return
    this.reading.add(key)
    try {
      const value = analyzer.processInstruction(scope, originNode, state)
      if (value?.taint?.containsTag(TAG) && info.res?.taint) { info.res.taint.addTag(TAG); info.res.taint.inheritTracesFrom(value.taint) }
    } finally { this.reading.delete(key) }
  }

  triggerAtMemberAccess(_analyzer: any, _scope: any, node: any, _state: any, info: any) {
    if (this.enabled() && info.res) JsSource.introduceTaintAtMemberAccess(info.res, this.sourceScope.value, node)
  }

  traversalKey(analyzer: any, scope: any, id: any): string {
    const definition = analyzer.getDefScope(scope, id) || scope
    return `${definition?.qid}:${id?.name}`
  }

  recordTraversal(analyzer: any, scope: any, left: any, right: any, state: any) {
    if (left?.type !== 'Identifier') return
    const key = this.traversalKey(analyzer, scope, left)
    if (right?.type === 'MemberAccess' && right.computed) {
      const value = analyzer.processInstruction(scope, right.property, state)
      if (value?.taint?.containsTag(TAG)) { this.traversed.set(key, value); return }
    }
    this.traversed.delete(key)
  }

  triggerAtVariableDeclaration(analyzer: any, scope: any, node: any, state: any) {
    if (this.enabled() && Rules.getPreprocessReady()) this.recordTraversal(analyzer, scope, node.id, node.init, state)
  }

  triggerAtAssignment(analyzer: any, scope: any, node: any, state: any, _info: any) {
    if (!this.enabled() || !Rules.getPreprocessReady()) return
    this.recordTraversal(analyzer, scope, node.left, node.right, state)
    if (node.left?.type !== 'MemberAccess' || node.left.computed !== true) return
    const file = ppFile(node.loc?.sourcefile || '')
    const plan = this.modules.get(file)?.writes.get(ppLocation(node))
    if (!plan || plan.safeTarget || plan.guarded || (!plan.traversal && plan.keys.length < 2)) return
    const keys: any[] = []
    let left = node.left
    while (left?.type === 'MemberAccess') {
      if (left.computed) keys.unshift(left.property)
      left = left.object
    }
    const values = keys.map(key => {
      const value = analyzer.processInstruction(scope, key, state)
      const origin = this.modules.get(file)?.keyOrigins.get(ppLocation(key))
      const sourceNode = origin && this.nodes.get(`${file}:${origin}`)
      if (!value?.taint?.containsTag(TAG) && sourceNode) {
        const source = analyzer.processInstruction(scope, sourceNode, state)
        if (source?.taint?.containsTag(TAG) && value?.taint) { value.taint.addTag(TAG); value.taint.inheritTracesFrom(source.taint) }
      }
      return value
    })
    if (values.length !== plan.keys.length || !values.length) return
    if (values.length >= 2) {
      if (!values.every(v => v?.taint?.containsTag(TAG))) return
      this.emit(node, values[values.length - 1], scope, state, 'computed-property-traversal')
    } else {
      const source = values[0]?.taint?.containsTag(TAG) ? values[0] : this.traversed.get(this.traversalKey(analyzer, scope, left))
      if (source?.taint?.containsTag(TAG)) this.emit(node, source, scope, state, 'computed-property-traversal')
    }
  }

  triggerAtFunctionDefinition(_analyzer: any, _scope: any, _node: any, _state: any, info: any) {
    if (this.enabled()) require('../../../util/common-util').fillSourceScope(info.fclos, this.sourceScope)
  }

  triggerAtFunctionCallAfter(_analyzer: any, _scope: any, node: any, _state: any, info: any) {
    if (this.enabled()) Source.introduceTaintAtFuncCallReturnValue(info.fclos, node, info.ret, this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource)
  }

  triggerAtFunctionCallBefore(_analyzer: any, scope: any, node: any, state: any, info: any) {
    if (!this.enabled() || !Rules.getPreprocessReady()) return
    if (this.modules.get(ppFile(node.loc?.sourcefile || ''))?.safeCalls.has(ppLocation(node))) return
    const canonical = this.modules.get(ppFile(node.loc?.sourcefile || ''))?.canonicalCalls.get(ppLocation(node))
    let matchNode = node
    if (canonical) {
      const parts = canonical.split('.')
      let callee: any = { type: 'Identifier', name: parts.shift() }
      for (const name of parts) callee = { type: 'MemberAccess', object: callee, property: { type: 'Identifier', name } }
      matchNode = { ...node, callee }
    }
    const rules = matchSinkAtFuncCall(matchNode, info.fclos, this.checkerRuleConfigContent.sinks?.FuncCallTaintSink || [], info.callInfo)
    for (const rule of rules) {
      if (rule.fsig === 'extend' && node.arguments?.[0]?.value !== true) continue
      // Deep merge source arguments start at 1; extend(true,target,...) starts at 2.
      const start = rule.fsig === 'extend' ? 2 : 1
      const selectedRule = /(?:^|\.)set$/.test(rule.fsig) ? { ...rule, args: ['1'] }
        : { ...rule, args: (node.arguments || []).map((_x: any, i: number) => String(i)).slice(start) }
      for (const value of Rules.prepareArgs(info.callInfo as CallInfo, info.fclos, selectedRule)) {
        if (value?.taint?.containsTag(TAG)) { this.emit(node, value, info.fclos, state, rule.fsig); break }
      }
    }
  }

  verifyCallstackEdgeInvariant(finding: any): boolean {
    // File entrypoints have no function frames. The base SOURCE/SINK and owner
    // checks still apply; its function-edge count cannot describe this case.
    if (Current.getCurrentEntryPoint()?.type === Constant.ENGIN_START_FILE_BEGIN
      && Array.isArray(finding.callstack) && finding.callstack.length === 0) return true
    return super.verifyCallstackEdgeInvariant(finding)
  }

  emit(node: any, value: any, fclos: any, state: any, sink: string) {
    const key = `${this.functionKey(node)}:${sink}`
    if (this.reported.has(key)) return
    const finding = this.buildTaintFinding(this.getCheckerId(), this.desc, node, value, fclos, TAG,
      `${sink}\nSINK Attribute: JavaScriptPrototypePollution,CWE-1321`, [], state?.callstack || [], state?.callsites)
    if (finding && Output.isNewFinding(this.resultManager, finding)) {
      this.resultManager.newFinding(finding, Output.outputStrategyId)
      this.reported.add(key)
    }
  }
}
module.exports = JsPrototypePollutionChecker
