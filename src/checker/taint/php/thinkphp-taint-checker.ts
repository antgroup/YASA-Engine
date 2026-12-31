import { findThinkphpEntryPoints, phpName, resolveThinkphpName, thinkphpFile, thinkphpImports, thinkphpNodeKey, walkThinkphpAst } from '../../../engine/analyzer/php/thinkphp/entrypoint-collector/thinkphp-entrypoint'
const TaintChecker = require('../taint-checker')
const Source = require('../common-kit/source-util')
const Rules = require('../../common/rules-basic-handler')
const { matchSinkAtFuncCall, matchSinkAtFuncCallWithCalleeType } = require('../common-kit/sink-util')
const Sanitizer = require('../../sanitizer/sanitizer-checker')
const Output = require('../../common/output/taint-output-strategy')
const Current = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')
const Config = require('../../../config')
const TAG = 'THINKPHP_INPUT'
const GETTERS = new Set(['param','get','post','put','delete','request','cookie','header','server','file'])
const GLOBALS = new Set(['_GET','_POST','_REQUEST','_COOKIE','_FILES','_SERVER'])

/** Framework-scoped sources, sink-specific sanitizer policies, standard SARIF output. */
class ThinkphpTaintChecker extends TaintChecker {
  entryPoints: any[] = []
  imports = new Map<string, Map<string,string>>()
  reported = new Set<string>()

  constructor(resultManager: any) { super(resultManager,'taint_flow_thinkphp_input') }

  triggerAtStartOfAnalyze(analyzer: any) {
    if (Config.analyzer !== 'PhpAnalyzer') return
    for (const [filename, closure] of analyzer.moduleScopes || []) this.imports.set(thinkphpFile(filename),thinkphpImports(closure.ast?.node))
    const collected = findThinkphpEntryPoints(analyzer)
    const custom = this.checkerRuleConfigContent.entrypoints || []
    this.entryPoints = collected.filter(ep => Config.entryPointMode !== 'ONLY_CUSTOM' || custom.some((rule:any) =>
      thinkphpFile(ep.filePath).endsWith('/'+thinkphpFile(rule.filePath).replace(/^\/+/,'')) && ep.functionName === rule.functionName))
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAG,this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAG,this.checkerRuleConfigContent)
  }

  active(): boolean { return Config.analyzer === 'PhpAnalyzer' && Rules.getPreprocessReady() && Current.getCurrentEntryPoint()?.framework === 'thinkphp' }

  triggerAtSymbolInterpretOfEntryPointBefore(analyzer: any) {
    if (!this.active()) return
    this.reported.clear()
    const value = Current.getCurrentEntryPoint()?.entryPointSymVal
    const state = analyzer.initState(value)
    for (const param of value?.ast?.node?.parameters || []) {
      const id = param.id || param
      const argument = analyzer.processInstruction(value,id,state)
      if (argument?.taint) Source.markTaintSource(argument,{path:id,kind:TAG})
    }
  }

  triggerAtIdentifier(analyzer: any, scope: any, node: any, _state: any, info: any) {
    if (!this.active() || !info.res?.taint) return
    if (GLOBALS.has(node.name) && !info.res.taint.containsTag(TAG)) Source.markTaintSource(info.res,{path:node,kind:TAG})
    Source.introduceTaintAtIdentifierDirect(analyzer,scope,node,info.res,this.sourceScope.value)
  }

  moduleImports(node: any): Map<string,string> { return this.imports.get(thinkphpFile(node.loc?.sourcefile || '')) || new Map() }

  isRequestCall(node: any): boolean {
    const callee = node.callee
    if (callee?.type === 'Identifier') return callee.name.replace(/^\\/,'').toLowerCase() === 'input'
    if (callee?.type !== 'MemberAccess' || !GETTERS.has(phpName(callee.property).toLowerCase())) return false
    const receiver = callee.object
    if (receiver?.type === 'CallExpression' && receiver.callee?.type === 'Identifier'
      && phpName(receiver.callee).replace(/^\\/,'').toLowerCase() === 'request') return true
    if (receiver?.type === 'MemberAccess' && receiver.object?.type === 'ThisExpression' && phpName(receiver.property) === 'request') return true
    const owner = resolveThinkphpName(phpName(receiver),this.moduleImports(node)).toLowerCase()
    return ['think\\facade\\request','think\\request'].includes(owner)
  }

  triggerAtFunctionCallAfter(_analyzer: any, scope: any, node: any, state: any, info: any) {
    if (!this.active()) return
    const {ret,fclos,callInfo} = info
    if (ret?.taint && this.isRequestCall(node)) {
      const selector = node.arguments?.[0]?.value
      const numericInput = node.callee?.type === 'Identifier' && typeof selector === 'string' && /\/(?:d|f)$/i.test(selector)
      // ThinkPHP numeric modifiers produce numeric values, not unfiltered input.
      if (!numericInput) Source.markTaintSource(ret,{path:node,kind:TAG,replaceInheritedSource:true})
    }
    Source.introduceTaintAtFuncCallReturnValue(fclos,node,ret,this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource)
    Sanitizer.checkAddOrDeleteFunctionCallSanitizer(Sanitizer.findAllSanitizers(),node,fclos,ret,callInfo,scope,state?.callstack)
    if (node.callee?.type === 'Identifier' && node.callee.name.toLowerCase() === 'curl_setopt'
      && (node.arguments?.[1]?.name === 'CURLOPT_URL' || node.arguments?.[1]?.value === 10002)) {
      const [handle] = Rules.prepareArgs(callInfo,fclos,{args:['0']})
      const [url] = Rules.prepareArgs(callInfo,fclos,{args:['2']})
      if (handle?.taint && url?.taint?.containsTag(TAG)) { handle.taint.addTag(TAG); handle.taint.inheritTracesFrom(url.taint) }
    }
  }

  triggerAtFunctionCallBefore(_analyzer: any, scope: any, node: any, state: any, info: any) {
    if (!this.active()) return
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink || []
    let matchNode = node
    if (node.callee?.type === 'MemberAccess') {
      const owner = resolveThinkphpName(phpName(node.callee.object),this.moduleImports(node)).toLowerCase()
      const short = ['think\\facade\\db','think\\db','db'].includes(owner) ? 'Db'
        : ['think\\facade\\view','think\\view','view'].includes(owner) ? 'View' : undefined
      if (short) matchNode = {...node,callee:{...node.callee,object:{type:'Identifier',name:short}}}
    }
    const matches = [...matchSinkAtFuncCall(matchNode,info.fclos,rules,info.callInfo),
      ...matchSinkAtFuncCallWithCalleeType(matchNode,info.fclos,rules,scope,info.callInfo)]
    for (const rule of matches) {
      const args = Rules.prepareArgs(info.callInfo,info.fclos,rule)
      this.checkValues(node,args,rule,info.fclos,scope,state)
    }
  }

  triggerAtEndOfNode(analyzer: any, scope: any, node: any, state: any) {
    if (!this.active() || node.type !== 'ImportExpression') return
    const dynamic = node.from?._meta?.dynamicFrom
    if (!dynamic) return
    const sink = node._meta?.require ? 'require' : 'include'
    const rule = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink?.find((r:any)=>r.fsig === sink)
    if (rule) this.checkValues(node,[analyzer.processInstruction(scope,dynamic,state)],rule,scope,scope,state)
  }

  checkValues(node: any, args: any[], rule: any, fclos: any, scope: any, state: any) {
    const key = `${thinkphpNodeKey(node)}:${rule.attribute}`
    if (this.reported.has(key)) return
    const sanitizers = Sanitizer.findSanitizerByIds(rule.sanitizerIds)
    const matches = Sanitizer.findTagAndMatchedSanitizer(node,fclos,args,scope,TAG,true,sanitizers)
    for (const {nd,matchedSanitizerTags} of matches || []) {
      if (matchedSanitizerTags?.length) continue
      const finding = this.buildTaintFinding(this.getCheckerId(),this.desc,node,nd,fclos,TAG,
        `${rule.fsig}\nSINK Attribute: ${rule.attribute}`,[],state?.callstack || [],state?.callsites)
      if (finding && Output.isNewFinding(this.resultManager,finding)) {
        this.resultManager.newFinding(finding,Output.outputStrategyId)
        this.reported.add(key)
        break
      }
    }
  }
}
module.exports = ThinkphpTaintChecker
