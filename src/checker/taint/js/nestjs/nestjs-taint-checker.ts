/* eslint-disable @typescript-eslint/no-require-imports, import/no-commonjs, import/no-import-module-exports */
import type { CallInfo } from '../../../../engine/analyzer/common/call-args'
import { getLegacyArgValues } from '../../../../engine/analyzer/common/call-args'
import { collectNestjsEntryPointsAndSources } from '../../../../engine/analyzer/javascript/nestjs/entrypoint-collector/nestjs-entrypoint'
import { wireNestjsConstructorDI } from '../../../../engine/analyzer/javascript/nestjs/entrypoint-collector/nestjs-di-resolver'

const lodash = require('lodash')
const Rules = require('../../../common/rules-basic-handler')
const IntroduceTaint = require('../../common-kit/source-util')
const { markTaintSource } = require('../../common-kit/source-util')
const IntroduceTaintForJs = require('../source-util-for-egg')
const EntryPoint = require('../../../../engine/analyzer/common/entrypoint/entrypoint')
const constValue = require('../../../../util/constant')
const commonUtil = require('../../../../util/common-util')
const loader = require('../../../../util/loader')
const { matchSinkAtFuncCall } = require('../../common-kit/sink-util')
const { getOrBuildCallInfo } = require('../../common-kit/call-info-util')
const TaintChecker = require('../../taint-checker')
const config = require('../../../../config')
const SanitizerChecker = require('../../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../../common/output/taint-output-strategy')
const { handleException } = require('../../../../engine/analyzer/common/exception-handler')
const logger = require('../../../../util/logger')(__filename)
const QidUnifyUtil = require('../../../../util/qid-unify-util')

const TAINT_TAG_NAME = 'NESTJS_INPUT'

const NEST_EXEC_CTX_SOURCE_METHODS = new Set<string>(['getRequest', 'getData'])

const NEST_EXEC_CTX_SWITCH_METHODS = new Set<string>(['switchToHttp', 'switchToWs', 'switchToRpc'])

const NEST_REQUEST_PROPAGATION_METHODS = new Set<string>(['get', 'header'])

/**
 * 判断函数调用节点是否为 NestJS ExecutionContext 数据提取调用（如 context.switchToHttp().getRequest()）
 * @param node - CallExpression AST 节点
 * @returns {boolean} 是否命中 ExecutionContext 输入源调用
 */
function isNestExecutionContextSourceCall(node: any): boolean {
  if (node?.callee?.type !== 'MemberAccess') return false
  const methodName: string | undefined = node.callee.property?.name
  if (!methodName || !NEST_EXEC_CTX_SOURCE_METHODS.has(methodName)) return false

  const receiver = node.callee.object
  if (receiver?.type === 'CallExpression' && receiver.callee?.type === 'MemberAccess') {
    const switchName: string | undefined = receiver.callee.property?.name
    if (switchName && NEST_EXEC_CTX_SWITCH_METHODS.has(switchName)) {
      return true
    }
  }
  return false
}

/**
 * 判断函数调用是否应将输入污点透传至返回值（JSON.parse 或受污染 req.get()/req.header()）
 * @param node - CallExpression AST 节点
 * @param fclos - 被调闭包符号
 * @param callInfo - 调用参数信息
 * @returns {boolean} 是否需要向返回值透传污点
 */
function shouldPropagateNestCallReturnTaint(node: any, fclos: any, callInfo: CallInfo | undefined): boolean {
  const callee = node?.callee
  if (!callee) return false

  const methodName: string | undefined = callee.type === 'MemberAccess' ? callee.property?.name : callee.name
  if (methodName === 'parse' && callee.type === 'MemberAccess' && callee.object?.name === 'JSON') {
    const argvalues = getLegacyArgValues(callInfo)
    return argvalues.some((v: any) => v?.taint?.containsTag?.(TAINT_TAG_NAME))
  }

  if (methodName && NEST_REQUEST_PROPAGATION_METHODS.has(methodName)) {
    const receiver = callInfo?.callArgs?.receiver || fclos?._this || fclos?.object
    if (receiver?.taint?.containsTag?.(TAINT_TAG_NAME)) {
      return true
    }
  }
  return false
}

/**
 * NestJS 框架污点分析 Checker
 * 支持 HTTP(@Controller)、GraphQL(@Resolver)、WebSocket(@WebSocketGateway)、Microservices(@MessagePattern/@EventPattern/@GrpcMethod)
 * 及 Middleware/Guard/Pipe/Interceptor 自动入口采集、装饰器精准污点源注入与构造器 DI 跨类连边
 */
class NestjsTaintChecker extends TaintChecker {
  entryPoints: any[]

  /**
   * 构造 NestJS 污点检查器
   * @param resultManager - 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_nestjs_input')
    this.entryPoints = []
  }

  /**
   * 分析启动时执行 NestJS DI 连边、入口点与污点源采集，并为规则源补齐 NESTJS_INPUT 标签
   * @param analyzer - JavaScriptAnalyzer 实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    const { topScope } = analyzer
    this.entryPoints = []
    this.prepareEntryPoints(analyzer, topScope)
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME, this.checkerRuleConfigContent)
  }

  /**
   * 标识符访问触发参数级 source 注入
   * @param analyzer - 分析器
   * @param scope - 当前作用域
   * @param node - Identifier AST 节点
   * @param state - 分析状态
   * @param info - 求值结果信息
   */
  triggerAtIdentifier(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    const result = IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, info.res, this.sourceScope.value)
    if (result !== undefined) {
      info.res = result
    }
  }

  /**
   * 成员访问触发请求属性 source 注入
   * @param analyzer - 分析器
   * @param scope - 当前作用域
   * @param node - MemberAccess AST 节点
   * @param state - 分析状态
   * @param info - 求值结果信息
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    IntroduceTaintForJs.introduceTaintAtMemberAccess(info.res, this.sourceScope.value, node)
  }

  /**
   * 准备 NestJS 自动入口点、构造器 DI 绑定与自定义规则入口点
   * @param analyzer - JavaScriptAnalyzer 实例
   * @param topScope - 顶层作用域
   */
  prepareEntryPoints(analyzer: any, topScope: any): void {
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent

    if (config.entryPointMode !== 'ONLY_CUSTOM') {
      const diStats = wireNestjsConstructorDI(analyzer)
      const { entryPoints, taintSources, stats } = collectNestjsEntryPointsAndSources(analyzer)
      logger.info(
        `[nestjs-taint-checker] collected entrypoints=${entryPoints.length} ` +
          `(http=${stats.http}, graphql=${stats.graphql}, ws=${stats.websocket}, rpc=${stats.rpc}, lifecycle=${stats.lifecycle}), ` +
          `sources=${stats.sources}, diBindings=${diStats.bindingsWired}`
      )
      this.appendUniqueEntryPoints(entryPoints)
      this.appendScopedTaintSources(taintSources)
    }

    if (!lodash.isEmpty(ruleConfigEntryPoints) && config.entryPointMode !== 'SELF_COLLECT') {
      this.collectCustomRuleEntryPoints(topScope, ruleConfigEntryPoints)
    }
  }

  /**
   * 去重追加入口点列表
   * @param candidates - 候选入口点数组
   */
  private appendUniqueEntryPoints(candidates: any[]): void {
    const existingKeys = new Set<string>(
      this.entryPoints.map((ep) => `${ep.filePath || ''}::${ep.funcReceiverType || ''}::${ep.functionName || ''}`)
    )
    for (const ep of candidates) {
      const key = `${ep.filePath || ''}::${ep.funcReceiverType || ''}::${ep.functionName || ''}`
      if (existingKeys.has(key)) continue
      existingKeys.add(key)
      this.entryPoints.push(ep)
    }
  }

  /**
   * 将采集到的 NestJS 参数污点源并入 sourceScope
   * @param taintSources - 参数污点源列表
   */
  private appendScopedTaintSources(taintSources: any[]): void {
    if (!Array.isArray(taintSources) || taintSources.length === 0) return
    for (const src of taintSources) {
      this.sourceScope.value.push({
        path: src.path,
        kind: TAINT_TAG_NAME,
        scopeFile: src.scopeFile,
        scopeFunc: src.scopeFunc,
        locStart: src.locStart,
        locEnd: src.locEnd,
      })
    }
  }

  /**
   * 加载规则配置中的自定义入口点
   * @param topScope - 顶层作用域
   * @param ruleConfigEntryPoints - 规则配置的入口列表
   */
  private collectCustomRuleEntryPoints(topScope: any, ruleConfigEntryPoints: any[]): void {
    for (const entrypoint of ruleConfigEntryPoints) {
      try {
        const fieldT = this.resolveCustomEntrypointModule(topScope, entrypoint.filePath)
        if (!fieldT || fieldT.vtype === 'undefine') continue

        if (entrypoint.functionName) {
          const entryPointSymVal = commonUtil.getFclosFromScope(fieldT, entrypoint.functionName)
          if (entryPointSymVal?.vtype !== 'fclos') continue
          const ep = new EntryPoint(constValue.ENGIN_START_FUNCALL)
          ep.scopeVal = entryPointSymVal.parent || fieldT
          ep.functionName = entrypoint.functionName
          ep.filePath = entrypoint.filePath
          ep.attribute = entrypoint.attribute
          ep.entryPointSymVal = entryPointSymVal
          this.appendUniqueEntryPoints([ep])
        } else if (fieldT.ast?.node?.type === 'CompileUnit') {
          const ep = new EntryPoint(constValue.ENGIN_START_FILE_BEGIN)
          ep.scopeVal = fieldT
          ep.filePath = fieldT.ast.node.loc?.sourcefile
          ep.attribute = entrypoint.attribute
          ep.entryPointSymVal = fieldT
          this.appendUniqueEntryPoints([ep])
        }
      } catch (e) {
        handleException(
          e,
          '[nestjs-taint-checker] An Error Occurred in custom entrypoint',
          '[nestjs-taint-checker] An Error Occurred in custom entrypoint'
        )
      }
    }
  }

  /**
   * 按文件路径查找自定义入口对应的模块作用域
   * @param topScope - 顶层作用域
   * @param rawFilePath - 规则中的相对路径
   * @returns {any} 模块对象或 undefined
   */
  private resolveCustomEntrypointModule(topScope: any, rawFilePath: string): any {
    const filepath = rawFilePath.startsWith('/') ? rawFilePath.slice(1) : rawFilePath
    const arr = loader.getFilePathProperties(filepath, { caseStyle: 'lower' })
    let fieldT = topScope
    arr.forEach((segment: any) => {
      fieldT = fieldT?.members?.get(segment)
    })
    if (fieldT && fieldT.vtype !== 'undefine') return fieldT

    const modMembers = topScope?.context?.modules?.members
    if (!modMembers) return undefined
    for (const mod of modMembers.keys()) {
      const normalizedMod = mod.replace(/\\/g, '/')
      if (normalizedMod.includes(rawFilePath) && modMembers.get(mod)?.ast?.node?.type === 'CompileUnit') {
        return modMembers.get(mod)
      }
    }
    return undefined
  }

  /**
   * 函数调用前触发参数污点源与 sink 检测
   * @param analyzer - 分析器
   * @param scope - 当前作用域
   * @param node - CallExpression AST 节点
   * @param state - 分析状态
   * @param info - 调用信息
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    const { fclos, callInfo } = info
    const funcCallArgTaintSource = this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(fclos?.object, node, callInfo, funcCallArgTaintSource)
    this.checkSinkAtFunctionCall(node, fclos, callInfo, state)
    this.checkByFieldMatch(node, fclos, callInfo, scope, state)
  }

  /**
   * 函数调用后触发返回值污点源与 NestJS ExecutionContext/请求读取 API 污点传播
   * @param analyzer - 分析器
   * @param scope - 当前作用域
   * @param node - CallExpression AST 节点
   * @param state - 分析状态
   * @param info - 调用结果信息
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    const { fclos, ret, callInfo } = info
    const funcCallReturnValueTaintSource = this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource
    IntroduceTaint.introduceTaintAtFuncCallReturnValue(fclos, node, ret, funcCallReturnValueTaintSource)

    if (!ret?.taint) return
    if (isNestExecutionContextSourceCall(node)) {
      markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME, replaceInheritedSource: true })
    } else if (shouldPropagateNestCallReturnTaint(node, fclos, callInfo)) {
      markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME })
    }
  }

  /**
   * NewExpression 构造器调用后触发 sink 匹配
   * @param analyzer - 分析器
   * @param scope - 当前作用域
   * @param node - NewExpression AST 节点
   * @param state - 分析状态
   * @param info - 调用信息
   */
  triggerAtNewExprAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    const { fclos } = info
    const callInfo = getOrBuildCallInfo(info)
    this.checkSinkAtFunctionCall(node, fclos, callInfo, state)
    this.checkByFieldMatch(node, fclos, callInfo, scope, state)
  }

  /**
   * 函数定义时补齐 sourceScope 行号范围
   * @param analyzer - 分析器
   * @param scope - 当前作用域
   * @param node - FunctionDefinition AST 节点
   * @param state - 分析状态
   * @param info - 函数闭包信息
   */
  triggerAtFunctionDefinition(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    commonUtil.fillSourceScope(info.fclos, this.sourceScope)
  }

  /**
   * 将命中的 sink 规则与污点参数记录为污点流 Finding
   * @param node - 调用节点
   * @param fclos - 被调闭包
   * @param callInfo - 调用参数信息
   * @param rule - 命中的 sink 规则
   * @param scope - 查找作用域
   * @param state - 分析状态
   */
  private emitSinkFindings(
    node: any,
    fclos: any,
    callInfo: CallInfo | undefined,
    rule: any,
    scope: any,
    state?: any
  ): void {
    const args = Rules.prepareArgs(callInfo, fclos, rule)
    const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
    const matchedResults = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      args,
      scope,
      TAINT_TAG_NAME,
      true,
      sanitizers
    )
    if (!matchedResults) return

    for (const item of matchedResults) {
      let ruleName = rule.fsig
      if (typeof rule.attribute !== 'undefined') {
        const attrStr = Array.isArray(rule.attribute) ? rule.attribute.join(',') : rule.attribute
        ruleName += `\nSINK Attribute: ${attrStr}`
      }
      const taintFlowFinding = this.buildTaintFinding(
        this.getCheckerId(),
        this.desc,
        node,
        item.nd,
        fclos,
        TAINT_TAG_NAME,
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
   * 基于函数名与签名匹配 sink
   * @param node - CallExpression/NewExpression AST 节点
   * @param fclos - 被调闭包
   * @param callInfo - 调用参数信息
   * @param state - 分析状态
   */
  checkSinkAtFunctionCall(node: any, fclos: any, callInfo: CallInfo | undefined, state?: any): void {
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink
    if (lodash.isEmpty(rules)) return

    const matchedRules = matchSinkAtFuncCall(node, fclos, rules, callInfo)
    const rule = matchedRules.length > 0 ? matchedRules[0] : null
    if (rule) {
      this.emitSinkFindings(node, fclos, callInfo, rule, null, state)
    }
  }

  /**
   * 判断单个规则与当前调用是否按字段路径匹配
   * @param rule - sink 规则
   * @param node - 调用节点
   * @param callFull - 规范化后的调用全名
   * @returns {boolean} 是否匹配
   */
  private matchesFieldRuleSignature(rule: any, node: any, callFull: string): boolean {
    if (typeof rule.fsig !== 'string') return false
    const paths = rule.fsig.split('.')
    const lastIndex = rule.fsig.lastIndexOf('.')
    const ruleObj = lastIndex === -1 ? rule.fsig : rule.fsig.substring(0, lastIndex)
    const ruleCallName = paths[paths.length - 1]
    const { callee } = node
    if (!callee) return false

    let callName = callee.type === 'MemberAccess' ? callee.property?.name : callee.name
    const lastIndexOfCall = callFull.lastIndexOf('.')
    if (ruleCallName !== '*' && ruleCallName !== callName && lastIndexOfCall >= 0) {
      callName = callFull.substring(lastIndexOfCall + 1)
      if (ruleCallName !== callName && rule.fsig.includes('.')) return false
    }

    const callObj = lastIndexOfCall >= 0 ? callFull.substring(0, lastIndexOfCall) : callFull
    if (callObj === ruleObj) return true
    const stripped = QidUnifyUtil.removeParenthesesFromString(callObj)
    return stripped === ruleObj || stripped.endsWith(`.${ruleObj}`) || stripped.startsWith(`${ruleObj}.`)
  }

  /**
   * 基于 QID/字段路径匹配 sink
   * @param node - 调用节点
   * @param fclos - 被调闭包
   * @param callInfo - 调用参数信息
   * @param scope - 当前作用域
   * @param state - 分析状态
   */
  checkByFieldMatch(node: any, fclos: any, callInfo: CallInfo | undefined, scope: any, state?: any): void {
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink
    if (lodash.isEmpty(rules)) return

    const callFull = this.getObj(fclos)
    if (typeof callFull === 'undefined') return

    for (const rule of rules) {
      if (!this.matchesFieldRuleSignature(rule, node, callFull)) continue
      let matched = false
      const paths = rule.fsig.split('.')
      IntroduceTaint.matchAndMark(
        paths,
        scope,
        rule,
        () => {
          matched = true
        },
        true
      )
      if (matched) {
        this.emitSinkFindings(node, fclos, callInfo, rule, scope, state)
      }
    }
  }

  /**
   * 提取被调闭包的规范化限定名
   * @param fclos - 被调闭包符号
   * @returns {string | undefined} 规范化限定名
   */
  getObj(fclos: any): any {
    if (typeof fclos?.qid === 'undefined' && typeof fclos?._this === 'undefined') {
      return QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(fclos?.sid)
    }
    if (typeof fclos?.qid !== 'undefined') {
      let { qid } = fclos
      const sourcefile: string | undefined = fclos.ast?.node?.loc?.sourcefile
      if (sourcefile && config.maindirPrefix && sourcefile.startsWith(config.maindirPrefix)) {
        const prefix = sourcefile.substring(config.maindirPrefix.length)
        const lastDotIndex = prefix.lastIndexOf('.')
        const result = lastDotIndex >= 0 ? prefix.substring(0, lastDotIndex) : prefix
        if (result) {
          qid = qid?.substring(prefix.length + 1)
        }
      }
      return QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(qid)
    }
    if (fclos !== fclos?._this) {
      return this.getObj(fclos._this)
    }
    return QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(fclos?.sid)
  }
}

module.exports = NestjsTaintChecker
