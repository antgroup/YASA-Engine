/* eslint-disable @typescript-eslint/no-require-imports, import/no-commonjs, import/no-import-module-exports */
import type { CallInfo } from '../../../../engine/analyzer/common/call-args'
import { getLegacyArgValues } from '../../../../engine/analyzer/common/call-args'
import type { ProjectNosqlProvenance } from './nosql-provenance'
import {
  analyzeNosqlCallRisk,
  collectNosqlEntryPoints,
  collectProjectNosqlProvenance,
  isExplicitMongoSanitizerCall,
  isPrimitiveCoercionCall,
  isRegexEscapeCall,
  matchNosqlSinkCall,
  toPosixPath,
} from './nosql-provenance'

const lodash = require('lodash')
const IntroduceTaint = require('../../common-kit/source-util')
const { markTaintSource } = require('../../common-kit/source-util')
const IntroduceTaintForJs = require('../source-util-for-egg')
const EntryPoint = require('../../../../engine/analyzer/common/entrypoint/entrypoint')
const constValue = require('../../../../util/constant')
const commonUtil = require('../../../../util/common-util')
const loader = require('../../../../util/loader')
const TaintChecker = require('../../taint-checker')
const config = require('../../../../config')
const TaintOutputStrategy = require('../../../common/output/taint-output-strategy')
const { handleException } = require('../../../../engine/analyzer/common/exception-handler')
const logger = require('../../../../util/logger')(__filename)

const TAINT_TAG_NAME = 'JS_NOSQL_INPUT'

const ACCEPTED_TAINT_TAGS = new Set<string>([TAINT_TAG_NAME, 'JS_INPUT', 'EXPRESS_INPUT', 'NESTJS_INPUT'])

const DEFAULT_HTTP_TAINT_SOURCES = [
  'req.body',
  'req.query',
  'req.params',
  'req.headers',
  'req.cookies',
  'request.body',
  'request.query',
  'request.params',
  'request.headers',
  'ctx.request.body',
  'ctx.query',
  'ctx.params',
]

/**
 * JavaScript/TypeScript NoSQL 注入检测器（CWE-943）
 * 基于 MongoDB/Mongoose/NeDB 导入溯源识别真实数据库接收者，
 * 区分操作符注入、$where/$function/mapReduce 代码执行与未转义 $regex 注入，
 * 并感知类型强转、mongo-sanitize/sanitizeFilter、escapeRegExp 及 typeof/ObjectId.isValid 守卫。
 */
class JsNosqlInjectionChecker extends TaintChecker {
  entryPoints: any[]

  private projectProv: ProjectNosqlProvenance | null

  /**
   * 构造 JS/TS NoSQL 注入检查器
   * @param resultManager - 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_js_nosql_injection')
    this.entryPoints = []
    this.projectProv = null
  }

  /**
   * 分析启动时构建全项目 NoSQL 溯源索引、采集入口点并补齐污点源标签
   * @param analyzer - JavaScriptAnalyzer 实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    this.entryPoints = []
    this.projectProv = collectProjectNosqlProvenance(analyzer)
    this.prepareEntryPoints(analyzer, analyzer.topScope)
    analyzer.entryPoints.push(...this.entryPoints)
    this.ensureDefaultSources()
    this.addSourceTagForSourceScope(TAINT_TAG_NAME, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME, this.checkerRuleConfigContent)
  }

  /**
   * 确保常见 Express/Fastify/Koa 请求属性源在 sourceScope 中可用
   */
  private ensureDefaultSources(): void {
    const existing = new Set<string>((this.sourceScope.value || []).map((s: any) => s?.path).filter(Boolean))
    for (const srcPath of DEFAULT_HTTP_TAINT_SOURCES) {
      if (existing.has(srcPath)) continue
      this.sourceScope.value.push({
        path: srcPath,
        kind: TAINT_TAG_NAME,
        scopeFile: 'all',
        scopeFunc: 'all',
      })
    }
  }

  /**
   * 准备自定义规则入口与自动发现的 HTTP Handler 入口
   * @param analyzer - JavaScriptAnalyzer 实例
   * @param topScope - 顶层作用域
   */
  prepareEntryPoints(analyzer: any, topScope: any): void {
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent
    if (config.entryPointMode !== 'ONLY_CUSTOM' && this.projectProv) {
      const discovered = collectNosqlEntryPoints(analyzer, this.projectProv)
      logger.info(`[js-nosql-injection-checker] indexed files=${this.projectProv.files.size}, autoEntrypoints=${discovered.length}`)
      this.appendUniqueEntryPoints(discovered)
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
      this.entryPoints.map((ep) => `${toPosixPath(ep.filePath || '')}::${ep.functionName || ''}`)
    )
    for (const ep of candidates) {
      const key = `${toPosixPath(ep.filePath || '')}::${ep.functionName || ''}`
      if (existingKeys.has(key)) continue
      existingKeys.add(key)
      this.entryPoints.push(ep)
    }
  }

  /**
   * 按相对路径定位自定义入口对应的模块作用域
   * @param topScope - 顶层作用域
   * @param rawFilePath - 规则配置的相对文件路径
   * @returns {any} 模块作用域或 undefined
   */
  private resolveCustomModuleScope(topScope: any, rawFilePath: string): any {
    const filepath = rawFilePath.startsWith('/') ? rawFilePath.slice(1) : rawFilePath
    const arr = loader.getFilePathProperties(filepath, { caseStyle: 'lower' })
    let fieldT = topScope
    arr.forEach((seg: any) => {
      fieldT = fieldT?.members?.get(seg)
    })
    if (fieldT && fieldT.vtype !== 'undefine') return fieldT

    const modMembers = topScope?.context?.modules?.members
    if (!modMembers) return undefined
    for (const mod of modMembers.keys()) {
      if (toPosixPath(mod).includes(rawFilePath) && modMembers.get(mod)?.ast?.node?.type === 'CompileUnit') {
        return modMembers.get(mod)
      }
    }
    return undefined
  }

  /**
   * 加载规则配置中的自定义入口点
   * @param topScope - 顶层作用域
   * @param ruleConfigEntryPoints - 自定义入口列表
   */
  private collectCustomRuleEntryPoints(topScope: any, ruleConfigEntryPoints: any[]): void {
    for (const entrypoint of ruleConfigEntryPoints) {
      try {
        const fieldT = this.resolveCustomModuleScope(topScope, entrypoint.filePath)
        if (!fieldT || fieldT.vtype === 'undefine') continue

        if (entrypoint.functionName) {
          const entryPointSymVal = commonUtil.getFclosFromScope(fieldT, entrypoint.functionName)
          if (entryPointSymVal?.vtype !== 'fclos') continue
          const ep = new EntryPoint(constValue.ENGIN_START_FUNCALL)
          ep.scopeVal = entryPointSymVal.parent || fieldT
          ep.functionName = entrypoint.functionName
          ep.filePath = entrypoint.filePath
          ep.attribute = entrypoint.attribute || 'HTTP'
          ep.entryPointSymVal = entryPointSymVal
          this.appendUniqueEntryPoints([ep])
        } else if (fieldT.ast?.node?.type === 'CompileUnit') {
          const ep = new EntryPoint(constValue.ENGIN_START_FILE_BEGIN)
          ep.scopeVal = fieldT
          ep.filePath = fieldT.ast.node.loc?.sourcefile
          ep.attribute = entrypoint.attribute || 'HTTP'
          ep.entryPointSymVal = fieldT
          this.appendUniqueEntryPoints([ep])
        }
      } catch (e) {
        handleException(
          e,
          '[js-nosql-injection-checker] error loading custom entrypoint',
          '[js-nosql-injection-checker] error loading custom entrypoint'
        )
      }
    }
  }

  /**
   * 标识符访问触发 source 注入
   * @param analyzer - 分析器
   * @param scope - 当前作用域
   * @param node - Identifier AST 节点
   * @param state - 分析状态
   * @param info - 求值结果信息
   */
  triggerAtIdentifier(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    const result = IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, info.res, this.sourceScope.value)
    if (result !== undefined) info.res = result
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
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    IntroduceTaintForJs.introduceTaintAtMemberAccess(info.res, this.sourceScope.value, node)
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
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    commonUtil.fillSourceScope(info.fclos, this.sourceScope)
  }

  /**
   * 函数调用前执行 MongoDB/Mongoose/NeDB 溯源校验与精细化注入风险评估
   * @param analyzer - 分析器
   * @param scope - 当前作用域
   * @param node - CallExpression AST 节点
   * @param state - 分析状态
   * @param info - 调用信息
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer' || !this.projectProv) return
    const { fclos, callInfo } = info as { fclos: any; callInfo: CallInfo | undefined }
    const filePath: string = node?.loc?.sourcefile || ''
    if (!filePath) return

    const sinkInfo = matchNosqlSinkCall(node, fclos, filePath, this.projectProv)
    if (!sinkInfo) return

    const argValues = getLegacyArgValues(callInfo)
    const risk = analyzeNosqlCallRisk(node, argValues, sinkInfo, filePath, this.projectProv, ACCEPTED_TAINT_TAGS)
    if (!risk) return

    const ruleName = `${sinkInfo.method} (${risk.reason})\nSINK Attribute: ${risk.kind}`
    const targetNode = this.ensureTaintedFindingNode(risk)
    const taintFlowFinding = this.buildTaintFinding(
      this.getCheckerId(),
      this.desc,
      node,
      targetNode,
      fclos,
      this.pickFindingTag(targetNode),
      ruleName,
      [],
      state?.callstack,
      state?.callsites
    )
    if (!TaintOutputStrategy.isNewFinding(this.resultManager, taintFlowFinding)) return
    this.resultManager.newFinding(taintFlowFinding, TaintOutputStrategy.outputStrategyId)
  }

  /**
   * 为动态计算键等未直接把污点落到外层 ObjectValue 的场景补全可追踪源节点
   * @param risk - 风险结果
   * @returns {any} 携带污点标签的节点
   */
  private ensureTaintedFindingNode(risk: any): any {
    const { taintedNode, syntheticSourceExpr } = risk
    if (taintedNode?.taint?.isTaintedRec || !syntheticSourceExpr || !taintedNode?.taint) {
      return taintedNode
    }
    try {
      const cloned = typeof taintedNode.clone === 'function' ? taintedNode.clone() : taintedNode
      markTaintSource(cloned, { path: syntheticSourceExpr, kind: TAINT_TAG_NAME, replaceInheritedSource: true })
      return cloned
    } catch {
      return taintedNode
    }
  }

  /**
   * 函数调用后为原生强转、NoSQL 净化与正则转义返回值打细粒度安全标记（不清空原始污点，防止 $where 漏报）
   * @param analyzer - 分析器
   * @param scope - 当前作用域
   * @param node - CallExpression AST 节点
   * @param state - 分析状态
   * @param info - 调用结果信息
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer' || !this.projectProv) return
    const { ret } = info
    if (!ret || typeof ret !== 'object') return

    const filePath: string = node?.loc?.sourcefile || ''
    const fileProv = this.projectProv.files.get(filePath) || this.projectProv.byPosix.get(toPosixPath(filePath))

    if (isExplicitMongoSanitizerCall(node, fileProv)) {
      ret.misc_ = { ...(ret.misc_ || {}), nosqlSanitized: true }
    } else if (isPrimitiveCoercionCall(node)) {
      ret.misc_ = { ...(ret.misc_ || {}), nosqlPrimitiveSanitized: true }
    } else if (isRegexEscapeCall(node, fileProv)) {
      ret.misc_ = { ...(ret.misc_ || {}), nosqlRegexEscaped: true }
    }
  }

  /**
   * 从受污染节点上挑选最匹配的污点标签名，供 trace 提取使用
   * @param taintedNode - 受污染的符号值或 AST 节点
   * @returns {string} 污点标签名
   */
  private pickFindingTag(taintedNode: any): string {
    for (const tag of ACCEPTED_TAINT_TAGS) {
      if (taintedNode?.taint?.containsTag?.(tag)) return tag
    }
    return TAINT_TAG_NAME
  }
}

module.exports = JsNosqlInjectionChecker
