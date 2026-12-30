/* eslint-disable @typescript-eslint/no-require-imports, import/no-commonjs, import/no-import-module-exports */
import type { CallInfo } from '../../../../engine/analyzer/common/call-args'
import { getLegacyArgValues } from '../../../../engine/analyzer/common/call-args'
import type { ProjectZipSlipProvenance } from './zipslip-model'
import {
  analyzeZipSlipCallRisk,
  collectProjectZipSlipProvenance,
  collectZipSlipEntryPoints,
  isPathBasenameSanitizer,
  isSafePathJoinCall,
  matchArchiveEntryMemberSource,
  matchZipSlipSinkCall,
  toPosixPath,
} from './zipslip-model'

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

const TAINT_TAG_NAME = 'JS_ZIPSLIP_INPUT'

const ACCEPTED_TAINT_TAGS = new Set<string>([TAINT_TAG_NAME, 'JS_INPUT', 'EXPRESS_INPUT', 'NESTJS_INPUT'])

/**
 * JavaScript/TypeScript 归档解包路径穿越检测器（Zip-Slip / Tar-Slip, CWE-22）
 * 支持 adm-zip、unzipper、unzip、yauzl、node-stream-zip、jszip、tar、tar-stream、tar-fs 与 decompress 生态，
 * 识别写入越界、符号链接逃逸、tar preservePaths: true 危险解包，以及弱前缀 startsWith(dest) 兄弟目录绕过。
 */
class JsZipSlipChecker extends TaintChecker {
  entryPoints: any[]

  private projectProv: ProjectZipSlipProvenance | null

  /**
   * 构造 JS/TS Zip-Slip / Tar-Slip 检测器
   * @param resultManager - 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_js_zipslip')
    this.entryPoints = []
    this.projectProv = null
  }

  /**
   * 分析启动时构建归档库溯源索引并采集入口点
   * @param analyzer - JavaScriptAnalyzer 实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    this.entryPoints = []
    this.projectProv = collectProjectZipSlipProvenance(analyzer)
    this.prepareEntryPoints(analyzer, analyzer.topScope)
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME, this.checkerRuleConfigContent)
  }

  /**
   * 准备自动发现的归档入口与自定义规则入口
   * @param analyzer - JavaScriptAnalyzer 实例
   * @param topScope - 顶层作用域
   */
  prepareEntryPoints(analyzer: any, topScope: any): void {
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent
    if (config.entryPointMode !== 'ONLY_CUSTOM' && this.projectProv) {
      const discovered = collectZipSlipEntryPoints(analyzer, this.projectProv)
      logger.info(`[js-zipslip-checker] indexed files=${this.projectProv.files.size}, autoEntrypoints=${discovered.length}`)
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
   * 按相对路径查找模块作用域
   * @param topScope - 顶层作用域
   * @param rawFilePath - 相对文件路径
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
          const symVal = commonUtil.getFclosFromScope(fieldT, entrypoint.functionName)
          if (symVal?.vtype !== 'fclos') continue
          const ep = new EntryPoint(constValue.ENGIN_START_FUNCALL)
          ep.scopeVal = symVal.parent || fieldT
          ep.functionName = entrypoint.functionName
          ep.filePath = entrypoint.filePath
          ep.attribute = entrypoint.attribute || 'ARCHIVE'
          ep.entryPointSymVal = symVal
          this.appendUniqueEntryPoints([ep])
        } else if (fieldT.ast?.node?.type === 'CompileUnit') {
          const ep = new EntryPoint(constValue.ENGIN_START_FILE_BEGIN)
          ep.scopeVal = fieldT
          ep.filePath = fieldT.ast.node.loc?.sourcefile
          ep.attribute = entrypoint.attribute || 'ARCHIVE'
          ep.entryPointSymVal = fieldT
          this.appendUniqueEntryPoints([ep])
        }
      } catch (e) {
        handleException(e, '[js-zipslip-checker] error loading custom entrypoint', '[js-zipslip-checker] error loading custom entrypoint')
      }
    }
  }

  /**
   * 标识符访问触发规则 source 注入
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
   * 成员访问时标记归档条目路径属性（entry.entryName / header.name / header.linkname 等）为污点源
   * @param analyzer - 分析器
   * @param scope - 当前作用域
   * @param node - MemberAccess AST 节点
   * @param state - 分析状态
   * @param info - 求值结果信息
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    IntroduceTaintForJs.introduceTaintAtMemberAccess(info.res, this.sourceScope.value, node)
    const filePath: string = node?.loc?.sourcefile || ''
    if (!this.projectProv || !filePath || !info.res?.taint) return
    const fileProv = this.projectProv.files.get(filePath) || this.projectProv.byPosix.get(toPosixPath(filePath))
    if (matchArchiveEntryMemberSource(node, fileProv)) {
      markTaintSource(info.res, { path: node, kind: TAINT_TAG_NAME, replaceInheritedSource: true })
    }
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
   * 确保 Finding 节点携带可追踪污点标记
   * @param risk - 风险评估结果
   * @returns {any} 可传入 buildTaintFinding 的节点
   */
  private ensureFindingTargetNode(risk: any): any {
    const { targetNode, syntheticExpr } = risk
    if (targetNode?.taint?.isTaintedRec || !syntheticExpr || !targetNode?.taint) return targetNode
    try {
      const cloned = typeof targetNode.clone === 'function' ? targetNode.clone() : targetNode
      markTaintSource(cloned, { path: syntheticExpr, kind: TAINT_TAG_NAME, replaceInheritedSource: true })
      return cloned
    } catch {
      return targetNode
    }
  }

  /**
   * 函数调用前执行归档解包 Sink 校验与边界守卫分析
   * @param analyzer - 分析器
   * @param scope - 当前作用域
   * @param node - CallExpression AST 节点
   * @param state - 分析状态
   * @param info - 调用信息
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer' || !this.projectProv) return
    const filePath: string = node?.loc?.sourcefile || ''
    if (!filePath) return

    const sinkInfo = matchZipSlipSinkCall(node, filePath, this.projectProv)
    if (!sinkInfo) return

    const { fclos, callInfo } = info as { fclos: any; callInfo: CallInfo | undefined }
    const argValues = getLegacyArgValues(callInfo)
    const risk = analyzeZipSlipCallRisk(node, argValues, sinkInfo, filePath, this.projectProv, ACCEPTED_TAINT_TAGS)
    if (!risk) return

    const ruleName = `${sinkInfo.method} (${risk.reason})\nSINK Attribute: ${risk.kind}`
    const targetNode = this.ensureFindingTargetNode(risk)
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
   * 函数调用后为 path.basename() 返回值标记安全属性（剥离全部目录分隔符）
   * @param analyzer - 分析器
   * @param scope - 当前作用域
   * @param node - CallExpression AST 节点
   * @param state - 分析状态
   * @param info - 调用结果信息
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer' || !this.projectProv) return
    const { ret, callInfo } = info as { ret: any; callInfo: CallInfo | undefined }
    if (!ret || typeof ret !== 'object') return
    const filePath: string = node?.loc?.sourcefile || ''
    const fileProv = this.projectProv.files.get(filePath) || this.projectProv.byPosix.get(toPosixPath(filePath))
    const argValues = getLegacyArgValues(callInfo)
    if (isPathBasenameSanitizer(node, fileProv) || isSafePathJoinCall(node, argValues, fileProv)) {
      ret.misc_ = { ...(ret.misc_ || {}), zipSlipBasenameSafe: true }
    }
  }

  /**
   * 选择最匹配的污点标签名用于 Trace 提取
   * @param taintedNode - 目标符号值
   * @returns {string} 标签名
   */
  private pickFindingTag(taintedNode: any): string {
    for (const tag of ACCEPTED_TAINT_TAGS) {
      if (taintedNode?.taint?.containsTag?.(tag)) return tag
    }
    return TAINT_TAG_NAME
  }
}

module.exports = JsZipSlipChecker
