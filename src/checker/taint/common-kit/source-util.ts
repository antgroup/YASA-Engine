import { buildNewValueInstance } from '../../../util/clone-util'
import { getLegacyArgValues, type CallInfo } from '../../../engine/analyzer/common/call-args'

const _ = require('lodash')
const AstUtil = require('../../../util/ast-util')
const { prepareArgs, matchField } = require('../../common/rules-basic-handler')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const Scope = require('../../../engine/analyzer/common/scope')
const QidUnifyUtil = require('../../../util/qid-unify-util')
const entryPointConfig = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')

import type { TraceItem } from '../../../util/finding-util'
import { SymbolValue } from '../../../engine/analyzer/common/value/symbolic'

// 全局统计：实际标记的 source 数量
let markedSourceCount = 0

/**
 *
 */
function getMarkedSourceCount(): number {
  return markedSourceCount
}

/**
 *
 */
function resetMarkedSourceCount(): void {
  markedSourceCount = 0
}

function addMarkedSourceCount(delta: number): void {
  if (delta > 0) markedSourceCount += delta
}

/**
 *
 * @param res
 * @param tagType
 */
function setTaint(res: any, tagType: any): void {
  // taint 在 Unit 构造函数中已创建
  if (Array.isArray(tagType)) {
    for (const item of tagType) {
      if (typeof item === 'string') {
        res.taint.addTag(item)
      } else if (item) {
        res.taint.addSanitizerTag(item)
      }
    }
  } else if (tagType) {
    // SanitizerTagValue 对象走 sanitizerTags 旁路；string 走 tagTraces
    if (typeof tagType === 'string') {
      res.taint.addTag(tagType)
    } else {
      res.taint.addSanitizerTag(tagType)
    }
  }
}

/**
 *
 * @param unit
 * @param root0
 * @param root0.path
 * @param root0.kind
 */
function markTaintSource(
  unit: any,
  { path, kind, replaceInheritedSource = false }: { path: any; kind: any; replaceInheritedSource?: boolean }
): void {
  if (!BasicRuleHandler.getPreprocessReady()) {
    return
  }
  setTaint(unit, kind)
  markedSourceCount++ // 统计实际标记的 source
  const startLine = path?.loc?.start?.line
  const endLine = path?.loc?.end?.line
  const tline =
    startLine === endLine || typeof startLine !== 'number' || typeof endLine !== 'number'
      ? startLine
      : _.range(startLine, endLine + 1)
  const traceItem: TraceItem = {
    file: path?.loc?.sourcefile,
    line: tline,
    node: path,
    tag: 'SOURCE: ',
    affectedNodeName: AstUtil.prettyPrint(path),
  }
  const sourceOwnerEp = entryPointConfig.getEntryPointOwnerKey()
  if (sourceOwnerEp) traceItem.source_owner_ep = sourceOwnerEp

  const stringKinds = (Array.isArray(kind) ? kind : [kind]).filter(
    (k: any): k is string => typeof k === 'string' && k.length > 0
  )

  if (stringKinds.length > 0) {
    for (const k of stringKinds) {
      const tagTrace = unit.taint.getTrace(k)
      if (!tagTrace || tagTrace.length === 0 || tagTrace[0]?.tag !== 'SOURCE: ' || replaceInheritedSource) {
        if (tagTrace && tagTrace.length > 0) {
          tagTrace.length = 0
          tagTrace.push(traceItem)
        } else {
          unit.taint.materializeTagTrace(k, [traceItem])
        }
      }
    }
    return
  }

  // 无明确 string tag 时沿用原有默认逻辑
  const existingTrace = unit.taint.getFirstTrace()
  if (existingTrace && Array.isArray(existingTrace) &&
      (existingTrace[0]?.tag !== 'SOURCE: ' || replaceInheritedSource)) {
    unit.taint.clearTrace()
  }
  if (!unit.taint.hasTraces()) {
    unit.taint.setAllTraces([traceItem])
  }
}

/**
 * Return source calleeType 匹配需要兼容 Go receiver 类型的多种承载位置。
 * 成员调用的类型信息可能挂在方法闭包、receiver 或嵌入类型元信息上；
 * 统一识别这些位置可以避免 Gin 请求读取 API 的返回值漏标为 source。
 * @param scope 方法闭包 fclos
 * @param fclos 方法闭包，用于嵌入类型信息兜底
 * @param expectedType rule 中的 calleeType
 */
function matchReturnSourceCalleeType(scope: any, fclos: any, expectedType: string): boolean {
  if (!expectedType || expectedType === '*') return true

  // 方法闭包自身带有 receiver 类型时优先直接匹配。
  if (AstUtil.prettyPrint(scope?.rtype?.definiteType) === expectedType) return true

  // Go 成员调用的 receiver 类型常挂在 object 上，需要与规则 calleeType 对齐。
  const receiver = scope?.object
  if (receiver) {
    if (AstUtil.prettyPrint(receiver?.rtype) === expectedType) return true
    if (AstUtil.prettyPrint(receiver?.rtype?.definiteType) === expectedType) return true
  }

  // 嵌入类型只保留逻辑类型名时，使用基础类型信息兜底。
  if (fclos?._base) {
    const baseQid = fclos._base.logicalQid || fclos._base.qid || ''
    const baseType = expectedType.replace(/^\*/, '')
    if (baseQid === baseType || baseQid.endsWith('.' + baseType)) return true
  }

  // rule entrypoint 的 *gin.Context 形参有时丢失声明 rtype，但 qid 仍保留形参名路径。
  const qid = typeof fclos?.qid === 'string' ? fclos.qid : ''
  const sid = typeof fclos?.sid === 'string' ? fclos.sid : ''
  if (expectedType === '*gin.Context' && sid && qid.endsWith('.c.' + sid)) return true

  return false
}

/**
 *
 * @param scope
 * @param node
 * @param res
 * @param funcCallReturnValueTaintSource
 */
function introduceTaintAtFuncCallReturnValue(
  scope: any,
  node: any,
  res: any,
  funcCallReturnValueTaintSource: any
): void {
  if (!BasicRuleHandler.getPreprocessReady()) {
    return
  }
  const rules = funcCallReturnValueTaintSource
  if (!rules || !Array.isArray(rules) || rules.length === 0) {
    return
  }
  const call = node
  for (const tspec of rules) {
    if (tspec.fsig) {
      const marray = tspec.fsig.split('.')
      if (call.callee?.type === 'MemberAccess') {
        // 要考虑call.callee?.property 也会有memberaccess和identifier的情况
        const fieldMatch = matchField(call.callee?.property, marray, marray.length - 1) ||
            matchField(call.callee, marray, marray.length - 1)
        if (
          fieldMatch &&
          matchReturnSourceCalleeType(scope, scope, tspec.calleeType)
        ) {
          markTaintSource(res, { path: node, kind: tspec.kind, replaceInheritedSource: true })
          break
        }
      } else if (call.callee?.type === 'Identifier') {
        if (call.callee.name === tspec.fsig) {
          markTaintSource(res, { path: node, kind: tspec.kind, replaceInheritedSource: true })
          break
        }
      }
    }
  }
}

/**
 * source calleeType 匹配，兼容 Go 嵌入类型
 * 优先直接匹配 scope.rtype，失败后检查 fclos._base（嵌入基类）
 */
function matchSourceCalleeType(scope: any, fclos: any, expectedType: string): boolean {
  if (!expectedType || expectedType === '*') return true

  // 直接匹配（现有逻辑）
  const printed = AstUtil.prettyPrint(scope?.rtype)
  if (printed === expectedType) return true

  // wrapper rtype fallback：rtype 可能是 { type: undefined, definiteType: <AST node> } 形态
  if (scope?.rtype?.definiteType) {
    if (AstUtil.prettyPrint(scope.rtype.definiteType) === expectedType) return true
  }

  // 嵌入类型 fallback：方法继承自基类时，检查基类 logicalQid
  if (fclos?._base) {
    const baseQid = fclos._base.logicalQid || fclos._base.qid || ''
    const baseType = expectedType.replace(/^\*/, '')
    if (baseQid === baseType || baseQid.endsWith('.' + baseType)) return true
  }

  return false
}

/**
 *
 * @param scope
 * @param node
 * @param callInfo
 * @param funcCallArgTaintSource
 * @param fclos
 */
function introduceFuncArgTaintByRuleConfig(scope: any, node: any, callInfo: CallInfo | undefined, funcCallArgTaintSource: any, fclos?: any): void {
  if (!BasicRuleHandler.getPreprocessReady()) {
    return
  }
  const argvalues = getLegacyArgValues(callInfo)
  const rules = funcCallArgTaintSource
  if (rules && Array.isArray(rules) && rules.length > 0) {
    const call = node
    for (const tspec of rules) {
      if (tspec.fsig) {
        const marray = tspec.fsig.split('.')
        if (call.callee?.type === 'MemberAccess' && _.isArray(argvalues)) {
          if (
            (matchField(call.callee?.property, marray, marray.length - 1) ||
              matchField(call.callee, marray, marray.length - 1)) &&
            matchSourceCalleeType(scope, fclos, tspec.calleeType)
          ) {
            const args = prepareArgs(callInfo, undefined, tspec)
            for (let i = 0; i < args.length; i++) {
              markTaintSource(args[i], { path: node, kind: tspec.kind })
            }
          }
        } else if (call.callee?.type === 'Identifier') {
          if (call.callee.name === tspec.fsig) {
            const args = prepareArgs(callInfo, undefined, tspec)
            for (let i = 0; i < args.length; i++) {
              markTaintSource(args[i], { path: node, kind: tspec.kind })
            }
            break
          }
        }
      }
    }
  }
}

/**
 * 检查目标单元是否已包含任意一个指定的 taint tag。
 * @param unit 待检查符号值
 * @param kinds 待匹配 tag 列表
 * @returns {boolean} 是否已包含任一 tag
 */
function hasAnyTaintTag(unit: any, kinds: string[]): boolean {
  for (const k of kinds) {
    if (unit?.taint?.containsTag(k)) {
      return true
    }
  }
  return false
}

/**
 * 向上遍历当前词法作用域链，判断 identifier 是否为所在函数的形参。
 * 兼容 UAST VariableDeclaration（p.id.name）与历史节点形态（p.name），
 * 并兼容 try/if/for/with 等子块作用域内读取外层函数形参的场景。
 * @param scope 当前词法作用域
 * @param nodeName 标识符名称
 * @returns {boolean} 是否为所在函数的形参
 */
function isEnclosingFunctionParameter(scope: any, nodeName: string | undefined): boolean {
  if (!nodeName) return false
  let cur = scope
  const visited = new Set<any>()
  while (cur && !visited.has(cur) && visited.size < 32) {
    visited.add(cur)
    const params = cur.ast?.fdef?.parameters ?? cur.ast?.node?.parameters
    if (Array.isArray(params) && params.some((p: any) => (p?.id?.name ?? p?.name) === nodeName)) {
      return true
    }
    cur = cur.parent
  }
  return false
}

/**
 * 判断既有污点是否来自同一 AST 节点（多 Checker 重复命中）或来自更上游的不同来源变量。
 * 若是，无需 clone 重置 SOURCE，以免破坏既有上游证据链或重复分配实例。
 * @param target 当前符号值
 * @param validKinds 当前规则对应的有效 tag 列表
 * @param node 当前标识符 AST 节点
 * @param nodeStart 当前节点起始行号
 * @param rulePath 规则中配置的 path 名称
 * @returns {boolean} 是否应保留既有污点源
 */
function shouldKeepExistingGlobalSource(
  target: any,
  validKinds: string[],
  node: any,
  nodeStart: number | undefined,
  rulePath: string
): boolean {
  if (validKinds.length === 0) return false
  if (!validKinds.every((k: string) => target.taint?.containsTag(k))) return false
  const existingTrace = target.taint?.getTrace?.(validKinds[0])
  const head = Array.isArray(existingTrace) ? existingTrace[0] : undefined
  if (!head || head.tag !== 'SOURCE: ') return false
  // 同一 AST 节点被多个 Checker 连续触发（如 python_default + django）
  if (
    head.node === node ||
    (head.file === node.loc?.sourcefile && head.line === nodeStart && head.affectedNodeName === node.name)
  ) {
    return true
  }
  // 局部变量继承自更上游的不同污点源（如 filename = file.filename，上游 SOURCE 为 file）
  return (
    typeof head.affectedNodeName === 'string' &&
    head.affectedNodeName.length > 0 &&
    head.affectedNodeName !== node.name &&
    head.affectedNodeName !== rulePath
  )
}

/**
 * clone 全局标识符时保留不属于本次重标 kind 的既有 tag/trace 与 sanitizerTags，
 * 避免多 Checker 场景下后执行 Checker 清空前序 Checker 注入的污点标签。
 * @param sourceUnit clone 前的原符号值
 * @param clonedUnit clone 后的新符号值
 * @param replacedKinds 本次准备重标的 tag 列表
 */
function preserveUnrelatedTaintTags(sourceUnit: any, clonedUnit: any, replacedKinds: string[]): void {
  if (!sourceUnit?.taint || !clonedUnit?.taint) return
  const existingTags: string[] = sourceUnit.taint.getTags?.() || []
  for (const existingTag of existingTags) {
    if (replacedKinds.includes(existingTag)) continue
    const existingTrace = sourceUnit.taint.getTrace?.(existingTag)
    if (Array.isArray(existingTrace) && existingTrace.length > 0) {
      clonedUnit.taint.materializeTagTrace(existingTag, existingTrace)
    } else {
      clonedUnit.taint.addTag(existingTag)
    }
  }
  const existingSanitizers: any[] = sourceUnit.taint.getSanitizerTags?.() || []
  for (const st of existingSanitizers) {
    clonedUnit.taint.addSanitizerTag(st)
  }
}

/**
 *
 * @param analyzer
 * @param scope
 * @param node
 * @param res
 * @param sourceScopeVal
 */
function introduceTaintAtIdentifier(analyzer: any, scope: any, node: any, res: any, sourceScopeVal: any): any {
  if (!BasicRuleHandler.getPreprocessReady()) {
    return res
  }
  const nodeStart = node.loc?.start?.line
  const nodeEnd = node.loc?.end?.line

  const alreadyTainted = res.taint?.hasTags()
  let target = res

  if (sourceScopeVal && sourceScopeVal.length > 0) {
    for (const val of sourceScopeVal) {
      const paths = val.path
      if (
        res.sid === paths ||
        res.qid === paths ||
        QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(res.qid) === paths ||
        node.name === paths
      ) {
        const valStart = val.locStart
        const valEnd = val.locEnd
        if (typeof valStart === 'undefined' || typeof valEnd === 'undefined') {
          continue
        }
        let shouldMark = false
        if (valStart === 'all' && valEnd === 'all' && val.scopeFile === 'all' && val.scopeFunc === 'all') {
          shouldMark = true
        } else if (valStart === 'all' && valEnd === 'all' && val.scopeFile !== 'all' && val.scopeFunc === 'all') {
          if (typeof node.loc.sourcefile === 'string' && node.loc.sourcefile.includes(val.scopeFile)) {
            shouldMark = true
          }
        } else if (node.loc.sourcefile.includes(val.scopeFile) && nodeStart >= valStart && nodeEnd <= valEnd) {
          shouldMark = true
        }

        if (shouldMark) {
          // 只有全局标识符 source（如 request）才需要拷贝。
          // 路由函数参数等局部 source（locStart/locEnd 为具体行号）不需要拷贝。
          const isGlobalIdentifierSource = valStart === 'all' && valEnd === 'all'
          const kinds = Array.isArray(val.kind) ? val.kind : [val.kind]
          const validKinds = kinds.filter((k: any): k is string => typeof k === 'string' && k.length > 0)
          // 局部 source：子值已持有该 kind 的 tag 时跳过，避免 φ 合并后重复标记
          if (!isGlobalIdentifierSource && hasAnyTaintTag(target, validKinds)) {
            continue
          }
          // 函数参数（entrypoint）、同一节点多 Checker 重复命中、或继承自更上游不同源的局部变量：
          // 保持原有 SOURCE 与证据链，避免 clone 重置
          if (isGlobalIdentifierSource && alreadyTainted) {
            if (hasAnyTaintTag(target, validKinds) && isEnclosingFunctionParameter(scope, node.name)) {
              continue
            }
            if (shouldKeepExistingGlobalSource(target, validKinds, node, nodeStart, paths)) {
              continue
            }
          }
          // 未配置明确 kind 的规则不应对已带污点的对象执行清空式 clone，避免 __default__ 覆盖有效 tag
          if (alreadyTainted && isGlobalIdentifierSource && validKinds.length === 0) {
            continue
          }
          if (alreadyTainted && target === res && isGlobalIdentifierSource) {
            target = buildNewValueInstance(
              analyzer,
              res,
              node,
              scope,
              () => false,
              () => false,
              1,
              { skipTagTraceMap: true }
            )
            preserveUnrelatedTaintTags(res, target, validKinds)
          }
          markTaintSource(target, { path: node, kind: val.kind })
        }
      }
    }
  }
  return target
}

/**
 *
 * @param res
 * @param scope
 * @param node
 * @param taintSource
 */
function introduceTaintAtMemberAccess(res: any, node: any, scope: any, taintSource: any): void {
  if (!BasicRuleHandler.getPreprocessReady()) {
    return
  }
  const sources = taintSource
  if (sources === null || sources === undefined || !Array.isArray(sources) || sources.length === 0) {
    return
  }
  for (const tspec of sources) {
    if (tspec.className === AstUtil.prettyPrint(scope.rtype) && tspec.path === node.property.name) {
      markTaintSource(res, { path: node, kind: tspec.kind })
    }
  }
}

/**
 * match value node with "xx.yy.zz...", invoke mark callback function if matched
 * @param paths
 * @param scp
 * @param rule
 * @param mark_cb
 * @param createIfNotExists
 */
function matchAndMark(paths: any, scp: any, rule: any, mark_cb: any, createIfNotExists: any): void {
  if (paths?.length === 0) {
    mark_cb(scp, rule)
    return
  }

  const path = paths.shift()
  if (path === '*') {
    if (scp.members) {
      for (const i of scp.members.keys()) {
        const u = scp.members.get(i)
        matchAndMark(paths, u, rule, mark_cb, createIfNotExists)
      }
    }
  } else if (path === '**') {
    mark_cb(scp, rule)
    if (scp.members) {
      for (const i of scp.members.keys()) {
        const u = scp.members.get(i)
        matchAndMark(['**'], u, rule, mark_cb, createIfNotExists)
      }
    }
  } else if (path === 'this') {
    const val = scp.getThisObj()
    if (!val) return
    matchAndMark(paths, val, rule, mark_cb, createIfNotExists)
  } else {
    const scpBackup = scp
    scp = Scope.getDefScope(scp, new SymbolValue(scp.qid || '', { sid: path, type: 'Identifier', name: path }))
    if (!scp) {
      scp = scpBackup
    }
    let val = scp?.getFieldValue(path, createIfNotExists)
    if (!val) {
      if (scp.sid !== '<global>') {
        while (scp.hasOwnProperty('parent') && scp.parent) {
          scp = scp.parent
        }
        if (scp?.sid === '<global>') {
          scp = scp.context.modules
        }
        // 确保scp的值不是undefined
        if (scp && typeof scp.getFieldValue === 'function') {
          val = scp.getFieldValue(path, createIfNotExists)
        }
        if (!val) {
          return
        }
      } else {
        return
      }
    }
    matchAndMark(paths, val, rule, mark_cb, createIfNotExists)
  }
}

/**
 * introduce identifier taint globally, no limitation for file and function, usually for benchmark testing
 * @param analyzer
 * @param scope
 * @param node
 * @param res
 * @param sourceScopeVal
 */
function introduceTaintAtIdentifierDirect(analyzer: any, scope: any, node: any, res: any, sourceScopeVal: any): any {
  if (!BasicRuleHandler.getPreprocessReady()) {
    return res
  }
  if (sourceScopeVal) {
    for (const rule of sourceScopeVal) {
      const paths = rule.path
      if (res.sid === paths) {
        markTaintSource(res, { path: node, kind: rule.kind })
      }
    }
  }
}

/**
 * 根据传入的rule，从数组中取出对应位置的元素
 * @param array
 * @param rule
 */
function getArrayElementsByRule(array: any[], rule: any): any[] {
  if (!Array.isArray(array)) return []
  // 辅助函数
  const parseIndex = (indexStr: string): number | null => {
    const index = parseInt(indexStr, 10)
    return Number.isInteger(index) && index >= 0 && index < array.length ? index : null
  }
  const parseRange = (rangeStr: string): any[] => {
    const [startStr, endStr] = rangeStr.split(':')
    const start = parseIndex(startStr) ?? 0
    const end = parseIndex(endStr) ?? array.length
    return start <= end ? array.slice(start, end) : []
  }
  // 根据规则取出对应位置的元素
  // 默认返回整个array
  if (!rule) return array
  if (rule === '*') return array
  // "x:y,z"
  if (rule.includes(',')) {
    const parts = rule.split(',')
    // 如果是组合规则，单独解析每个子规则
    const result = parts.flatMap((part: any) => {
      if (part.includes(':')) {
        return parseRange(part)
      }
      const index = parseIndex(part)
      return index !== null ? [array[index]] : []
    })

    // 过滤掉任何 undefined 或不合法的值后返回结果
    return result.filter((value: any) => value !== undefined)
  }
  // "x:y"
  if (rule.includes(':')) {
    return parseRange(rule)
  }
  // "x"
  const index = parseIndex(rule)
  return index !== null ? [array[index]] : []
}

/**
 * 给定一个entryPoint，为其特定位置的参数打上污点
 * @param entryPoint
 * @param state
 * @param analyzer
 * @param rule
 * e.g., "1:"，":1", "1,2,3", undefined
 * @param sourceKind
 */
function introduceFuncArgTaintBySelfCollection(
  entryPoint: any,
  state: any,
  analyzer: any,
  rule: any,
  sourceKind: any
): void {
  const parameters = entryPoint.ast.fdef?.parameters
  const interestedParas = getArrayElementsByRule(parameters, rule)
  interestedParas.forEach((para) => {
    const argv = analyzer.processInstruction(entryPoint, para, state)
    markTaintSource(argv, { path: para, kind: sourceKind })
  })
}

module.exports = {
  introduceTaintAtIdentifier,
  introduceTaintAtMemberAccess,
  markTaintSource,
  matchAndMark,
  introduceTaintAtFuncCallReturnValue,
  introduceTaintAtIdentifierDirect,
  introduceFuncArgTaintBySelfCollection,
  introduceFuncArgTaintByRuleConfig,
  matchReturnSourceCalleeType,
  setTaint,
  getMarkedSourceCount,
  resetMarkedSourceCount,
  addMarkedSourceCount,
}
