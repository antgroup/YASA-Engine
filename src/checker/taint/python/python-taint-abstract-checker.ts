import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { getLegacyArgValues } from '../../../engine/analyzer/common/call-args'

const _ = require('lodash')
const commonUtil = require('../../../util/common-util')
const config = require('../../../config')
const { handleException } = require('../../../engine/analyzer/common/exception-handler')

const IntroduceTaint = require('../common-kit/source-util')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const { matchSinkAtFuncCall, matchRegex } = require('../common-kit/sink-util')
const TaintChecker = require('../taint-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const path = require('path')
const QidUnifyUtil = require('../../../util/qid-unify-util')
const FileUtil = require('../../../util/file-util')

const TAINT_TAG_NAME_PYTHON = 'PYTHON_INPUT'
const AIOHTTP_VIEW_REQUEST_SOURCE_ATTR = 'aiohttp_view_request'

/**
 * Normalizes a filesystem path to POSIX format for exact identity comparison.
 * @param filePath raw filesystem path
 * @returns {string} normalized absolute POSIX path (lowercased on Windows)
 */
function normalizeSourcePath(filePath: string): string {
  const normalized = path.resolve(filePath).replace(/\\/g, '/')
  return process.platform === 'win32' ? normalized.toLowerCase() : normalized
}

/**
 * Checks whether a node position falls inside the given line/column span.
 * @param loc node loc object
 * @param val source rule containing locStart/locEnd and optional columns
 * @returns {boolean} true if loc is strictly within val's bounds
 */
function isWithinSourceBounds(loc: any, val: any): boolean {
  const nodeStart = loc?.start?.line
  const nodeEnd = loc?.end?.line
  if (typeof nodeStart !== 'number' || typeof nodeEnd !== 'number') {
    return false
  }
  if (nodeStart < val.locStart || nodeEnd > val.locEnd) {
    return false
  }
  if (
    nodeStart === val.locStart &&
    typeof val.locColumnStart === 'number' &&
    typeof loc?.start?.column === 'number' &&
    loc.start.column < val.locColumnStart
  ) {
    return false
  }
  if (
    nodeEnd === val.locEnd &&
    typeof val.locColumnEnd === 'number' &&
    typeof loc?.end?.column === 'number' &&
    loc.end.column > val.locColumnEnd
  ) {
    return false
  }
  return true
}

/**
 * Checks whether a Lambda node declares a parameter that shadows the given identifier name.
 * @param lambdaNode Lambda AST node
 * @param identName identifier name to check
 * @returns {boolean} true if shadowed
 */
function lambdaShadowsIdentifier(lambdaNode: any, identName: string): boolean {
  const params = Array.isArray(lambdaNode?.parameters) ? lambdaNode.parameters : []
  return params.some((p: any) => p?.id?.name === identName || p?.name === identName)
}

/**
 * Checks whether an enclosing FunctionDefinition loc matches the expected rule bounds.
 * @param funcLoc FunctionDefinition loc object
 * @param val scoped source rule
 * @returns {boolean} true if exact start/end line (and column when present) match
 */
function matchesFunctionLoc(funcLoc: any, val: any): boolean {
  if (funcLoc?.start?.line !== val.locStart || funcLoc?.end?.line !== val.locEnd) {
    return false
  }
  if (
    typeof val.locColumnStart === 'number' &&
    typeof funcLoc?.start?.column === 'number' &&
    funcLoc.start.column !== val.locColumnStart
  ) {
    return false
  }
  if (
    typeof val.locColumnEnd === 'number' &&
    typeof funcLoc?.end?.column === 'number' &&
    funcLoc.end.column !== val.locColumnEnd
  ) {
    return false
  }
  return true
}

/**
 * Checks whether a MemberAccess node belongs strictly to the enclosing function described by val.
 * Rejects nested functions, nested classes, and lambdas that shadow the receiver.
 * @param node MemberAccess AST node
 * @param val scoped source rule
 * @param state current analysis state
 * @returns {boolean} true if enclosing function identity matches val
 */
function matchesEnclosingFunction(node: any, val: any, state: any): boolean {
  const receiverName = node.object?.name
  if (node.parent) {
    let cur = node.parent
    while (cur) {
      if (cur.type === 'ClassDefinition') {
        return false
      }
      if ((cur.type === 'Lambda' || cur.type === 'LambdaExpression') && lambdaShadowsIdentifier(cur, receiverName)) {
        return false
      }
      if (cur.type === 'FunctionDefinition') {
        return cur.id?.name === val.scopeFunc && matchesFunctionLoc(cur.loc, val)
      }
      cur = cur.parent
    }
    return false
  }

  const stack = Array.isArray(state?.callstack) ? state.callstack : []
  if (stack.length === 0) {
    return false
  }
  const topFrame = stack[stack.length - 1]
  const topName = topFrame?.sid || topFrame?.ast?.node?.id?.name
  const topLoc = topFrame?.ast?.node?.loc
  return topName === val.scopeFunc && Boolean(topLoc) && matchesFunctionLoc(topLoc, val)
}

/**
 * Matches an Identifier.Identifier MemberAccess node against explicit aiohttp View scoped member sources.
 * @param node MemberAccess AST node
 * @param sourceScopeVal configured source scope entries
 * @param state current analysis state
 * @returns {any} matched source rule or null
 */
function matchScopedMemberSource(node: any, sourceScopeVal: any, state: any): any {
  if (node.object?.type !== 'Identifier' || node.property?.type !== 'Identifier') {
    return null
  }
  if (!Array.isArray(sourceScopeVal) || sourceScopeVal.length === 0) {
    return null
  }
  const sourceFile = node.loc?.sourcefile
  if (typeof sourceFile !== 'string' || !sourceFile) {
    return null
  }
  const normalizedNodeFile = normalizeSourcePath(sourceFile)
  const memberPath = `${node.object.name}.${node.property.name}`
  return (
    sourceScopeVal.find(
      (val: any) =>
        val?.attribute === AIOHTTP_VIEW_REQUEST_SOURCE_ATTR &&
        val.path === memberPath &&
        typeof val.scopeFile === 'string' &&
        typeof val.scopeFunc === 'string' &&
        typeof val.locStart === 'number' &&
        typeof val.locEnd === 'number' &&
        normalizeSourcePath(val.scopeFile) === normalizedNodeFile &&
        isWithinSourceBounds(node.loc, val) &&
        matchesEnclosingFunction(node, val, state)
    ) || null
  )
}

/**
 *
 */
class PythonTaintAbstractChecker extends TaintChecker {
  /**
   * trigger at identifier
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtIdentifier(analyzer: any, scope: any, node: any, state: any, info: any) {
    const result = IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, info.res, this.sourceScope.value)
    if (result !== undefined) {
      info.res = result
    }
  }

  /**
   * trigger at member access for line-scoped dotted sources (e.g., aiohttp View self.request)
   * @param analyzer analyzer instance
   * @param scope current scope
   * @param node MemberAccess AST node
   * @param state analysis state
   * @param info hook info containing res
   * @returns {void}
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (!info?.res || node?.type !== 'MemberAccess') {
      return
    }
    const matched = matchScopedMemberSource(node, this.sourceScope?.value, state)
    if (matched && !info.res.taint?.containsTag(matched.kind)) {
      IntroduceTaint.markTaintSource(info.res, { path: node, kind: matched.kind })
    }
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionDefinition(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (config.analyzer !== 'PythonAnalyzer') {
      return
    }
    commonUtil.fillSourceScope(info.fclos, this.sourceScope)
  }

  /**
   * trigger before function call
   * @param analyzer
   * @param node
   * @param scope
   * @param state
   * @param info
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any) {
    const { fclos, callInfo } = info
    const funcCallArgTaintSource = this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(fclos?.object, node, callInfo, funcCallArgTaintSource)
    this.checkByNameMatch(node, fclos, callInfo, state)
    this.checkByFieldMatch(node, fclos, callInfo, state)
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
    const { fclos, ret, callInfo } = info
    const funcCallReturnValueTaintSource = this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource

    IntroduceTaint.introduceTaintAtFuncCallReturnValue(fclos, node, ret, funcCallReturnValueTaintSource)
  }

  /**
   * check sink by name
   * @param node
   * @param fclos
   * @param argvalues
   * @param callInfo
   * @param state
   * @returns {boolean}
   */
  checkByNameMatch(node: any, fclos: any, callInfo: CallInfo | undefined, state?: any) {
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink
    if (_.isEmpty(rules)) {
      return
    }
    let rule = matchSinkAtFuncCall(node, fclos, rules, callInfo)
    rule = rule.length > 0 ? rule[0] : null

    if (rule) {
      this.findArgsAndAddNewFinding(node, callInfo, fclos, rule, state)
    }
  }

  /**
   *
   * @param node
   * @param fclos
   * @param argvalues
   * @param state
   * @param qid
   */

  /**
   *
   * @param node
   * @param fclos
   * @param callInfo
   * @param state
   */
  checkByFieldMatch(node: any, fclos: any, callInfo: CallInfo | undefined, state?: any) {
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink
    if (_.isEmpty(rules)) {
      return
    }
    rules.some((rule: any): boolean => {
      if (typeof rule.fsig !== 'string') {
        return false
      }
      const callFull = this.getObj(fclos)
      if (typeof callFull === 'undefined') {
        return false
      }
      if (rule.fsig) {
        if (rule.fsig === callFull) {
          this.findArgsAndAddNewFinding(node, callInfo, fclos, rule, state)
          return true
        }
        // 去除参数元数据后匹配：无 '.' 的裸函数名只精确匹配，有 '.' 的允许后缀匹配
        const stripped = QidUnifyUtil.removeParenthesesFromString(callFull)
        if (stripped === rule.fsig || (rule.fsig.includes('.') && stripped.endsWith(`.${rule.fsig}`))) {
          this.findArgsAndAddNewFinding(node, callInfo, fclos, rule, state)
          return true
        }
      } else {
        if (!rule.fregex) {
          return false
        }
        if (callFull.type === 'MemberAccess' && matchRegex(rule.fregex, fclos.qid)) {
          this.findArgsAndAddNewFinding(node, callInfo, fclos, rule, state)
          return true
        }
      }
      return false
    })
  }

  /**
   * get obj
   * @param fclos
   */
  getObj(fclos: any): any {
    if (typeof fclos?.sid !== 'undefined' && typeof fclos?.qid === 'undefined' && typeof fclos?._this === 'undefined') {
      const index = fclos?.sid.indexOf('>.')
      return index !== -1 ? fclos?.sid.substring(index + 2) : fclos?.sid
    }
    if (typeof fclos?.qid !== 'undefined' && typeof fclos.qid === 'string') {
      const index = fclos.qid.indexOf('>.')
      const result = index !== -1 ? fclos?.qid.substring(index + 2) : fclos?.qid
      return QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(result)
    }
    if (!(fclos === fclos?._this)) {
      return this.getObj(fclos._this)
    }
    if (typeof fclos?.sid === 'string') {
      const index = fclos?.sid.indexOf('>.')
      const result = index !== -1 ? fclos?.sid.substring(index + 2) : fclos?.sid
      if (result) {
        return QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(result)
      }
    }
  }

  /**
   *
   * @param node
   * @param argvalues
   * @param callInfo
   * @param fclos
   * @param rule
   * @param state
   */
  findArgsAndAddNewFinding(node: any, callInfo: CallInfo | undefined, fclos: any, rule: any, state?: any) {
    const args = BasicRuleHandler.prepareArgs(callInfo, fclos, rule)
    const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
    const ndResultWithMatchedSanitizerTagsArray = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      args,
      null,
      TAINT_TAG_NAME_PYTHON,
      true,
      sanitizers
    )
    if (ndResultWithMatchedSanitizerTagsArray) {
      for (const ndResultWithMatchedSanitizerTags of ndResultWithMatchedSanitizerTagsArray) {
        const { nd } = ndResultWithMatchedSanitizerTags
        const { matchedSanitizerTags } = ndResultWithMatchedSanitizerTags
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
          TAINT_TAG_NAME_PYTHON,
          ruleName,
          matchedSanitizerTags,
          state?.callstack,
          state?.callsites
        )
        if (!TaintOutputStrategy.isNewFinding(this.resultManager, taintFlowFinding)) continue
        this.resultManager.newFinding(taintFlowFinding, TaintOutputStrategy.outputStrategyId)
      }
      return true
    }
  }
}

/**
 *
 */
function loadPythonDefaultRule() {
  let pythonDefaultRule
  try {
    const rulePath = FileUtil.getAbsolutePath('./resource/python/python-default-rule.json')
    pythonDefaultRule = FileUtil.loadJSONfile(rulePath)
  } catch (e) {
    handleException(e, 'Error occurred in load python default rule', 'Error occurred in load python default rule')
  }
  return pythonDefaultRule
}

module.exports = { PythonTaintAbstractChecker, loadPythonDefaultRule }
