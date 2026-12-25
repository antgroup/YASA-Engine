/* eslint-disable import/no-commonjs, import/no-import-module-exports -- CheckerManager loads checker classes with require(). */
import type { FunctionCallInfo } from '../../../../engine/analyzer/common/call-args'
import type { CallExpression, FunctionDefinition, MemberAccess, NewExpression } from '../../../../types/uast'
import {
  HonoEntrypointCollector,
  HONO_CONTEXT,
  HONO_REQUEST,
  getHonoMethod,
  getHonoReceiver,
} from '../../../../engine/analyzer/javascript/hono/entrypoint-collector/hono-entrypoint'
import type { HonoValue } from '../../../../engine/analyzer/javascript/hono/entrypoint-collector/hono-entrypoint'

const TaintChecker = require('../../taint-checker')
const Config = require('../../../../config')
const Source = require('../../common-kit/source-util')
const Rules = require('../../../common/rules-basic-handler')
const { matchSinkAtFuncCall } = require('../../common-kit/sink-util')
const SanitizerChecker = require('../../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../../common/output/taint-output-strategy')

const TAINT_TAG = 'HONO_INPUT'
const REQUEST_METHODS = new Set([
  'query',
  'queries',
  'param',
  'header',
  'cookie',
  'json',
  'text',
  'parseBody',
  'formData',
  'arrayBuffer',
  'blob',
  'valid',
])
const REQUEST_PROPERTIES = new Set(['url', 'path', 'raw'])

interface HonoSinkRule {
  fsig: string
  args: string[]
  attribute?: string
  honoContextMethod?: string
  sanitizerIds?: string[]
}

interface HonoAnalyzer {
  entryPoints: unknown[]
  processInstruction: (scope: unknown, node: FunctionDefinition, state: unknown) => HonoValue
  topScope?: {
    context?: {
      modules?: {
        members?: {
          keys: () => Iterable<string>
          get: (key: string) => HonoValue | undefined
        }
      }
    }
  }
}

interface HonoState {
  callstack?: unknown[]
  callsites?: unknown[]
}

/** Model request input and response sinks for identity-proven Hono handlers. */
class HonoTaintChecker extends TaintChecker {
  private readonly collector = new HonoEntrypointCollector()

  /**
   * Initialize the dedicated checker without enabling other JavaScript sources.
   * @param resultManager - Analyzer finding manager.
   */
  constructor(resultManager: unknown) {
    super(resultManager, 'taint_flow_hono_input')
  }

  /**
   * Publish the callbacks collected while preprocessing route registrations.
   * @param analyzer - JavaScript analyzer.
   */
  triggerAtStartOfAnalyze(analyzer: HonoAnalyzer): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer' || Config.entryPointMode === 'ONLY_CUSTOM') return
    const exportsByQid = new Map<string, HonoValue>()
    const modules = analyzer.topScope?.context?.modules?.members
    for (const key of modules?.keys() || []) {
      const value = modules?.get(key)
      if (value?.qid) exportsByQid.set(value.qid, value)
    }
    analyzer.entryPoints.push(
      ...this.collector.createEntryPoints((value) => {
        const separator = value.qid!.lastIndexOf('.')
        return exportsByQid.get(value.qid!.slice(0, separator))?.members?.get(value.qid!.slice(separator + 1))
      })
    )
  }

  /**
   * Track imported Hono constructors.
   * @param analyzer - Analyzer instance.
   * @param scope - Lexical scope.
   * @param node - Constructor expression.
   * @param state - Execution state.
   * @param info - Constructor result.
   */
  triggerAtNewExprAfter(
    analyzer: unknown,
    scope: unknown,
    node: NewExpression,
    state: HonoState,
    info: FunctionCallInfo
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    this.collector.recordNew(info)
    this.checkSinks(node, state, info)
  }

  /**
   * Collect registrations and check sink arguments using existing taint utilities.
   * @param analyzer - Analyzer instance.
   * @param scope - Lexical scope.
   * @param node - Call expression.
   * @param state - Execution state.
   * @param info - Evaluated call.
   */
  triggerAtFunctionCallBefore(
    analyzer: HonoAnalyzer,
    scope: unknown,
    node: CallExpression,
    state: HonoState,
    info: FunctionCallInfo
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    this.collector.recordCall(node, info, scope, (handler) => analyzer.processInstruction(scope, handler, state))
    this.checkSinks(node, state, info)
  }

  /**
   * Mark only return values of methods on a modeled HonoRequest.
   * @param analyzer - Analyzer instance.
   * @param scope - Lexical scope.
   * @param node - Call expression.
   * @param state - Execution state.
   * @param info - Return value and receiver.
   */
  triggerAtFunctionCallAfter(
    analyzer: HonoAnalyzer,
    scope: unknown,
    node: CallExpression,
    state: unknown,
    info: FunctionCallInfo
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    this.collector.recordReturn(node, info, (handler) => analyzer.processInstruction(scope, handler, state))
    const receiver = getHonoReceiver(info)
    const method = getHonoMethod(node)
    if (info.ret && receiver?.getMisc?.(HONO_REQUEST) && method && REQUEST_METHODS.has(method)) {
      Source.markTaintSource(info.ret, { path: node, kind: TAINT_TAG })
    }
  }

  /**
   * Identify Context.req without tainting Context, then mark request properties.
   * @param analyzer - Analyzer instance.
   * @param scope - Evaluated member receiver.
   * @param node - Member expression.
   * @param state - Execution state.
   * @param info - Member result.
   * @param info.res - Evaluated member value.
   */
  triggerAtMemberAccess(
    analyzer: unknown,
    scope: HonoValue,
    node: MemberAccess,
    state: unknown,
    info: { res?: HonoValue }
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer' || !info.res) return
    let property: unknown
    if (!node.computed && node.property.type === 'Identifier') property = node.property.name
    if (node.property.type === 'Literal') property = node.property.value
    if (property === 'req' && scope.getMisc?.(HONO_CONTEXT)) info.res.setMisc?.(HONO_REQUEST, true)
    if (typeof property === 'string' && REQUEST_PROPERTIES.has(property) && scope.getMisc?.(HONO_REQUEST)) {
      Source.markTaintSource(info.res, { path: node, kind: TAINT_TAG })
    }
  }

  /**
   * Match qualified imports and context response methods, respecting sanitizer tags.
   * @param node - Sink callsite.
   * @param state - Call stack for the reported flow.
   * @param info - Evaluated callee and arguments.
   */
  private checkSinks(node: CallExpression | NewExpression, state: HonoState, info: FunctionCallInfo): void {
    const rules: HonoSinkRule[] = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink || []
    const receiver = getHonoReceiver(info)
    const method = getHonoMethod(node)
    const qid = info.fclos?.qid?.replace('.moduleManager.node:', '.moduleManager.')
    const rule = rules.find((candidate) => {
      if (candidate.honoContextMethod) {
        return receiver?.getMisc?.(HONO_CONTEXT) && method === candidate.honoContextMethod
      }
      return (
        matchSinkAtFuncCall(node, info.fclos, [candidate], info.callInfo).length > 0 ||
        qid?.endsWith(`.${candidate.fsig}`)
      )
    })
    if (!rule) return
    const args = Rules.prepareArgs(info.callInfo, info.fclos, rule)
    const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
    const matches = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      info.fclos,
      args,
      null,
      TAINT_TAG,
      true,
      sanitizers
    )
    for (const { nd, matchedSanitizerTags } of matches || []) {
      if (matchedSanitizerTags.length > 0) continue
      const finding = this.buildTaintFinding(
        this.getCheckerId(),
        this.desc,
        node,
        nd,
        info.fclos,
        TAINT_TAG,
        `${rule.fsig}\nSINK Attribute: ${rule.attribute || rule.fsig}`,
        matchedSanitizerTags,
        state?.callstack,
        state?.callsites
      )
      if (TaintOutputStrategy.isNewFinding(this.resultManager, finding)) {
        this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
      }
    }
  }
}

module.exports = HonoTaintChecker
