import type { CallExpression } from '../../types/uast'
import type { IResultManager } from '../../engine/analyzer/common/result-manager'
import type { FunctionCallInfo } from '../../engine/analyzer/common/call-args'
import type { Value } from '../../types/analyzer'

const Checker = require('../common/checker')
const { getCurrentEntryPoint } = require('../../engine/analyzer/common/entrypoint/current-entrypoint')
const { outputStrategyId } = require('../common/output/grammy-output-strategy')

// Inspect only the outgoing text. Do not walk the receiver, the chat ID or options.
function messageSources(text: Value): string[] {
  const sources = new Set<string>()
  const seen = new Set<Value>()
  function collect(value: Value | undefined): void {
    if (!value || seen.has(value)) return
    seen.add(value)
    if (value._meta?.grammySource) sources.add(value._meta.grammySource)
    if (value.exprKind === 'binary' && value.operator === '+') {
      collect(value.left)
      collect(value.right)
    } else if (value.exprKind === 'member') {
      collect(value.object)
    } else if (value.vtype === 'union') {
      value.value.forEach(collect)
    }
  }
  collect(text)
  return [...sources]
}

class GrammyMessagesChecker extends Checker {
  constructor(manager: IResultManager) {
    super(manager, 'grammy_messages')
  }

  triggerAtStartOfAnalyze(): void {
    this.resultManager.getFindings()[outputStrategyId] ??= []
  }

  triggerAtFunctionCallBefore(
    _analyzer: unknown,
    _scope: unknown,
    node: CallExpression,
    _state: unknown,
    info: FunctionCallInfo
  ): void {
    const sink = info.fclos?._meta?.grammySink
    if (!sink) return
    const text = info.callInfo?.callArgs?.args[sink.index]?.value
    const sources = messageSources(text)
    if (!sources.length) return
    const entry = getCurrentEntryPoint()
    this.resultManager.newFinding(
      {
        route: entry.attribute,
        handler: entry.functionName,
        sourcefile: node.loc.sourcefile,
        line: node.loc.start.line,
        column: node.loc.start.column,
        sources,
        sink: sink.name,
      },
      outputStrategyId
    )
  }
}

module.exports = GrammyMessagesChecker
