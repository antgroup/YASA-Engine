import type ApolloServerAnalyzer = require('../../engine/analyzer/javascript/apollo/apollo-server-analyzer')
import type { IResultManager } from '../../engine/analyzer/common/result-manager'
import type { Value } from '../../types/analyzer'

const Checker = require('../common/checker')
const { outputStrategyId } = require('../common/output/apollo-fields-output-strategy')
const { getCurrentEntryPoint } = require('../../engine/analyzer/common/entrypoint/current-entrypoint')

function append(path: string, key: string): string {
  return /^\d+$/.test(key) ? `${path}[${key}]` : `${path}.${key}`
}

// The JS interpreter preserves member reads as symbolic expressions. Follow
// only operands that form the result, never parent scopes or receiver links.
function collectPaths(result: Value | undefined, emit: (source: string, sink: string) => void): void {
  const active = new Set<Value>()
  function visit(value: Value | undefined, sink: string, keys: string[]): void {
    if (!value || active.has(value)) return
    active.add(value)
    if (value._meta?.apolloArgs) {
      emit(keys.reduce(append, 'args'), sink)
    } else if (value.exprKind === 'member') {
      const key = value.property?.name ?? value.property?.value
      if (typeof key === 'string' || typeof key === 'number') visit(value.object, sink, [String(key), ...keys])
    } else if (value.vtype === 'union') {
      for (const item of value.value) visit(item, sink, keys)
    } else if (value.exprKind === 'unary' && value.operator !== 'void' && value.operator !== 'delete') {
      visit(value.argument, sink, keys)
    } else if (value.exprKind === 'binary') {
      visit(value.left, sink, keys)
      visit(value.right, sink, keys)
    } else if (value.vtype === 'object' && !keys.length) {
      for (const [key, member] of value.members.entries()) {
        if (key !== 'prototype') visit(member, append(sink, key), [])
      }
    }
    // A shared value can legitimately appear under several output keys.
    active.delete(value)
  }
  visit(result, 'return', [])
}

class ApolloFieldsChecker extends Checker {
  constructor(manager: IResultManager) {
    super(manager, outputStrategyId)
  }

  triggerAtStartOfAnalyze(): void {
    this.resultManager.getFindings()[outputStrategyId] ??= []
  }

  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: ApolloServerAnalyzer): void {
    const entry = getCurrentEntryPoint()
    if (entry?.framework !== 'apollo') return
    const seen = new Set<string>()
    collectPaths(analyzer.takeResolverResult(), (source, sink) => {
      const key = JSON.stringify([source, sink])
      if (seen.has(key)) return
      seen.add(key)
      this.resultManager.newFinding(
        {
          field: entry.attribute,
          sourcefile: entry.filePath,
          line: entry.funcLocStart,
          source,
          sink,
        },
        outputStrategyId
      )
    })
  }
}

module.exports = ApolloFieldsChecker
