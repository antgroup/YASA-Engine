import type { IResultManager } from '../../engine/analyzer/common/result-manager'
import type { RubyCompileUnit } from '../../engine/parser/ruby/ruby-ast-builder'
import type { ObjectExpression, ObjectProperty } from '../../types/uast'
const Checker = require('../common/checker')
const Output = require('../common/output/quality-output-strategy')
const ASTUtil = require('../../util/ast-util')

export function duplicates(table: ObjectExpression) {
  const seen = new Map<string, ObjectProperty['loc']['start']>()
  const findings = []
  for (const field of table.properties) {
    if (field.type !== 'ObjectProperty' || field.key.type !== 'Literal') continue
    const { value, _meta, loc, literalType } = field.key
    if (_meta.invalid || (typeof value === 'number' && !Number.isFinite(value))) continue
    // Hash uses eql?: :name differs from "name", and 1 differs from 1.0.
    const kind = _meta.rubySymbol ? 'symbol' : _meta.rubyFloat ? 'float' : literalType
    const id = kind + ':' + String(value)
    const firstKey = seen.get(id)
    if (firstKey) findings.push({ key: value, kind, start: loc.start, firstKey })
    else seen.set(id, loc.start)
  }
  return findings
}
class RubyDuplicateHashKeyChecker extends Checker {
  constructor(manager: IResultManager) {
    super(manager, 'ruby_duplicate_hash_key')
  }
  triggerAtStartOfAnalyze(analyzer: { fileManager: Record<string, { astNode?: RubyCompileUnit }> }) {
    this.resultManager.getFindings()[Output.outputStrategyId] ??= []
    for (const [sourcefile, file] of Object.entries(analyzer.fileManager)) {
      if (file?.astNode?.language !== 'ruby') continue
      ASTUtil.visit(file.astNode, {
        ObjectExpression: (table: ObjectExpression) => {
          for (const finding of duplicates(table))
            this.resultManager.newFinding(
              {
                checkerId: this.checkerId,
                sourcefile,
                message: 'A later Ruby hash entry overwrites this key.',
                ...finding,
              },
              Output.outputStrategyId
            )
        },
      })
    }
  }
}
module.exports = RubyDuplicateHashKeyChecker
module.exports.duplicates = duplicates
