import type { IResultManager } from '../../engine/analyzer/common/result-manager'
import type { LuaCompileUnit } from '../../engine/parser/lua/lua-ast-builder'
import type { CompileUnit, ObjectExpression, ObjectProperty } from '../../types/uast'

const Checker = require('../common/checker')
const QualityOutputStrategy = require('../common/output/quality-output-strategy')
const ASTUtil = require('../../util/ast-util')

type Analyzer = { fileManager: Record<string, { astNode?: CompileUnit | LuaCompileUnit }> }
type Key = string | number | boolean

function constant(node: ObjectProperty['key']): Key | undefined {
  if (node.type === 'Literal') {
    const value = node.value
    // Do not equate a lossy integer or undecoded byte string with a different Lua key.
    if (value === null || node._meta?.luaBytes) return undefined
    if (typeof value === 'number' && (!Number.isFinite(value) || Math.abs(value) > Number.MAX_SAFE_INTEGER)) {
      return undefined
    }
    return value
  }
  if (node.type === 'UnaryExpression' && node.operator === '-') {
    const value = constant(node.argument)
    if (typeof value === 'number') return value === 0 ? 0 : -value
  }
  if (node.type === 'BinaryExpression' && node._meta?.luaOperator === '..') {
    const left = constant(node.left)
    const right = constant(node.right)
    if (typeof left === 'string' && typeof right === 'string') return left + right
  }
  return undefined
}

class LuaDuplicateTableKeyChecker extends Checker {
  constructor(manager: IResultManager) {
    super(manager, 'lua_duplicate_table_key')
  }

  triggerAtStartOfAnalyze(analyzer: Analyzer): void {
    this.resultManager.getFindings()[QualityOutputStrategy.outputStrategyId] ??= []
    for (const [sourcefile, record] of Object.entries(analyzer.fileManager)) {
      const root = record?.astNode
      if (root?.language !== 'lua') continue
      ASTUtil.visit(root, {
        ObjectExpression: (table: ObjectExpression) => this.checkTable(table, sourcefile),
      })
    }
  }

  private checkTable(table: ObjectExpression, sourcefile: string): void {
    // Lua distinguishes false, 0 and "0", while 1 and 1.0 refer to the same key.
    const first = new Map<Key, ObjectProperty['loc']['start']>()
    for (const field of table.properties) {
      // A final list call or vararg may supply zero values.
      if (field.type !== 'ObjectProperty' || field._meta?.luaExpands) continue
      const { key } = field
      const value = key.type === 'Identifier' && !field._meta?.computed ? key.name : constant(key)
      if (value === undefined) continue
      const previous = first.get(value)
      if (!previous) {
        first.set(value, key.loc.start)
        continue
      }
      this.resultManager.newFinding(
        {
          checkerId: this.checkerId,
          sourcefile,
          message: 'Duplicate key in Lua table constructor. The assignment order is unspecified.',
          key: value,
          start: { ...key.loc.start },
          firstKey: { ...previous },
        },
        QualityOutputStrategy.outputStrategyId
      )
    }
  }
}

module.exports = LuaDuplicateTableKeyChecker
