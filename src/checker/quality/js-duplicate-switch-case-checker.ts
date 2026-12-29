import type { CaseClause, CompileUnit, SwitchStatement } from '../../types/uast'
import type { IResultManager } from '../../engine/analyzer/common/result-manager'

const Checker = require('../common/checker')
const QualityOutputStrategy = require('../common/output/quality-output-strategy')
const ASTUtil = require('../../util/ast-util')

type CaseTest = NonNullable<CaseClause['test']>
type Constant = string | number | boolean | null
type Analyzer = {
  fileManager: Record<string, { astNode?: CompileUnit }>
  sourceCodeCache: Map<string, string[]>
}

// Only fold expressions whose result cannot depend on bindings or user code.
function constantValue(node: CaseTest, lines: string[] | undefined): Constant | undefined {
  if (node.type === 'Literal') {
    // The JS parser also represents RegExp objects as strings and BigInts as
    // string-valued numbers. Neither can match a string case by strict equality.
    if (node.literalType === 'number' && typeof node.value !== 'number') return undefined
    if (node.literalType === 'string') {
      const { line, column } = node.loc.start
      const quote = lines?.[line - 1]?.[column - 1]
      if (quote !== '"' && quote !== "'" && quote !== '`') return undefined
      // Template literals retain raw escapes, unlike cooked quoted strings.
      if (quote === '`' && String(node.value).includes('\\')) return undefined
    }
    return node.value
  }

  if (node.type === 'UnaryExpression') {
    const value = constantValue(node.argument, lines)
    if (typeof value !== 'number') return undefined
    if (node.operator === '-') return -value
    if (node.operator === '+') return value
    if (node.operator === '~') return ~value
  }

  if (node.type !== 'BinaryExpression') return undefined
  const left = constantValue(node.left, lines)
  const right = constantValue(node.right, lines)
  if (typeof left === 'string' && typeof right === 'string' && node.operator === '+') return left + right
  if (typeof left !== 'number' || typeof right !== 'number') return undefined
  switch (node.operator) {
    case '+':
      return left + right
    case '-':
      return left - right
    case '*':
      return left * right
    case '/':
      return left / right
    case '%':
      return left % right
    case '**':
      return left ** right
    default:
      return undefined
  }
}

class JsDuplicateSwitchCaseChecker extends Checker {
  constructor(manager: IResultManager) {
    super(manager, 'js_duplicate_switch_case')
  }

  // Visit the parsed files once, independently of which entry points run.
  triggerAtStartOfAnalyze(analyzer: Analyzer): void {
    const strategy = QualityOutputStrategy.outputStrategyId
    this.resultManager.getFindings()[strategy] ??= []
    for (const [sourcefile, record] of Object.entries(analyzer.fileManager)) {
      const root = record?.astNode
      if (root?.language !== 'javascript' && root?.language !== 'typescript') continue
      const lines = analyzer.sourceCodeCache.get(sourcefile)
      // Exported functions can occur both as declarations and as export arguments.
      const visited = new Set<string>()
      ASTUtil.visit(root, {
        SwitchStatement: (node: SwitchStatement) => {
          const { line, column } = node.loc.start
          const position = `${line}:${column}`
          if (visited.has(position)) return false
          visited.add(position)
          this.checkSwitch(node, sourcefile, lines)
        },
      })
    }
  }

  private checkSwitch(node: SwitchStatement, sourcefile: string, lines: string[] | undefined): void {
    const first = new Map<Constant, CaseTest['loc']['start']>()
    for (const { test } of node.cases) {
      if (!test) continue
      const value = constantValue(test, lines)
      // Map treats NaN as equal to itself, unlike switch (===).
      if (value === undefined || Number.isNaN(value)) continue
      const previous = first.get(value)
      if (!previous) {
        first.set(value, test.loc.start)
        continue
      }
      this.resultManager.newFinding(
        {
          checkerId: this.checkerId,
          sourcefile,
          message: 'Duplicate case label. An earlier case already matches this value.',
          start: { ...test.loc.start },
          firstCase: { ...previous },
        },
        QualityOutputStrategy.outputStrategyId
      )
    }
  }
}

module.exports = JsDuplicateSwitchCaseChecker
