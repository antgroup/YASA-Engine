import type { IResultManager } from '../../engine/analyzer/common/result-manager'
import type {
  BreakStatement,
  CompileUnit,
  ContinueStatement,
  Node,
  ReturnStatement,
  ThrowStatement,
  TryStatement,
} from '../../types/uast'

const Checker = require('../common/checker')
const QualityOutputStrategy = require('../common/output/quality-output-strategy')
const ASTUtil = require('../../util/ast-util')

type Transfer = ReturnStatement | ThrowStatement | BreakStatement | ContinueStatement
type Analyzer = { fileManager: Record<string, { astNode?: CompileUnit }> }
const keywords = {
  ReturnStatement: 'return',
  ThrowStatement: 'throw',
  BreakStatement: 'break',
  ContinueStatement: 'continue',
} as const

function site(node: Transfer) {
  const label = 'label' in node ? node.label?.name : undefined
  return { kind: keywords[node.type], start: { ...node.loc.start }, ...(label ? { label } : {}) }
}

// Stop propagating a pending exit past a nested finally only when the latter
// unconditionally replaces it. A conditional return alone is insufficient.
function alwaysTransfers(node: TryStatement['finalizer']): boolean {
  switch (node?.type) {
    case 'ReturnStatement':
      return !node.isYield
    case 'ThrowStatement':
    case 'BreakStatement':
    case 'ContinueStatement':
      return true
    case 'ScopedStatement':
      return !node.id && node.body.some(alwaysTransfers)
    case 'IfStatement':
      return alwaysTransfers(node.consequent) && alwaysTransfers(node.alternative)
    default:
      return false
  }
}

type FinallyBlock = {
  tryStart: TryStatement['loc']['start']
  finallyStart: TryStatement['loc']['start']
  replacesPending: boolean
  pendingExits: ReturnType<typeof site>[]
}

// A transfer stops at its actual target. In particular, a switch never accepts
// continue, and the catch of a try cannot catch an exception from its own finally.
function stopsAt(node: Transfer, frame: Node, child: Node): boolean {
  if (frame.type === 'FunctionDefinition') return true
  if (node.type === 'ThrowStatement') {
    return frame.type === 'TryStatement' && child === frame.body && !!frame.handlers?.length
  }
  if (node.type === 'ReturnStatement') return false
  if (node.label) {
    // The JS frontend lowers a labelled block or loop to a named scope.
    if (frame.type === 'ScopedStatement') return frame.id?.name === node.label.name
    return frame.type === 'LabeledStatement' && frame.label?.name === node.label.name
  }
  if (frame.type === 'SwitchStatement') return node.type === 'BreakStatement'
  return frame.type === 'ForStatement' || frame.type === 'WhileStatement' || frame.type === 'RangeStatement'
}

function collectTransfers(root: CompileUnit) {
  const stack: Node[] = []
  const visited = new Set<string>()
  const blocks = new Map<TryStatement, FinallyBlock>()
  const escaping = new Map<Transfer, FinallyBlock>()

  function transfer(node: Transfer) {
    if (node.type === 'ReturnStatement' && node.isYield) return
    for (let i = stack.length - 1; i >= 0; i--) {
      const frame = stack[i]
      const child = stack[i + 1] ?? node
      if (stopsAt(node, frame, child)) break
      if (frame.type !== 'TryStatement') continue
      const block = blocks.get(frame)
      if (!block) continue
      if (child === frame.finalizer) {
        // Report once, at the innermost finally crossed by this statement.
        if (!escaping.has(node)) escaping.set(node, block)
      } else {
        block.pendingExits.push(site(node))
        if (block.replacesPending) break
      }
    }
  }

  // Track only ancestors that affect transfer targets and the blocks that
  // distinguish try, catch and finally. Parsed files need not have parent links.
  const boundaries: Record<string, (node: Node) => void | false> = {}
  for (const type of [
    'FunctionDefinition',
    'TryStatement',
    'ScopedStatement',
    'CatchClause',
    'LabeledStatement',
    'ForStatement',
    'RangeStatement',
    'WhileStatement',
    'SwitchStatement',
  ]) {
    boundaries[type] = (node) => {
      if (node.type === 'TryStatement') {
        // Exported declarations can also appear under their export statements.
        const key = `${node.loc.start.line}:${node.loc.start.column}`
        if (visited.has(key)) return false
        visited.add(key)
        if (node.finalizer) {
          blocks.set(node, {
            tryStart: { ...node.loc.start },
            finallyStart: { ...node.finalizer.loc.start },
            replacesPending: alwaysTransfers(node.finalizer),
            pendingExits: [],
          })
        }
      }
      stack.push(node)
    }
    boundaries[`${type}:exit`] = () => {
      stack.pop()
    }
  }
  ASTUtil.visit(root, {
    ...boundaries,
    ReturnStatement: transfer,
    ThrowStatement: transfer,
    BreakStatement: transfer,
    ContinueStatement: transfer,
  })
  return escaping
}

class JsUnsafeFinallyChecker extends Checker {
  constructor(manager: IResultManager) {
    super(manager, 'js_unsafe_finally')
  }

  triggerAtStartOfAnalyze(analyzer: Analyzer): void {
    const strategy = QualityOutputStrategy.outputStrategyId
    this.resultManager.getFindings()[strategy] ??= []
    for (const [sourcefile, record] of Object.entries(analyzer.fileManager)) {
      const root = record?.astNode
      if (root?.language !== 'javascript' && root?.language !== 'typescript') continue
      for (const [node, owner] of collectTransfers(root)) {
        this.resultManager.newFinding(
          {
            checkerId: this.checkerId,
            sourcefile,
            ...site(node),
            message: `A ${keywords[node.type]} leaving finally can override a pending return, exception or jump.`,
            tryStart: owner.tryStart,
            finallyStart: owner.finallyStart,
            pendingExits: owner.pendingExits,
          },
          strategy
        )
      }
    }
  }
}

module.exports = JsUnsafeFinallyChecker
