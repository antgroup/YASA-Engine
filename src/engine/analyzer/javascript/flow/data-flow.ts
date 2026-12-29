import type { FunctionDefinition, Node, Sequence, SwitchStatement, VariableDeclaration } from '../../../../types/uast'
import type { Block } from './function-flow'

const { visit } = require('../../../../util/ast-util')

interface Scope {
  parent?: Scope
  bindings: Map<string, number>
}

// Resolve against the completed scope, not a flat spelling-to-definition map.
// JS UAST keeps the declaration keyword's source offset on the declaration
// (or the surrounding Sequence for a comma-separated list).
function localBindings(fn: FunctionDefinition, source: string) {
  const root: Scope = { bindings: new Map() }
  let scope = root
  let next = 0
  const owners = new Map<Node, Scope>()
  const functionScoped = new Set<Node>()
  // The parser wraps each case body, but all cases share one lexical scope.
  const cases = new Map<Node, Scope>()
  const caseBodies = new Set<Node>()
  const enter = (node: Node) => {
    if (!caseBodies.has(node)) scope = cases.get(node) ?? { parent: scope, bindings: new Map() }
  }
  const leave = (node: Node) => {
    if (!caseBodies.has(node)) scope = scope.parent!
  }
  function isVar(node: Node) {
    const start = node._meta?._extra?.start
    return typeof start === 'number' && source.startsWith('var', start)
  }
  function declare(node: VariableDeclaration) {
    if (node.id.type !== 'Identifier') return
    if (isVar(node)) functionScoped.add(node)
    const owner = functionScoped.has(node) ? root : scope
    if (!owner.bindings.has(node.id.name)) owner.bindings.set(node.id.name, next++)
    owners.set(node.id, owner)
  }
  for (const param of fn.parameters) declare(param)
  visit(fn.body, {
    FunctionDefinition: () => false,
    ClassDefinition: () => false,
    ScopedStatement: enter,
    'ScopedStatement:exit': leave,
    ForStatement: enter,
    'ForStatement:exit': leave,
    RangeStatement: enter,
    'RangeStatement:exit': leave,
    SwitchStatement(node: SwitchStatement) {
      const shared = { parent: scope, bindings: new Map() }
      for (const clause of node.cases) {
        cases.set(clause, shared)
        caseBodies.add(clause.body)
      }
    },
    CaseClause: enter,
    'CaseClause:exit': leave,
    Sequence(node: Sequence) {
      if (isVar(node)) for (const decl of node.expressions) functionScoped.add(decl)
    },
    VariableDeclaration: declare,
    Identifier(node: Node) {
      if (!owners.has(node)) owners.set(node, scope)
    },
  })
  function binding(node: Node) {
    if (node.type !== 'Identifier') return
    for (let owner = owners.get(node); owner; owner = owner.parent) {
      const id = owner.bindings.get(node.name)
      if (id !== undefined) return id
    }
  }
  return { binding, functionScoped, source }
}

interface Access {
  key: string
  variable: string
  kind: 'read' | 'write' | 'mayWrite'
}

// Keep evaluation order within an instruction. In particular, x += y reads
// the old x before generating its replacement. Conditional writes cannot kill
// the reaching definition on a path that skipped the expression.
function accesses(node: Node, { binding, functionScoped, source }: ReturnType<typeof localBindings>) {
  const result: Access[] = []
  function record(target: Node, kind: Access['kind']) {
    let path = ''
    while (target.type === 'MemberAccess' && !target.computed && target.property.type === 'Identifier') {
      path = '.' + target.property.name + path
      target = target.object
    }
    const id = binding(target)
    if (id !== undefined && target.type === 'Identifier') {
      result.push({ key: id + path, variable: target.name + path, kind })
    }
  }

  function evaluate(expr: Node | null | undefined, conditional = false) {
    if (!expr) return
    const write = conditional ? 'mayWrite' : 'write'
    switch (expr.type) {
      case 'Identifier':
        record(expr, 'read')
        break
      case 'VariableDeclaration':
        // Redeclaring a var without an initializer leaves its value intact.
        if (functionScoped.has(expr) && !expr.init) break
        evaluate(expr.init, conditional)
        record(expr.id, write)
        break
      case 'AssignmentExpression': {
        if (expr.operator !== '=') evaluate(expr.left, conditional)
        else if (expr.left.type === 'MemberAccess') {
          evaluate(expr.left.object, conditional)
          if (expr.left.computed) evaluate(expr.left.property, conditional)
        }
        const guarded = conditional || ['&&=', '||=', '??='].includes(expr.operator)
        evaluate(expr.right, guarded)
        record(expr.left, guarded ? 'mayWrite' : 'write')
        break
      }
      case 'MemberAccess':
        evaluate(expr.object, conditional)
        if (expr.computed) evaluate(expr.property, conditional)
        else record(expr, 'read')
        break
      case 'UnaryExpression':
        evaluate(expr.argument, conditional)
        if (expr.operator === '++' || expr.operator === '--' || expr.operator === 'delete') record(expr.argument, write)
        break
      case 'BinaryExpression':
        evaluate(expr.left, conditional)
        evaluate(expr.right, conditional || ['&&', '||', '??'].includes(expr.operator))
        break
      case 'ConditionalExpression':
        evaluate(expr.test, conditional)
        evaluate(expr.consequent, true)
        evaluate(expr.alternative, true)
        break
      case 'CallExpression':
      case 'NewExpression':
        evaluate(expr.callee, conditional)
        for (const arg of expr.arguments) evaluate(arg, conditional)
        break
      case 'ObjectExpression':
        for (const property of expr.properties) evaluate(property, conditional)
        break
      case 'ObjectProperty':
        if (source[expr._meta?._extra?.start] === '[') evaluate(expr.key, conditional)
        evaluate(expr.value, conditional)
        break
      case 'Sequence':
        for (const item of expr.expressions) evaluate(item, conditional)
        break
      case 'TupleExpression':
        for (const item of expr.elements) evaluate(item, conditional)
        break
      case 'ExpressionStatement':
      case 'CastExpression':
        evaluate(expr.expression, conditional)
        break
      case 'SpreadElement':
      case 'YieldExpression':
      case 'ReturnStatement':
      case 'ThrowStatement':
        evaluate(expr.argument, conditional)
        break
      // Nested functions have their own graph. Never descend into their bodies.
    }
  }

  evaluate(node)
  return result
}

type Definitions = Map<string, Set<number>>

function merge(target: Definitions, incoming: Definitions): boolean {
  let changed = false
  for (const [key, values] of incoming) {
    let current = target.get(key)
    if (!current) {
      current = new Set()
      target.set(key, current)
    }
    const size = current.size
    for (const id of values) current.add(id)
    if (current.size !== size) changed = true
  }
  return changed
}

export function reachingDefinitions(
  fn: FunctionDefinition,
  source: string,
  blocks: Block[],
  successors: Block[][],
  instructions: { node: Node }[]
) {
  const locals = localBindings(fn, source)
  const effects = new Map<number, Access[]>()
  const children = new Map<string, Set<string>>()
  for (const block of blocks) {
    for (const id of block.nodes) {
      const actions = accesses(instructions[id].node, locals)
      effects.set(id, actions)
      for (const { key, kind } of actions) {
        if (kind === 'read') continue
        for (let dot = key.indexOf('.'); dot !== -1; dot = key.indexOf('.', dot + 1)) {
          const prefix = key.slice(0, dot)
          if (!children.has(prefix)) children.set(prefix, new Set())
          children.get(prefix)!.add(key)
        }
      }
    }
  }
  const data = new Map<string, { from: number; to: number; variable: string }>()
  const inputs: Definitions[] = successors.map(() => new Map())

  // Revisit a block only when a predecessor contributes new definitions.
  // The input sets grow monotonically, including on a back edge.
  const pending = new Set(blocks)
  for (const block of pending) {
    pending.delete(block)
    const state = new Map(inputs[block.id])
    for (const to of block.nodes) {
      for (const { kind, key, variable } of effects.get(to)!) {
        const previous = state.get(key)
        if (kind === 'read') {
          for (const from of previous ?? []) {
            data.set(`${from}:${to}:${key}`, { from, to, variable })
          }
        } else if (kind === 'mayWrite') {
          state.set(key, new Set([...(previous ?? []), to]))
        } else {
          // Replacing an object also replaces its previously assigned fields.
          for (const field of children.get(key) ?? []) state.delete(field)
          state.set(key, new Set([to]))
        }
      }
    }
    for (const next of successors[block.id]) {
      if (merge(inputs[next.id], state)) pending.add(next)
    }
  }
  return { dataEdges: Array.from(data.values()), effects }
}
