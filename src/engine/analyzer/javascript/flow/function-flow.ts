import type {
  ForStatement,
  FunctionDefinition,
  Node,
  RangeStatement,
  SwitchStatement,
  VariableDeclaration,
  WhileStatement,
} from '../../../../types/uast'
import { reachingDefinitions } from './data-flow'

const { visit, getFunctionDisplayName } = require('../../../../util/ast-util')

export interface Block {
  id: number
  nodes: number[]
}

interface ControlEdge {
  from: number
  to: number
  kind: 'next' | 'true' | 'false' | 'back' | 'break' | 'continue' | 'return' | 'throw'
}

interface Jumps {
  onBreak?: Block
  onContinue?: Block
}

type Role = 'parameter' | 'statement' | 'condition' | 'update' | 'unsupported'

/** Each function has its own block and instruction IDs. Only emit reachable instructions. */
class FunctionGraph {
  private readonly blocks: Block[] = []
  private readonly edges: ControlEdge[] = []
  private readonly instructions: { node: Node; role: Role }[] = []
  private readonly entry = this.block()
  private readonly exit = this.block()

  private block(): Block {
    const block = { id: this.blocks.length, nodes: [] }
    this.blocks.push(block)
    return block
  }

  private edge(from: Block | null, to: Block, kind: ControlEdge['kind'] = 'next') {
    if (from) this.edges.push({ from: from.id, to: to.id, kind })
  }

  private emit(block: Block, node: Node, role: Role = 'statement') {
    block.nodes.push(this.instructions.length)
    this.instructions.push({ node, role })
  }

  // A null tail means no path can fall through to the following statement.
  private sequence(nodes: Node[], start: Block, jumps: Jumps): Block | null {
    let tail: Block | null = start
    for (const node of nodes) {
      if (!tail) break
      tail = this.statement(node, tail, jumps)
    }
    return tail
  }

  private statement(node: Node, current: Block, jumps: Jumps): Block | null {
    switch (node.type) {
      case 'ScopedStatement':
        return this.sequence(node.body, current, jumps)
      case 'Sequence':
        return this.sequence(node.expressions, current, jumps)
      case 'Noop':
      case 'FunctionDefinition':
        return current
      case 'IfStatement': {
        this.emit(current, node.test, 'condition')
        const yes = this.block()
        const no = this.block()
        this.edge(current, yes, 'true')
        this.edge(current, no, 'false')
        const left = this.statement(node.consequent, yes, jumps)
        if (!node.alternative) {
          this.edge(left, no)
          return no
        }
        const right = this.statement(node.alternative, no, jumps)
        if (!left || !right) return left || right
        const join = this.block()
        this.edge(left, join)
        this.edge(right, join)
        return join
      }
      case 'WhileStatement':
      case 'RangeStatement':
      case 'ForStatement':
        return this.loop(node, current)
      case 'SwitchStatement':
        return this.dispatch(node, current, jumps)
      case 'ContinueStatement':
      case 'BreakStatement': {
        const isBreak = node.type === 'BreakStatement'
        const target = isBreak ? jumps.onBreak : jumps.onContinue
        if (node.label || !target) {
          this.emit(current, node, 'unsupported')
          return current
        }
        this.emit(current, node)
        this.edge(current, target, isBreak ? 'break' : 'continue')
        return null
      }
      case 'ReturnStatement':
      case 'ThrowStatement':
        this.emit(current, node)
        this.edge(current, this.exit, node.type === 'ReturnStatement' ? 'return' : 'throw')
        return null
      case 'LabeledStatement':
      case 'TryStatement':
        this.emit(current, node, 'unsupported')
        return current
      default:
        this.emit(current, node)
        return current
    }
  }

  private loop(node: WhileStatement | RangeStatement | ForStatement, current: Block): Block {
    // JS lowers for..of/for..in to a temporary followed by a binding
    // inside the loop body. The iterable expression runs only once.
    const init = node.type === 'RangeStatement' ? (node.key ?? node.value) : node.type === 'ForStatement' && node.init
    const condition = node.type === 'RangeStatement' ? node : node.test
    const update = node.type === 'ForStatement' && node.update
    const postTest = node.type === 'WhileStatement' && node.isPostTest
    const header = this.block()
    const body = this.block()
    const step = update ? this.block() : header
    const done = this.block()
    const before = init ? this.statement(init, current, {}) : current
    this.edge(before, postTest ? body : header)
    if (condition) {
      this.emit(header, condition, 'condition')
      this.edge(header, body, 'true')
      this.edge(header, done, 'false')
    } else {
      this.edge(header, body)
    }
    const tail = this.statement(node.body, body, { onBreak: done, onContinue: step })
    this.edge(tail, step, update || postTest ? 'next' : 'back')
    if (update) {
      this.emit(step, update, 'update')
      this.edge(step, header, 'back')
    }
    return done
  }

  private dispatch(node: SwitchStatement, current: Block, jumps: Jumps): Block {
    this.emit(current, node.discriminant, 'condition')
    const done = this.block()
    const bodies = node.cases.map(() => this.block())
    let fallback = done
    let test = current
    // Match in source order, deferring default until every case failed.
    // Fallthrough goes directly to the next body, bypassing its test.
    node.cases.forEach((clause, i) => {
      if (clause.test) {
        this.emit(test, clause.test, 'condition')
        const next = this.block()
        this.edge(test, bodies[i], 'true')
        this.edge(test, next, 'false')
        test = next
      } else {
        fallback = bodies[i]
      }
      const tail = this.statement(clause.body, bodies[i], { ...jumps, onBreak: done })
      this.edge(tail, bodies[i + 1] ?? done)
    })
    this.edge(test, fallback)
    return done
  }

  build(fn: FunctionDefinition, name: string, source: string) {
    for (const param of fn.parameters) this.emit(this.entry, param, 'parameter')
    this.edge(this.statement(fn.body, this.entry, {}), this.exit)

    // A loop may never reach its update, test or exit (e.g. for (;;) { return 1 }).
    const successors = this.blocks.map(() => [] as Block[])
    for (const edge of this.edges) successors[edge.from].push(this.blocks[edge.to])
    const reachable = new Set([this.entry])
    for (const block of reachable) {
      for (const next of successors[block.id]) reachable.add(next)
    }
    const blocks = this.blocks.filter((block) => reachable.has(block) || block === this.exit)
    const controlEdges = this.edges.filter((edge) => reachable.has(this.blocks[edge.from]))
    const { dataEdges, effects } = reachingDefinitions(fn, source, blocks, successors, this.instructions)
    const nodes = this.instructions.flatMap(({ node, role }, id) => {
      if (!effects.has(id)) return []
      const reads = new Set<string>()
      const writes = new Set<string>()
      for (const access of effects.get(id)!) {
        const names = access.kind === 'read' ? reads : writes
        names.add(access.variable)
      }
      return [{ id, role, type: node.type, loc: node.loc, reads: [...reads], writes: [...writes] }]
    })
    return {
      name,
      loc: fn.loc,
      entry: this.entry.id,
      exit: this.exit.id,
      blocks,
      nodes,
      controlEdges,
      dataEdges,
      unsupported: nodes.filter((node) => node.role === 'unsupported').map(({ type, loc }) => ({ type, loc })),
    }
  }
}

/** Exported declarations can appear both in a Sequence and its ExportStatement. */
export function buildFunctionFlows(root: Node, source: string) {
  const flows: ReturnType<FunctionGraph['build']>[] = []
  const seen = new Set<FunctionDefinition>()
  const owners = new Map<Node, VariableDeclaration>()
  visit(root, {
    VariableDeclaration(decl: VariableDeclaration) {
      if (decl.init?.type === 'FunctionDefinition') owners.set(decl.init, decl)
    },
    FunctionDefinition(fn: FunctionDefinition) {
      if (seen.has(fn)) return false
      seen.add(fn)
      flows.push(new FunctionGraph().build(fn, getFunctionDisplayName(fn, owners.get(fn)), source))
    },
  })
  return flows
}
