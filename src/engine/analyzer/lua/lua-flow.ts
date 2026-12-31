import type { CallExpression, FunctionDefinition, MemberAccess, Node } from '../../../types/uast'
import type { LuaCompileUnit } from '../../parser/lua/lua-ast-builder'

// Each slot carries possible values, not runtime Lua objects. A call or field read can
// subscribe before its target is known (forward declarations, callbacks, cyclic imports).
type Key = string | number | boolean
type Value = Key | Table | Procedure | typeof requireFunction | typeof setMetatable
type Consumer = (value: Value) => void
const requireFunction = Symbol('require')
const setMetatable = Symbol('setmetatable')

class Slot {
  readonly values = new Set<Value>()
  private readonly users: Consumer[] = []

  constructor(
    private readonly work: Array<() => void>,
    value?: Value
  ) {
    if (value !== undefined) this.values.add(value)
  }

  add(value: Value) {
    if (this.values.has(value)) return
    this.values.add(value)
    for (const use of this.users) this.work.push(() => use(value))
  }

  watch(use: Consumer) {
    this.users.push(use)
    for (const value of this.values) this.work.push(() => use(value))
  }

  send(to: Slot) {
    if (this !== to) this.watch((value) => to.add(value))
  }
}

class Table {
  readonly fields = new Map<Key, Slot>()
  readonly prototypes: Slot

  constructor(private readonly work: Array<() => void>) {
    this.prototypes = new Slot(work)
  }

  field(key: Key): Slot {
    const existing = this.fields.get(key)
    if (existing) return existing
    const slot = new Slot(this.work)
    this.fields.set(key, slot)
    // Only look up requested fields. Cyclic __index chains reuse the same cells.
    this.prototypes.watch((parent) => {
      if (parent instanceof Table) parent.field(key).send(slot)
    })
    return slot
  }
}

export interface Procedure {
  node: FunctionDefinition | LuaCompileUnit
  parameters: Slot[]
  returns: Slot[]
}

export interface LuaCall {
  caller: Procedure
  site: CallExpression
  targets: Set<Procedure>
}

type Binding = { current: Slot; captured?: Slot }
type Scope = {
  locals: Map<string, Binding>
  owner: Procedure
  varargs: Slot[]
  conditional?: boolean
}

function list(node?: Node | null): Node[] {
  if (!node) return []
  return node.type === 'TupleExpression' ? node.elements : [node]
}

function canExpand(node: Node) {
  return (
    !node._meta?.luaSingle && (node.type === 'CallExpression' || (node.type === 'Identifier' && node.name === '...'))
  )
}

function connect(from: Slot[], to: Slot[]) {
  for (let i = 0; i < Math.min(from.length, to.length); i++) from[i].send(to[i])
}

// A project-local, context-insensitive points-to analysis. Build the constraints
// once, then propagate only new targets. No Lua module or host library is executed.
export class LuaFlow {
  readonly calls: LuaCall[] = []
  readonly functions: Procedure[] = []
  readonly modules = new Map<string, Procedure>()
  private readonly globals = new Map<string, Slot>()
  private readonly work: Array<() => void> = []

  // The largest tuple consumed by a binding or formal parameter list bounds
  // expansion of trailing calls and varargs, including recursive forwarding.
  constructor(private readonly width: number) {}

  private slots(count: number) {
    return Array.from({ length: count }, () => new Slot(this.work))
  }

  addModule(file: string, node: LuaCompileUnit): Procedure {
    const module = { node, parameters: [], returns: this.slots(1) }
    this.modules.set(file, module)
    return module
  }

  solve() {
    for (const owner of this.modules.values()) {
      if (owner.node.type === 'CompileUnit') {
        this.block(owner.node.body, { locals: new Map(), owner, varargs: [] })
      }
    }
    // Drain in batches so long alias chains do not recurse or retain consumed tasks.
    while (this.work.length) {
      const tasks = this.work.splice(0)
      for (const task of tasks) task()
    }
  }

  exportsOf(module: Procedure): Array<[string, Procedure]> {
    const exported: Array<[string, Procedure]> = []
    for (const value of module.returns[0].values) {
      if (value instanceof Table) {
        for (const [key, field] of value.fields) {
          for (const item of field.values) {
            if (typeof item === 'object' && !(item instanceof Table)) {
              exported.push([typeof key === 'string' ? key : '[' + key + ']', item])
            }
          }
        }
      } else if (typeof value === 'object') {
        exported.push([value.node.name || '<module>', value])
      }
    }
    return exported
  }

  private global(name: string): Slot {
    let slot = this.globals.get(name)
    if (!slot) {
      slot = new Slot(this.work)
      if (name === 'require') slot.add(requireFunction)
      if (name === 'setmetatable') slot.add(setMetatable)
      this.globals.set(name, slot)
    }
    return slot
  }

  private block(body: Node[], scope: Scope) {
    for (const node of body) this.statement(node, scope)
  }

  private statement(node: Node, scope: Scope) {
    switch (node.type) {
      case 'ScopedStatement':
        this.block(node.body, { ...scope, locals: new Map(scope.locals) })
        break
      case 'VariableDeclaration':
      case 'AssignmentExpression': {
        const local = node.type === 'VariableDeclaration'
        const names = list(local ? node.id : node.left)
        // All RHS expressions and indexed destinations use the pre-assignment bindings.
        const values = this.expressions(list(local ? node.init : node.right), scope, names.length)
        const setters = names.map((name) => this.destination(name, scope, local))
        setters.forEach((set, i) => set(values[i] ?? new Slot(this.work)))
        break
      }
      case 'FunctionDefinition':
        this.define(node, scope)
        break
      case 'ExpressionStatement':
        this.expression(node.expression, scope)
        break
      case 'ReturnStatement':
        connect(this.expressions(list(node.argument), scope, scope.owner.returns.length), scope.owner.returns)
        break
      case 'IfStatement': {
        this.expression(node.test, scope)
        const branch = { ...scope, conditional: true }
        this.statement(node.consequent, branch)
        if (node.alternative) this.statement(node.alternative, branch)
        break
      }
      case 'WhileStatement': {
        const loop = { ...scope, locals: new Map(scope.locals), conditional: true }
        if (!node.isPostTest) this.expression(node.test, scope)
        if (node.body.type === 'ScopedStatement') this.block(node.body.body, loop)
        if (node.isPostTest) this.expression(node.test, loop)
        break
      }
      case 'RangeStatement': {
        this.expressions(list(node.right), scope, 1)
        const loop = { ...scope, locals: new Map(scope.locals), conditional: true }
        for (const variable of [node.key, node.value]) {
          if (variable?.type === 'VariableDeclaration') {
            for (const id of list(variable.id)) this.destination(id, loop, true)(new Slot(this.work))
          }
        }
        this.statement(node.body, loop)
        break
      }
    }
  }

  private destination(node: Node, scope: Scope, local: boolean): (value: Slot) => void {
    if (node.type === 'MemberAccess') {
      const { field } = this.member(node, scope, true)
      return (value) => value.send(field)
    }
    if (node.type !== 'Identifier') return () => {}
    const name = node.name
    if (local) return (value) => scope.locals.set(name, { current: value })
    const binding = scope.locals.get(name)
    if (!binding) return (value) => value.send(this.global(name))
    return (value) => {
      if (scope.conditional) {
        const joined = new Slot(this.work)
        binding.current.send(joined)
        value.send(joined)
        binding.current = joined
      } else binding.current = value
      if (binding.captured) value.send(binding.captured)
    }
  }

  private define(node: FunctionDefinition, scope: Scope): Slot {
    const rest = node.parameters.findIndex((param) => param.variableParam)
    const proc: Procedure = {
      node,
      parameters: this.slots(rest < 0 ? node.parameters.length : rest + this.width),
      returns: this.slots(this.width),
    }
    this.functions.push(proc)
    const result = new Slot(this.work, proc)
    // 'local function f()' binds f before its body, unlike 'local f = function()'.
    if (node.id?.type === 'MemberAccess' && node.modifiers.includes('method')) {
      // Exported methods may have no callers in the project. Retain the table
      // declaring the method as a possible self in addition to actual receivers.
      const { receiver, field } = this.member(node.id, scope, true)
      result.send(field)
      receiver.send(proc.parameters[0])
    } else if (node.id) this.destination(node.id, scope, node.modifiers.includes('local'))(result)
    const locals = new Map<string, Binding>()
    for (const [name, binding] of scope.locals) {
      if (!binding.captured) {
        binding.captured = new Slot(this.work)
        binding.current.send(binding.captured)
      }
      locals.set(name, { current: binding.captured, captured: binding.captured })
    }
    node.parameters.forEach((parameter, i) => {
      if (parameter.id.type === 'Identifier') locals.set(parameter.id.name, { current: proc.parameters[i] })
    })
    this.statement(node.body, { locals, owner: proc, varargs: rest < 0 ? [] : proc.parameters.slice(rest) })
    return result
  }

  private expressions(nodes: Node[], scope: Scope, count: number): Slot[] {
    const result: Slot[] = []
    nodes.forEach((node, i) => {
      const width = i === nodes.length - 1 && canExpand(node) ? Math.max(count - i, 1) : 1
      if (node.type === 'CallExpression') result.push(...this.call(node, scope, width))
      else if (node.type === 'Identifier' && node.name === '...') result.push(...scope.varargs.slice(0, width))
      else result.push(this.expression(node, scope))
    })
    return result
  }

  private key(node: Node, computed: boolean, scope: Scope): Slot {
    if (!computed && node.type === 'Identifier') return new Slot(this.work, node.name)
    return this.expression(node, scope)
  }

  private member(node: MemberAccess, scope: Scope, write = false) {
    const receiver = this.expression(node.object, scope)
    const key = this.key(node.property, node.computed, scope)
    const field = new Slot(this.work)
    if (node._meta?.luaOperator !== '#') {
      receiver.watch((table) => {
        if (!(table instanceof Table)) return
        key.watch((name) => {
          if (typeof name === 'object' || typeof name === 'symbol') return
          if (write) field.send(table.field(name))
          else table.field(name).send(field)
        })
      })
    }
    return { receiver, field }
  }

  private expression(node: Node, scope: Scope): Slot {
    switch (node.type) {
      case 'Identifier':
        return scope.locals.get(node.name)?.current ?? this.global(node.name)
      case 'FunctionDefinition':
        return this.define(node, scope)
      case 'CallExpression':
        return this.call(node, scope, 1)[0]
      case 'MemberAccess':
        return this.member(node, scope).field
      case 'Literal':
        return new Slot(this.work, node.value ?? undefined)
      case 'ObjectExpression': {
        const table = new Table(this.work)
        for (const property of node.properties) {
          if (property.type !== 'ObjectProperty' || !property.value) continue
          const key = this.key(property.key, property._meta?.computed, scope)
          const values = this.expressions([property.value], scope, property._meta?.luaExpands ? this.width : 1)
          key.watch((name) => {
            if (typeof name === 'object' || typeof name === 'symbol') return
            values.forEach((value, i) => value.send(table.field(typeof name === 'number' ? name + i : name)))
          })
        }
        return new Slot(this.work, table)
      }
      case 'BinaryExpression': {
        const left = this.expression(node.left, scope)
        const right = this.expression(node.right, scope)
        if (node.operator === '&&' || node.operator === '||') {
          const choice = new Slot(this.work)
          left.send(choice)
          right.send(choice)
          return choice
        }
        break
      }
      case 'UnaryExpression':
        this.expression(node.argument, scope)
        break
    }
    return new Slot(this.work)
  }

  private call(site: CallExpression, scope: Scope, width: number): Slot[] {
    const member = site.callee.type === 'MemberAccess' ? this.member(site.callee, scope) : undefined
    const target = member?.field ?? this.expression(site.callee, scope)
    const args = this.expressions(site.arguments, scope, this.width)
    if (member && site.callee._meta?.luaMethod) args.unshift(member.receiver)
    const results = this.slots(width)
    const targets = new Set<Procedure>()
    this.calls.push({ caller: scope.owner, site, targets })
    target.watch((value) => {
      if (value === requireFunction) {
        args[0]?.watch((key) => {
          if (typeof key !== 'string') return
          const base = key.replace(/\./g, '/')
          const imported = this.modules.get(base + '.lua') ?? this.modules.get(base + '/init.lua')
          imported?.returns[0].send(results[0])
        })
      } else if (value === setMetatable) {
        args[0]?.watch((table) => {
          if (!(table instanceof Table)) return
          results[0].add(table)
          args[1]?.watch((meta) => {
            if (meta instanceof Table) meta.field('__index').send(table.prototypes)
          })
        })
      } else if (typeof value === 'object' && !(value instanceof Table)) {
        targets.add(value)
        connect(args, value.parameters)
        connect(value.returns, results)
      }
    })
    return results
  }
}
