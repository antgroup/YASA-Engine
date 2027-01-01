import { posix } from 'node:path'
import type { Instruction, CallExpression, FunctionDefinition } from '@ant-yasa/uast-spec'
import type { RubyCompileUnit } from '../../parser/ruby/ruby-ast-builder'

type Value = string | Procedure
type Values = Set<Value>
type Frame = Map<string, Values>
export interface Procedure {
  node: RubyCompileUnit | FunctionDefinition
  name: string
  owner: string
  receiver?: string
  definition?: Procedure
  file: string
  parent?: Procedure
  variables: Frame
  result: Values
}
interface Call {
  caller: Procedure
  site: CallExpression
  targets: Set<Procedure>
}

function identifier(n?: Instruction | null) {
  return n?.type === 'Identifier' ? n.name : ''
}
function slot<K, V>(map: Map<K, Set<V>>, key: K) {
  let set = map.get(key)
  if (!set) {
    set = new Set<V>()
    map.set(key, set)
  }
  return set
}
function union(...values: Values[]): Values {
  return new Set(values.flatMap((s) => [...s]))
}

// Receiver tags end in '.' for class methods and '#' for instance methods.
// Each invocation contributes to the same method summary. The lattice is finite:
// only source classes and block definitions can introduce values.
export class RubyFlow {
  readonly modules = new Map<string, Procedure>()
  readonly functions: Procedure[] = []
  private methods = new Map<string, Set<Procedure>>()
  private blocks = new Map<FunctionDefinition, Procedure>()
  private includes = new Map<string, string[]>()
  private prepends = new Map<string, string[]>()
  private readers = new Map<string, string>()
  private writers = new Map<string, string>()
  private bases = new Map<string, string>()
  private classes = new Set<string>()
  private fields: Frame = new Map()
  // Keep graph nodes tied to the source definition, but separate inherited
  // class method summaries by the actual class on which the method ran.
  private specializations = new Map<Procedure, Map<string, Procedure>>()
  private specializedBodies: Procedure[] = []
  private sites = new Map<CallExpression, Call>()
  get calls() {
    return this.sites.values()
  }
  private changed = false

  addModule(file: string, node: RubyCompileUnit) {
    const mod: Procedure = { file, node, name: file, owner: 'Object#', variables: new Map(), result: new Set() }
    this.modules.set(file, mod)
    this.index(node.body, mod, '')
    return mod
  }
  *exportsOf(mod: Procedure): Iterable<[string, Procedure]> {
    for (const proc of this.functions) if (proc.file === mod.file && !proc.parent) yield [proc.name, proc]
  }
  private bindAlias(stmt: Instruction, owner: string) {
    // Prism represents both bare and colon-prefixed alias operands as symbols.
    // Restrict alias_method to literal arguments on the current class or module.
    let names: Instruction[]
    if (stmt.type === 'Sequence' && stmt._meta.rubyKind === 'AliasMethodNode') {
      names = stmt.expressions
    } else if (
      stmt.type === 'ExpressionStatement' &&
      stmt.expression.type === 'CallExpression' &&
      identifier(stmt.expression.callee) === 'alias_method'
    ) {
      names = stmt.expression.arguments
    } else return
    if (names.length !== 2) return
    const [to, from] = names
    if (
      to.type !== 'Literal' ||
      from.type !== 'Literal' ||
      typeof to.value !== 'string' ||
      typeof from.value !== 'string' ||
      to._meta.invalid ||
      from._meta.invalid
    )
      return
    const key = owner + to.value
    const source = owner + from.value
    // An alias keeps the body that existed at the declaration, even after redefinition.
    const targets = this.lookup(owner, from.value)
    if (targets) this.methods.set(key, new Set(targets))
    const reader = this.readers.get(source)
    const writer = this.writers.get(source)
    if (reader) this.readers.set(key, reader)
    if (writer) this.writers.set(key, writer)
  }
  private index(items: Instruction[], parent: Procedure, namespace: string) {
    for (const n of items) {
      if (n.type === 'ClassDefinition') {
        const id = identifier(n.id)
        const name = (namespace && !id.startsWith('::') ? namespace + '::' : '') + id.replace(/^::/, '')
        this.classes.add(name)
        if (n.supers.length) this.bases.set(name, identifier(n.supers[0]))
        for (const stmt of n.body) {
          this.bindAlias(stmt, name + '#')
          this.index([stmt], parent, name)
          if (stmt.type !== 'ExpressionStatement' || stmt.expression.type !== 'CallExpression') continue
          const directive = identifier(stmt.expression.callee)
          if (['attr_reader', 'attr_writer', 'attr_accessor'].includes(directive)) {
            for (const attr of stmt.expression.arguments) {
              if (attr.type !== 'Literal' || typeof attr.value !== 'string') continue
              const key = name + '#' + attr.value
              if (directive !== 'attr_writer') this.readers.set(key, name + '#@' + attr.value)
              if (directive !== 'attr_reader') this.writers.set(key + '=', name + '#@' + attr.value)
            }
          }
          if (!['include', 'extend', 'prepend'].includes(directive)) continue
          const map = directive === 'prepend' ? this.prepends : this.includes
          const owner = name + (directive === 'extend' ? '.' : '#')
          const names = stmt.expression.arguments.map(identifier).filter(Boolean)
          map.set(owner, [...names, ...(map.get(owner) ?? [])])
        }
      } else if (n.type === 'FunctionDefinition') {
        const block = n.modifiers.includes('block')
        const receiver = n._meta.receiver
        const klass = receiver && receiver !== 'self' ? String(receiver) : namespace || 'Object'
        const owner = block ? parent.owner : klass + (receiver ? '.' : '#')
        const name = block ? 'block@' + n.loc.start.line + ':' + n.loc.start.column : owner + identifier(n.id)
        const proc: Procedure = {
          file: parent.file,
          node: n,
          name,
          owner,
          parent: block ? parent : undefined,
          variables: new Map(),
          result: new Set(),
        }
        this.functions.push(proc)
        if (block) this.blocks.set(n, proc)
        else slot(this.methods, name).add(proc)
        this.index([n.body, ...n.parameters], proc, namespace)
      } else {
        // Only follow UAST children, never the parent pointers installed by the walker.
        for (const [key, value] of Object.entries(n)) {
          if (['parent', 'loc', '_meta', 'fdef'].includes(key)) continue
          const children = (Array.isArray(value) ? value : [value]).filter(
            (child) => child && typeof child.type === 'string'
          )
          if (children.length) this.index(children, parent, namespace)
        }
      }
    }
  }
  private merge(target: Values, values: Values) {
    for (const v of values)
      if (!target.has(v)) {
        target.add(v)
        this.changed = true
      }
  }
  private resolveClass(name: string, owner: string) {
    if (name.startsWith('::')) return name.slice(2)
    const parts = owner.slice(0, -1).split('::')
    while (parts.length) {
      const path = parts.join('::') + '::' + name
      if (this.classes.has(path)) return path
      parts.pop()
    }
    return name
  }
  private baseOf(owner: string) {
    const base = this.bases.get(owner.slice(0, -1))
    return base ? this.resolveClass(base, owner) + owner.slice(-1) : ''
  }
  private lookup(owner: string, name: string, visited = new Set<string>(), mixin = false): Set<Procedure> | undefined {
    if (!owner || visited.has(owner)) return
    visited.add(owner)
    for (const module of this.prepends.get(owner) ?? []) {
      const match = this.lookup(this.resolveClass(module, owner) + '#', name, visited, true)
      if (match) return match
    }
    const matches = this.methods.get(owner + name)
    if (matches) return matches
    for (const module of this.includes.get(owner) ?? []) {
      const match = this.lookup(this.resolveClass(module, owner) + '#', name, visited, true)
      if (match) return match
    }
    if (!mixin) return this.lookup(this.baseOf(owner) || (owner.endsWith('#') ? 'Object#' : ''), name, visited)
  }
  // Prism distinguishes a captured local from a same-named block parameter,
  // even when neither has acquired a receiver value yet.
  private lexicalFrame(proc: Procedure, depth: number): Frame {
    while (depth-- > 0 && proc.parent) proc = proc.parent
    return proc.variables
  }
  private specialize(fn: Procedure, receiver: string): Procedure {
    if (!receiver.endsWith('.') || fn.owner === receiver || !fn.owner.endsWith('.')) return fn
    let byClass = this.specializations.get(fn)
    if (!byClass) {
      byClass = new Map()
      this.specializations.set(fn, byClass)
    }
    let context = byClass.get(receiver)
    if (!context) {
      context = {
        ...fn,
        receiver,
        definition: fn,
        variables: new Map(),
        result: new Set(),
        parent: fn.parent ? this.specialize(fn.parent, receiver) : undefined,
      }
      byClass.set(receiver, context)
      this.specializedBodies.push(context)
      this.changed = true
    }
    return context
  }
  private read(proc: Procedure, name: string): Values {
    if (name === 'self') return new Set([proc.receiver ?? proc.owner])
    if (name.startsWith('@')) return slot(this.fields, (proc.receiver ?? proc.owner) + name)
    const klass = this.resolveClass(name, proc.owner)
    if (this.classes.has(klass)) return new Set([klass + '.'])
    return proc.variables.get(name) ?? (proc.parent ? this.read(proc.parent, name) : new Set<Value>())
  }
  private invoke(site: CallExpression, caller: Procedure): Values {
    let edge = this.sites.get(site)
    if (!edge) {
      edge = { site, caller: caller.definition ?? caller, targets: new Set() }
      this.sites.set(site, edge)
    }
    const callee = site.callee
    let name = callee.type === 'MemberAccess' ? identifier(callee.property) : identifier(callee)
    const keywords = new Map<string, Values>()
    const args = site.arguments.map((arg) => {
      if (arg.type !== 'ObjectExpression' || !arg._meta.keyword) return this.evaluate(arg, caller)
      for (const field of arg.properties) {
        if (field.type === 'ObjectProperty' && field.key.type === 'Literal' && field.key._meta.rubySymbol) {
          keywords.set(String(field.key.value), this.evaluate(field.value, caller))
        } else this.evaluate(field, caller)
      }
      return new Set<Value>()
    })
    let block = site._meta.block ? args.pop() : undefined
    const result: Values = new Set()
    let receivers = callee.type === 'MemberAccess' ? this.evaluate(callee.object, caller) : this.read(caller, 'self')
    if (callee.type === 'Identifier') {
      if (name === 'yield') receivers = this.read(caller, '<block>')
      if (name === 'super') {
        if (!block) block = this.read(caller, '<block>')
        const base = this.baseOf(caller.owner)
        receivers = new Set(base ? [base] : [])
        name = caller.name.slice(caller.owner.length)
        if (site._meta.forward && caller.node.type === 'FunctionDefinition')
          for (const p of caller.node.parameters) args.push(this.read(caller, identifier(p.id)))
      }
      if (name === 'require_relative' || name === 'require') {
        const arg = site.arguments[0]
        if (arg?.type === 'Literal' && typeof arg.value === 'string') {
          const file = arg.value.replace(/(\.rb)?$/, '.rb')
          const mod =
            name === 'require_relative'
              ? this.modules.get(posix.join(posix.dirname(caller.file), file))
              : (this.modules.get(file) ?? this.modules.get('lib/' + file))
          if (mod) edge.targets.add(mod)
        }
        return result
      }
    }
    // Graph edges accumulate across contexts; only consume the current dispatch here.
    const dispatch = new Set<Procedure>()
    for (const value of receivers) {
      if (typeof value !== 'string') {
        if (name === 'yield' || name === 'call' || name === '[]') dispatch.add(value)
        continue
      }
      const reader = this.readers.get(value + name)
      const writer = this.writers.get(value + name)
      if (reader) {
        for (const v of slot(this.fields, reader)) result.add(v)
      }
      if (writer && args[0]) {
        this.merge(slot(this.fields, writer), args[0])
        for (const v of args[0]) result.add(v)
      }
      if (name === 'new' && value.endsWith('.')) {
        const instance = value.slice(0, -1) + '#'
        result.add(instance)
        for (const fn of this.lookup(instance, 'initialize') ?? []) dispatch.add(fn)
      } else {
        const isSuper = callee.type === 'Identifier' && callee.name === 'super'
        const actual = isSuper ? (caller.receiver ?? caller.owner) : value
        for (const fn of this.lookup(value, name) ?? []) dispatch.add(this.specialize(fn, actual))
      }
    }
    for (const fn of dispatch) {
      edge.targets.add(fn.definition ?? fn)
      if (fn.node.type !== 'FunctionDefinition') continue
      fn.node.parameters.forEach((param, i) => {
        const kind = param._meta.parameter
        const input =
          kind === 'BlockParameterNode'
            ? block
            : String(kind).includes('KeywordParameter')
              ? keywords.get(identifier(param.id))
              : args[i]
        if (input) this.merge(slot(fn.variables, identifier(param.id)), input)
      })
      if (block) this.merge(slot(fn.variables, '<block>'), block)
      if (name !== 'new') for (const v of fn.result) result.add(v)
    }
    return result
  }
  private sequence(items: Instruction[], proc: Procedure) {
    let result: Values = new Set()
    for (const n of items) result = this.evaluate(n, proc)
    return result
  }
  private evaluate(n: Instruction | null | undefined, proc: Procedure): Values {
    if (!n) return new Set()
    switch (n.type) {
      case 'Identifier':
        if (typeof n._meta.depth === 'number') return slot(this.lexicalFrame(proc, n._meta.depth), n.name)
        return this.read(proc, n.name)
      case 'FunctionDefinition': {
        const fn = this.blocks.get(n)
        return new Set(fn ? [proc.receiver ? this.specialize(fn, proc.receiver) : fn] : [])
      }
      case 'ClassDefinition':
        this.sequence(n.body, proc)
        break
      case 'ExpressionStatement':
        return this.evaluate(n.expression, proc)
      case 'ScopedStatement':
        return this.sequence(n.body, proc)
      case 'Sequence':
        return this.sequence(n.expressions, proc)
      case 'CallExpression':
        return this.invoke(n, proc)
      case 'ReturnStatement': {
        const value = this.evaluate(n.argument, proc)
        this.merge(proc.result, value)
        return value
      }
      case 'ConditionalExpression':
        this.evaluate(n.test, proc)
        return union(this.evaluate(n.consequent, proc), this.evaluate(n.alternative, proc))
      case 'WhileStatement':
        this.evaluate(n.test, proc)
        this.evaluate(n.body, proc)
        break
      case 'UnaryExpression':
        this.evaluate(n.argument, proc)
        break
      case 'TupleExpression':
        this.sequence(n.elements, proc)
        break
      case 'ObjectExpression':
        this.sequence(n.properties, proc)
        break
      case 'ObjectProperty':
        this.evaluate(n.key, proc)
        this.evaluate(n.value, proc)
        break
      case 'SpreadElement':
        this.evaluate(n.argument, proc)
        break
      case 'AssignmentExpression': {
        const value = this.evaluate(n.right, proc),
          id = identifier(n.left)
        if (id) {
          const frame = this.lexicalFrame(proc, n.left._meta.depth ?? 0)
          const target = id.startsWith('@') ? slot(this.fields, (proc.receiver ?? proc.owner) + id) : slot(frame, id)
          this.merge(target, value)
          if (n._meta.rubyAssignment === '||=' || n._meta.rubyAssignment === '&&=') return target
        }
        return value
      }
    }
    return new Set()
  }
  solve() {
    do {
      this.changed = false
      for (const mod of this.modules.values()) if (mod.node.type === 'CompileUnit') this.sequence(mod.node.body, mod)
      for (const fn of [...this.functions, ...this.specializedBodies])
        if (fn.node.type === 'FunctionDefinition') {
          for (const p of fn.node.parameters)
            if (p.init) this.merge(slot(fn.variables, identifier(p.id)), this.evaluate(p.init, fn))
          this.merge(fn.result, this.evaluate(fn.node.body, fn))
        }
    } while (this.changed)
  }
}
