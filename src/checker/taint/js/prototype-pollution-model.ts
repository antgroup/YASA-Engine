/** Syntax evidence supplements symbolic taint; no application code is evaluated. */
const { parse } = require('@babel/parser')
const { traverse } = require('@babel/core')

export const ppLocation = (node: any): string => `${node?.loc?.start?.line}:${node?.loc?.start?.column}`
const location = (node: any): string => `${node?.loc?.start?.line}:${node?.loc?.start?.column + 1}`
export const ppFile = (file: string): string => file.replace(/\\/g, '/')
export interface WritePlan { keys: string[]; traversal: boolean; guarded: boolean; safeTarget: boolean }
export interface PublicFunction { name: string; indexes: number[]; references: Set<string> }
export interface PollutionModule {
  writes: Map<string, WritePlan>
  functions: Map<string, PublicFunction>
  keyOrigins: Map<string, string>
  canonicalCalls: Map<string, string>
  safeCalls: Set<string>
}
const DANGEROUS = ['__proto__', 'constructor', 'prototype']

export function inspectPollutionModule(code: string): PollutionModule {
  const ast = parse(code, { sourceType: 'unambiguous', plugins: ['typescript', 'jsx', 'decorators-legacy'] })
  const model: PollutionModule = { writes: new Map(), functions: new Map(), keyOrigins: new Map(), canonicalCalls: new Map(), safeCalls: new Set() }
  const text = (n: any): string => n ? code.slice(n.start, n.end).replace(/\s+/g, '') : ''
  const same = (a: any, b: any): boolean => !!a && !!b && text(a) === text(b)
  const member = (n: any): boolean => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression'
  const name = (n: any): string => n?.name || n?.value || ''
  const terminal = (n: any): boolean => ['ReturnStatement', 'ThrowStatement', 'ContinueStatement'].includes(n?.type)
    || (n?.type === 'BlockStatement' && terminal(n.body[n.body.length - 1]))
  const array = (n: any, scope: any): any[] | undefined => {
    if (n?.type === 'ArrayExpression') return n.elements?.map((x: any) => x?.type === 'StringLiteral' ? x.value : undefined)
    if (n?.type === 'Identifier') {
      const binding = scope.getBinding(n.name)
      if (binding?.constant && binding.path.node.init?.type === 'ArrayExpression') return array(binding.path.node.init, scope)
    }
    return undefined
  }
  // Return true only when the stated condition establishes safety for this key.
  const safeCondition = (n: any, truth: boolean, key: any, object: any, scope: any): boolean => {
    if (n?.type === 'UnaryExpression' && n.operator === '!') return safeCondition(n.argument, !truth, key, object, scope)
    if (n?.type === 'LogicalExpression') {
      if ((truth && n.operator === '&&') || (!truth && n.operator === '||')) {
        const denied = new Set<string>()
        const collect = (x: any) => {
          if (x?.type === 'LogicalExpression' && x.operator === n.operator) { collect(x.left); collect(x.right); return }
          if (x?.type !== 'BinaryExpression') return
          if ((!truth && ['===', '=='].includes(x.operator)) || (truth && ['!==', '!='].includes(x.operator))) {
            if (same(x.left, key) && x.right?.type === 'StringLiteral') denied.add(x.right.value)
            if (same(x.right, key) && x.left?.type === 'StringLiteral') denied.add(x.left.value)
          }
        }
        collect(n)
        if (DANGEROUS.every(x => denied.has(x))) return true
        return safeCondition(n.left, truth, key, object, scope) || safeCondition(n.right, truth, key, object, scope)
      }
      return safeCondition(n.left, truth, key, object, scope) && safeCondition(n.right, truth, key, object, scope)
    }
    if (n?.type !== 'CallExpression') return false
    if (member(n.callee) && name(n.callee.property) === 'includes' && same(n.arguments[0], key)) {
      const values = array(n.callee.object, scope)
      if (!values?.length || values.some(x => typeof x !== 'string')) return false
      return truth ? values.every(x => !DANGEROUS.includes(x)) : DANGEROUS.every(x => values.includes(x))
    }
    if (!truth) return false
    const callee = text(n.callee)
    if (callee === 'Object.hasOwn' || callee === 'Object.prototype.hasOwnProperty.call') {
      return same(n.arguments[0], object) && same(n.arguments[1], key)
    }
    return member(n.callee) && name(n.callee.property) === 'hasOwnProperty'
      && same(n.callee.object, object) && same(n.arguments[0], key)
  }
  const guarded = (sink: any, key: any, object: any): boolean => {
    let cursor = sink
    while (cursor?.parentPath && !cursor.isFunction()) {
      const parent = cursor.parentPath
      if (parent.isIfStatement()) {
        if (cursor.key === 'consequent' && safeCondition(parent.node.test, true, key, object, parent.scope)) return true
        if (cursor.key === 'alternate' && safeCondition(parent.node.test, false, key, object, parent.scope)) return true
      }
      if (cursor.inList && (parent.isBlockStatement() || parent.isProgram())) {
        for (const previous of cursor.getAllPrevSiblings()) {
          if (previous.isIfStatement() && terminal(previous.node.consequent)
            && safeCondition(previous.node.test, false, key, object, previous.scope)) return true
        }
      }
      cursor = parent
    }
    return false
  }
  const safeRoot = (n: any, scope: any, seen = new Set<any>()): boolean => {
    if (n?.type === 'CallExpression' && text(n.callee) === 'Object.create' && n.arguments[0]?.type === 'NullLiteral') return true
    if (n?.type === 'NewExpression' && ['Map', 'Set', 'WeakMap', 'WeakSet'].includes(n.callee?.name)) return true
    if (member(n)) return safeRoot(n.object, scope, seen)
    if (n?.type !== 'Identifier') return false
    const binding = scope.getBinding(n.name)
    if (!binding || seen.has(binding) || binding.constantViolations.length) return false
    seen.add(binding)
    return safeRoot(binding.path.node.init, binding.path.scope, seen)
  }
  const origin = (binding: any, seen = new Set<any>()): any => {
    if (!binding || seen.has(binding)) return undefined
    seen.add(binding)
    const p = binding.path
    const loop = p.parentPath?.parentPath
    if (loop?.isForInStatement()) return loop.node.right
    if (loop?.isForOfStatement()) {
      const right = loop.node.right
      return text(right?.callee) === 'Object.keys' ? right.arguments[0] : right
    }
    let init = p.node.init
    if (!init) return undefined
    while (member(init)) init = init.object
    if (init?.type === 'CallExpression') {
      if (text(init.callee) === 'Object.keys') return init.arguments[0]
      if (member(init.callee) && name(init.callee.property) === 'split') return init.callee.object
    }
    if (init?.type === 'Identifier') return origin(p.scope.getBinding(init.name), seen) || init
    return undefined
  }
  const exportedNames = new Set<string>()
  for (const statement of ast.program.body) {
    if (statement.type === 'ExportNamedDeclaration' || statement.type === 'ExportDefaultDeclaration') {
      const declaration = statement.declaration
      if (declaration?.id?.name) exportedNames.add(declaration.id.name)
      if (declaration?.type === 'Identifier') exportedNames.add(declaration.name)
      for (const d of declaration?.declarations || []) if (d.id?.name) exportedNames.add(d.id.name)
      for (const s of statement.specifiers || []) if (!statement.source) exportedNames.add(s.local?.name)
    }
  }
  traverse(ast, {
    AssignmentExpression(p: any) {
      if (/^(?:module\.exports(?:\.|$)|exports\.)/.test(text(p.node.left)) && p.node.right?.type === 'Identifier') exportedNames.add(p.node.right.name)
    },
  })
  traverse(ast, {
    Function(p: any) {
      const parent = p.parentPath
      const local = p.node.id?.name || (parent.isVariableDeclarator() ? parent.node.id?.name : '')
      const directExport = parent.isExportNamedDeclaration() || parent.isExportDefaultDeclaration()
      const commonjs = parent.isAssignmentExpression() && /^(?:module\.exports(?:\.|$)|exports\.)/.test(text(parent.node.left))
      const callback = parent.isCallExpression() && ['get','post','put','delete','patch','all','use'].includes(name(parent.node.callee?.property))
      const publicMethod = p.isClassMethod() && p.node.kind !== 'constructor' && !['private','protected'].includes(p.node.accessibility)
        && (p.findParent((x: any) => x.isExportDefaultDeclaration() || x.isExportNamedDeclaration())
          || p.findParent((x: any) => x.isAssignmentExpression() && text(x.node.left) === 'module.exports'))
      if (!directExport && !commonjs && !callback && !publicMethod && !exportedNames.has(local)) return
      const indexes = callback ? [0] : publicMethod ? [] : p.node.params.map((_x: any, i: number) => i)
      const references = new Set<string>()
      for (const index of indexes) {
        const parameter = p.get('params')[index]
        if (!parameter) continue
        for (const id of Object.keys(parameter.getBindingIdentifiers())) {
          const binding = p.scope.getBinding(id)
          if (!binding) continue
          references.add(location(binding.identifier))
          for (const ref of binding.referencePaths) references.add(location(ref.node))
        }
      }
      model.functions.set(location(p.node), { name: local || name(p.node.key) || '<callback>', indexes, references })
    },
    Identifier(p: any) {
      if (!p.isReferencedIdentifier()) return
      const source = origin(p.scope.getBinding(p.node.name))
      if (source && location(source) !== location(p.node)) model.keyOrigins.set(location(p.node), location(source))
    },
    AssignmentExpression(p: any) {
      const lhs = p.node.left
      if (!member(lhs) || !lhs.computed) return
      const chain: any[] = []
      let current = lhs
      while (member(current)) { if (current.computed) chain.unshift(current); current = current.object }
      const keys = chain.map(x => x.property)
      let traversal = false
      let traversalGuarded = false
      if (chain.length < 2 && current?.type === 'Identifier') {
        const binding = p.scope.getBinding(current.name)
        const reads: any[] = []
        for (const write of binding?.constantViolations || []) {
          if (write.getFunctionParent() !== p.getFunctionParent() || write.node.start > p.node.start) continue
          const rhs = write.node.right
          if (member(rhs) && rhs.computed) reads.push({ path: write, node: rhs })
        }
        const initial = binding?.path?.node?.init
        if (member(initial) && initial.computed) reads.push({ path: binding.path, node: initial })
        const fn = p.getFunctionParent()
        const functionName = fn?.node?.id?.name || fn?.parentPath?.node?.id?.name
        if (functionName) fn.traverse({
          Function(inner: any) { inner.skip() },
          CallExpression(call: any) {
            if (call.node.callee?.name !== functionName) return
            for (const arg of call.node.arguments) if (member(arg) && arg.computed && same(arg.object, lhs.object)) reads.push({ path: call, node: arg })
          },
        })
        traversal = reads.length > 0
        traversalGuarded = traversal && reads.every(r => guarded(r.path, r.node.property, r.node.object))
      }
      const allGuards = chain.every(x => (x.property?.type === 'StringLiteral' && !DANGEROUS.includes(x.property.value)) || guarded(p, x.property, x.object))
      model.writes.set(location(p.node), { keys: keys.map(location), traversal,
        guarded: allGuards && (chain.length >= 2 || traversalGuarded), safeTarget: safeRoot(current, p.scope) })
    },
    CallExpression(p: any) {
      if (safeRoot(p.node.arguments[0], p.scope) || (text(p.node.callee) === 'extend' && safeRoot(p.node.arguments[1], p.scope))) model.safeCalls.add(location(p.node))
      let root = p.node.callee
      const suffix: string[] = []
      while (member(root) && !root.computed) { suffix.unshift(name(root.property)); root = root.object }
      if (root?.type !== 'Identifier') return
      const binding = p.scope.getBinding(root.name)
      const specifier = binding?.path
      let moduleName: string | undefined
      let imported: string | undefined
      if (specifier?.isImportSpecifier() || specifier?.isImportDefaultSpecifier() || specifier?.isImportNamespaceSpecifier()) {
        moduleName = specifier.parent.source.value
        imported = specifier.node.imported?.name
      } else if (specifier?.isVariableDeclarator() && specifier.node.init?.callee?.name === 'require') {
        moduleName = specifier.node.init.arguments[0]?.value
      }
      if (['lodash','lodash.merge','lodash.set','deepmerge','extend'].includes(moduleName || '')) {
        model.canonicalCalls.set(location(p.node), [moduleName, imported, ...suffix].filter(Boolean).join('.'))
      }
    },
  })
  return model
}
