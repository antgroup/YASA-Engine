import path from 'node:path'
import fs from 'node:fs'
import glob from 'fast-glob'

import * as u from '@ant-yasa/uast-spec'
import kotlinLanguage from './language'
import javaCFG from './java-cfg'
import linkSources from './source-linker'
import { compileSources, jvmUnit } from './jvm-bridge'

/** Convert typed frontend output into validated UAST nodes.
 * @param file Absolute source file
 * @param unit Kotlin file descriptor
 * @returns {object} UAST compilation unit
 */
function lower(file: string, unit: any) {
  const at = (node: any, source: any) => {
    node.loc = { sourcefile: file, start: source.start, end: source.end }
    return node
  }
  const type = (name: string) => u.scopedType(u.identifier(name), null)
  /** Preserve compiler bindings on method calls and allocations.
   * @param e Call descriptor
   * @param lowerArg Lower nested expressions
   * @returns {object} Bound invocation
   */
  function invocation(e: any, lowerArg: (arg: any) => any): any {
    const id = at(u.identifier(e.name), e)
    const callee = e.receiver ? at(u.memberAccess(lowerArg(e.receiver), id, false), e) : id
    const build = e.dispatch === 'new' ? u.newExpression : u.callExpression
    const call = build(callee, e.args.map(lowerArg))
    call._meta.kotlinBinding = {
      order: e.order,
      names: e.names,
      invoke: e.invoke,
      generated: e.generated,
      collection: e.collection,
      types: e.bindings,
      result: e.result,
    }
    if (e.ancestry) call._meta.kotlinAncestry = e.ancestry
    if (e.implementations) call._meta.kotlinImplementations = e.implementations
    if (e.scope) call._meta.kotlinScope = e.scope
    if (e.dispatch) call._meta.kotlinDispatch = e.dispatch
    if (e.targets) call._meta.kotlinCandidates = e.targets
    if (e.receiverClass) call._meta.kotlinReceiverClass = e.receiverClass
    if (e.safe) call._meta.kotlinSafe = true
    call._meta.kotlinTarget = e.target
    return at(call, e)
  }
  const wrap = (node: any) =>
    u.ALIAS_KEYS[node.type]?.includes('Expression') ? node : at(u.sequence([node]), node.loc)
  const variable = (name: string, t = 'kotlin.Any?') => u.variableDeclaration(u.identifier(name), null, false, type(t))
  const binary = (e: any, left: any, right: any) => {
    if (['=', '+=', '-=', '*=', '/=', '%='].includes(e.op)) return u.assignmentExpression(left, right, e.op, false)
    if (e.op === '..') {
      const range = u.sequence([left, right])
      range._meta.kotlinRange = true
      return range
    }
    return u.binaryExpression(e.op, left, right)
  }
  /** Kotlin statement expressions use Sequence where UAST requires an expression.
   * @param e Compiler node
   * @returns {object} Validated node
   */
  function expression(e: any): any {
    const value = (child: any) => wrap(expression(child))
    const builders: Record<string, () => any> = {
      null: () => u.literal(null, 'null'),
      boolean: () => u.literal(e.value, 'boolean'),
      text: () => u.literal(e.value, 'string'),
      number: () => u.literal(e.value, 'number'),
      static: () => {
        const id = u.identifier(e.owner)
        id._meta.javaClass = e.owner
        return id
      },
      javaFor: () =>
        u.forStatement(
          e.init.length ? u.sequence(e.init.map(value)) : null,
          value(e.test),
          e.update.length ? u.sequence(e.update.map(value)) : null,
          expression(e.body)
        ),
      this: () => u.identifier('this'),
      super: () => u.identifier('super'),
      ref: () => {
        const id = u.identifier(e.name)
        if (e.functionRef) id._meta.functionRef = e.functionRef
        return id
      },
      local: () => u.variableDeclaration(u.identifier(e.name), value(e.init), false, type(e.type)),
      index: () => u.memberAccess(value(e.receiver), value(e.index), true),
      destructure: () => {
        const tuple = u.sequence([value(e.init)])
        tuple._meta.kotlinDestructure = e.names
        return tuple
      },
      member: () => {
        const member = u.memberAccess(value(e.receiver), u.identifier(e.name), false)
        if (e.safe) member._meta.kotlinSafe = true
        return member
      },
      call: () => invocation(e, value),
      pair: () => {
        const pair = u.sequence([value(e.left), value(e.right)])
        pair._meta.kotlinPair = true
        return pair
      },
      binary: () => binary(e, value(e.left), value(e.right)),
      elvis: () => u.binaryExpression('??', value(e.left), value(e.right)),
      unary: () => {
        if (e.op !== '!!') return u.unaryExpression(e.op, value(e.expr), e.suffix)
        const assertion = u.sequence([value(e.expr)])
        assertion._meta.kotlinNotNull = true
        return assertion
      },
      cast: () => {
        const cast = u.castExpression(value(e.expr), type(e.type))
        cast._meta.kotlinCast = e.type
        cast._meta.kotlinSafe = e.safe
        return cast
      },
      is: () => {
        const test = u.binaryExpression('instanceof', value(e.left), u.identifier(e.type))
        return e.negated ? u.unaryExpression('!', test) : test
      },
      block: () => u.scopedStatement(e.body.map(expression)),
      return: () => u.returnStatement(e.expr ? value(e.expr) : null),
      throw: () => u.throwStatement(value(e.expr)),
      break: () => u.breakStatement(),
      continue: () => u.continueStatement(),
      if: () =>
        e.no
          ? u.conditionalExpression(value(e.test), value(e.yes), value(e.no))
          : u.ifStatement(value(e.test), expression(e.yes)),
      while: () => u.whileStatement(value(e.test), expression(e.body), e.post),
      for: () => u.rangeStatement(null, variable(e.name), value(e.range), expression(e.body)),
      pattern: () => {
        const id = u.identifier(e.type)
        id._meta.kotlinPattern = e.negated ? 'not-is' : 'is'
        return id
      },
      when: () => {
        const branches = e.entries.map((c: any) => {
          const tests = c.tests?.map(value)
          const test = tests?.length > 1 ? u.sequence(tests) : tests?.[0]
          const branch = at(u.caseClause(test ?? null, expression(c.body)), c)
          if (c.guard) branch._meta.kotlinGuard = value(c.guard)
          return branch
        })
        return u.switchStatement(e.subject ? value(e.subject) : u.literal(true, 'boolean'), branches)
      },
      try: () =>
        u.tryStatement(
          expression(e.body),
          e.handlers.map((h: any) => {
            const handler = u.catchClause([variable(h.name, h.type)], expression(h.body))
            handler._meta.kotlinCatch = h.type
            return at(handler, h)
          }),
          e.finally ? expression(e.finally) : null
        ),
      lambda: () =>
        u.functionDefinition(
          null,
          e.params.map((name: string) => variable(name)),
          type('kotlin.Any?'),
          expression(e.body),
          ['lambda']
        ),
    }
    if (!builders[e.kind]) throw Error(`Unknown Kotlin IR node: ${e.kind}`)
    return at(builders[e.kind](), e)
  }
  /** Lower a callable.
   * @param f Callable descriptor
   * @returns {object} Callable node
   */
  function callable(f: any) {
    const args = f.params.map((p: any) =>
      at(
        u.variableDeclaration(
          at(u.identifier(p.name), p),
          p.defaultValue ? wrap(expression(p.defaultValue)) : null,
          false,
          type(p.type)
        ),
        p
      )
    )
    const body = f.body.map((e: any) => {
      const value = expression(e)
      if (f.block && (value.type.endsWith('Statement') || e.kind === 'local')) return value
      return at(f.block ? u.expressionStatement(value) : u.returnStatement(wrap(value)), e)
    })
    const fn = u.functionDefinition(
      at(u.identifier(f.name), f),
      args,
      type(f.result),
      at(u.scopedStatement(body), f),
      f.modality ? [f.modality.toLowerCase()] : ['constructor']
    )
    if (f.entry) fn._meta.jvmEntry = true
    if (f.suspend) fn._meta.kotlinSuspend = true
    fn._meta.kotlinGenerics = f.generic ?? {}
    if (f.external) fn._meta.kotlinExternal = f.result
    if (f.modality !== 'ABSTRACT' && !f.external) {
      const nested = new Map<string, any>()
      fn._meta.sourceGraph = javaCFG(f, nested)
      Object.defineProperty(fn._meta, 'sourceIR', { value: f })
      if (unit.javaSource) fn._meta.kotlinCFG = fn._meta.sourceGraph
      fn._meta.closures = new Map()
      for (const [key, closure] of nested) fn._meta.closures.set(key, javaCFG(closure, nested))
    }
    if (f.cfg) fn._meta.kotlinCFG = f.cfg
    fn._meta.kotlinOverrides = f.overrides ?? []
    fn._meta.kotlinAbstract = f.modality === 'ABSTRACT'
    fn._meta.kotlinConstructor = f.name === '<init>'
    fn._meta.kotlinSymbol = f.key
    if (f.receiverType) fn._meta.kotlinReceiver = f.receiverType
    return at(fn, f)
  }
  const declarations = unit.body.map((item: any) => {
    if (item.kind !== 'class') return callable(item)
    const members = []
    const field = (p: any) => at(u.variableDeclaration(u.identifier(p.name), null, false, type(p.type)), p)
    for (const member of item.members) {
      if (member.kind === 'field') members.push(field(member))
      else {
        for (const param of member.params) if (param.property) members.push(field(param))
        members.push(callable(member))
      }
    }
    const cls = u.classDefinition(
      u.identifier(item.name),
      members,
      item.supers.map((name: string) => u.identifier(name))
    )
    cls._meta.kotlinGenerics = item.generic
    if (item.data) {
      const ctor = item.members.find((m: any) => m.name === '<init>')
      cls._meta.kotlinPrimary = { key: ctor.key, fields: ctor.params.map((param: any) => param.name) }
    }
    if (unit.javaSource) cls._meta.javaFields = item.members.filter((m: any) => m.kind === 'field')
    cls._meta.kotlinData = item.data
    cls._meta.kotlinClass = item.id
    cls._meta.kotlinSupers = item.supers
    cls._meta.isInterface = item.isInterface
    cls._meta.kotlinModality = item.modality
    return at(cls, item)
  })
  const version = unit.frontend ? '2.2' : '1.9'
  const result = u.compileUnit(
    declarations,
    unit.javaSource ? 'java' : kotlinLanguage(),
    unit.javaSource ? '17' : version,
    file,
    '1'
  )
  if (unit.frontend) result._meta.kotlinFrontend = unit.frontend
  result._meta.kotlinPackage = unit.pkg
  return at(result, unit)
}

/** Analyze only Kotlin sources without running their build scripts.
 * @param root File or module root
 * @returns {object} Compilation units indexed by path
 */
export function parseProject(root: string): Record<string, any> {
  kotlinLanguage()
  const files = fs.statSync(root).isFile()
    ? [path.resolve(root)]
    : glob
        .sync(['**/*.kt', '**/*.java'], {
          cwd: root,
          absolute: true,
          followSymbolicLinks: false,
          ignore: ['**/build/**', '**/.gradle/**', '**/target/**', '**/node_modules/**'],
        })
        .sort()
  const { units, k2 } = compileSources(files, root)
  if (!k2) linkSources(units)
  return Object.fromEntries(
    units.map(([file, unit]) => {
      const node = k2 ? jvmUnit(file, unit) : lower(file, unit)
      if ((unit as any).moduleInfo) node._meta.kotlinModule = (unit as any).moduleInfo
      return [file, node]
    })
  )
}

/** Parse a saved Kotlin file.
 * @param code Supplied source
 * @param options Parser options
 * @returns {object} Compilation unit
 */
export function parseSingleFile(code: string, options: any) {
  const file = path.resolve(options.sourcefile)
  if (fs.readFileSync(file, 'utf8') !== code) throw Error('Kotlin prototype requires on-disk source')
  return Object.values(parseProject(file))[0]
}
