import JsAnalyzer = require('../common/js-analyzer')
import type { BaseNode, CallExpression, FunctionDefinition } from '../../../../types/uast'
import type { Scope, State, Value } from '../../../../types/analyzer'
import type { CallArgs } from '../../common/call-args'
import { FunctionValue } from '../../common/value/function'
import { ObjectValue } from '../../common/value/object'
import { SymbolValue } from '../../common/value/symbolic'
import { UndefinedValue } from '../../common/value/undefine'

const EntryPoint = require('../../common/entrypoint/entrypoint')
const { getCurrentEntryPoint } = require('../../common/entrypoint/current-entrypoint')
const { ENGIN_START_FUNCALL } = require('../../../../util/constant')

type Builtin = (receiver: ObjectValue, args: Value[], state: State, node: CallExpression) => unknown

function method(owner: ObjectValue, name: string, execute: Builtin): FunctionValue {
  const fn = new FunctionValue(owner.qid, { sid: name, parent: owner })
  fn.runtime = { execute }
  owner.setFieldValue(name, fn)
  return fn
}

function selectorNames(node: CallExpression['arguments'][number], lines?: string[], resolved?: Value): string[] {
  if (node?.type === 'Identifier' && resolved?.vtype === 'primitive' && typeof resolved.value === 'string') {
    return [resolved.value]
  }
  if (node?.type === 'Literal' && typeof node.value === 'string') {
    // The JS frontend exposes only the pattern as a string. Keep flags and
    // delimiters so /hello/i and the literal 'hello' stay distinct.
    const { start, end } = node.loc
    const token = lines?.[start.line - 1]?.slice(start.column - 1, end.column - 1)
    return [token?.startsWith('/') ? token : node.value]
  }
  // UAST lowers arrays to object expressions.
  if (node?.type === 'ObjectExpression' && 'isArray' in node._meta && node._meta.isArray) {
    return node.properties.flatMap((p) =>
      p.type === 'ObjectProperty' && p.value ? selectorNames(p.value, lines) : ['<dynamic>']
    )
  }
  return ['<dynamic>']
}

function contextFor(filters: string[]): ObjectValue {
  const ctx = new ObjectValue({ sid: 'ctx', qid: 'grammy.Context' })
  function source(parent: ObjectValue, name: string, path: string) {
    parent.setFieldValue(name, new SymbolValue(parent.qid, { sid: name, _meta: { grammySource: path } }))
  }
  // A callback query can carry a message via ctx.msg, not ctx.message.
  const callback = filters.some((f) => f.startsWith('on:callback_query') || f.startsWith('callbackQuery:'))
  for (const name of callback ? ['msg'] : ['message', 'msg']) {
    const message = new ObjectValue(ctx.qid, { sid: name })
    source(message, 'text', `ctx.${name}.text`)
    ctx.setFieldValue(name, message)
  }
  if ((!filters.length || callback) && !filters.includes('on:callback_query:game_short_name')) {
    const query = new ObjectValue(ctx.qid, { sid: 'callbackQuery' })
    source(query, 'data', 'ctx.callbackQuery.data')
    ctx.setFieldValue('callbackQuery', query)
  }
  if (filters.some((f) => !f.startsWith('on:'))) source(ctx, 'match', 'ctx.match')

  const api = new ObjectValue(ctx.qid, { sid: 'api' })
  ctx.setFieldValue('api', api)
  for (const name of ['reply', 'editMessageText']) {
    const fn = method(ctx, name, () => new UndefinedValue())
    fn._meta = { grammySink: { name: `ctx.${name}`, index: 0 } }
  }
  const send = method(api, 'sendMessage', () => new UndefinedValue())
  send._meta = { grammySink: { name: 'ctx.api.sendMessage', index: 1 } }
  return ctx
}

type Composer = {
  middleware: Value[]
  children: { filters: string[]; composer: Composer }[]
  visited: Set<string>
}

/** Model registrations on actual grammY instances, not every object with an on() method. */
class GrammyAnalyzer extends JsAnalyzer {
  private readonly bots: Composer[] = []
  private readonly composers = new WeakMap<object, Composer>()
  private readonly registrations = new Set<string>()

  override loadPredefinedModule(scope: Scope, name: string, node: BaseNode, state: State) {
    const mod = super.loadPredefinedModule(scope, name, node, state)
    if (name === 'grammy' && !mod.members.has('Bot')) {
      method(mod, 'Bot', (bot) => this.bots.push(this.installComposer(bot, [])))
      method(mod, 'Composer', (target, args) => this.installComposer(target, args))
    }
    return mod
  }

  // use() and filter registrations return a child Composer, so chained calls
  // inherit the parent filters while siblings on the original bot do not.
  private installComposer(target: ObjectValue, middleware: Value[]): Composer {
    const composer: Composer = { middleware, children: [], visited: new Set() }
    this.composers.set(target, composer)
    for (const event of ['command', 'on', 'hears', 'callbackQuery', 'use']) {
      method(target, event, (_fn, args, _state, call) => {
        const lines = this.sourceCodeCache.get(call.loc.sourcefile || '')
        const filters =
          event === 'use' ? [] : selectorNames(call.arguments[0], lines, args[0]).map((s) => `${event}:${s}`)
        if (!filters.length && event !== 'use') return new UndefinedValue()
        const child = new ObjectValue({ sid: 'composer', qid: 'grammy.Composer' })
        const nested = this.installComposer(child, event === 'use' ? args : args.slice(1))
        composer.children.push({ filters, composer: nested })
        return child
      })
    }
    return composer
  }

  override startAnalyze(): void {
    // A standalone Composer is inert until mounted. Resolve after module
    // initialization so handlers registered after use() are also visible.
    if (this.options.entryPointMode !== 'ONLY_CUSTOM') {
      for (const bot of this.bots) this.collectHandlers(bot, [], new Set())
    }
    super.startAnalyze()
  }

  private collectHandlers(composer: Composer, filters: string[], path: Set<Composer>): void {
    const key = JSON.stringify(filters)
    if (path.has(composer) || composer.visited.has(key)) return
    composer.visited.add(key)
    path.add(composer)
    for (const value of composer.middleware) {
      const mounted = this.composers.get(value)
      if (mounted) this.collectHandlers(mounted, filters, path)
      else if (value?.vtype === 'fclos') this.registerHandler(value, filters)
    }
    for (const child of composer.children) {
      if (!child.filters.length) this.collectHandlers(child.composer, filters, path)
      for (const filter of child.filters) this.collectHandlers(child.composer, [...filters, filter], path)
    }
    path.delete(composer)
  }

  private registerHandler(handler: Value, filters: string[]): void {
    const route = filters.join(' > ') || 'use'
    const node = handler.ast?.node as FunctionDefinition | undefined
    if (node?.type !== 'FunctionDefinition' || !node.loc) return
    const { sourcefile, start, end } = node.loc
    const key = JSON.stringify([route, sourcefile, start.line, start.column])
    if (this.registrations.has(key)) return
    this.registrations.add(key)
    const entry = new EntryPoint(ENGIN_START_FUNCALL)
    entry.framework = 'grammy'
    entry.grammyFilters = filters
    entry.attribute = route
    entry.functionName = node.id?.name || node.name || route
    entry.filePath = sourcefile
    entry.funcLocStart = start.line
    entry.funcLocEnd = end.line
    entry.scopeVal = handler.parent
    entry.entryPointSymVal = handler
    this.entryPoints.push(entry)
  }

  override buildCallArgs(node: BaseNode & { arguments?: BaseNode[] }, values: Value[], fn: Value): CallArgs {
    // Only replace the first parameter of the synthetic entry call. Calls inside
    // the handler must retain real arguments, including calls to other handlers.
    if (node.type === 'FunctionDefinition' && values.length) {
      const entry = getCurrentEntryPoint()
      if (entry?.framework === 'grammy' && entry.entryPointSymVal === fn) {
        return super.buildCallArgs(node, [contextFor(entry.grammyFilters), ...values.slice(1)], fn)
      }
    }
    return super.buildCallArgs(node, values, fn)
  }
}

export = GrammyAnalyzer
