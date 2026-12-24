/* eslint-disable import/no-commonjs -- Analyzer constants use CommonJS exports. */
import type { FunctionCallInfo } from '../../../common/call-args'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'
import type { CallExpression, FunctionDefinition, NewExpression } from '../../../../../types/uast'
import { SymbolValue } from '../../../common/value/symbolic'

const Constant = require('../../../../../util/constant')

export interface HonoValue {
  uuid?: string
  qid?: string
  sid?: string
  vtype?: string
  parent?: HonoValue
  object?: HonoValue
  _this?: HonoValue
  ast?: { node?: FunctionDefinition }
  elements?: HonoValue[]
  members?: { get: (name: string) => HonoValue | undefined }
  getMisc?: (key: string) => unknown
  setMisc?: (key: string, value: unknown) => void
}

const ROUTE_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'all', 'on', 'use', 'head', 'options'])
const FLUENT_METHODS = new Set([...ROUTE_METHODS, 'route', 'basePath'])
export const HONO_CONTEXT = 'hono.context'
export const HONO_REQUEST = 'hono.request'
const HONO_APP = 'hono.app'
const HONO_FACTORY = 'hono.factory'
const HONO_HANDLERS = 'hono.handlers'

/**
 * Read the receiver from the analyzer's evaluated call arguments.
 * @param info - Evaluated call information.
 * @returns {HonoValue | undefined} The receiver, including library-call fallback forms.
 */
export function getHonoReceiver(info: FunctionCallInfo): HonoValue | undefined {
  return info.callInfo?.callArgs?.receiver || info.fclos?.object || info.fclos?._this
}

/**
 * Read a statically named member call without treating arbitrary calls as routes.
 * @param node - Call expression.
 * @returns {string | undefined} The member name.
 */
export function getHonoMethod(node: CallExpression | NewExpression): string | undefined {
  if (node.callee?.type !== 'MemberAccess') return undefined
  const { property } = node.callee
  if (!node.callee.computed && property.type === 'Identifier') return property.name
  return property.type === 'Literal' && typeof property.value === 'string' ? property.value : undefined
}

/** Collect route callbacks only after proving their receiver's Hono provenance. */
export class HonoEntrypointCollector {
  private readonly handlers = new Map<string, { handler: HonoValue; scope: unknown }>()

  private readonly deferredHandlers: Array<{ value: HonoValue; scope: unknown }> = []

  /**
   * Record instances of the constructor resolved from the actual hono module.
   * @param info - Constructor call and its result.
   */
  recordNew(info: FunctionCallInfo): void {
    if (info.fclos?.qid === '<global>.moduleManager.hono.Hono' && info.ret?.uuid) {
      info.ret.setMisc?.(HONO_APP, true)
    }
  }

  /**
   * Find callbacks, including spread factory handler groups.
   * @param value - An evaluated route argument.
   * @returns {HonoValue[]} Callable handlers supplied by this argument.
   */
  private getHandlers(value: HonoValue | undefined): HonoValue[] {
    if (!value) return []
    if (value.vtype === 'fclos' && value.ast?.node?.type === 'FunctionDefinition') return [value]
    if (value.elements) return value.elements.flatMap((element) => this.getHandlers(element))
    const handlers = value.getMisc?.(HONO_HANDLERS)
    return Array.isArray(handlers) ? handlers : []
  }

  /**
   * Keep one entrypoint for every resolved handler definition.
   * @param value - Handler or factory wrapper.
   * @param scope - Scope of its route registration.
   */
  private rememberHandlers(value: HonoValue | undefined, scope: unknown): void {
    for (const handler of this.getHandlers(value)) {
      const key = handler.ast?.node?._meta?.nodehash || handler.uuid
      if (key) this.handlers.set(key, { handler, scope })
    }
  }

  /**
   * Collect every handler of a proven route or middleware registration.
   * @param node - Registration call.
   * @param info - Evaluated receiver and arguments.
   * @param scope - Lexical scope at registration.
   * @param resolve - Recover an inline callback's closure before its eager execution result.
   */
  recordCall(
    node: CallExpression,
    info: FunctionCallInfo,
    scope: unknown,
    resolve: (node: FunctionDefinition) => HonoValue
  ): void {
    const receiver = getHonoReceiver(info)
    const method = getHonoMethod(node)
    if (!receiver?.getMisc?.(HONO_APP) || !method || !ROUTE_METHODS.has(method)) return
    for (const arg of info.callInfo?.callArgs?.args || []) {
      const value = arg.node?.type === 'FunctionDefinition' ? resolve(arg.node as FunctionDefinition) : arg.value
      this.rememberHandlers(value, scope)
      if (value?.qid && arg.node?.type !== 'FunctionDefinition') this.deferredHandlers.push({ value, scope })
    }
  }

  /**
   * Preserve identity through fluent registrations and the official factory API.
   * @param node - Call expression.
   * @param info - Evaluated call and return value.
   * @param resolve - Resolve inline factory handlers.
   */
  recordReturn(node: CallExpression, info: FunctionCallInfo, resolve: (node: FunctionDefinition) => HonoValue): void {
    if (!info.ret?.uuid) return
    if (info.fclos?.qid === '<global>.moduleManager.hono/factory.createFactory') {
      info.ret.setMisc?.(HONO_FACTORY, true)
    }
    const receiver = getHonoReceiver(info)
    const method = getHonoMethod(node)
    const isFactory = receiver?.getMisc?.(HONO_FACTORY)
    if (receiver?.getMisc?.(HONO_APP) && method && FLUENT_METHODS.has(method)) {
      info.ret.setMisc?.(HONO_APP, true)
    }
    if (isFactory && method === 'createApp') info.ret.setMisc?.(HONO_APP, true)
    if (
      (isFactory && (method === 'createHandlers' || method === 'createMiddleware')) ||
      info.fclos?.qid === '<global>.moduleManager.hono/factory.createMiddleware'
    ) {
      info.ret.setMisc?.(
        HONO_HANDLERS,
        (info.callInfo?.callArgs?.args || []).flatMap((arg) => {
          const value = arg.node?.type === 'FunctionDefinition' ? resolve(arg.node as FunctionDefinition) : arg.value
          return this.getHandlers(value)
        })
      )
    }
  }

  /**
   * Create function entrypoints with a modeled first Context argument.
   * @param resolveImport - Resolve exports populated after a cyclic import's registration.
   * @returns {EntryPoint[]} One entrypoint per distinct route handler.
   */
  createEntryPoints(resolveImport?: (value: HonoValue) => HonoValue | undefined): EntryPoint[] {
    for (const { value, scope } of this.deferredHandlers) {
      this.rememberHandlers(resolveImport?.(value), scope)
    }
    return Array.from(this.handlers, ([key, { handler, scope }]) => {
      const node = handler.ast!.node!
      const context = new SymbolValue({ sid: 'context', qid: `hono.Context.${key}` })
      context.setMisc(HONO_CONTEXT, true)
      return {
        type: Constant.ENGIN_START_FUNCALL,
        scopeVal: scope,
        entryPointSymVal: handler,
        argValues: [context],
        functionName: node.name || node.id?.name || handler.sid,
        filePath: node.loc?.sourcefile || undefined,
        attribute: 'hono',
        framework: 'hono',
      }
    })
  }
}
