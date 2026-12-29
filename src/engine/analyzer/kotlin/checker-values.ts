import type { FunctionCallInfo, CallArg } from '../common/call-args'
import { PrimitiveValue } from '../common/value/primitive'
import { ObjectValue } from '../common/value/object'
import { FunctionValue } from '../common/value/function'
import { UnknownValue } from '../common/value/unkown'
import { VoidValue } from '../common/value/void'
import Instance from './instance'
import { unknown, unit } from './values'

/** Convert scalar values.
 * @param value Scalar
 * @param node Expression
 * @param owner Caller
 * @returns {object} Symbolic scalar
 */
function primitive(value: any, node: any, owner: string) {
  const type = value === null ? 'null' : typeof value
  if (type === 'number' || type === 'boolean' || type === 'string' || type === 'null')
    return new PrimitiveValue(owner, String(value), value, type, 'Literal', node?.loc, { node })
  return new UnknownValue(owner)
}

/** Project concrete path values into the common checker value model.
 * Ownership and identity are local to one path replay.
 */
export default class CheckerValues {
  private objects = new WeakMap<object, any>()

  /** Keep aliases shared, including back references.
   * @param value Path value
   * @param node Source node
   * @param owner Caller
   * @param seen Cycle guard
   * @returns {object} Common value
   */
  wrap(value: any, node: any, owner: string, seen = new Set<object>()): any {
    if (value === unknown || value === undefined) return new UnknownValue(owner)
    if (value === unit) return new VoidValue()
    if (value === null || typeof value !== 'object') {
      return primitive(value, node, owner)
    }
    let shared = this.objects.get(value)
    if (!shared) {
      if (value.lambda) shared = new FunctionValue({ sid: '<lambda>', fdef: value.lambda, ast: { node: value.lambda } })
      else {
        const name = value instanceof Instance ? `${value.type}#${value.id}` : '<collection>'
        shared = new ObjectValue({
          sid: name,
          qid: `${owner}.${name}`,
          loc: node?.loc,
          ast: { node },
          definiteType: value.type,
        })
      }
      this.objects.set(value, shared)
    }
    if (!seen.has(value) && seen.size < 256) {
      seen.add(value)
      if (value instanceof Instance)
        for (const [key, child] of value.fields) shared.members.set(key, this.wrap(child, node, owner, seen))
      if (Array.isArray(value))
        value.slice(0, 256).forEach((v, i) => shared.members.set(String(i), this.wrap(v, node, owner, seen)))
    }
    return shared
  }

  /** Preserve both argument source order and parameter binding order.
   * @param node Invocation
   * @param fn Bound function
   * @param caller Enclosing symbol
   * @param target Selected symbol
   * @param receiver Dispatch object
   * @param args Parameter-ordered values
   * @returns {FunctionCallInfo} Shared checker protocol
   */
  info(node: any, fn: any, caller: string, target: string, receiver: any, args: any[]): FunctionCallInfo {
    const binding = node._meta.kotlinBinding
    const order: number[] = node.arguments.map((_: any, i: number) => binding?.order?.[i] ?? i)
    const actual: CallArg[] = node.arguments.map((arg: any, index: number) => {
      const name = binding?.names?.[index] || undefined
      return {
        index,
        node: arg,
        name,
        kind: name ? 'keyword' : 'positional',
        value: this.wrap(args[order[index]], arg, caller),
      }
    })
    const self = receiver instanceof Instance ? this.wrap(receiver, node, caller) : undefined
    const params =
      fn?.parameters.map((p: any, index: number) => {
        const argIndexes = actual.filter((a) => order[a.index] === index).map((a) => a.index)
        return {
          index,
          name: p.id.name,
          provided: argIndexes.length > 0,
          argIndexes,
          value: actual[argIndexes[0]]?.value,
        }
      }) ?? []
    const callInfo = {
      callsiteNode: node,
      callArgs: { node, receiver: self, args: actual },
      boundCall: { receiver: self, params },
      callgraphCalleeDottedPath: target.split('(')[0],
      argvalues: args,
      receiver,
    }
    const fclos = new FunctionValue({
      sid: fn?.id?.name ?? target,
      qid: target,
      fdef: fn,
      ast: { node: fn },
      filePath: fn?.loc?.sourcefile,
    })
    return { callInfo, fclos, caller, target }
  }
}
