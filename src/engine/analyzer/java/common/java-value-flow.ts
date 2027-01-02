import { Observations, type Point } from '../../common/value-observations'

const Main = require('./entrypoint-collector/java-default-entrypoint')
const Entry = require('../../common/entrypoint/entrypoint')
const Constant = require('../../../../util/constant')

/** Native Java value-flow producer using resolved symbolic call events. */
export default class JavaValueFlow {
  private graph?: Observations

  targets = new WeakSet<object>()

  private receivers = new WeakMap<object, object>()

  private fields = new WeakMap<object, Map<string, Point>>()

  private limited = false

  private root = ''

  private producers = new WeakMap<object, Point>()

  /** Provide standard main entrypoints when no other collector supplied them.
   * @param analyzer Native Java engine
   */
  collect(analyzer: any) {
    if (analyzer.entryPoints.length) return
    const { selfCollectMainEntryPoints } = Main.getJavaMainEntryPointAndSource(analyzer.topScope.context.packages)
    for (const main of selfCollectMainEntryPoints) {
      const ep = new Entry(Constant.ENGIN_START_FUNCALL)
      Object.assign(ep, {
        scopeVal: main.parent,
        argValues: [],
        entryPointSymVal: main,
        filePath: main.filePath,
        functionName: main.functionName,
        attribute: main.attribute,
        funcReceiverType: main.funcReceiverType,
      })
      analyzer.entryPoints.push(ep)
    }
  }

  /** Initialize one entry attempt.
   * @param ep Entry
   * @returns {object} Request
   */
  begin(ep: any) {
    this.root = ep.entryPointSymVal?.qid ?? ep.functionName
    this.graph = new Observations(this.root, true)
    this.limited = false
    this.producers = new WeakMap()
    this.fields = new WeakMap()
    this.receivers = new WeakMap()
    return { root: this.root, collectValues: true }
  }

  /** Attribute a member read to the last store on this receiver.
   * @param node Access
   * @param receiver Resolved object
   * @param value Native result
   */
  member(node: any, receiver: any, value: any) {
    if (!this.graph || !receiver || typeof receiver !== 'object') return
    this.receivers.set(node, receiver)
    if (this.targets.has(node) || !value?.vtype || value.vtype === 'fclos') return
    const name = node.property?.name
    const source = this.fields.get(receiver)?.get(name)
    if (!source) return
    const read = this.graph.point(0, this.root, node, 'field_read', value, name)
    this.graph.edge(source, read, 'field_read')
    this.producers.set(value, read)
  }

  /** Bind declarations, assignments and stores without treating an lvalue as a read.
   * @param node Statement
   * @param left Destination
   * @param value Assigned symbol
   */
  assign(node: any, left: any, value: any) {
    if (!this.graph || !value?.vtype) return
    const obj = this.receivers.get(left)
    const name = obj ? left.property?.name : left?.name
    if (!name) return
    const role = obj ? 'field_write' : 'assign'
    const out = this.graph.point(0, this.root, node, role, value, name)
    const prior = this.producers.get(value)
    if (prior) this.graph.edge(prior, out, role)
    else if (value.operator) this.expression(this.graph, [], out, node)
    if (obj) {
      if (!this.fields.has(obj)) this.fields.set(obj, new Map())
      this.fields.get(obj)!.set(name, out)
    } else this.producers.set(value, out)
  }

  /** Walk operator links, bounded independently of native symbolic cycles.
   * @param graph Current entry
   * @param actual Formal values
   * @param out Call result
   * @param node Site
   */
  private expression(graph: Observations, actual: Point[], out: Point, node: any) {
    const seen = new Map<object, Point>()
    const walk = (value: any, parent: Point, depth: number) => {
      if (!value?.vtype) return
      if (depth > 32 || seen.size >= 256) {
        this.limited = true
        return
      }
      const params = actual.filter((p) => p.value === value)
      if (params.length) {
        for (const p of params) graph.edge(p, parent, depth ? 'operand' : 'return')
        return
      }
      const producer = this.producers.get(value)
      if (depth && producer) {
        graph.edge(producer, parent, 'operand')
        return
      }
      if (seen.has(value)) {
        graph.edge(seen.get(value), parent, 'operand')
        return
      }
      const nested = depth ? graph.point(0, this.root, node, 'expression', value, value.operator) : out
      seen.set(value, nested)
      if (depth) graph.edge(nested, parent, 'operand')
      for (const child of [value.left, value.right, value.argument])
        if (child && child !== out.value) walk(child, nested, depth + 1)
    }
    walk(out.value, out, 0)
  }

  /** Link the actual Java symbols reused across calls, retaining opaque results.
   * @param node Invocation
   * @param info Common call event
   */
  call(node: any, info: any) {
    if (!this.graph || !info?.ret) return
    const { graph } = this
    const target = info.fclos?.qid ?? '<unresolved>'
    const args = info.callInfo?.argvalues ?? info.argvalues ?? []
    const actual: Point[] = []
    for (const [i, value] of args.entries()) {
      if (!value?.vtype) continue
      const source = this.producers.get(value)
      const arg = graph.point(0, this.root, node.arguments?.[i] ?? node, 'argument', value, String(i))
      graph.edge(source, arg, 'argument')
      const formal = info.fclos?.fdef?.parameters?.[i] ?? info.fclos?.ast?.node?.parameters?.[i]
      const param = graph.point(0, target, formal ?? node, 'parameter', value, formal?.id?.name ?? String(i))
      graph.edge(arg, param, 'parameter')
      actual.push(param)
    }
    const out = graph.point(0, this.root, node, 'call', info.ret, target)
    this.expression(graph, actual, out, node)
    this.producers.set(info.ret, out)
  }

  /** Release a completed attempt.
   * @param partial Timeout
   * @returns {object} Common observations
   */
  finish(partial: boolean) {
    const valueFlow = this.graph?.finish(partial || this.limited)
    this.graph = undefined
    return { root: this.root, valueFlow }
  }
}
