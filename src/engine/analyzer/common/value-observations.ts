import { UnionValue } from './value/union'

const stats = require('./dataflow-edge-stats')

export type Point = {
  id: number
  path: number
  owner: string
  line: number
  column: number
  role: string
  name?: string
  value: any
}
type Link = { from: number; to: number; kind: string }
/** Entry-local observations. Path-local values never flow back into sibling executions. */
export class Observations {
  nodes: Point[] = []

  edges: Link[] = []

  private storage: any[] = []

  /** Isolate entrypoint observations.
   * @param root Entrypoint signature
   * @param native Keep existing native engine symbols immutable
   */
  constructor(
    private root: string,
    private native = false
  ) {}

  groups = new Map<string, Point[]>()

  /** Allocate a stable graph identity, including repeated evaluations of the same AST.
   * @param path Replay index
   * @param owner Enclosing symbol
   * @param node Source site
   * @param role Operation
   * @param value Common symbolic value
   * @param name Slot or target
   * @param context Call context
   * @returns {object} Observation
   */
  point(path: number, owner: string, node: any, role: string, value: any, name?: string, context = '') {
    const start = node?.loc?.start
    const p = {
      id: this.nodes.length,
      path,
      owner,
      line: start?.line ?? 0,
      column: start?.column ?? 0,
      role,
      name,
      value,
    }
    this.nodes.push(p)
    const stamp = JSON.stringify([this.root, path, p.id])
    if (!this.native && !value._callsite && (value.vtype !== 'object' || role === 'call')) value._callsite = stamp
    const record =
      value._callsite === stamp
        ? value
        : { _callsite: stamp, vtype: value.vtype, qid: value.qid, sid: value.sid, loc: node?.loc }
    this.storage.push(record)
    if (['call', 'field_write', 'assign', 'parameter'].includes(role)) {
      const key = JSON.stringify([owner, p.line, p.column, role, name, context])
      if (!this.groups.has(key)) this.groups.set(key, [])
      this.groups.get(key)!.push(p)
    }
    return p
  }

  /** Persist both the checker graph and the engine's database projection.
   * @param from Producer
   * @param to Consumer
   * @param kind Transfer
   */
  edge(from: Point | undefined, to: Point, kind: string) {
    if (!from || from === to) return
    this.edges.push({ from: from.id, to: to.id, kind })
    stats.recordEdge(this.storage[from.id], this.storage[to.id], kind)
  }

  /** Join scalar alternatives by type and value. Keep reference identity per replay.
   * @param partial Pending or truncated paths
   * @returns {object} Shared event payload
   */
  finish(partial: boolean) {
    const joins = []
    for (const [key, items] of this.groups) {
      if (new Set(items.map((p) => p.path)).size < 2) continue
      const unique = new Map<any, any>()
      for (const { value } of items) {
        const token = value.vtype === 'primitive' ? JSON.stringify([value.literalType, value.value]) : value
        unique.set(token, value)
      }
      const values = [...unique.values()]
      const first = items[0]
      const merged = values.length === 1 ? values[0] : new UnionValue(values, '<join>', key)
      const out = this.point(-1, first.owner, { loc: { start: first } }, 'join', merged, first.name)
      for (const item of items) this.edge(item, out, 'path_join')
      joins.push({ id: out.id, role: first.role, inputs: items.map((p) => p.id), value: merged })
    }
    return { nodes: this.nodes, edges: this.edges, joins, partial }
  }
}
