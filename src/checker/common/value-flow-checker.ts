import fs from 'node:fs'
import path from 'node:path'

const Checker = require('./checker')
const Config = require('../../config')

/** Consumer of common entrypoint events and symbolic values. */
class ValueFlowChecker extends Checker {
  private entries: any[] = []

  /** Register this diagnostic checker.
   * @param manager Result manager
   */
  constructor(manager: any) {
    super(manager, 'value_flow_summary')
  }

  /** Request native observations when supported.
   * @param analyzer Engine
   */
  triggerAtStartOfAnalyze(analyzer: any) {
    analyzer.enableValueFlow?.()
  }

  /** Forward native calls to the active entry producer.
   * @param analyzer Engine
   * @param scope Scope
   * @param node Invocation
   * @param state State
   * @param info Call data
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    analyzer.valueEvents?.call(node, info)
  }

  /** Request optional def-use observations.
   * @param analyzer Engine
   * @param scope Context
   * @param node Declaration
   * @param state State
   * @param info Entrypoint request
   */
  triggerAtSymbolInterpretOfEntryPointBefore(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (info && 'collectValues' in info) info.collectValues = true
  }

  /** Serialize common values without retaining live objects.
   * @param analyzer Engine
   * @param scope Context
   * @param node Declaration
   * @param state State
   * @param info Entrypoint data
   */
  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    const flow = info?.valueFlow
    if (!flow) return
    const show = (v: any): any => {
      if (v.vtype === 'primitive') return { type: v.vtype, value: v.value }
      if (v.vtype === 'union') return { type: v.vtype, values: Array.from(v.value, show) }
      return { type: v.vtype }
    }
    const nodes = flow.nodes.map((p: any) => ({ ...p, value: show(p.value) }))
    const joins = flow.joins.map(({ id, role, inputs }: any) => ({ id, role, inputs }))
    this.entries.push({ root: info.root, partial: flow.partial, nodes, edges: flow.edges, joins })
  }

  /** Emit a separate report without requiring any language-specific checker. */
  triggerAtEndOfAnalyze() {
    if (!this.entries.length) return
    fs.mkdirSync(Config.reportDir, { recursive: true })
    fs.writeFileSync(path.join(Config.reportDir, 'value-flow.json'), JSON.stringify(this.entries, null, 2))
  }
}
export = ValueFlowChecker
