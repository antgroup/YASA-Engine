interface Instruction {
  op: string
  next: number[]
  dead?: boolean
  slot?: number
  definitions?: number[]
}

/** Compute reaching local writes. Slot identities come from Kotlin descriptors,
 * so a nested declaration cannot kill an outer variable with the same name.
 * @param graph Compiler pseudocode with successor indices
 */
export default function reachingDefinitions(graph: Instruction[]) {
  const incoming = graph.map(() => new Set<number>())
  const pending = new Set<number>()
  graph.forEach((node, id) => {
    if (!node.dead && node.op === 'WriteValue' && node.slot !== undefined) pending.add(id)
  })
  for (const id of pending) {
    pending.delete(id)
    const node = graph[id]
    for (const next of node.next) {
      const dest = graph[next]
      if (dest.dead) continue
      const { size } = incoming[next]
      if (node.op === 'WriteValue' && node.slot !== undefined) incoming[next].add(id)
      for (const write of incoming[id]) {
        if (node.op !== 'WriteValue' || graph[write].slot !== node.slot) incoming[next].add(write)
      }
      if (incoming[next].size !== size) pending.add(next)
    }
  }
  graph.forEach((node, id) => {
    if (node.op === 'ReadValue' && node.slot !== undefined && !node.dead)
      node.definitions = [...incoming[id]].filter((write) => graph[write].slot === node.slot).sort((a, b) => a - b)
  })
}
