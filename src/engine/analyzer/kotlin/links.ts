/** Propagate finite sets of lambda and task origins across source-level slots.
 * @param symbols Source declarations
 * @param nodes Global instructions
 */
export default function linkOrigins(symbols: Map<string, any>, nodes: any[]) {
  const successors = new Map<string, Set<string>>()
  const origins = new Map<string, Set<string>>()
  const uses = new Map<string, string>()
  const move = (from: string, to: string) => {
    if (!from || !to) return
    if (!successors.has(from)) successors.set(from, new Set())
    successors.get(from)!.add(to)
  }
  for (const [key, fn] of symbols) {
    const ir = fn._meta.sourceIR
    if (!ir) continue
    let call: (e: any, owner: string, result: string) => string
    const visit = (e: any, owner: string): string => {
      if (!e || typeof e !== 'object') return ''
      const slot = (name: string) => `${owner}@${name}`
      const pos = `${e.start?.line}:${e.start?.column}`
      const result = slot(`$${pos}:${e.target}`)
      switch (e.kind) {
        case 'binary': {
          const left = visit(e.left, owner)
          const right = visit(e.right, owner)
          if (e.op === '=') move(right, left)
          return ''
        }
        case 'ref':
          if (e.functionRef) {
            origins.set(e.functionRef, new Set([e.functionRef]))
            return e.functionRef
          }
          return slot(e.name)
        case 'lambda': {
          const name = `${key}#<lambda@${pos}>`
          origins.set(name, new Set([name]))
          move(visit(e.body, name), `${name}@return`)
          return name
        }
        case 'block':
          return e.body.map((x: any) => visit(x, owner)).pop() || ''
        case 'local':
          move(visit(e.init, owner), slot(e.name))
          return ''
        case 'return':
          move(visit(e.expr, owner), slot('return'))
          return ''
        case 'call': {
          return call(e, owner, result)
        }
        default:
          for (const child of Object.values(e)) visit(child, owner)
          return ''
      }
    }
    call = (e: any, owner: string, result: string): string => {
      const recv = visit(e.receiver, owner)
      const args = e.args.map((a: any) => visit(a, owner))
      if (e.invoke || e.name === 'invoke') uses.set(result, e.invoke ? `${owner}@${e.invoke}` : recv)
      if (/^kotlinx\.coroutines\..*\.(await|join)\(/.test(e.target)) uses.set(result, recv)
      if (/:kotlinx\.coroutines\.(async|launch)\(/.test(e.target)) move(args[args.length - 1], result)
      for (const target of e.targets ?? [e.target]) {
        const desc = symbols.get(target)?._meta.sourceIR
        if (!desc) continue
        args.forEach((arg: string, i: number) => {
          const param = desc.params[e.order?.[i] ?? i]
          if (param) move(arg, `${target}@${param.name}`)
        })
        move(`${target}@return`, result)
      }
      return result
    }
    const last = ir.body?.map((e: any) => visit(e, key)).pop()
    if (!ir.block) move(last, `${key}@return`)
  }
  const work = [...origins.keys()]
  for (const from of work) {
    for (const to of successors.get(from) ?? []) {
      if (!origins.has(to)) origins.set(to, new Set())
      const values = origins.get(to)!
      const { size } = values
      for (const name of origins.get(from)!) values.add(name)
      if (values.size > size) work.push(to)
    }
  }
  for (const n of nodes) {
    if (n.op !== 'Call') continue
    const source = uses.get(`${n.owner}@$${n.at.line}:${n.at.column}:${n.target}`)
    if (!source || !origins.has(source)) continue
    const names = [...origins.get(source)!].sort()
    if (/\.(await|join)\(/.test(n.target)) n.tasks = names
    else {
      n.targets = names
      n.indirect = true
    }
  }
}
