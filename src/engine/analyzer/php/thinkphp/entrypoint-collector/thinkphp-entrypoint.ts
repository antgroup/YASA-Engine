/** ThinkPHP 5/6/8 controller conventions and explicit Route registrations. */
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')

export const thinkphpFile = (file: string): string => file.replace(/\\/g, '/')
export const thinkphpNodeKey = (node: any): string => `${thinkphpFile(node?.loc?.sourcefile || '')}:${node?.loc?.start?.line}:${node?.loc?.start?.column}`
export const phpName = (node: any): string => typeof node === 'string' ? node : node?.name || node?.value || ''
export function walkThinkphpAst(node: any, visit: (node: any) => void, seen = new Set<any>()): void {
  if (!node || typeof node !== 'object' || seen.has(node)) return
  seen.add(node)
  if (node.type) visit(node)
  for (const key of Object.keys(node)) if (!['parent', 'loc', '_meta'].includes(key)) {
    const value = node[key]
    if (Array.isArray(value)) value.forEach(n => walkThinkphpAst(n, visit, seen))
    else if (value && typeof value === 'object') walkThinkphpAst(value, visit, seen)
  }
}
export function thinkphpImports(ast: any): Map<string, string> {
  const imports = new Map<string, string>()
  walkThinkphpAst(ast, node => {
    if (node.type !== 'ImportExpression' || node._meta?.require !== undefined) return
    const from = phpName(node.from).replace(/^\\/, '')
    if (!from) return
    imports.set((phpName(node.local) || from.split('\\').pop()!).toLowerCase(), from)
  })
  return imports
}
export function isThinkphpAction(node: any): boolean {
  const name = phpName(node.id).toLowerCase()
  if (!name || name.startsWith('__') || ['initialize','getinstance','setinstance'].includes(name)) return false
  return !(node.modifiers || []).some((m: any) => ['private','protected','abstract'].includes(phpName(m).toLowerCase()))
}
export function resolveThinkphpName(name: string, imports: Map<string, string>): string {
  const bare = name.replace(/^\\/, '')
  return imports.get(bare.toLowerCase()) || bare
}

export function findThinkphpEntryPoints(analyzer: any): any[] {
  const entries = new Map<string, any>()
  const functions = new Map<string, any>()
  const classes: { name: string; value: any; node: any; filename: string; imports: Map<string,string>; convention: boolean }[] = []
  const modules: { filename: string; closure: any; imports: Map<string,string> }[] = []
  const valuesSeen = new Set<any>()
  const collectValue = (value: any) => {
    if (!value || typeof value !== 'object' || valuesSeen.has(value)) return
    valuesSeen.add(value)
    const node = value.ast?.node
    if (value.vtype === 'fclos' && node?.type === 'FunctionDefinition') functions.set(thinkphpNodeKey(node), value)
    if (value.value && typeof value.value === 'object') for (const child of Object.values(value.value)) collectValue(child)
    if (value.members instanceof Map) for (const child of value.members.values()) collectValue(child)
  }
  for (const value of analyzer.symbolTable.getMap().values()) collectValue(value)
  for (const [filename, closure] of analyzer.moduleScopes || []) {
    const imports = thinkphpImports(closure.ast?.node)
    modules.push({filename,closure,imports})
    collectValue(closure)
    for (const value of Object.values(closure.value || {}) as any[]) {
      const cdef = value?.ast?.cdef
      if (cdef?.type !== 'ClassDefinition') continue
      const className = phpName(cdef.id)
      if (['controller','basecontroller'].includes(className.toLowerCase())) continue
      const inPath = /(?:^|\/)(?:app\/controller|app\/[^/]+\/controller|application\/[^/]+\/controller)\//i.test(thinkphpFile(filename))
      const parent = (cdef.supers || []).map((s: any) => resolveThinkphpName(phpName(s), imports).toLowerCase())
      const inherits = parent.some((p: string) => ['think\\controller','app\\basecontroller','basecontroller'].includes(p))
      const sourceLines = analyzer.sourceCodeCache.get(filename) || []
      const requestAliases = [...imports.entries()].filter(([,full]) => full.toLowerCase() === 'think\\request').map(([alias]) => alias)
      const classBody = Array.isArray(cdef.body) ? cdef.body : cdef.body?.body || []
      const requestImport = classBody.some((method:any) => {
        if (method.type !== 'FunctionDefinition' || !isThinkphpAction(method)) return false
        const header = sourceLines.slice((method.loc?.start?.line || 1)-1,method.body?.loc?.start?.line || method.loc?.end?.line).join('\n').slice((method.loc?.start?.column || 1)-1).split('{')[0].toLowerCase()
        return requestAliases.some(alias => new RegExp('(?:\\\\|\\b)'+alias+'\\s+\\$').test(header))
          || /\\think\\request\s+\$/.test(header)
      })
      classes.push({name:className,value,node:cdef,filename,imports,convention:inPath || inherits || requestImport})
    }
  }
  const add = (value: any, name: string, kind: string, file: string, className?: string) => {
    const def = value?.ast?.node
    if (value?.vtype !== 'fclos' || def?.type !== 'FunctionDefinition') return
    const key = thinkphpNodeKey(def)
    if (entries.has(key)) return
    const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    Object.assign(ep, {scopeVal:value.parent, entryPointSymVal:value, argValues:[], filePath:file,
      functionName:name, attribute:kind, framework:'thinkphp', thinkphpClassName:className})
    entries.set(key,ep)
  }
  const methods = (cls: typeof classes[number], only?: string) => {
    const body = Array.isArray(cls.node.body) ? cls.node.body : cls.node.body?.body || []
    for (const method of body) {
      if (method.type !== 'FunctionDefinition' || !isThinkphpAction(method) || (only && phpName(method.id).toLowerCase() !== only.toLowerCase())) continue
      add(cls.value.value?.[phpName(method.id)] || functions.get(thinkphpNodeKey(method)), phpName(method.id),
        only ? 'ThinkPHPRouteController' : 'ThinkPHPController', cls.filename, cls.name)
    }
  }
  for (const cls of classes) if (cls.convention) methods(cls)
  for (const mod of modules) walkThinkphpAst(mod.closure.ast?.node, node => {
    if (node.type !== 'CallExpression' || node.callee?.type !== 'MemberAccess') return
    const owner = resolveThinkphpName(phpName(node.callee.object), mod.imports).toLowerCase()
    const inRouteDir = /(?:^|\/)route\//i.test(thinkphpFile(mod.filename))
    const receiver = node.callee.object
    const app = receiver?.type === 'MemberAccess' && phpName(receiver.property) === 'route' ? receiver.object : undefined
    const thisApp = app?.type === 'MemberAccess' && phpName(app.property) === 'app' && app.object?.type === 'ThisExpression'
    const libraryApp = app?.type === 'MemberAccess' && phpName(app.property) === 'sapp'
      && resolveThinkphpName(phpName(app.object),mod.imports).toLowerCase() === 'think\\admin\\library'
    if (!['think\\facade\\route','think\\route'].includes(owner) && !(inRouteDir && owner === 'route') && !thisApp && !libraryApp) return
    if (!['get','post','put','delete','patch','any','rule'].includes(phpName(node.callee.property).toLowerCase())) return
    const target = node.arguments?.[1]
    if (target?.type === 'FunctionDefinition') {
      // A route in a plugin/service boot method may not be evaluated during
      // preprocessing. Materialize only the closure definition, never its body.
      let closure = functions.get(thinkphpNodeKey(target))
      if (!closure) closure = analyzer.processInstruction(mod.closure,target,analyzer.initState(mod.closure))
      add(closure, '<route-closure>', 'ThinkPHPRouteClosure', mod.filename)
    } else if (target?.type === 'Identifier') {
      const value = mod.closure.value?.[target.name]
      add(value, target.name, 'ThinkPHPRouteClosure', mod.filename)
    } else if (target?.type === 'Literal' && typeof target.value === 'string') {
      const parts = target.value.replace(/@/g, '/').replace(/\\/g, '/').split('/').filter(Boolean)
      if (parts.length < 2) return
      const method = parts.pop()!
      const className = parts.pop()!
      for (const cls of classes) if (cls.name.toLowerCase() === className.toLowerCase()) methods(cls,method)
    } else if (target?.type === 'ArrayExpression') {
      const elements = target.elements || []
      const className = phpName(elements[0]?.object || elements[0]).split('\\').pop()!
      const method = phpName(elements[1])
      for (const cls of classes) if (cls.name.toLowerCase() === className.toLowerCase()) methods(cls,method)
    }
  })
  return [...entries.values()]
}
