const { parse } = require('@babel/parser')
const { traverse } = require('@babel/core')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')

export const normalizeNextjsPath = (file: string): string => file.replace(/\\/g, '/')
export const nextjsLocationKey = (node: any): string => `${node?.loc?.start?.line}:${node?.loc?.start?.column}`
const babelLocationKey = (node: any): string => `${node?.loc?.start?.line}:${node?.loc?.start?.column + 1}`
const METHODS = new Set(['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'])

export interface NextjsFunction {
  node: any
  exportName?: string
  kind: 'app-route' | 'pages-api' | 'server-action' | 'server-component'
  wrapped?: boolean
  parameterIndexes: number[]
  parameterReferences: Set<string>
}
export interface NextjsModule {
  functions: NextjsFunction[]
  headerCalls: Set<string>
  canonicalCalls: Map<string, string>
}

/** Inspect the original module because lowering removes export and directive syntax.
 * Babel binding information prevents a locally shadowed headers/cookies import from becoming a source.
 */
export function inspectNextjsModule(code: string, filename: string): NextjsModule {
  const result: NextjsModule = { functions: [], headerCalls: new Set(), canonicalCalls: new Map() }
  const file = normalizeNextjsPath(filename)
  if (!/\.[cm]?[jt]sx?$/.test(file) || /(?:^|\/)node_modules\//.test(file)) return result
  const ast = parse(code, { sourceType: 'unambiguous', plugins: ['typescript', 'jsx', 'decorators-legacy'] })
  const directives = (node: any, name: string) => node?.directives?.some((d: any) => d.value?.value === name)
  if (directives(ast.program, 'use client')) return result
  const appRoute = /(?:^|\/)app\/(?:.*\/)?route\.[jt]sx?$/.test(file)
  const component = /(?:^|\/)app\/(?:.*\/)?(?:page|layout)\.[jt]sx?$/.test(file)
  const pagesApi = /(?:^|\/)pages\/api\/.+\.[jt]sx?$/.test(file)
  const serverFile = directives(ast.program, 'use server')
  const exported = new Map<any, string>()
  const declarations = new Map<string, any>()
  const remember = (node: any) => {
    if (node?.type === 'FunctionDeclaration' && node.id) declarations.set(node.id.name, node)
    if (node?.type === 'VariableDeclaration') for (const d of node.declarations) {
      if (d.id?.type === 'Identifier' && (/^(?:ArrowFunctionExpression|FunctionExpression)$/.test(d.init?.type)
        || (serverFile && d.init?.type === 'CallExpression'))) declarations.set(d.id.name, d.init)
    }
  }
  for (const statement of ast.program.body) remember(statement.declaration || statement)
  for (const statement of ast.program.body) {
    if (statement.type === 'ExportNamedDeclaration') {
      const declaration = statement.declaration
      if (declaration?.type === 'FunctionDeclaration') exported.set(declaration, declaration.id.name)
      if (declaration?.type === 'VariableDeclaration') for (const d of declaration.declarations) {
        if (declarations.has(d.id?.name)) exported.set(d.init, d.id.name)
      }
      for (const specifier of statement.specifiers || []) {
        if (!statement.source && declarations.has(specifier.local?.name)) exported.set(declarations.get(specifier.local.name), specifier.exported.name)
      }
    } else if (statement.type === 'ExportDefaultDeclaration') {
      const declaration = statement.declaration
      exported.set(declaration.type === 'Identifier' ? declarations.get(declaration.name) : declaration, 'default')
    } else if (pagesApi && statement.type === 'ExpressionStatement') {
      const expression = statement.expression
      if (expression.type === 'AssignmentExpression' && expression.left?.object?.name === 'module' && expression.left?.property?.name === 'exports') {
        exported.set(expression.right.type === 'Identifier' ? declarations.get(expression.right.name) : expression.right, 'default')
      }
    }
  }
  traverse(ast, {
    Function(functionPath: any) {
      const node = functionPath.node
      const parentCall = functionPath.parentPath
      const oneAsyncCallback = serverFile && parentCall.isCallExpression()
        && parentCall.node.arguments.filter((arg: any) => /^(?:ArrowFunctionExpression|FunctionExpression)$/.test(arg.type) && arg.async).length === 1
      const wrappedName = oneAsyncCallback ? exported.get(parentCall.node) : undefined
      const exportName = exported.get(node) || wrappedName
      const wrapped = !!wrappedName && !exported.has(node)
      let kind: NextjsFunction['kind'] | undefined
      if (node.async && (directives(node.body, 'use server') || (serverFile && exportName))) kind = 'server-action'
      else if (appRoute && exportName && METHODS.has(exportName)) kind = 'app-route'
      else if (pagesApi && exportName === 'default') kind = 'pages-api'
      else if (component && exportName === 'default') kind = 'server-component'
      if (!kind) return
      const parameterIndexes = kind === 'server-action' ? node.params.map((_p: any, i: number) => i)
        : kind === 'app-route' ? [0, 1] : kind === 'pages-api' ? [0] : []
      const parameterReferences = new Set<string>()
      for (const index of parameterIndexes) {
        const param = functionPath.get('params')[index]
        if (!param) continue
        for (const name of Object.keys(param.getBindingIdentifiers())) {
          const binding = functionPath.scope.getBinding(name)
          if (!binding) continue
          parameterReferences.add(babelLocationKey(binding.identifier))
          for (const reference of binding.referencePaths) parameterReferences.add(babelLocationKey(reference.node))
        }
      }
      result.functions.push({ node, exportName, kind, wrapped, parameterIndexes, parameterReferences })
    },
    CallExpression(callPath: any) {
      let callee = callPath.node.callee
      const suffix: string[] = []
      while (callee?.type === 'MemberExpression' && !callee.computed) {
        suffix.unshift(callee.property.name)
        callee = callee.object
      }
      if (callee?.type !== 'Identifier') return
      const binding = callPath.scope.getBinding(callee.name)
      const specifier = binding?.path
      if (!specifier || !/^(?:ImportSpecifier|ImportDefaultSpecifier|ImportNamespaceSpecifier)$/.test(specifier.node.type)) return
      const moduleName = specifier.parent.source?.value
      const imported = specifier.node.imported?.name
      const members = [...(imported ? [imported] : []), ...suffix]
      const canonical = [moduleName, ...members].join('.')
      const key = babelLocationKey(callPath.node)
      result.canonicalCalls.set(key, canonical)
      if (moduleName === 'next/headers' && members.length === 1 && ['cookies', 'headers'].includes(members[0])) result.headerCalls.add(key)
    },
  })
  return result
}

/** Resolve only framework exports/directives, never arbitrary helper functions or config exports. */
export function collectNextjsEntryPoints(analyzer: any): { entryPoints: any[]; modules: Map<string, NextjsModule> } {
  const entryPoints: any[] = []
  const modules = new Map<string, NextjsModule>()
  const exportsByFile = analyzer.topScope?.context?.modules?.members || new Map()
  for (const filename of exportsByFile.keys()) {
    const exported = exportsByFile.get(filename)
    const lines = analyzer.sourceCodeCache?.get(filename)
    if (!lines) continue
    const metadata = inspectNextjsModule(Array.isArray(lines) ? lines.join('\n') : lines, filename)
    modules.set(normalizeNextjsPath(filename), metadata)
    for (const evidence of metadata.functions) {
      // A wrapper's returned closure can have a different source file and shared
      // allocation site. Analyze its single inline async action implementation.
      let fclos = !evidence.wrapped && evidence.exportName ? exported.members?.get(evidence.exportName) : undefined
      if (fclos?.vtype !== 'fclos') {
        for (const value of analyzer.symbolTable.getMap().values()) {
          const fdef = value?.ast?.fdef || value?.ast?.node
          if (value?.vtype === 'fclos' && normalizeNextjsPath(fdef?.loc?.sourcefile || '') === normalizeNextjsPath(filename)
            && nextjsLocationKey(fdef) === babelLocationKey(evidence.node)) { fclos = value; break }
        }
      }
      if (fclos?.vtype !== 'fclos') continue
      const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
      ep.scopeVal = fclos.parent
      ep.entryPointSymVal = fclos
      ep.filePath = filename
      ep.functionName = evidence.exportName || evidence.node.id?.name || '<server-action>'
      ep.attribute = `nextjs:${evidence.kind}`
      ep.framework = 'nextjs'
      ep.nextjsEvidence = evidence
      entryPoints.push(ep)
    }
  }
  return { entryPoints, modules }
}
