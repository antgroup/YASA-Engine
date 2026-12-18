/* eslint-disable @typescript-eslint/no-require-imports, import/no-commonjs */
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const Config = require('../../../../../config')
const AstUtil = require('../../../../../util/ast-util')

const EXPRESS_HTTP_METHODS = new Set([
  'get',
  'post',
  'put',
  'delete',
  'patch',
  'all',
  'head',
  'options',
  'use',
  'param',
])

const EXPRESS_REQ_PROPERTIES = [
  'query',
  'params',
  'body',
  'headers',
  'cookies',
  'signedCookies',
  'url',
  'originalUrl',
  'path',
  'baseUrl',
  'hostname',
  'ip',
  'ips',
  'file',
  'files',
]

const EXPRESS_REQ_RETURN_METHODS = ['get', 'header', 'param']

const EXPRESS_RECEIVER_NAME_PATTERN = /^(app|router|expressApp|server|subApp)$|(Router|App)$/

interface ExpressSourceSpec {
  path: string
  scopeFile: string
  scopeFunc: string
  locStart?: number
  locEnd?: number
  locColumnStart?: number
  locColumnEnd?: number
}

interface ExpressReturnSourceSpec {
  fsig: string
  values: string[]
  scopeFile: string
  scopeFunc: string
}

interface ExpressCollectorState {
  collectedLocKeys: Set<string>
  expressFiles: Set<string>
  expressReceiverNamesByFile: Map<string, Set<string>>
  fclosByAstLoc: Map<string, any>
  collectedEntryPoints: any[]
  collectedTaintSources: ExpressSourceSpec[]
  collectedReturnSources: ExpressReturnSourceSpec[]
  seenSourceKeys: Set<string>
  seenReturnSourceKeys: Set<string>
}

/**
 * Create an isolated per-scan state container for Express route collection.
 * @returns {ExpressCollectorState} Fresh collector state container
 */
function createExpressCollectorState(): ExpressCollectorState {
  return {
    collectedLocKeys: new Set<string>(),
    expressFiles: new Set<string>(),
    expressReceiverNamesByFile: new Map<string, Set<string>>(),
    fclosByAstLoc: new Map<string, any>(),
    collectedEntryPoints: [],
    collectedTaintSources: [],
    collectedReturnSources: [],
    seenSourceKeys: new Set<string>(),
    seenReturnSourceKeys: new Set<string>(),
  }
}

/**
 * Build a stable AST location key for matching inline FunctionDefinition nodes
 * back to their analyzer-constructed closures.
 * @param loc - UAST source location node
 * @returns {string | undefined} Unique location key or undefined
 */
function buildAstLocKey(loc: any): string | undefined {
  if (!loc?.sourcefile || !loc.start) return undefined
  return `${loc.sourcefile}:${loc.start.line}:${loc.start.column}:${loc.end?.line ?? ''}:${loc.end?.column ?? ''}`
}

/**
 * Record every function closure produced during preProcess so inline route
 * callbacks can be resolved to their authentic fclos.
 * @param node - FunctionDefinition AST node
 * @param fclos - Analyzer-created function closure
 * @param state - Express collector state
 */
function recordFunctionClosure(node: any, fclos: any, state: ExpressCollectorState): void {
  if (!fclos || fclos.vtype !== 'fclos') return
  const key = buildAstLocKey(node?.loc || fclos?.ast?.node?.loc)
  if (key) {
    state.fclosByAstLoc.set(key, fclos)
  }
}

/**
 * Check whether an AST node is a CommonJS express module import call.
 * @param init - Variable initializer AST node
 * @returns {boolean} True if initializer imports express
 */
function isRequireExpressCall(init: any): boolean {
  const { callee } = init
  return (
    callee?.type === 'Identifier' &&
    callee.name === 'require' &&
    init.arguments?.[0]?.type === 'Literal' &&
    init.arguments[0].value === 'express'
  )
}

/**
 * Check whether an AST node references `express.Router`.
 * @param node - MemberAccess AST node
 * @param expressModuleNames - Tracked express module identifier names
 * @returns {boolean} True if node is `<express>.Router`
 */
function isExpressRouterMember(node: any, expressModuleNames: Set<string>): boolean {
  return (
    node?.type === 'MemberAccess' &&
    node.property?.name === 'Router' &&
    node.object?.type === 'Identifier' &&
    expressModuleNames.has(node.object.name)
  )
}

/**
 * Classify a variable declaration binding for Express module/router tracking.
 * @param node - VariableDeclaration AST node
 * @param expressModuleNames - Set of express module identifiers
 * @param routerFactoryNames - Set of Router factory identifiers
 * @param receiverSet - Output set of Express app/router variable names
 */
function trackExpressVariableBinding(
  node: any,
  expressModuleNames: Set<string>,
  routerFactoryNames: Set<string>,
  receiverSet: Set<string>
): void {
  const varName = node?.id?.type === 'Identifier' ? node.id.name : undefined
  const init = node?.init
  if (!varName || !init) return

  if (init.type === 'CallExpression') {
    if (isRequireExpressCall(init)) {
      expressModuleNames.add(varName)
      return
    }
    const { callee } = init
    const isDirectFactoryCall =
      callee?.type === 'Identifier' && (expressModuleNames.has(callee.name) || routerFactoryNames.has(callee.name))
    if (isDirectFactoryCall || isExpressRouterMember(callee, expressModuleNames)) {
      receiverSet.add(varName)
    }
    return
  }

  if (isExpressRouterMember(init, expressModuleNames)) {
    routerFactoryNames.add(varName)
  }
}

/**
 * Inspect a single file AST for express imports and app/router variable bindings.
 * @param filePath - File path in fileManager
 * @param astNode - CompileUnit AST node
 * @param state - Express collector state
 */
function indexExpressReceiversInAst(filePath: string, astNode: any, state: ExpressCollectorState): void {
  if (!astNode) return
  const sourceText = AstUtil.prettyPrintAST(astNode) || ''
  const importsExpress =
    sourceText.includes("'express'") ||
    sourceText.includes('"express"') ||
    /\bexpress\s*\(/.test(sourceText) ||
    /\bexpress\.Router\s*\(/.test(sourceText)

  if (!importsExpress) return
  state.expressFiles.add(filePath)

  let receiverSet = state.expressReceiverNamesByFile.get(filePath)
  if (!receiverSet) {
    receiverSet = new Set<string>()
    state.expressReceiverNamesByFile.set(filePath, receiverSet)
  }

  const expressModuleNames = new Set<string>(['express'])
  const routerFactoryNames = new Set<string>(['Router'])

  const visitor = {
    ImportDeclaration(node: any) {
      if (node?.from?.value !== 'express') return
      if (node.local?.name) expressModuleNames.add(node.local.name)
      if (node.imported?.name === 'Router' && node.local?.name) {
        routerFactoryNames.add(node.local.name)
      }
    },
    VariableDeclaration(node: any) {
      trackExpressVariableBinding(node, expressModuleNames, routerFactoryNames, receiverSet!)
    },
  }

  try {
    AstUtil.visit(astNode, visitor)
  } catch {
    // Best-effort AST indexing; runtime qid matching still applies.
  }
}

/**
 * Scan fileManager ASTs once to detect files importing express and variables
 * initialized via express() / express.Router() / Router().
 * @param fileManager - Analyzer fileManager map
 * @param state - Express collector state
 */
function indexExpressReceiversFromFileManager(fileManager: Record<string, any>, state: ExpressCollectorState): void {
  if (!fileManager) return
  for (const filePath of Object.getOwnPropertyNames(fileManager)) {
    const record = fileManager[filePath]
    const astNode = record?.astNode || record?.ast?.node
    if (!astNode) continue
    indexExpressReceiversInAst(filePath, astNode, state)
  }
}

/**
 * Check if an AST expression is a chained `.route(...)` call.
 * @param expr - AST receiver expression
 * @returns {boolean} True if expression originates from `.route(...)`
 */
function isRouteChainExpression(expr: any): boolean {
  let cur = expr
  let depth = 0
  while (cur && cur.type === 'CallExpression' && depth < 10) {
    depth += 1
    const propName = cur.callee?.type === 'MemberAccess' ? cur.callee.property?.name : undefined
    if (propName === 'route') return true
    if (propName && EXPRESS_HTTP_METHODS.has(propName)) {
      cur = cur.callee.object
      continue
    }
    break
  }
  return false
}

/**
 * Check if a runtime receiver object's qid/sid traces back to express or Router.
 * @param calleeFClos - Callee function closure
 * @returns {boolean} True if receiver qid/sid indicates Express
 */
function hasExpressRuntimeReceiver(calleeFClos: any): boolean {
  const receiverObj = calleeFClos?.object
  const receiverQid = typeof receiverObj?.qid === 'string' ? receiverObj.qid : ''
  const receiverSid = typeof receiverObj?.sid === 'string' ? receiverObj.sid : ''
  return (
    receiverQid.includes('express') ||
    receiverQid.includes('Router') ||
    receiverSid.includes('express') ||
    receiverSid.includes('Router')
  )
}

/**
 * Determine whether a CallExpression receiver looks like an Express app, Router,
 * or chained app.route('/path') object.
 * @param callNode - CallExpression AST node
 * @param calleeFClos - Callee function closure
 * @param state - Express collector state
 * @returns {boolean} True if the receiver is an Express route registrar
 */
function isExpressRouteReceiver(callNode: any, calleeFClos: any, state: ExpressCollectorState): boolean {
  const callee = callNode?.callee
  if (!callee || callee.type !== 'MemberAccess') return false

  const methodName = callee.property?.name
  if (!methodName || !EXPRESS_HTTP_METHODS.has(methodName)) return false

  const receiverAst = callee.object
  if (isRouteChainExpression(receiverAst)) return true
  if (hasExpressRuntimeReceiver(calleeFClos)) return true

  const sourceFile = callNode?.loc?.sourcefile
  const receiverName = receiverAst?.type === 'Identifier' ? receiverAst.name : undefined
  if (!receiverName || !sourceFile) return false

  const fileReceivers = state.expressReceiverNamesByFile.get(sourceFile)
  if (fileReceivers && fileReceivers.has(receiverName)) return true

  return (
    EXPRESS_RECEIVER_NAME_PATTERN.test(receiverName) &&
    (state.expressFiles.has(sourceFile) || (Array.isArray(callNode.arguments) && callNode.arguments.length >= 1))
  )
}

/**
 * Check if a symbolic value represents a callable function closure with AST location.
 * @param val - Symbolic value
 * @returns {boolean} True if value is a function closure with AST node
 */
function isFunctionClosure(val: any): boolean {
  return Boolean(val && val.vtype === 'fclos' && val.ast?.node)
}

/**
 * Extract one or more closures from a single argument value (supports arrays of middlewares).
 * @param val - Evaluated argument value
 * @param out - Output array collecting closures
 * @param depth - Recursion guard depth
 */
function collectClosuresFromArgValue(val: any, out: any[], depth: number): void {
  if (!val || depth > 3) return
  if (isFunctionClosure(val)) {
    out.push(val)
    return
  }
  if (val.vtype === 'union' && Array.isArray(val.value)) {
    for (const item of val.value) {
      collectClosuresFromArgValue(item, out, depth + 1)
    }
    return
  }
  if (val.members && typeof val.members.entries === 'function') {
    for (const [key, memberVal] of val.members.entries()) {
      if (/^\d+$/.test(String(key))) {
        collectClosuresFromArgValue(memberVal, out, depth + 1)
      }
    }
  }
}

/**
 * Fallback resolution for inline FunctionDefinition or array-of-handlers AST nodes
 * using closures recorded at triggerAtFunctionDefinition.
 * @param argNode - Argument AST node
 * @param state - Express collector state
 * @param out - Output array collecting closures
 * @param depth - Recursion guard depth
 */
function collectClosuresFromArgNode(argNode: any, state: ExpressCollectorState, out: any[], depth: number): void {
  if (!argNode || depth > 3) return
  if (argNode.type === 'FunctionDefinition') {
    const key = buildAstLocKey(argNode.loc)
    const cached = key ? state.fclosByAstLoc.get(key) : undefined
    if (cached) {
      out.push(cached)
    }
    return
  }
  if (argNode.type === 'ObjectExpression' && Array.isArray(argNode.properties)) {
    for (const prop of argNode.properties) {
      collectClosuresFromArgNode(prop?.value, state, out, depth + 1)
    }
  }
}

/**
 * Compute starting argument index for Express route handlers.
 * @param methodName - Express HTTP or middleware registration method
 * @param callNode - CallExpression AST node
 * @param argValues - Evaluated argument values
 * @param argCount - Total argument count
 * @returns {number} Starting index or -1 if call is not a route registration
 */
function getHandlerStartIndex(methodName: string, callNode: any, argValues: any[], argCount: number): number {
  if (isRouteChainExpression(callNode?.callee?.object)) return 0
  if (methodName === 'use') {
    const firstArg = argValues?.[0]
    const firstNode = callNode?.arguments?.[0]
    const firstIsPath =
      firstNode?.type === 'Literal' ||
      firstArg?.vtype === 'primitive' ||
      (firstNode?.type === 'ObjectExpression' && !isFunctionClosure(firstArg))
    return firstIsPath ? 1 : 0
  }
  return argCount < 2 ? -1 : 1
}

/**
 * Flatten handler closures from Express route registration arguments.
 * @param methodName - Express route registration method name
 * @param callNode - CallExpression AST node
 * @param argValues - Evaluated argument values
 * @param state - Express collector state
 * @returns {any[]} List of resolved handler closures
 */
function extractHandlerClosures(
  methodName: string,
  callNode: any,
  argValues: any[],
  state: ExpressCollectorState
): any[] {
  const argNodes = Array.isArray(callNode?.arguments) ? callNode.arguments : []
  const argCount = Math.max(Array.isArray(argValues) ? argValues.length : 0, argNodes.length)
  if (argCount === 0) return []

  const startIdx = getHandlerStartIndex(methodName, callNode, argValues, argCount)
  if (startIdx < 0) return []

  const handlers: any[] = []
  for (let i = startIdx; i < argCount; i += 1) {
    const beforeLen = handlers.length
    if (Array.isArray(argValues) && i < argValues.length) {
      collectClosuresFromArgValue(argValues[i], handlers, 0)
    }
    if (handlers.length === beforeLen && i < argNodes.length) {
      collectClosuresFromArgNode(argNodes[i], state, handlers, 0)
    }
  }
  return handlers
}

/**
 * Build a unique location key for deduplicating collected handler closures.
 * @param handlerFClos - Handler function closure
 * @returns {string} Stable deduplication key
 */
function getHandlerLocKey(handlerFClos: any): string {
  const locKey = buildAstLocKey(handlerFClos?.ast?.node?.loc)
  return locKey || `${handlerFClos?.qid || handlerFClos?.sid || 'anonymous'}`
}

/**
 * Extract human-readable route label for anonymous inline handlers.
 * @param methodName - HTTP method name
 * @param callNode - CallExpression AST node
 * @param handlerFClos - Handler function closure
 * @returns {string} Readable entrypoint function name
 */
function deriveHandlerName(methodName: string, callNode: any, handlerFClos: any): string {
  const astIdName = handlerFClos?.ast?.node?.id?.name
  if (astIdName && typeof astIdName === 'string' && !astIdName.startsWith('<anonymous')) {
    return astIdName
  }
  const firstArgNode = callNode?.arguments?.[0]
  const routePath = firstArgNode?.type === 'Literal' && typeof firstArgNode.value === 'string' ? firstArgNode.value : ''
  const line = handlerFClos?.ast?.node?.loc?.start?.line
  const verb = methodName.toUpperCase()
  return routePath ? `express_${verb}_${routePath}_L${line ?? 0}` : `express_${verb}_L${line ?? 0}`
}

/**
 * Normalize absolute file path relative to config.maindirPrefix.
 * @param sourceFile - Absolute or relative source file path
 * @returns {string | undefined} Normalized relative path
 */
function normalizeRelativeFilePath(sourceFile: string | undefined): string | undefined {
  if (!sourceFile) return undefined
  if (Config.maindirPrefix && sourceFile.startsWith(Config.maindirPrefix)) {
    return sourceFile.substring(Config.maindirPrefix.length)
  }
  return sourceFile
}

/**
 * Build an EntryPoint instance from a resolved Express handler closure.
 * @param handlerFClos - Handler function closure
 * @param methodName - Express route registration method
 * @param callNode - CallExpression AST node
 * @returns {any} Constructed EntryPoint object
 */
function buildExpressEntryPoint(handlerFClos: any, methodName: string, callNode: any): any {
  const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
  entryPoint.scopeVal = handlerFClos.parent
  entryPoint.argValues = []
  entryPoint.entryPointSymVal = handlerFClos
  entryPoint.filePath = normalizeRelativeFilePath(handlerFClos?.ast?.node?.loc?.sourcefile)
  entryPoint.functionName = deriveHandlerName(methodName, callNode, handlerFClos)
  entryPoint.attribute = 'HTTP'
  entryPoint.parent = handlerFClos.parent
  return entryPoint
}

/**
 * Extract the parameter identifier name from a UAST parameter node.
 * @param paramNode - UAST parameter node
 * @returns {string | undefined} Parameter name or undefined
 */
function extractParamIdentifierName(paramNode: any): string | undefined {
  if (!paramNode) return undefined
  if (paramNode.type === 'VariableDeclaration' && paramNode.id?.type === 'Identifier') {
    return paramNode.id.name
  }
  if (paramNode.type === 'Identifier' && paramNode.name) {
    return paramNode.name
  }
  return undefined
}

/**
 * Push a deduplicated scoped taint source spec into collector state and delta list.
 * @param sourcePath - Taint source path expression
 * @param locStart - Handler start line
 * @param locEnd - Handler end line
 * @param state - Express collector state
 * @param out - Delta output array
 */
function addScopedTaintSource(
  sourcePath: string,
  locStart: number | undefined,
  locEnd: number | undefined,
  state: ExpressCollectorState,
  out: ExpressSourceSpec[]
): void {
  const key = `${sourcePath}@${locStart ?? 'all'}-${locEnd ?? 'all'}`
  if (state.seenSourceKeys.has(key)) return
  state.seenSourceKeys.add(key)
  const spec: ExpressSourceSpec = {
    path: sourcePath,
    scopeFile: 'all',
    scopeFunc: 'all',
    locStart,
    locEnd,
  }
  state.collectedTaintSources.push(spec)
  out.push(spec)
}

/**
 * Push a deduplicated return-value taint source spec into collector state and delta list.
 * @param fsig - Function signature (e.g. req.get)
 * @param state - Express collector state
 * @param out - Delta output array
 */
function addReturnTaintSource(fsig: string, state: ExpressCollectorState, out: ExpressReturnSourceSpec[]): void {
  if (state.seenReturnSourceKeys.has(fsig)) return
  state.seenReturnSourceKeys.add(fsig)
  const spec: ExpressReturnSourceSpec = {
    fsig,
    values: ['0'],
    scopeFile: 'all',
    scopeFunc: 'all',
  }
  state.collectedReturnSources.push(spec)
  out.push(spec)
}

/**
 * Register scoped taint sources for an Express handler's request parameter.
 * @param handlerFClos - Handler function closure
 * @param methodName - Express route registration method
 * @param state - Express collector state
 * @returns {{ newTaintSources: ExpressSourceSpec[]; newReturnSources: ExpressReturnSourceSpec[] }} Newly registered taint sources
 */
function collectTaintSourcesForHandler(
  handlerFClos: any,
  methodName: string,
  state: ExpressCollectorState
): { newTaintSources: ExpressSourceSpec[]; newReturnSources: ExpressReturnSourceSpec[] } {
  const newTaintSources: ExpressSourceSpec[] = []
  const newReturnSources: ExpressReturnSourceSpec[] = []

  const funcNode = handlerFClos?.ast?.node
  const params = Array.isArray(funcNode?.parameters) ? funcNode.parameters : []
  if (params.length === 0) return { newTaintSources, newReturnSources }

  const locStart = funcNode?.loc?.start?.line
  const locEnd = funcNode?.loc?.end?.line

  const reqParamIndex = methodName !== 'param' && params.length === 4 ? 1 : 0
  const reqParamName = extractParamIdentifierName(params[reqParamIndex])

  if (reqParamName) {
    for (const prop of EXPRESS_REQ_PROPERTIES) {
      addScopedTaintSource(`${reqParamName}.${prop}`, locStart, locEnd, state, newTaintSources)
    }
    for (const retMethod of EXPRESS_REQ_RETURN_METHODS) {
      addReturnTaintSource(`${reqParamName}.${retMethod}`, state, newReturnSources)
    }
  }

  if (methodName === 'param' && params.length >= 4) {
    const valParamName = extractParamIdentifierName(params[3])
    if (valParamName) {
      addScopedTaintSource(valParamName, locStart, locEnd, state, newTaintSources)
    }
  }

  return { newTaintSources, newReturnSources }
}

/**
 * Collect Express route handler entrypoints and scoped taint sources at a CallExpression site.
 * @param callNode - CallExpression AST node
 * @param calleeFClos - Callee function closure
 * @param argValues - Evaluated argument values
 * @param state - Express collector state
 * @returns {{ newEntryPoints: any[]; newTaintSources: ExpressSourceSpec[]; newReturnSources: ExpressReturnSourceSpec[] }} Newly collected items
 */
function collectExpressRouteAtCall(
  callNode: any,
  calleeFClos: any,
  argValues: any[],
  state: ExpressCollectorState
): {
  newEntryPoints: any[]
  newTaintSources: ExpressSourceSpec[]
  newReturnSources: ExpressReturnSourceSpec[]
} {
  const empty = { newEntryPoints: [], newTaintSources: [], newReturnSources: [] }
  if (Config.entryPointMode === 'ONLY_CUSTOM') return empty
  if (!isExpressRouteReceiver(callNode, calleeFClos, state)) return empty

  const methodName = callNode?.callee?.property?.name
  if (!methodName) return empty

  const handlers = extractHandlerClosures(methodName, callNode, argValues, state)
  if (handlers.length === 0) return empty

  const newEntryPoints: any[] = []
  const newTaintSources: ExpressSourceSpec[] = []
  const newReturnSources: ExpressReturnSourceSpec[] = []

  for (const handlerFClos of handlers) {
    const locKey = getHandlerLocKey(handlerFClos)
    if (state.collectedLocKeys.has(locKey)) continue
    state.collectedLocKeys.add(locKey)

    const ep = buildExpressEntryPoint(handlerFClos, methodName, callNode)
    state.collectedEntryPoints.push(ep)
    newEntryPoints.push(ep)

    const { newTaintSources: ts, newReturnSources: rs } = collectTaintSourcesForHandler(handlerFClos, methodName, state)
    newTaintSources.push(...ts)
    newReturnSources.push(...rs)
  }

  return { newEntryPoints, newTaintSources, newReturnSources }
}

module.exports = {
  createExpressCollectorState,
  recordFunctionClosure,
  indexExpressReceiversFromFileManager,
  indexExpressReceiversInAst,
  collectExpressRouteAtCall,
  EXPRESS_HTTP_METHODS,
  EXPRESS_REQ_PROPERTIES,
}
