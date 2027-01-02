import { getLegacyArgValues, type CallInfo } from '../../../engine/analyzer/common/call-args'

const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const Config = require('../../../config')
const completeEntryPoint = require('../common-kit/entry-points-util')
const { markTaintSource } = require('../common-kit/source-util')
const {
  isTornadoCall,
  isTornadoFrameworkCall,
  tornadoSourceAPIs,
  isPreparedBodyRead,
  isRequestAttributeAccess,
  registerTornadoHandlerApplication,
  resetTornadoHandlerApplications,
} = require('./tornado-util')
const { extractRelativePath } = require('../../../util/file-util')

// Metadata storage
const tornadoRoutesMap = new WeakMap<any, any>()
const tornadoRouteMap = new WeakMap<any, any>()

type TornadoRouteValue = {
  vtype?: string
  value?: unknown
  ast?: {
    node?: { type?: string; value?: unknown }
    cdef?: { type?: string }
  }
}

type TornadoRouteCollection = {
  [key: string]: unknown
  [index: number]: unknown
}

function isTornadoRouteValue(value: unknown): value is TornadoRouteValue & object {
  return typeof value === 'object' && value !== null
}

function isTornadoRouteCollection(value: unknown): value is TornadoRouteCollection {
  return typeof value === 'object' && value !== null
}

function getTornadoRoutePath(value: unknown): unknown {
  if (!isTornadoRouteValue(value)) return undefined
  return value.value ?? value.ast?.node?.value
}

/**
 * Resolve a Tornado route-table argument from keyword arguments first, then positional arguments.
 * @param callInfo - Call site argument metadata from the analyzer.
 * @param positionalIndex - Positional index for the route table when passed positionally.
 * @param keywordNames - Accepted Python keyword parameter names for the target API.
 * @returns {unknown} The evaluated route-table value, or undefined when not supplied.
 */
function getRouteArgValue(
  callInfo: CallInfo | undefined,
  positionalIndex: number,
  keywordNames: readonly string[],
): unknown {
  const args = callInfo?.callArgs?.args
  if (!Array.isArray(args)) return undefined
  const keywordArg = args.find(
    (arg) => arg.kind === 'keyword' && typeof arg.name === 'string' && keywordNames.includes(arg.name),
  )
  if (keywordArg) return keywordArg.value
  const positionalArgs = args.filter((arg) => !arg.kind || arg.kind === 'positional')
  return positionalArgs[positionalIndex]?.value
}

/**
 * Verify that an Application call or explicit Application.__init__/_CTOR_ targets real Tornado Application.
 * @param node - CallExpression node.
 * @param fclos - Resolved callee symbol or closure.
 * @param isInit - Whether the call invokes __init__ or _CTOR_.
 * @returns {boolean} True when the target resolves to tornado.web.Application or a direct local subclass.
 */
function isVerifiedTornadoApplicationCall(node: unknown, fclos: unknown, isInit: boolean): boolean {
  if (!isTornadoCall(node, 'Application')) return false
  if (isTornadoFrameworkCall(node, 'Application', fclos)) return true
  if (!isInit || typeof fclos !== 'object' || fclos === null) return false
  const initCallable = fclos as { _this?: unknown; parent?: unknown; qid?: unknown; node_module?: unknown }
  if (initCallable._this && isTornadoFrameworkCall(node, 'Application', initCallable._this)) return true
  if (initCallable.parent && isTornadoFrameworkCall(node, 'Application', initCallable.parent)) return true
  return (
    initCallable.node_module === true &&
    typeof initCallable.qid === 'string' &&
    /(?:^|\.)tornado\.web\.Application\.(?:__init__|_CTOR_)$/.test(initCallable.qid)
  )
}

/**
 * Extract the route-table argument from a Tornado Application, RuleRouter, or add_handlers call.
 * @param callInfo - Call site argument metadata from the analyzer.
 * @param isApp - Whether the call targets Tornado Application.
 * @param isRouter - Whether the call targets Tornado RuleRouter.
 * @param isAdd - Whether the call targets add_handlers.
 * @param isInit - Whether the call invokes __init__ or _CTOR_.
 * @returns {unknown} The evaluated route-table value, or undefined when absent.
 */
function resolveCallRoutes(
  callInfo: CallInfo | undefined,
  isApp: boolean,
  isRouter: boolean,
  isAdd: boolean,
  isInit: boolean,
): unknown {
  if (isApp) return getRouteArgValue(callInfo, isInit ? 1 : 0, ['handlers'])
  if (isRouter) return getRouteArgValue(callInfo, isInit ? 1 : 0, ['rules'])
  if (isAdd) return getRouteArgValue(callInfo, 1, ['host_handlers'])
  return undefined
}

/**
 * Tornado Taint Checker - Simplified
 */
class TornadoTaintChecker extends PythonTaintAbstractChecker {
  /**
   *
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_tornado_input')
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    resetTornadoHandlerApplications()
    this.addSourceTagForcheckerRuleConfigContent('PYTHON_INPUT', this.checkerRuleConfigContent)
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallBefore(analyzer, scope, node, state, info)
    const { fclos, callInfo } = info
    const argvalues = getLegacyArgValues(callInfo)
    if (Config.entryPointMode === 'ONLY_CUSTOM' || !fclos || !argvalues) return
    const isInit = ['__init__', '_CTOR_'].includes(node.callee?.property?.name || node.callee?.name)
    const isApp = isVerifiedTornadoApplicationCall(node, fclos, isInit)
    const isRouter = isTornadoCall(node, 'RuleRouter')
    const isAdd = isTornadoCall(node, 'add_handlers')
    const routes = resolveCallRoutes(callInfo, isApp, isRouter, isAdd, isInit)
    if (routes) {
      this.registerRoutesFromValue(analyzer, scope, state, routes)
    }
  }

  /**
   * Register routes from a collection value (List/Dict/Union/Single Symbol)
   * @param analyzer
   * @param scope
   * @param state
   * @param val
   * @param visited - Set of already-visited route values to prevent infinite recursion on cycles.
   */
  private registerRoutesFromValue(
    analyzer: any,
    scope: any,
    state: any,
    val: any,
    visited: Set<object> = new Set(),
  ) {
    if (!val || typeof val !== 'object' || visited.has(val)) return
    visited.add(val)
    // 1. Handle recording optimization (tornadoRoute)
    if (tornadoRouteMap.has(val)) {
      const handler = tornadoRouteMap.get(val)
      if (handler) {
        this.finishRoute(analyzer, scope, state, handler, visited)
        return
      }
    }
    // 2. Handle Union (often represents a flattened tuple)
    if (val.vtype === 'union' && Array.isArray(val.value)) {
      const handler = val.value.find((v: any) => v.vtype === 'class' || v.vtype === 'symbol' || v.vtype === 'fclos')
      if (handler) {
        this.finishRoute(analyzer, scope, state, handler, visited)
      }
      val.value.forEach((v: any) => this.registerRoutesFromValue(analyzer, scope, state, v, visited))
      return
    }
    // 3. Handle raw tuple (path, handler)
    if (val.value && typeof val.value === 'object') {
      const handler = val.value['1']
      if (handler) {
        const pathArg = val.value['0']
        const path = pathArg?.value || pathArg?.ast?.node?.value
        if (typeof path === 'string') {
          this.finishRoute(analyzer, scope, state, handler, visited)
          return
        }
      }
    }
    // 4. Handle direct class/symbol (likely a result of recursion or flattened tuple)
    if (val.vtype === 'class' || val.vtype === 'symbol' || val.vtype === 'fclos') {
      this.finishRoute(analyzer, scope, state, val, visited)
      return
    }
    // 5. Handle Collections (List/Object with numeric keys)
    const isObject = (val.vtype === 'object' || !val.vtype) && val.value
    if (isObject) {
      const items = Array.isArray(val.value) ? val.value : Object.values(val.value)
      const isLikelyCollection = Array.isArray(val.value) || Object.keys(val.value).some((k) => /^\d+$/.test(k))
      if (isLikelyCollection) {
        items.forEach((item: any) => this.registerRoutesFromValue(analyzer, scope, state, item, visited))
      }
    }
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param state
   * @param h
   * @param visited - Set of already-visited route values propagated across nested route lookups.
   */
  private finishRoute(
    analyzer: any,
    scope: any,
    state: any,
    h: any,
    visited: Set<object> = new Set(),
  ) {
    if (!h) return
    if (h.vtype === 'union' && Array.isArray(h.value)) h = h.value[0]
    if (!h || typeof h !== 'object') return
    // 1. Check for recorded nested routes (Application/Router instances)
    const innerRoutes = tornadoRoutesMap.get(h) || (h.value && tornadoRoutesMap.get(h.value))
    if (innerRoutes) {
      this.registerRoutesFromValue(analyzer, scope, state, innerRoutes, visited)
      return
    }
    // 2. Handle Class Definition (Handler classes)
    let cls = h
    if (cls.vtype !== 'class' && cls.ast?.node?.type === 'ClassDefinition') {
      try {
        cls = analyzer.processInstruction(scope, cls.ast.node, state) || this.buildClassSymbol(cls.ast.node)
      } catch (e) {
        cls = this.buildClassSymbol(cls.ast.node)
      }
    } else if (cls.vtype === 'symbol' && cls.ast?.cdef) {
      // If it's an instance symbol, get its class definition
      cls = cls.ast.cdef
    }
    if (cls && (cls.vtype === 'class' || cls.vtype === 'symbol')) {
      this.registerEntryPoints(analyzer, cls)
    }
  }

  /**
   *
   * @param analyzer
   * @param cls
   */
  private registerEntryPoints(analyzer: any, cls: any) {
    const methods = ['get', 'post', 'put', 'delete', 'patch']
    // 在 cls.value 或 cls.value.value 中查找方法（Python 类结构）
    const classValue = cls.value?.value || cls.value || {}
    Object.entries(classValue).forEach(([name, fclos]: [string, any]) => {
      if (methods.includes(name)) {
        const ep = completeEntryPoint(fclos)
        if (ep) {
          ep.funcReceiverType = cls.ast?.node?.id?.name || cls.sid || 'Unknown'
          // Tornado handler 方法被自定义装饰器包裹时，引擎 executeCallWithDecorators 执行 wrapper
          // 而非原始方法体，导致 self.request.body 等 source 从未触发。
          // 标记 skipDecorators 让入口点执行时直接跳过装饰器。
          if (fclos.decorators?.length > 0) {
            ep.skipDecorators = true
          }
          const isDuplicate = analyzer.entryPoints.some(
            (existing: any) =>
              existing.functionName === ep.functionName &&
              existing.filePath === ep.filePath &&
              existing.funcReceiverType === ep.funcReceiverType
          )
          if (!isDuplicate) {
            analyzer.entryPoints.push(ep)
          }
          const actualParams = (fclos.ast?.fdef?.parameters || fclos.ast?.node?.parameters || []) as any[]
          actualParams.forEach((p: any) => {
            const pName = p.id?.name || p.name
            if (pName === 'self') return
            // Add source scope for all non-self parameters
            this.sourceScope.value.push({
              path: pName,
              kind: 'PYTHON_INPUT',
              scopeFile: extractRelativePath(fclos?.ast?.node?.loc?.sourcefile || ep.filePath, Config.maindir),
              scopeFunc: ep.functionName,
              locStart: p.loc?.start?.line,
              locEnd: p.loc?.end?.line,
            })
          })
        }
      }
    })
  }

  /**
   *
   * @param node
   */
  private buildClassSymbol(node: any) {
    const value: any = {}
    node.body?.forEach((m: any) => {
      if (m.type === 'FunctionDefinition') {
        const name = m.id?.name || m.name?.name
        if (name) {
          value[name] = {
            vtype: 'fclos',
            fdef: m,
            ast: m,
          }
        }
      }
    })
    return { vtype: 'class', value, ast: node }
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    const { fclos, ret, callInfo } = info
    const argvalues = getLegacyArgValues(callInfo)
    if (Config.entryPointMode === 'ONLY_CUSTOM' || !fclos || !ret) return
    const name = node.callee?.property?.name || node.callee?.name
    // 1. Record route info for Rule, URLSpec, url (Recording phase)
    const isRuleCall = isTornadoCall(node, 'Rule') || isTornadoCall(node, 'URLSpec') || name === 'url'
    if (isRuleCall && argvalues && argvalues.length >= 2) {
      const handler = argvalues[1]
      tornadoRouteMap.set(ret, handler)
    }
    // 2. Record internal routes for Tornado Application/RuleRouter instances
    const isInit = ['__init__', '_CTOR_'].includes(name)
    const isApp = isVerifiedTornadoApplicationCall(node, fclos, isInit)
    const isRouter = isTornadoCall(node, 'RuleRouter')
    if (isInit && argvalues && argvalues.length >= 2 && (isApp || isRouter)) {
      const self = argvalues[0]
      const routes = resolveCallRoutes(callInfo, isApp, isRouter, false, true)
      const routeObj = routes as { vtype?: string; value?: unknown } | undefined
      // Heuristic: if routes looks like a list/tuple of routes
      const isRouteList =
        routeObj && (routeObj.vtype === 'object' || routeObj.vtype === 'symbol' || Array.isArray(routeObj.value))
      if (isRouteList && self) {
        tornadoRoutesMap.set(self, routeObj)
      }
    }
    if (!isInit && (isApp || isRouter)) {
      const routes = resolveCallRoutes(callInfo, isApp, isRouter, false, false)
      if (routes) {
        tornadoRoutesMap.set(ret, routes)
        if (isApp) {
          this.registerHandlerApplications(routes, ret)
        }
      }
    }
    if (tornadoSourceAPIs.has(name)) {
      markTaintSource(ret, { path: node, kind: 'PYTHON_INPUT' })
    }
    // 反序列化函数透传：orjson.loads / json.loads 等不改变数据的用户输入性质，
    // 若参数已携带 PYTHON_INPUT tag，返回值也应标记
    if (name === 'loads' || name === 'load') {
      const argsHasInput = argvalues.some(
        (v: { taint?: { containsTag: (tag: string) => boolean } }) => v?.taint?.containsTag('PYTHON_INPUT'),
      )
      if (argsHasInput) {
        markTaintSource(ret, { path: node, kind: 'PYTHON_INPUT' })
      }
    }
  }

  private registerHandlerApplications(routes: unknown, application: unknown): void {
    const handlers = new Set<object>()
    this.collectRouteHandlers(routes, handlers)
    for (const handler of handlers) {
      registerTornadoHandlerApplication(handler, application)
    }
  }

  private collectRouteHandlers(value: unknown, handlers: Set<object>, visited: Set<object> = new Set()): void {
    if (!isTornadoRouteValue(value) || visited.has(value)) return
    visited.add(value)
    if (tornadoRouteMap.has(value)) {
      this.collectRouteHandlers(tornadoRouteMap.get(value), handlers, visited)
      return
    }
    if (value.vtype === 'union' && Array.isArray(value.value)) {
      for (const item of value.value) this.collectRouteHandlers(item, handlers, visited)
      return
    }
    if (isTornadoRouteCollection(value.value)) {
      const tupleHandler = value.value[1]
      const routePath = getTornadoRoutePath(value.value[0])
      if (typeof routePath === 'string' && tupleHandler) {
        this.collectRouteHandlers(tupleHandler, handlers, visited)
        return
      }
      const items = Array.isArray(value.value) ? value.value : Object.values(value.value)
      const isCollection = Array.isArray(value.value) || Object.keys(value.value).some((key) => /^\d+$/.test(key))
      if (isCollection) {
        for (const item of items) this.collectRouteHandlers(item, handlers, visited)
        return
      }
    }
    if (value.vtype === 'class' || value.ast?.node?.type === 'ClassDefinition' || value.ast?.cdef?.type === 'ClassDefinition') {
      handlers.add(value)
    }
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (isRequestAttributeAccess(node)) {
      markTaintSource(info.res, { path: node, kind: 'PYTHON_INPUT' })
    }
    if (isPreparedBodyRead(node)) {
      markTaintSource(info.res, { path: node, kind: 'PYTHON_INPUT' })
    }
  }
}

module.exports = TornadoTaintChecker
