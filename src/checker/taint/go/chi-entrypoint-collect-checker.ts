import type Unit from '../../../engine/analyzer/common/value/unit'
import { getLegacyArgValues } from '../../../engine/analyzer/common/call-args'
import { processEntryPointAndTaintSource as processEntryPointAndTaintSourceBase } from '../common-kit/taint-entrypoint-util'

const config = require('../../../config')
const AstUtil = require('../../../util/ast-util')
const Checker = require('../../common/checker')

const RouteRegistryMarker = [
  'chi.NewRouter()',
  'chi.Router',
  'github.com/go-chi/chi/v5.NewRouter()',
  'github.com/go-chi/chi.NewRouter()',
  'github.com/go-chi/chi/v5.Router',
  'github.com/go-chi/chi.Router',
]

const processedRouteRegistry = new Set<string>()

/**
 * 只展开引擎支持的值类型，跳过 undefine 等占位值，避免路由参数缺失时抛异常。
 * @param list
 */
function flattenSupportedValues(list: any[]): any[] {
  return list.filter(Boolean).flatMap((unit: any) => {
    if (unit.vtype === 'union') return flattenSupportedValues(unit.value || [])
    if (['fclos', 'symbol', 'object', 'primitive'].includes(unit.vtype)) return [unit]
    return []
  })
}

/**
 *
 * @param value
 */
function getQid(value: any): string {
  return value?._qid || value?.qid || ''
}

/**
 *
 * @param value
 */
function isChiRouterObject(value: any): boolean {
  const qid = getQid(value)
  if (!qid) return false
  return RouteRegistryMarker.some((marker) => qid.includes(marker))
}

/**
 *
 * @param fclos
 */
function getFunctionDefinition(fclos: any): any {
  return fclos?.ast?.fdef || fclos?.ast?.node || fclos?.fdef
}

/**
 *
 * @param analyzer
 * @param state
 * @param entryPointUnitValue
 * @param source
 */
function processEntryPointAndTaintSource(analyzer: any, state: any, entryPointUnitValue: Unit, source = '1:') {
  if (!entryPointUnitValue) return
  flattenSupportedValues([entryPointUnitValue]).forEach((val: any) => {
    if (!val) return
    if (val.vtype === 'fclos') {
      processEntryPointAndTaintSourceBase(analyzer, state, processedRouteRegistry, val, source, 'GO_INPUT')
      return
    }
    const qid = getQid(val)
    // http.HandlerFunc(handler) / http.HandlerFunc(func(...){...}) 是显式类型转换，
    // 引擎会将其建模为带 arguments 的 symbol，需要继续展开其中的真实 handler。
    if (val.vtype === 'symbol' && qid.includes('net/http.HandlerFunc') && Array.isArray(val.arguments)) {
      val.arguments.forEach((arg: any) => processEntryPointAndTaintSource(analyzer, state, arg, source))
      return
    }
    const fields = val.field || val._field
    const serveHTTP = fields?.ServeHTTP
    if (serveHTTP) {
      processEntryPointAndTaintSource(analyzer, state, serveHTTP, source)
    }
  })
}

/**
 * chi entrypoint 采集：识别 chi.NewRouter/chi.Router 上的路由注册，并给 http handler 的
 * *http.Request 参数打上 GO_INPUT 污点；同时支持 chi 中间件返回的 http.Handler 闭包。
 */
class ChiEntrypointCollectChecker extends Checker {
  /**
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'chi-entrypoint-collect-checker')
  }

  /**
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (config.entryPointMode === 'ONLY_CUSTOM') return
    const { fclos, callInfo } = info
    if (!(fclos && fclos.object && fclos.property?.name)) return
    if (!isChiRouterObject(fclos.object)) return
    const argvalues = info.argvalues || getLegacyArgValues(callInfo) || []
    switch (fclos.property.name) {
      case 'Get':
      case 'Post':
      case 'Put':
      case 'Delete':
      case 'Patch':
      case 'Head':
      case 'Options':
      case 'Connect':
      case 'Trace':
      case 'HandleFunc':
      case 'Handle':
      case 'Mount':
        argvalues.slice(1).forEach((arg: any) => processEntryPointAndTaintSource(analyzer, state, arg, '1:'))
        break
      case 'Method':
      case 'MethodFunc':
        argvalues.slice(2).forEach((arg: any) => processEntryPointAndTaintSource(analyzer, state, arg, '1:'))
        break
      case 'NotFound':
      case 'MethodNotAllowed':
        processEntryPointAndTaintSource(analyzer, state, argvalues[0], '1:')
        break
      case 'Use':
      case 'With':
        this.handleMiddlewareArgs(analyzer, scope, state, argvalues)
        break
      case 'Group':
        this.handleRegistrationCallback(analyzer, scope, state, argvalues[0], fclos.object)
        break
      case 'Route':
        this.handleRegistrationCallback(analyzer, scope, state, argvalues[1], fclos.object)
        break
      default:
        break
    }
  }

  /**
   * chi 中间件通常是 func(next http.Handler) http.Handler；尝试符号执行其返回值中的
   * http.HandlerFunc 闭包，并给该闭包的 *http.Request 参数打 GO_INPUT 污点。
   * @param analyzer
   * @param scope
   * @param state
   * @param list
   */
  handleMiddlewareArgs(analyzer: any, scope: any, state: any, list: Array<Unit>) {
    flattenSupportedValues(list).forEach((unit: any) => {
      if (unit?.vtype !== 'fclos') return
      const qid = getQid(unit)
      // 写在 main 里的匿名中间件会被主入口执行流程静态展开，跳过以避免重复 finding
      if (qid.includes('.main.')) return
      try {
        const retVal = analyzer.processAndCallFuncDef(scope, getFunctionDefinition(unit), unit, state)
        if (retVal) {
          processEntryPointAndTaintSource(analyzer, state, retVal, '1:')
          const retFields = retVal.field || retVal._field
          if (retFields) {
            Object.values(retFields).forEach((fieldValue: any) => {
              if (fieldValue?.vtype === 'fclos') {
                processEntryPointAndTaintSource(analyzer, state, fieldValue, '1:')
              }
            })
          }
        }
      } catch {
        // 中间件可能只是符号化调用，无法执行时忽略，不影响主路由采集
      }
    })
  }

  /**
   * chi Group/Route 的回调接收子 Router，用来注册子路由；
   * 对顶层命名注册函数传入当前 router 并符号执行，触发其中的路由注册调用。
   * @param analyzer
   * @param scope
   * @param state
   * @param callbackValue
   * @param routerValue
   */
  handleRegistrationCallback(analyzer: any, scope: any, state: any, callbackValue: Unit, routerValue: any) {
    flattenSupportedValues([callbackValue]).forEach((unit: any) => {
      if (unit?.vtype !== 'fclos') return
      const qid = getQid(unit)
      if (qid.includes('.main.')) return
      try {
        analyzer.processAndCallFuncDef(scope, getFunctionDefinition(unit), unit, state, [routerValue])
      } catch {
        // 无法符号执行时忽略，不影响已直接注册的路由
      }
    })
  }

  /**
   * 每次运行完 main 后清空本次采集去重表；如果主流程中没有采集到 Chi 路由，
   * 退回到按标准 net/http handler 签名扫描 (http.ResponseWriter, *http.Request)，
   * 覆盖路由注册藏在 wire/接口调用或全局变量中的真实项目。
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (info?.entryPoint?.functionName !== 'main') return
    processedRouteRegistry.clear()
    const autoCollectedCount = analyzer.entryPoints.filter((ep: any) => ep.functionName !== 'main').length
    if (autoCollectedCount > 0) return
    const { topScope } = analyzer
    const fallbackEntrypoints = AstUtil.satisfy(
      topScope?.context?.packages,
      (n: any) => {
        if (n.vtype !== 'fclos' || !n.ast?.node?.parameters) return false
        const params = AstUtil.prettyPrintAST(n.ast.node.parameters)
        return params.includes('http.ResponseWriter') && params.includes('*http.Request')
      },
      (symbolNode: any, prop: any) => prop === '_field',
      null,
      true
    )
    if (Array.isArray(fallbackEntrypoints)) {
      fallbackEntrypoints.forEach((symbol: any) => {
        processEntryPointAndTaintSourceBase(analyzer, state, processedRouteRegistry, symbol, '1:', 'GO_INPUT')
      })
    }
  }
}

module.exports = ChiEntrypointCollectChecker
