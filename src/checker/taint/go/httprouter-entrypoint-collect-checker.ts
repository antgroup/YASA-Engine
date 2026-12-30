import type Unit from '../../../engine/analyzer/common/value/unit'
import { getLegacyArgValues } from '../../../engine/analyzer/common/call-args'
import { processEntryPointAndTaintSource as processEntryPointAndTaintSourceBase } from '../common-kit/taint-entrypoint-util'

const config = require('../../../config')
const AstUtil = require('../../../util/ast-util')
const Checker = require('../../common/checker')

const RouteRegistryMarker = [
  'httprouter.New()',
  'httprouter.Router',
  'github.com/julienschmidt/httprouter.New()',
  'github.com/julienschmidt/httprouter.Router',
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
function isHttprouterObject(value: any): boolean {
  const qid = getQid(value)
  if (!qid) return false
  return RouteRegistryMarker.some((marker) => qid.includes(marker))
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
 * httprouter entrypoint 采集：识别 httprouter.New()/httprouter.Router 上的路由注册，
 * 给 (http.ResponseWriter, *http.Request, httprouter.Params) 中请求与路径参数打 GO_INPUT。
 */
class HttprouterEntrypointCollectChecker extends Checker {
  /**
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'httprouter-entrypoint-collect-checker')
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
    if (!isHttprouterObject(fclos.object)) return
    const argvalues = info.argvalues || getLegacyArgValues(callInfo) || []
    switch (fclos.property.name) {
      case 'GET':
      case 'HEAD':
      case 'OPTIONS':
      case 'POST':
      case 'PUT':
      case 'PATCH':
      case 'DELETE':
        processEntryPointAndTaintSource(analyzer, state, argvalues[1], '1:')
        break
      case 'Handle':
        processEntryPointAndTaintSource(analyzer, state, argvalues[2], '1:')
        break
      case 'Handler':
      case 'HandlerFunc':
        // Handler(method, path, http.Handler) / HandlerFunc(method, path, http.HandlerFunc)
        processEntryPointAndTaintSource(analyzer, state, argvalues[2], '1:')
        break
      default:
        break
    }
  }

  /**
   * 每次运行完 main 后清空本次采集去重表；如果主流程中没有采集到路由，
   * 退回到按 httprouter.Handle 签名扫描 (http.ResponseWriter, *http.Request, httprouter.Params)，
   * 覆盖路由注册藏在依赖注入或接口调用中的项目。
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
        return (
          params.includes('http.ResponseWriter') &&
          params.includes('*http.Request') &&
          params.includes('httprouter.Params')
        )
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

module.exports = HttprouterEntrypointCollectChecker
