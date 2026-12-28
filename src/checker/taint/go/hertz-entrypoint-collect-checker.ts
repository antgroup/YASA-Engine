import type Unit from '../../../engine/analyzer/common/value/unit'
import { getLegacyArgValues } from '../../../engine/analyzer/common/call-args'
import { processEntryPointAndTaintSource as processEntryPointAndTaintSourceBase } from '../common-kit/taint-entrypoint-util'

const config = require('../../../config')
const AstUtil = require('../../../util/ast-util')
const Checker = require('../../common/checker')

const RouteRegistryMarker = [
  'cloudwego/hertz/pkg/app/server.Default(',
  'cloudwego/hertz/pkg/app/server.New(',
  'cloudwego/hertz/pkg/route.RouterGroup',
  'cloudwego/hertz/pkg/route.Engine',
  'cloudwego/hertz/pkg/app/server.Hertz',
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
function isHertzRouterObject(value: any): boolean {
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
    if (val?.vtype !== 'fclos') return
    processEntryPointAndTaintSourceBase(analyzer, state, processedRouteRegistry, val, source, 'GO_INPUT')
  })
}

/**
 *
 * @param analyzer
 * @param state
 * @param argvalues
 * @param startIndex
 */
function processHandlerArgs(analyzer: any, state: any, argvalues: Array<Unit>, startIndex: number) {
  argvalues.slice(startIndex).forEach((arg) => {
    processEntryPointAndTaintSource(analyzer, state, arg, '1:')
  })
}

/**
 * Hertz entrypoint 采集：识别 server.Default()/server.New() 及 RouterGroup 上的路由注册，
 * 并给 app.HandlerFunc 的 *app.RequestContext 参数打上 GO_INPUT 污点。
 */
class HertzEntrypointCollectChecker extends Checker {
  /**
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'hertz-entrypoint-collect-checker')
  }

  /**
   * 每次扫描开始前清空本次采集去重表。
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any) {
    processedRouteRegistry.clear()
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
    if (!isHertzRouterObject(fclos.object)) return
    const argvalues = info.argvalues || getLegacyArgValues(callInfo) || []
    switch (fclos.property.name) {
      case 'GET':
      case 'POST':
      case 'PUT':
      case 'DELETE':
      case 'PATCH':
      case 'HEAD':
      case 'OPTIONS':
      case 'Any':
      case 'Group':
        processHandlerArgs(analyzer, state, argvalues, 1)
        break
      case 'GETEX':
      case 'POSTEX':
      case 'PUTEX':
      case 'DELETEEX':
      case 'HEADEX':
      case 'AnyEX':
        processEntryPointAndTaintSource(analyzer, state, argvalues[1], '1:')
        break
      case 'Handle':
        processHandlerArgs(analyzer, state, argvalues, 2)
        break
      case 'HandleEX':
        processEntryPointAndTaintSource(analyzer, state, argvalues[2], '1:')
        break
      case 'Use':
      case 'NoRoute':
      case 'NoMethod':
        processHandlerArgs(analyzer, state, argvalues, 0)
        break
      default:
        break
    }
  }

  /**
   * 每次运行完 main 后检查是否有 Hertz 路由没有采集到；对生成代码里常见的
   * `r.GET("/", append(mw(), handler)...)` / `r.Group("/", mw()...)` 变参写法，
   * 主流程可能只采集到少数路由，此时补充扫描标准 `(context.Context, *app.RequestContext)`
   * handler 签名。已采集过的 handler 通过 processedRouteRegistry 去重。
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (info?.entryPoint?.functionName !== 'main') return
    const autoCollectedCount = analyzer.entryPoints.filter((ep: any) => ep.functionName !== 'main').length
    // 常规项目能采集到多条路由时不再全量扫描，避免把响应封装等辅助函数当作入口；
    // 0~1 条通常意味着路由注册走的是未展开的变参/生成代码，需要签名兜底。
    if (autoCollectedCount > 1) return
    const { topScope } = analyzer
    const fallbackEntrypoints = AstUtil.satisfy(
      topScope?.context?.packages,
      (n: any) => {
        if (n.vtype !== 'fclos' || !n.ast?.node?.parameters) return false
        const params = AstUtil.prettyPrintAST(n.ast.node.parameters)
        return params.includes('context.Context') && params.includes('*app.RequestContext')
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

module.exports = HertzEntrypointCollectChecker
