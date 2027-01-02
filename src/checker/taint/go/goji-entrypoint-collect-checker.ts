import type Unit from '../../../engine/analyzer/common/value/unit'
import { getLegacyArgValues } from '../../../engine/analyzer/common/call-args'
import { processEntryPointAndTaintSource as processEntryPointAndTaintSourceBase } from '../common-kit/taint-entrypoint-util'

const config = require('../../../config')
const AstUtil = require('../../../util/ast-util')
const Checker = require('../../common/checker')

const RouteRegistryMarker = [
  'goji.io.NewMux()',
  'goji.io.SubMux()',
  'goji.io.Mux',
  'github.com/goji/goji.NewMux()',
  'github.com/goji/goji.SubMux()',
  'github.com/goji/goji.Mux',
  'goji.NewMux()',
  'goji.SubMux()',
  'goji.Mux',
  'github.com/zenazn/goji/web.New()',
  'github.com/zenazn/goji/web.Mux',
  'web.New()',
  'web.Mux',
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
function isGojiRouterObject(value: any): boolean {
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
/**
 * Goji v1 支持 (web.C, http.ResponseWriter, *http.Request) 形式；
 * v2 和标准 net/http handler 使用 (http.ResponseWriter, *http.Request)。
 * @param fclos
 */
function getTaintArgRule(fclos: any): string {
  try {
    const paramsNode = fclos?.ast?.node?.parameters
    if (Array.isArray(paramsNode) && paramsNode.length >= 3) return '0:'
    const params = AstUtil.prettyPrintAST(paramsNode)
    if (params.includes('web.C')) return '0:'
  } catch {
    // 无法解析参数时按标准 handler 处理
  }
  return '1:'
}

/**
 * 解析 zenazn/goji 包级路由调用（例如 <global>.packageManager.github.com/zenazn/goji.Get）。
 * @param fclos
 */
function getGojiV1PackageMethod(fclos: any): string {
  const qid = getQid(fclos)
  const marker = 'github.com/zenazn/goji.'
  const idx = qid.lastIndexOf(marker)
  if (idx < 0) return ''
  const rest = qid.slice(idx + marker.length)
  if (rest.includes('/') || rest.includes('.')) return ''
  return [
    'Handle',
    'Get',
    'Post',
    'Put',
    'Delete',
    'Patch',
    'Head',
    'Options',
    'Connect',
    'Trace',
    'NotFound',
    'Use',
  ].includes(rest)
    ? rest
    : ''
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
      processEntryPointAndTaintSourceBase(
        analyzer,
        state,
        processedRouteRegistry,
        val,
        getTaintArgRule(val),
        'GO_INPUT'
      )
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
 * zenazn/goji 包级函数注册（goji.Get / goji.Post / goji.Handle 等）。
 * @param qid
 */
function isGojiV1PackageObject(qid: string): boolean {
  return qid.includes('github.com/zenazn/goji') && !qid.includes('/web')
}

/**
 * Goji entrypoint 采集：覆盖 goji.io（v2）的 Mux.Handle/HandleFunc 与
 * zenazn/goji（v1）的包级/路由对象注册，给 handler 的 *http.Request 参数打 GO_INPUT。
 */
class GojiEntrypointCollectChecker extends Checker {
  /**
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'goji-entrypoint-collect-checker')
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
    if (!fclos) return
    let methodName = fclos.property?.name
    let isRouterCall = Boolean(
      fclos.object && methodName && (isGojiRouterObject(fclos.object) || isGojiV1PackageObject(getQid(fclos.object)))
    )
    if (!isRouterCall) {
      const v1Method = getGojiV1PackageMethod(fclos)
      if (v1Method) {
        methodName = v1Method
        isRouterCall = true
      }
    }
    if (!isRouterCall) return
    const argvalues = info.argvalues || getLegacyArgValues(callInfo) || []
    switch (methodName) {
      case 'Handle':
      case 'HandleFunc':
        // goji.io: Handle(pattern, handler) / HandleFunc(pattern, handler)
        // zenazn/goji: Handle(pattern, handler)
        processEntryPointAndTaintSource(analyzer, state, argvalues[1])
        break
      case 'Get':
      case 'Post':
      case 'Put':
      case 'Delete':
      case 'Patch':
      case 'Head':
      case 'Options':
      case 'Connect':
      case 'Trace':
        processEntryPointAndTaintSource(analyzer, state, argvalues[1])
        break
      case 'NotFound':
        processEntryPointAndTaintSource(analyzer, state, argvalues[0])
        break
      case 'Use':
        this.handleMiddlewareArgs(analyzer, scope, state, argvalues)
        break
      default:
        break
    }
  }

  /**
   * goji.io 中间件是 func(http.Handler) http.Handler；尝试符号执行其返回值中的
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
      if (qid.includes('.main.')) return
      try {
        const retVal = analyzer.processAndCallFuncDef(scope, getFunctionDefinition(unit), unit, state)
        if (retVal) {
          processEntryPointAndTaintSource(analyzer, state, retVal)
          const retFields = retVal.field || retVal._field
          if (retFields) {
            Object.values(retFields).forEach((fieldValue: any) => {
              if (fieldValue?.vtype === 'fclos') processEntryPointAndTaintSource(analyzer, state, fieldValue)
            })
          }
        }
      } catch {
        // 中间件可能只是符号化调用，无法执行时忽略，不影响主路由采集
      }
    })
  }

  /**
   * 每次运行完 main 后清空本次采集去重表；如果主流程中没有采集到路由，
   * 退回到按标准 net/http handler 或 Goji v1 的 (web.C, ResponseWriter, *Request) 签名扫描。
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
        processEntryPointAndTaintSourceBase(
          analyzer,
          state,
          processedRouteRegistry,
          symbol,
          getTaintArgRule(symbol),
          'GO_INPUT'
        )
      })
    }
  }
}

module.exports = GojiEntrypointCollectChecker
