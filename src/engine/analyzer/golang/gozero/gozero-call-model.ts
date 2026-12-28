import type { Value } from '../../../../types/analyzer'
import type { GoFrameworkCallContext } from '../framework-call-model'

import { ObjectValue } from '../../common/value/object'
import { SymbolValue } from '../../common/value/symbolic'
import * as GoZeroEntryPoint from './entrypoint-collector/gozero-default-entrypoint'

const AstUtil = require('../../../../util/ast-util')

type GoZeroRuntimeValue = Value & {
  qid?: string
  sid?: string
  rtype?: unknown
  misc_?: Record<string, unknown>
}

/** Method/function names modeled directly for go-zero & net/http response semantics */
const GOZERO_MODEL_METHODS = new Set<string>([
  'WithMiddlewares',
  'WithMiddleware',
  'WithPrefix',
  'ToMiddleware',
  'HandlerFunc',
  'Context',
  'Header',
  'Set',
  'Add',
  'Del',
  'OkJson',
  'OkJsonCtx',
  'WriteJson',
  'WriteJsonCtx',
])

const HTML_CONTENT_TYPE_RE = /(?:text\/html|application\/xhtml|image\/svg)/i
const NON_HTML_CONTENT_TYPE_RE = /(?:application\/json|text\/plain|application\/octet-stream|application\/xml)/i

/**
 * Extract normalized string candidates from an argument's runtime value and AST representation.
 * @param argVal Evaluated argument runtime value.
 * @param astArg Raw argument AST node.
 * @returns {string[]} Non-empty candidate text representations.
 */
function extractArgCandidates(argVal: Value | undefined, astArg: unknown): string[] {
  const parts: string[] = []
  const mutable = argVal as (Value & { vtype?: string; value?: unknown; sid?: unknown; name?: unknown }) | undefined
  if (mutable?.vtype === 'primitive' && typeof mutable.value === 'string') {
    parts.push(mutable.value.replace(/^["'`]|["'`]$/g, '').trim())
  } else if (typeof mutable?.sid === 'string') {
    parts.push(mutable.sid.replace(/^["'`]|["'`]$/g, '').trim())
  } else if (typeof mutable?.name === 'string') {
    parts.push(mutable.name.replace(/^["'`]|["'`]$/g, '').trim())
  }
  if (astArg) {
    const printed = String(AstUtil.prettyPrintAST(astArg) || '')
      .replace(/^["'`]|["'`]$/g, '')
      .trim()
    if (printed) parts.push(printed)
  }
  return parts.filter((p) => p.length > 0)
}

/**
 * Check whether an HTTP header name argument refers to `Content-Type`.
 * @param argVal Evaluated header key argument value.
 * @param astArg Raw header key AST node.
 * @returns {boolean} True when the argument matches `Content-Type`.
 */
function isContentTypeHeaderArg(argVal: Value | undefined, astArg: unknown): boolean {
  return extractArgCandidates(argVal, astArg).some((text) => /(?:^|\b)content-type(?:\b|$)/i.test(text))
}

/**
 * Check whether a call expression represents the `net/http.HandlerFunc(...)` type conversion.
 * @param fclos Callee closure value.
 * @param receiver Receiver package value.
 * @returns {boolean} True when targeting `net/http.HandlerFunc`.
 */
function isNetHttpHandlerFuncCall(fclos: unknown, receiver: unknown): boolean {
  const qid = GoZeroEntryPoint.getNormalizedQid(fclos)
  if (/(?:^|\.)net\/http\.HandlerFunc$/.test(qid)) return true
  const recvQid = GoZeroEntryPoint.getNormalizedQid(receiver)
  return /(?:^|\.)net\/http$/.test(recvQid)
}

/**
 * Model `rest.WithMiddlewares` / `rest.WithMiddleware` by preserving routes and middleware lists.
 * @param context Go framework call context.
 * @returns {Value | null} Wrapped route-collection runtime value or null.
 */
function processWithMiddlewaresCall(context: GoFrameworkCallContext): Value | null {
  const { methodName, receiver, fclos, argvalues, node, scope } = context
  const restCallName = GoZeroEntryPoint.getGoZeroRestCallName(fclos)
  if (restCallName !== methodName && !GoZeroEntryPoint.isGoZeroRestPackage(receiver)) return null

  const routes: Value[] = []
  const middlewares: Value[] = []
  if (argvalues.length >= 1) {
    GoZeroEntryPoint.extractMiddlewaresFromValue(argvalues[0], middlewares)
  }
  for (let i = 1; i < argvalues.length; i++) {
    const beforeRoutes = routes.length
    GoZeroEntryPoint.extractRoutesAndMiddlewares(argvalues[i], routes, middlewares)
    if (routes.length === beforeRoutes && argvalues[i]?.vtype === 'fclos') {
      GoZeroEntryPoint.extractMiddlewaresFromValue(argvalues[i], middlewares)
    }
  }

  const wrapped = new ObjectValue(scope.qid, {
    sid: `rest.${methodName}(...)`,
    qid: `${scope.qid}.rest.${methodName}`,
    ast: node,
  }) as GoZeroRuntimeValue
  wrapped.misc_ = {
    isGoZeroWrappedRoutes: true,
    goZeroRoutes: routes,
    goZeroMiddlewares: middlewares,
  }
  routes.forEach((rt, idx) => {
    if (wrapped._field) wrapped._field[String(idx)] = rt
    if (wrapped.value && typeof wrapped.value === 'object') {
      ;(wrapped.value as Record<string, Value>)[String(idx)] = rt
    }
  })
  return wrapped
}

/**
 * Model `rest.WithPrefix(prefix)` by preserving the prefix string on the returned option value.
 * @param context Go framework call context.
 * @returns {Value | null} Prefix option runtime value or null.
 */
function processWithPrefixCall(context: GoFrameworkCallContext): Value | null {
  const { receiver, fclos, argvalues, node, scope } = context
  const restCallName = GoZeroEntryPoint.getGoZeroRestCallName(fclos)
  if (restCallName !== 'WithPrefix' && !GoZeroEntryPoint.isGoZeroRestPackage(receiver)) return null
  const prefix = GoZeroEntryPoint.extractStringLiteral(argvalues[0], node.arguments?.[0]) || ''
  const optVal = new SymbolValue(scope.qid, {
    sid: `rest.WithPrefix(${prefix})`,
    qid: `${scope.qid}.rest.WithPrefix`,
    ast: node,
  }) as GoZeroRuntimeValue
  optVal.misc_ = { goZeroPrefix: prefix }
  return optVal
}

/**
 * Model `rest.ToMiddleware(fn)` by retaining the adapted middleware closure.
 * @param context Go framework call context.
 * @returns {Value | null} Adapted middleware wrapper value or null.
 */
function processToMiddlewareCall(context: GoFrameworkCallContext): Value | null {
  const { receiver, fclos, argvalues, node, scope } = context
  const restCallName = GoZeroEntryPoint.getGoZeroRestCallName(fclos)
  if (restCallName !== 'ToMiddleware' && !GoZeroEntryPoint.isGoZeroRestPackage(receiver)) return null
  if (argvalues.length < 1 || !argvalues[0]) return null
  const mwVal = new SymbolValue(scope.qid, {
    sid: 'rest.ToMiddleware(...)',
    qid: `${scope.qid}.rest.ToMiddleware`,
    ast: node,
  }) as GoZeroRuntimeValue
  mwVal.misc_ = { goZeroAdaptedMiddleware: argvalues[0] }
  return mwVal
}

/**
 * Model `(*http.Request).Context()` as a clean `context.Context` so request input taint does not leak via receiver fallback.
 * @param context Go framework call context.
 * @returns {Value | null} Clean `context.Context` runtime value or null.
 */
function processRequestContextCall(context: GoFrameworkCallContext): Value | null {
  const { receiver, argvalues, node, scope } = context
  if (argvalues.length !== 0 || !GoZeroEntryPoint.isHttpRequestValue(receiver)) return null
  const reqReceiver = receiver as GoZeroRuntimeValue
  if (!reqReceiver.misc_) reqReceiver.misc_ = {}
  let ctxVal = reqReceiver.misc_.goHttpRequestContext as GoZeroRuntimeValue | undefined
  if (!ctxVal) {
    ctxVal = new ObjectValue(scope.qid, {
      sid: `${reqReceiver.sid || 'r'}.Context()`,
      qid: `${reqReceiver.qid || scope.qid}.Context()`,
      ast: node,
    }) as GoZeroRuntimeValue
    ctxVal.rtype = {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'context' },
      property: { type: 'Identifier', name: 'Context' },
    }
    reqReceiver.misc_.goHttpRequestContext = ctxVal
  }
  return ctxVal
}

/**
 * Model `w.Header()` on `http.ResponseWriter` as a tracked `http.Header` linked back to `w`.
 * @param context Go framework call context.
 * @returns {Value | null} Tracked `http.Header` value or null.
 */
function processResponseHeaderCall(context: GoFrameworkCallContext): Value | null {
  const { receiver, argvalues, node, scope } = context
  if (argvalues.length !== 0 || !GoZeroEntryPoint.isHttpResponseWriterValue(receiver)) return null
  const headerVal = new SymbolValue(scope.qid, {
    sid: `${(receiver as GoZeroRuntimeValue).sid || 'w'}.Header()`,
    qid: `${(receiver as GoZeroRuntimeValue).qid || scope.qid}.Header()`,
    ast: node,
  }) as GoZeroRuntimeValue
  headerVal.rtype = {
    type: 'MemberAccess',
    object: { type: 'Identifier', name: 'http' },
    property: { type: 'Identifier', name: 'Header' },
  }
  headerVal.misc_ = {
    isHttpHeader: true,
    httpResponseWriter: receiver,
  }
  return headerVal
}

/**
 * Track `Content-Type` mutations on `w.Header().Set` / `Add` / `Del` for context-sensitive HTML XSS checks.
 * @param context Go framework call context.
 * @returns {Value | null} Tracked header receiver or null.
 */
function processHeaderMutationCall(context: GoFrameworkCallContext): Value | null {
  const { methodName, receiver, argvalues, node } = context
  if (!GoZeroEntryPoint.isTrackedHttpHeaderValue(receiver)) return null
  const headerReceiver = receiver as GoZeroRuntimeValue
  const writer = headerReceiver.misc_?.httpResponseWriter as GoZeroRuntimeValue | undefined
  if (!writer) return headerReceiver

  if (!writer.misc_) writer.misc_ = {}
  if (methodName === 'Del' && argvalues.length >= 1 && isContentTypeHeaderArg(argvalues[0], node.arguments?.[0])) {
    writer.misc_.goZeroHtmlContentType = false
    return headerReceiver
  }
  if (
    (methodName === 'Set' || methodName === 'Add') &&
    argvalues.length >= 2 &&
    isContentTypeHeaderArg(argvalues[0], node.arguments?.[0])
  ) {
    const valCandidates = extractArgCandidates(argvalues[1], node.arguments?.[1])
    if (valCandidates.some((v) => HTML_CONTENT_TYPE_RE.test(v))) {
      writer.misc_.goZeroHtmlContentType = true
    } else if (valCandidates.some((v) => NON_HTML_CONTENT_TYPE_RE.test(v))) {
      writer.misc_.goZeroHtmlContentType = false
    }
  }
  return headerReceiver
}

/**
 * Model `net/http.HandlerFunc(fn)` Go type conversion by returning `fn` directly.
 * @param context Go framework call context.
 * @returns {Value | null} Preserved handler closure or null.
 */
function processHandlerFuncCall(context: GoFrameworkCallContext): Value | null {
  const { receiver, fclos, argvalues } = context
  if (argvalues.length === 1 && argvalues[0]?.vtype === 'fclos' && isNetHttpHandlerFuncCall(fclos, receiver)) {
    return argvalues[0]
  }
  return null
}

/**
 * Mark `http.ResponseWriter` as non-HTML when go-zero JSON response helpers (`httpx.OkJson*` / `WriteJson*`) are invoked.
 * @param context Go framework call context.
 * @returns {null} Always returns null so default call evaluation continues.
 */
function processHttpxJsonResponseCall(context: GoFrameworkCallContext): null {
  const { methodName, fclos, argvalues } = context
  if (GoZeroEntryPoint.getGoZeroHttpxCallName(fclos) !== methodName) return null
  const writerIdx = methodName.endsWith('Ctx') ? 1 : 0
  const writer = argvalues[writerIdx] as GoZeroRuntimeValue | undefined
  if (writer && GoZeroEntryPoint.isHttpResponseWriterValue(writer)) {
    if (!writer.misc_) writer.misc_ = {}
    writer.misc_.goZeroHtmlContentType = false
  }
  return null
}

const GOZERO_METHOD_HANDLERS: Record<string, (context: GoFrameworkCallContext) => Value | null> = {
  WithMiddlewares: processWithMiddlewaresCall,
  WithMiddleware: processWithMiddlewaresCall,
  WithPrefix: processWithPrefixCall,
  ToMiddleware: processToMiddlewareCall,
  HandlerFunc: processHandlerFuncCall,
  Context: processRequestContextCall,
  Header: processResponseHeaderCall,
  Set: processHeaderMutationCall,
  Add: processHeaderMutationCall,
  Del: processHeaderMutationCall,
  OkJson: processHttpxJsonResponseCall,
  OkJsonCtx: processHttpxJsonResponseCall,
  WriteJson: processHttpxJsonResponseCall,
  WriteJsonCtx: processHttpxJsonResponseCall,
}

/**
 * Determine whether a Go method name is handled by the go-zero framework call model.
 * @param methodName Callee property or function name.
 * @returns {boolean} True when the method name has a go-zero call model handler.
 */
export function canProcessGoZeroMethod(methodName: string): boolean {
  return GOZERO_MODEL_METHODS.has(methodName)
}

/**
 * Execute go-zero and net/http framework call modeling for supported method names.
 * @param context Resolved Go framework call context.
 * @returns {Value | null} Modeled return value or null to continue default evaluation.
 */
export function processGoZeroCall(context: GoFrameworkCallContext): Value | null {
  const handler = GOZERO_METHOD_HANDLERS[context.methodName]
  return handler ? handler(context) : null
}
