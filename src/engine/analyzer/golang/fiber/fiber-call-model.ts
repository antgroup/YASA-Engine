import type { Value } from '../../../../types/analyzer'
import type { GoFrameworkCallContext } from '../framework-call-model'

import { SymbolValue } from '../../common/value/symbolic'

const AstUtil = require('../../../../util/ast-util')
const FiberEntryPoint = require('./entrypoint-collector/fiber-default-entrypoint')

type FiberCtxRuntimeValue = Value & {
  qid?: string
  rtype?: unknown
  misc_?: Record<string, unknown>
}

/** Methods on *fiber.Ctx / fiber.Ctx modeled directly for runtime semantics */
const FIBER_CTX_MODEL_METHODS = new Set<string>([
  'Locals',
  'Set',
  'Append',
  'Type',
  'Status',
  'Location',
  'Vary',
  'Links',
  'Cookie',
  'ClearCookie',
  'Attachment',
  'Bind',
  'Redirect',
])

/** Fluent builder methods on *fiber.Ctx / fiber.Ctx that return the receiver for chaining */
const FIBER_CTX_CHAIN_RETURN_METHODS = new Set<string>([
  'Status',
  'Type',
  'Set',
  'Append',
  'Location',
  'Vary',
  'Links',
  'Cookie',
  'ClearCookie',
  'Attachment',
])

const HTML_CONTENT_TYPE_RE = /(?:text\/html|application\/xhtml|image\/svg|mimetexthtml|^\.?x?html?$|^\.?svg$)/i
const NON_HTML_CONTENT_TYPE_RE = /(?:application\/json|text\/plain|application\/octet-stream|application\/xml|mimeapplicationjson|mimetextplain|^\.?json$|^\.?txt$)/i

function extractArgCandidates(argVal: Value | undefined, astArg: unknown): string[] {
  const parts: string[] = []
  const mutable = argVal as (Value & { vtype?: string; value?: unknown; sid?: unknown; name?: unknown }) | undefined
  if (mutable?.vtype === 'primitive' && typeof mutable.value === 'string') {
    parts.push(mutable.value.replace(/^["'`]|["'`]$/g, '').trim())
  } else if (typeof mutable?.sid === 'string') {
    parts.push(mutable.sid.trim())
  } else if (typeof mutable?.name === 'string') {
    parts.push(mutable.name.trim())
  }
  if (astArg) {
    const printed = String(AstUtil.prettyPrintAST(astArg) || '').replace(/^["'`]|["'`]$/g, '').trim()
    if (printed) parts.push(printed)
  }
  return parts.filter((p) => p.length > 0)
}

function isContentTypeHeaderArg(argVal: Value | undefined, astArg: unknown): boolean {
  return extractArgCandidates(argVal, astArg).some((text) => /(?:^|\b)content-type(?:\b|$)|headercontenttype/i.test(text))
}

function updateHtmlContentTypeState(receiver: FiberCtxRuntimeValue, methodName: string, context: GoFrameworkCallContext): void {
  const { argvalues, node } = context
  if (!receiver.misc_) receiver.misc_ = {}

  if (methodName === 'Type' && argvalues.length >= 1) {
    const candidates = extractArgCandidates(argvalues[0], node.arguments?.[0])
    if (candidates.some((extText) => HTML_CONTENT_TYPE_RE.test(extText))) {
      receiver.misc_.fiberHtmlContentType = true
    } else if (candidates.some((extText) => NON_HTML_CONTENT_TYPE_RE.test(extText))) {
      receiver.misc_.fiberHtmlContentType = false
    }
    return
  }

  if ((methodName === 'Set' || methodName === 'Append') && argvalues.length >= 2) {
    if (!isContentTypeHeaderArg(argvalues[0], node.arguments?.[0])) return
    const candidates = extractArgCandidates(argvalues[1], node.arguments?.[1])
    if (candidates.some((valText) => HTML_CONTENT_TYPE_RE.test(valText))) {
      receiver.misc_.fiberHtmlContentType = true
    } else if (candidates.some((valText) => NON_HTML_CONTENT_TYPE_RE.test(valText))) {
      receiver.misc_.fiberHtmlContentType = false
    }
  }
}

function getLocalsKey(argVal: Value | undefined, astArg: unknown): string {
  const candidates = extractArgCandidates(argVal, astArg)
  return candidates[0] || '*'
}

export function canProcessFiberContextMethod(methodName: string): boolean {
  return FIBER_CTX_MODEL_METHODS.has(methodName)
}

export function processFiberContextCall(context: GoFrameworkCallContext): Value | null {
  const { methodName, receiver, argvalues, node, scope } = context
  if (!canProcessFiberContextMethod(methodName)) return null
  if (!FiberEntryPoint.isFiberCtxValue(receiver)) return null

  const ctxReceiver = receiver as FiberCtxRuntimeValue

  // Fiber v3 c.Bind() -> returns a fiber.Bind helper so c.Bind().Body(&req) matches calleeType: 'fiber.Bind'
  if (methodName === 'Bind' && argvalues.length === 0) {
    const bindVal = new SymbolValue(scope.qid, {
      sid: `${ctxReceiver.sid || 'c'}.Bind()`,
      qid: `${ctxReceiver.qid || scope.qid}.Bind()`,
      ast: node,
    }) as FiberCtxRuntimeValue
    bindVal.rtype = FiberEntryPoint.createFiberBindRtype()
    bindVal.misc_ = { isFiberBind: true }
    return bindVal
  }

  // Fiber v3 c.Redirect() (0-arg fluent builder) -> returns fiber.Redirect so c.Redirect().To(url) matches sink
  // Fiber v2 c.Redirect(location, status...) (>=1 arg) is NOT intercepted so sink matching runs normally.
  if (methodName === 'Redirect') {
    if (argvalues.length !== 0) return null
    const redirectVal = new SymbolValue(scope.qid, {
      sid: `${ctxReceiver.sid || 'c'}.Redirect()`,
      qid: `${ctxReceiver.qid || scope.qid}.Redirect()`,
      ast: node,
    }) as FiberCtxRuntimeValue
    redirectVal.rtype = FiberEntryPoint.createFiberRedirectRtype()
    redirectVal.misc_ = { isFiberRedirect: true }
    return redirectVal
  }

  // c.Locals(key, val) / c.Locals(key) request-scoped state propagation
  if (methodName === 'Locals' && argvalues.length >= 1) {
    if (!ctxReceiver.misc_) ctxReceiver.misc_ = {}
    let localsMap = ctxReceiver.misc_.fiberLocals as Map<string, Value> | undefined
    if (!(localsMap instanceof Map)) {
      localsMap = new Map<string, Value>()
      ctxReceiver.misc_.fiberLocals = localsMap
    }
    const key = getLocalsKey(argvalues[0], node.arguments?.[0])
    if (argvalues.length >= 2) {
      localsMap.set(key, argvalues[1])
      return argvalues[1]
    }
    const stored = localsMap.get(key)
    return stored ?? null
  }

  // Content-Type tracking + fluent *fiber.Ctx / fiber.Ctx chaining
  if (FIBER_CTX_CHAIN_RETURN_METHODS.has(methodName)) {
    updateHtmlContentTypeState(ctxReceiver, methodName, context)
    return ctxReceiver
  }

  return null
}
