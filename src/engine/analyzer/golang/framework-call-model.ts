import type { CallExpression } from '../../../types/uast'
import type { Scope, State, Value } from '../../../types/analyzer'

import { canProcessGoContextBuiltinMethod, processGoContextBuiltinCall } from './common/builtins/go-context-builtins'
import { canProcessGoJsonBuiltinMethod, processGoJsonBuiltinCall } from './common/builtins/go-json-builtins'
import { canProcessCobraContextMethod, processCobraContextCall } from './cobra/cobra-context-model'
import { canProcessGoZeroMethod, processGoZeroCall } from './gozero/gozero-call-model'

export interface GoFrameworkCallAnalyzer {
  processInstruction(scope: Scope, node: unknown, state: State): Value
}

export interface GoFrameworkCallInput {
  analyzer: GoFrameworkCallAnalyzer
  scope: Scope
  node: CallExpression
  state: State
  fclos: Value | null | undefined
  argvalues: Value[]
}

export interface GoFrameworkCallContext extends GoFrameworkCallInput {
  methodName: string
  receiver: Value | null | undefined
}

/**
 * Extract the member name from a Go MemberAccess property node.
 * @param property AST property node carrying a name, value, or symbol ID.
 * @returns {string | null} Resolved member name or null if unavailable.
 */
export function getGoMemberName(
  property: { name?: unknown; value?: unknown; sid?: unknown } | null | undefined
): string | null {
  if (!property) return null
  if (typeof property.name === 'string') return property.name
  if (typeof property.value === 'string') return property.value
  if (typeof property.sid === 'string') return property.sid
  return null
}

/**
 * Dispatch a resolved Go member call across built-in and framework call models.
 * @param context Resolved framework call context including method name and receiver.
 * @returns {Value | null} Modeled return value or null when unhandled.
 */
export function handleGoFrameworkCall(context: GoFrameworkCallContext): Value | null {
  const contextResult = processGoContextBuiltinCall(context)
  if (contextResult) return contextResult

  const jsonResult = processGoJsonBuiltinCall(context)
  if (jsonResult) return jsonResult

  const cobraResult = processCobraContextCall(context)
  if (cobraResult) return cobraResult

  return processGoZeroCall(context)
}

/**
 * Process a Go call expression through framework and standard-library call models.
 * @param input Call expression input including analyzer, scope, node, state, and arguments.
 * @returns {Value | null} Modeled return value or null when unhandled.
 */
export function processGoFrameworkCall(input: GoFrameworkCallInput): Value | null {
  const { analyzer, scope, node, state } = input
  const { callee } = node
  if (!callee || callee.type !== 'MemberAccess') return null
  const methodName = getGoMemberName(callee.property)
  if (!methodName) return null
  if (
    !canProcessGoContextBuiltinMethod(methodName) &&
    !canProcessGoJsonBuiltinMethod(methodName) &&
    !canProcessCobraContextMethod(methodName) &&
    !canProcessGoZeroMethod(methodName)
  ) {
    return null
  }
  const receiver = analyzer.processInstruction(scope, callee.object, state)
  return handleGoFrameworkCall({ ...input, methodName, receiver })
}
