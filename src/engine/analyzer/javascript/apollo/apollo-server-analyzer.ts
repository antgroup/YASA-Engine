import JsAnalyzer = require('../common/js-analyzer')
import type { BaseNode, FunctionDefinition, ObjectProperty } from '../../../../types/uast'
import type { Scope, State, Value } from '../../../../types/analyzer'
import type { CallInfo } from '../../common/call-args'
import { FunctionValue } from '../../common/value/function'
import { SymbolValue } from '../../common/value/symbolic'

const EntryPoint = require('../../common/entrypoint/entrypoint')
const { getCurrentEntryPoint } = require('../../common/entrypoint/current-entrypoint')
const { ENGIN_START_FUNCALL } = require('../../../../util/constant')

function entries(value?: Value): [string, Value][] {
  return value?.members?.entries() ?? []
}

// Ignore generated names such as <anonymousFunc_...> and reserved hooks.
function isFieldName(name: string): boolean {
  return /^[_A-Za-z][_0-9A-Za-z]*$/.test(name) && !name.startsWith('__')
}

// Apollo accepts either a resolver map or a list of maps. A later definition
// replaces just that field, leaving its siblings on the same type intact.
function resolverFields(resolvers: Value): Map<string, Value> {
  const fields = new Map<string, Value>()
  const maps = resolvers.ast?.node?._meta?.isArray ? entries(resolvers).map(([, map]) => map) : [resolvers]
  for (const map of maps) {
    for (const [type, definitions] of entries(map)) {
      if (!isFieldName(type) || definitions?.vtype !== 'object') continue
      for (const [field, value] of entries(definitions)) {
        if (!isFieldName(field)) continue
        // For { greet: function welcome() {} } the object scope also holds
        // the local binding "welcome". Only the property is a field.
        const property = value?.ast?.node?.parent
        if (property?.type === 'ObjectProperty' && property.parent === definitions.ast?.node) {
          const { key } = property as ObjectProperty
          if (key.type === 'Identifier' && key.name !== field) continue
          if (key.type === 'Literal' && key.value !== field) continue
        }
        const resolver = value?.vtype === 'fclos' ? value : value?.members?.get('resolve')
        const key = `${type}.${field}`
        if (resolver?.ast?.node?.type === 'FunctionDefinition') fields.set(key, resolver)
        else fields.delete(key)
      }
    }
  }
  return fields
}

class ApolloServerAnalyzer extends JsAnalyzer {
  private resolverResult?: Value

  takeResolverResult(): Value | undefined {
    const result = this.resolverResult
    this.resolverResult = undefined
    return result
  }

  override loadPredefinedModule(scope: Scope, name: string, node: BaseNode, state: State) {
    const mod = super.loadPredefinedModule(scope, name, node, state)
    if (name !== '@apollo/server' || mod.members.has('ApolloServer')) return mod

    const server = new FunctionValue(mod.qid, { sid: 'ApolloServer', parent: mod })
    server.runtime = {
      execute: (_instance: Value, args: Value[]) => {
        const resolvers = args[0]?.members?.get('resolvers')
        if (!resolvers || this.options.entryPointMode === 'ONLY_CUSTOM') return
        for (const [field, handler] of resolverFields(resolvers)) {
          const definition = handler.ast.node as FunctionDefinition
          const entry = new EntryPoint(ENGIN_START_FUNCALL)
          entry.framework = 'apollo'
          entry.attribute = field
          entry.functionName = definition.id?.name || definition.name || field
          entry.filePath = definition.loc.sourcefile
          entry.funcLocStart = definition.loc.start.line
          entry.funcLocEnd = definition.loc.end.line
          entry.scopeVal = handler.parent
          entry.entryPointSymVal = handler
          this.entryPoints.push(entry)
        }
      },
    }
    mod.setFieldValue('ApolloServer', server)
    return mod
  }

  override executeCall(node: BaseNode, fn: Value, state: State, scope: Scope, info: CallInfo) {
    const entry = getCurrentEntryPoint()
    if (entry?.framework !== 'apollo' || entry.entryPointSymVal !== fn || node !== fn.ast?.node) {
      return super.executeCall(node, fn, state, scope, info)
    }

    // Apollo calls a resolver with (parent, args, contextValue, info). Only
    // replace args for the synthetic call, preserving ordinary helper calls.
    this.resolverResult = undefined
    const args = info.callArgs?.args
    if (args?.[1]) {
      args[1].value = new SymbolValue({ sid: 'args', qid: 'apollo.args', _meta: { apolloArgs: true } })
    }
    this.resolverResult = super.executeCall(node, fn, state, scope, info)
    return this.resolverResult
  }
}

export = ApolloServerAnalyzer
