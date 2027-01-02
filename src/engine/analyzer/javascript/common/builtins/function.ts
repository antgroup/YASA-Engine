const _ = require('lodash')
const { Errors } = require('../../../../../util/error-code')
const { lodashCloneWithTag } = require('../../../../../util/clone-util')

const {
  valueUtil: {
    ValueUtil: { FunctionValue, UndefinedValue },
  },
} = require('../../../common')

module.exports = {
  processFunctionBind(invoke: any, argvalues: any[], state: any, node: any) {
    const target = invoke?.parent
    if (!(target instanceof FunctionValue)) return new UndefinedValue()

    const [receiver = new UndefinedValue(), ...prefix] = argvalues
    const prefixNodes = prefix.map((_, i) => node.arguments?.[i + 1])
    return new FunctionValue(target.qid, {
      sid: _.uniqueId('bound_'),
      runtime: {
        execute(this: any, bound: any, args: any[], callState: any, site: any, scope: any) {
          if (!(bound instanceof FunctionValue)) return new UndefinedValue()
          return processFunctionInvoke.call(
            this, { parent: target }, receiver, [...prefix, ...args], callState, site, scope, prefixNodes
          )
        },
      },
    })
  },

  /**
   * function.call()
   * @param invoke
   * @param argvalues (thisObj, ...)
   * @param state
   * @param node
   * @param scope
   */
  processFunctionCall(invoke: any, argvalues: any[], state: any, node: any, scope: any) {
    if (argvalues.length <= 0) {
      Errors.UnexpectedValue(`argvalues.length should greater than 0`, { no_throw: true })
    }

    return processFunctionInvoke.call(this, invoke, argvalues[0], argvalues.slice(1), state, node, scope)
  },

  /**
   * function.apply()
   * @param invoke
   * @param argvalues (thisObj, [...])
   * @param state
   * @param node
   * @param scope
   */
  processFunctionApply(invoke: any, argvalues: any[], state: any, node: any, scope: any) {
    if (argvalues.length <= 0) {
      Errors.UnexpectedValue(`argvalues.length should greater than 0`, { no_throw: true })
    }
    if (argvalues.length <= 1) {
      argvalues.push(new UndefinedValue())
      argvalues.push(new UndefinedValue())
    }
    return processFunctionInvoke.call(this, invoke, argvalues[0], Object.values(argvalues[1].value), state, node, scope)
  },
}

/*
 * *
 * function invoke with thisObj
 */
/**
 *
 * @param invoke
 * @param _this
 * @param argvalues
 * @param state
 * @param node
 * @param scope
 */
function processFunctionInvoke(
  this: any,
  invoke: any,
  _this: any,
  argvalues: any[],
  state: any,
  node: any,
  scope: any,
  prefixNodes?: any[]
) {
  const fclos = invoke.parent
  const fscope = lodashCloneWithTag(fclos)
  fscope._this = _this

  const callArgs = this.buildCallArgs(node, argvalues, fscope)
  if (prefixNodes) {
    // Keep the invocation site while associating each argument with its own expression.
    callArgs.receiver = _this
    for (const arg of callArgs.args) {
      arg.node = arg.index < prefixNodes.length ? prefixNodes[arg.index] : node.arguments?.[arg.index - prefixNodes.length]
    }
  }

  // handle through executeSingleCall instead of executeCall is to prevent
  // decorator process redundantly, which will cause infinite loop
  return (this as any).executeSingleCall(fscope, state, node, scope, { callArgs })
}
