import { PrimitiveValue } from '../../../common/value/primitive'
import { FunctionValue } from '../../../common/value/function'
const { getDataFromScope } = require('../../../../../util/common-util')

/**
 *
 * @param fclos
 * @param argvalues
 * @param state
 * @param node
 * @param scope
 */
function processVisitArrayBuiltins(this: any, fclos: any, argvalues: any[], state: any, node: any, scope: any): any[] {
  const callback = argvalues?.[0]
  if (!(callback instanceof FunctionValue)) return []

  const array = fclos.parent
  const results = []
  // Array members are stored in insertion order. Only canonical array indices participate.
  const values = array.getRawValue()
  const indices = Object.keys(values)
    .filter(key => /^(0|[1-9]\d*)$/.test(key) && Number(key) < 0xffffffff)
    .map(Number)
    .sort((a, b) => a - b)
  const location = array.ast?.node?.loc
  for (const index of indices) {
    const item = values[index]
    // The JS parser represents an elision as a null literal spanning the array itself.
    const literal = item?.value === null ? item.ast?.node : null
    if (
      literal?.type === 'Literal' &&
      location?.start &&
      literal.loc?.sourcefile === location.sourcefile &&
      literal.loc?.start?.line === location.start.line &&
      literal.loc?.start?.column === location.start.column
    ) {
      continue
    }

    const position = new PrimitiveValue(array.qid, `<number_${index}>`, index, 'number')
    const callArgs = this.buildCallArgs(node, [item, position, array], callback)
    results.push(this.executeCall(node, callback, state, scope, { callArgs }))
  }
  return results
}

/**
 *
 * @param fclos
 * @param argvalues
 * @param state
 * @param node
 * @param scope
 */
function processArrayPushBuiltins(fclos: any, argvalues: any[], state: any, node: any, scope: any): void {
  const arrObj = fclos.parent
  // array没有初始化操作，没办法在array初始化的时候设置length的值
  const offset = Object.keys(getDataFromScope(arrObj)).length ?? 0
  if (Array.isArray(argvalues) && argvalues.length > 0) {
    for (let i = 0; i < argvalues.length; i++) {
      const index = (offset + i).toString()
      arrObj.setFieldValue(index, argvalues[i])
    }
  }
}

module.exports = {
  processVisitArray: processVisitArrayBuiltins,
  processArrayPush: processArrayPushBuiltins,
}
