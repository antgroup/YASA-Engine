const {
  valueUtil: {
    ValueUtil: { ObjectValue, PrimitiveValue },
  },
} = require('../../../common')
const SourceLineReflect = require('../../../common/source-line')
/**
 *
 * 针对Reflect.get  target 可以多层非常复杂，但是property只能一层
 * @param fclos
 * @param argvalues
 * @param state
 * @param node
 * @param scope
 * @returns {*}
 */
function processReflectGetBuiltins(fclos: any, argvalues: any, state: any, node: any, scope: any) {
  if (Array.isArray(argvalues) && argvalues?.length >= 2) {
    const target = argvalues[0]
    const propertyKey = argvalues[1]
    const index = propertyKey.vtype === 'primitive' ? propertyKey.raw_value : propertyKey.sid
    return target?.members?.get(String(index))
  }
}

/**
 * Reflect.set(target, propertyKey, value)
 * 在一个对象上设置一个属性
 *
 * @param fclos
 * @param argvalues
 * @param state
 * @param node
 * @param scope
 * @returns {*}
 */
function processReflectSetBuiltins(fclos: any, argvalues: any, state: any, node: any, scope: any) {
  if (Array.isArray(argvalues) && argvalues?.length >= 3) {
    const target = argvalues[0]
    const propertyKey = argvalues[1]
    const value = argvalues[2]
    const index = propertyKey.vtype === 'primitive' ? propertyKey.raw_value : propertyKey.sid
    const new_value = SourceLineReflect.addSrcLineInfo(
      value,
      node,
      node.loc && node.loc.sourcefile,
      'Reflect.set Pass: ',
      target.sid
    )
    // The JS parser lowers accessors to function properties. A key starting
    // after the property start can have a get/set prefix or a computed name.
    const literal = target.ast?.node
    if (
      argvalues.length === 3 &&
      propertyKey.vtype === 'primitive' &&
      typeof index === 'string' &&
      index !== '__proto__' &&
      literal?.type === 'ObjectExpression' &&
      !literal._meta?.isArray &&
      literal.properties.every((prop: any) =>
        prop.type === 'ObjectProperty' &&
        (prop.key?.name ?? prop.key?.value) !== '__proto__' &&
        (prop.value?.type !== 'FunctionDefinition' ||
          (prop.key?.loc?.start && prop.key.loc.start.line === prop.loc?.start?.line &&
            prop.key.loc.start.column === prop.loc.start.column))
      )
    ) {
      // A dotted property name is one key, not a path.
      target.setFieldValue([index], new_value)
      return new PrimitiveValue('', 'true', true, 'boolean', 'Literal', node.loc)
    }
    target.setFieldValue(
      index,
      new ObjectValue(target.qid, {
        sid: index,
        parent: target,
        value: new_value,
      })
    )
    // qid = target.index
    return target
  }
}
/**
 *
 * @param fclos
 * @param argvalues
 * @param state
 * @param node
 * @param scope
 */
function processReflectDeleteBuiltins(fclos: any, argvalues: any, state: any, node: any, scope: any) {
  if (Array.isArray(argvalues) && argvalues?.length >= 2) {
    const target = argvalues[0]
    const propertyKey = argvalues[1]
    const index = propertyKey.vtype === 'primitive' ? propertyKey.raw_value : propertyKey.sid
    if (target?.members?.has(String(index))) {
      target.members.delete(String(index))
    }
  }
}

module.exports = {
  processReflectGet: processReflectGetBuiltins,
  processReflectSet: processReflectSetBuiltins,
  processReflectDelete: processReflectDeleteBuiltins,
}
