const {
  valueUtil: {
    ValueUtil: { ObjectValue, UndefinedValue },
  },
} = require('../../../common')

function isPlainObject(value: any) {
  const node = value?.ast?.node
  if (!(value instanceof ObjectValue) || node?.type !== 'ObjectExpression' || node._meta?.isArray) return false

  // Accessors and computed keys can also be lowered to ObjectProperty.
  // For a plain data property the key starts at the property itself.
  return !value.members.has('__proto__') && node.properties.every((prop: any) => {
    const start = prop.key?.loc?.start
    return prop.type === 'ObjectProperty' && start &&
      start.line === prop.loc?.start?.line && start.column === prop.loc?.start?.column &&
      (prop.key.name ?? prop.key.value) !== '__proto__'
  })
}

function processObjectAssign(_invoke: any, argvalues: any[]) {
  const [target, ...sources] = argvalues
  const objects = sources.filter(value =>
    value != null && value.vtype !== 'undefine' && !(value.vtype === 'primitive' && value.value === null)
  )
  if (!isPlainObject(target) || !objects.every(isPlainObject)) return new UndefinedValue()

  for (const source of objects) {
    for (const [key, value] of source.members.entries()) {
      target.setFieldValue([key], value)
    }
  }
  return target
}

module.exports = { processObjectAssign }
