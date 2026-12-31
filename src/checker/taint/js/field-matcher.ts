const QidUnifyUtil = require('../../../util/qid-unify-util')

// 同一次调用的所有字段规则共享被调名称。无匹配时无需拆分规则路径。
export function createFieldMatcher(callName: string | undefined, fullName: string | undefined) {
  if (fullName === undefined) return () => false

  const separator = fullName.lastIndexOf('.')
  const receiver = separator < 0 ? fullName : fullName.slice(0, separator)
  const resolvedName = fullName.slice(separator + 1)
  let normalized: string | undefined

  return (signature: string): boolean => {
    const dot = signature.lastIndexOf('.')
    const method = signature.slice(dot + 1)
    // 仅当双方都有方法段时才用方法名过滤，保留单段规则的对象匹配。
    if (dot >= 0 && separator >= 0 && method !== '*' && method !== callName && method !== resolvedName) {
      return false
    }

    const owner = dot < 0 ? signature : signature.slice(0, dot)
    if (receiver === owner) return true
    normalized ??= QidUnifyUtil.removeParenthesesFromString(receiver) as string
    return normalized === owner || normalized.endsWith(`.${owner}`) || normalized.startsWith(`${owner}.`)
  }
}
