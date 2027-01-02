/* eslint-disable @typescript-eslint/no-require-imports */
/* eslint-disable @typescript-eslint/no-use-before-define */
/* eslint-disable complexity */
/* eslint-disable sonarjs/cognitive-complexity */
/* eslint-disable sonarjs/max-switch-cases */
/* eslint-disable max-lines */
import UastSpec = require('@ant-yasa/uast-spec')

const { Parser: UastParser } = require('@ant-yasa/uast-parser-java-js')
const { Errors } = require('../../../util/error-code')

const uastParser = new UastParser()

// eslint-disable-next-line @typescript-eslint/no-use-before-define
let getUid!: () => number
let sourcefileJS: any

/**
 * 生成临时标识符
 * @param loc - 位置信息
 * @returns {any} 临时标识符节点
 */
function getTmpIdentifier(loc: any) {
  return {
    type: 'Identifier',
    name: `__tmp${getUid()}__`,
    loc: loc || {
      start: {
        line: 0,
        column: 0,
      },
      end: {
        line: 0,
        column: 0,
      },
    },
  }
}

/**
 * 处理对象模式
 * @param pattern - 对象模式节点
 * @param initId - 初始化标识符
 * @returns {any[]} 表达式数组
 */
function processObjectPattern(pattern: any, initId: any) {
  const expressions: any[] = []
  for (const prop of pattern.properties) {
    if (prop.type === 'ObjectProperty') {
      // eslint-disable-next-line @typescript-eslint/naming-convention
      const sub_expr = processObjectProperty(prop, initId)
      if (Array.isArray(sub_expr)) {
        expressions.push(...sub_expr)
      } else {
        expressions.push(sub_expr)
      }
    } else if (prop.type === 'RestElement') {
      expressions.push({
        type: 'VariableDeclaration',
        id: prop.argument,
        init: initId,
        loc: prop.loc,
      })
    }
  }
  return expressions
}

/**
 * 处理数组模式
 * @param pattern - 数组模式节点
 * @param initId - 初始化标识符
 * @returns {any[]} 表达式数组
 */
function processArrayPattern(pattern: any, initId: any) {
  const expressions: any[] = []
  for (const i in pattern.elements) {
    const ele = pattern.elements[i]
    if (ele) {
      // eslint-disable-next-line @typescript-eslint/naming-convention
      const sub_expr = processObjectProperty(
        {
          type: 'ObjectProperty',
          key: {
            type: 'Literal',
            value: i,
          },
          value: ele,
          computed: true,
          loc: ele.loc,
        },
        initId
      )
      if (Array.isArray(sub_expr)) {
        expressions.push(...sub_expr)
      } else {
        expressions.push(sub_expr)
      }
    }
  }
  return expressions
}

/**
 * 处理赋值模式
 * @param pattern - 赋值模式节点
 * @param initId - 初始化标识符
 * @returns {any} 变量声明节点
 */
function processAssignmentPattern(pattern: any, initId: any) {
  const key = pattern.left
  // eslint-disable-next-line @typescript-eslint/naming-convention
  const default_expr = pattern.right
  return {
    type: 'VariableDeclaration',
    id: key,
    init: {
      type: 'Conditional',
      condition: key,
      trueExpression: initId,
      falseExpression: convert2UAST(default_expr),
      loc: pattern.loc,
    },
    loc: pattern.loc,
  }
}

/**
 * 处理模式类节点
 * @param pattern - 模式节点
 * @param initId - 初始化标识符
 * @returns {any} 转换后的节点
 */
function processPatternLike(pattern: any, initId: any) {
  if (pattern.type === 'ObjectPattern') {
    return processObjectPattern(pattern, initId)
  }
  if (pattern.type === 'ArrayPattern') {
    return processArrayPattern(pattern, initId)
  }
  if (pattern.type === 'AssignmentPattern') {
    return processAssignmentPattern(pattern, initId)
  }
  return convert2UAST(pattern)
}

/**
 * 处理对象属性
 * @param prop - 对象属性节点
 * @param initId - 初始化标识符
 * @returns {any} 转换后的节点
 */
function processObjectProperty(prop: any, initId: any) {
  const { key, value } = prop
  if (value.type === 'Identifier') {
    return {
      type: 'VariableDeclaration',
      id: key,
      init: {
        type: 'MemberAccess',
        property: convert2UAST(value),
        expression: initId,
        loc: key.loc,
      },
      loc: prop.loc,
    }
  }
  // process pattern like
  return processPatternLike(value, {
    type: 'MemberAccess',
    property: key,
    expression: initId,
    loc: prop.loc,
  })
}

/**
 * convert js AST nodes to Unified AST nodes
 * @param node - JavaScript AST 节点
 * @returns {any} 转换后的统一 AST 节点
 */
// eslint-disable-next-line sonarjs/max-switch-cases
function convert2UAST(node: any): any {
  try {
    if (!node) return node

    if (Array.isArray(node)) {
      for (const i in node) {
        node[i] = convert2UAST(node[i])
      }
      return node
    }

    if (!node.type) return node

    assembleMeta(node)
    switch (node.type) {
      case 'File':
        return convert2UAST(node.program)
      case 'Program':
        node.type = 'SourceUnit'
        node.extra.sourceType = node.sourceType
        delete node.sourceType
        node.body = convert2UAST(node.body)
        return node
      case 'Identifier':
        return node
      case 'BooleanLiteral':
      case 'StringLiteral':
      case 'NumberLiteral':
        node.kind = node.type
        node.type = 'Literal'
        return convert2UAST(node)
      case 'ForOfStatement':
      case 'ForInStatement': {
        const tmpId = getTmpIdentifier(node.left.loc)
        const exprs = processPatternLike(node.left, tmpId)
        node.right = convert2UAST(node.right)
        node.body = convert2UAST(node.body)
        appendBody(exprs, node)
        return node
      }
      case 'VariableDeclarator': {
        node.type = 'VariableDeclaration'
        if (!node.init) {
          node.id = convert2UAST(node.id)
          return node
        }
        if (node.id.type === 'Identifier') {
          node.id = convert2UAST(node.id)
          node.init = convert2UAST(node.init)
          return node
        } // process pattern like
        let tmpId: any
        const expressions: any[] = []
        if (node.init.type === 'Identifier') {
          tmpId = convert2UAST(node.init)
        } else {
          tmpId = getTmpIdentifier(node.init.loc)
          const tmpVar = {
            type: 'VariableDeclaration',
            id: tmpId,
            init: convert2UAST(node.init),
            loc: node.init.loc,
          }
          expressions.push(tmpVar)
        }
        const seq = processPatternLike(node.id, tmpId)
        if (Array.isArray(seq)) {
          expressions.push(...seq)
        } else {
          expressions.push(seq)
        }
        return {
          type: 'Sequence',
          expressions,
          loc: node.loc,
          extra: node.extra,
        }
      }
      case 'VariableDeclaration': {
        const expressions: any[] = []
        node.type = 'Sequence'
        node.expressions = expressions
        for (const decl of node.declarations) {
          expressions.push(convert2UAST(decl))
        }
        delete node.declarations
        delete node.kind
        return node
      }
      case 'MemberExpression': {
        node.expression = node.object
        node.type = 'MemberAccess'
        delete node.object
        node.property = convert2UAST(node.property)
        node.object = convert2UAST(node.expression)
        return node
      }
      case 'PrivateName': {
        // eslint-disable-next-line @typescript-eslint/naming-convention
        const private_node: any = convert2UAST(node.id)
        private_node.name = `#${private_node.name}`
        return private_node
      }
      case 'BinaryExpression':
      case 'LogicalExpression': {
        node.type = 'BinaryExpression'
        node.left = convert2UAST(node.left)
        node.right = convert2UAST(node.right)
        return node
      }
      case 'UnaryExpression':
      case 'UpdateExpression': {
        node.type = 'UnaryOperation'
        node.subExpression = node.argument
        node.isPrefix = node.prefix
        delete node.prefix
        delete node.argument
        node.subExpression = convert2UAST(node.subExpression)
        return node
      }
      case 'ConditionalExpression': {
        node.type = 'Conditional'
        node.condition = convert2UAST(node.test)
        node.trueExpression = convert2UAST(node.consequent)
        node.falseExpression = convert2UAST(node.alternate)
        delete node.consequent
        delete node.alternate
        delete node.test
        return node
      }
      case 'IfStatement': {
        if (node.test) {
          node.condition = convert2UAST(node.test)
          node.trueBody = convert2UAST(node.consequent)
          node.falseBody = convert2UAST(node.alternate)
          delete node.test
          delete node.consequent
          delete node.alternate
        }
        return node
      }
      case 'ReturnStatement': {
        if (node.hasOwnProperty('argument')) {
          node.expression = node.argument
          delete node.argument
        }
        break
      }
      case 'WhileStatement':
      case 'DoWhileStatement': {
        if (node.test) {
          node.condition = node.test
          delete node.test
        }
        break
      }
      case 'ForStatement': {
        if (node.test) {
          node.initExpression = node.init
          node.conditionExpression = node.test
          node.loopExpression = node.update
          // node.body
          delete node.init
          delete node.test
          delete node.update
        }
        break
      }
      // case 'BlockStatement': {
      //     node.type = 'Block';
      //     node.statements = node.body;
      //     break;
      // }
      case 'CallExpression': {
        node.type = 'FunctionCall'
        node.expression = node.callee

        const expr = node.expression
        if (expr.type === 'Import') {
          expr.type = 'Identifier'
          expr.name = 'require'
        }
        delete node.callee
        break
      }
      case 'NewExpression': {
        node.expression = node.callee
        // eslint-disable-next-line @typescript-eslint/naming-convention
        const callee_name = node.callee && node.callee.name
        node.typeName = node.typeName || callee_name
        delete node.callee
        break
      }
      case 'FunctionExpression': {
        node.type = 'FunctionDefinition'
        node.name = node.id
        // node.parameters = {parameters: node.parameters};
        node.parameters = node.params
        node.modifiers = []
        delete node.id
        break
      }
      case 'FunctionDeclaration': {
        node.type = 'FunctionDefinition'
        node.name = convert2UAST(node.id && node.id.name)
        node.parameters = node.params
        node.returnParameters = convert2UAST(node.returnParameters ? node.returnParameters : undefined)
        node.body = convert2UAST(node.body)
        for (const i in node.parameters) {
          const param = node.parameters[i]
          if (param.type !== 'Identifier' && param.type !== 'RestElement') {
            const tmpId = getTmpIdentifier(param.loc)
            appendBody(processPatternLike(param, tmpId), node)
            node.parameters[i] = tmpId
          } else {
            node.parameters[i] = convert2UAST(param)
          }
        }

        delete node.id
        delete node.params
        return node
      }
      case 'ArrayExpression': {
        node.type = 'ObjectExpression'
        node.properties = []
        const { elements } = node
        for (const i in elements) {
          const prop = {
            type: 'ObjectProperty',
            loc: elements[i] && elements[i].loc,
            key: {
              type: 'StringLiteral',
              loc: elements[i] && elements[i].loc,
              value: i,
            },
            value: elements[i],
          }
          node.properties.push(prop)
        }
        delete node.elements
        break
      }
      case 'ObjectMethod': {
        // eslint-disable-next-line @typescript-eslint/naming-convention
        const method_value = node
        node = {
          type: 'ObjectProperty',
          loc: node.loc,
          key: node.key,
          value: node,
          extra: node.extra,
        }
        method_value.type = 'FunctionDefinition'
        method_value.id = method_value.key
        method_value.parameters = method_value.params
        delete method_value.params
        break
      }
      case 'ArrowFunctionExpression': {
        node.type = 'FunctionDefinition'
        node.id = null
        node.parameters = node.params
        if (node.body.type !== 'BlockStatement') {
          // indicates expression
          const expr = node.body
          node.body = {
            type: 'ReturnStatement',
            loc: node.loc,
            extra: node.extra,
            argument: expr,
          }
        }
        break
      }
      // class decl
      case 'ClassDeclaration':
      case 'ClassExpression':
        // eliminate ClassBody type
        node.type = 'ClassDefinition'
        node.body = node.body && node.body.body
        node.name = node.id && node.id.name
        break
      case 'ClassMethod': {
        node.type = 'FunctionDefinition'
        node.parameters = node.params
        node.name = node.key?.name || node.key?.value
        if (node.kind === 'constructor') {
          node._meta.isConstructor = true
        }
        node.returnParameters = node.returnType
        delete node.returnType
        node.extra.isStatic = node.static
        delete node.static
        node.extra.kind = node.kind
        delete node.kind
        node.extra.generator = node.generator
        delete node.generator
        node.extra.async = node.async
        delete node.async
        node.extra.isConstructor = node.isConstructor
        delete node.params
        delete node.key
        break
      }
      case 'ClassProperty': {
        node.isStatic = node.static
        node.typeName = node.typeAnnotation
        delete node.static
        delete node.typeAnnotation
        node.isPrivate = false
        break
      }
      case 'ClassPrivateProperty': {
        node.type = 'ClassProperty'
        node.isStatic = node.static
        node.isPrivate = true
        delete node.static
        break
      }
      case 'Super': {
        node.type = 'SuperExpression'
        node.name = 'super'
        break
      }

      /** **  TypeScript *** */
      case 'TSEnumDeclaration': {
        node.type = 'VariableDeclarationStatement'
        node.variables = [node.id]
        node.initialValue = [
          {
            type: 'ObjectExpression',
            properties: node.members,
            loc: node.loc,
            extra: node.extra,
          },
        ]
        node.typeName = node.id
        for (const i in node.members) {
          const member = node.members[i]
          if (member.type === 'TSEnumMember' && !member.value) {
            member.initializer = {
              type: 'NumericLiteral',
              loc: member.loc,
              extra: member.extra,
              value: i,
            }
          }
        }
        delete node.members
        delete node.id
        break
      }
      case 'TSEnumMember': {
        node.type = 'ObjectProperty'
        node.key = node.id
        node.value = node.initializer
        delete node.id
        delete node.initializer
        break
      }
      case 'TSAsExpression': {
        return convert2UAST(node.expression)
      }
      default:
        break
    }
    for (const prop in node) {
      if (node.hasOwnProperty(prop)) {
        node[prop] = convert2UAST(node[prop])
      }
    }
  } catch (e) {
    return Errors.ParseError(`${(e as Error).toString()} : [node.type:${node.type}] : ${JSON.stringify(node.loc)}`, {
      no_throw: true,
    })
  }
  return node
}

/**
 * put optional properties in extra._meta for concision of UAST
 * @param node - AST 节点
 */
function assembleMeta(node: any) {
  node.loc = node.loc || {}
  node.loc.sourcefile = sourcefileJS
  const metaProperties = [
    'start',
    'end',
    'range',
    'leadingComments',
    'trailingComments',
    'innerComments',
    'directives',
    'interpreter',
  ]
  for (const prop of metaProperties) {
    if (node.hasOwnProperty(prop)) {
      node.extra = node.extra || {}
      node.extra._meta = node.extra._meta || {}
      node.extra._meta[prop] = node[prop]
      delete node[prop]
    }
  }
}

/**
 * 追加表达式到函数体
 * @param exprs - 表达式数组
 * @param node - 函数节点
 */
function appendBody(exprs: any, node: any) {
  // eslint-disable-next-line @typescript-eslint/naming-convention
  const origin_body = node.body
  if (origin_body.type === 'BlockStatement') {
    const stmts = origin_body.body
    origin_body.body = [].concat(exprs, stmts)
  } else {
    node.body = {
      type: 'BlockStatement',
      body: [].concat(exprs, origin_body),
      loc: origin_body.loc,
    }
  }
}

/**
 * 解析 JavaScript 代码
 * @param code - 源代码内容
 * @param options - 解析选项
 * @returns {any} 解析后的 AST
 */
function parseJS(code: string, options: any) {
  const ast = uastParser.parse(code, options)
  if (!Array.isArray(ast?.body)) return ast

  // UAST 将解构导出降为 Noop，但在 origin 中保留了原始的绑定模式。
  // 只遮住对应的 export 关键字，保留注释、行列号及其他语句的源码。
  const missing: Array<{ index: number; names: Set<string> }> = []
  let source = ''
  let offset = 0
  for (const [index, node] of ast.body.entries()) {
    if (node?.type !== 'Noop') continue
    const origin = node._meta?.origin
    if (origin?.type !== 'ExportNamedDeclaration' || origin.exportKind === 'type') continue
    const { declaration } = origin
    if (declaration?.type !== 'VariableDeclaration' || declaration.declare) continue
    const pattern = declaration.declarations[0]?.id?.type
    if (pattern !== 'ObjectPattern' && pattern !== 'ArrayPattern') continue
    if (!Number.isInteger(origin.start) || !code.startsWith('export', origin.start)) continue

    missing.push({ index, names: new Set(Object.keys(UastSpec.getBindingIdentifiers(declaration))) })
    source += `${code.slice(offset, origin.start)}${' '.repeat('export'.length)}`
    offset = origin.start + 'export'.length
  }
  if (!missing.length) return ast

  // 整个文件只重解析一次，复用解析器的解构语义和文件级临时变量编号。
  const parsed = uastParser.parse(source + code.slice(offset), options)
  for (const { index, names } of missing) {
    const declaration = parsed.body[index]
    const { loc } = ast.body[index]
    const bindings = declaration.type === 'Sequence' ? declaration.expressions : [declaration]
    const statements = [declaration]
    for (const binding of bindings) {
      // 数组剩余项会降为赋值。生成的临时变量没有原始偏移，即使同名也不能导出。
      const id = binding.type === 'AssignmentExpression' ? binding.left : binding.id
      if (id?._meta?._extra?.start == null || !names.delete(id.name)) continue
      const identifier = () => ({ ...UastSpec.identifier(id.name), loc: id.loc })
      statements.push({ ...UastSpec.exportStatement(identifier(), identifier()), loc })
    }
    parsed.body[index] = { ...UastSpec.sequence(statements), loc }
  }
  return parsed
}

/**
 * 解析单个文件（统一接口）
 * @param code - 源代码内容
 * @param options - 解析选项（包含 sourcefile 或 filepath）
 * @returns {any} 解析后的 AST（未处理后处理）
 */
function parseSingleFile(code: string, options?: any): any {
  // JavaScript JSON 文件特殊处理：包装为 module.exports
  const filepath = options?.sourcefile || options?.filepath
  if (filepath && filepath.endsWith('.json')) {
    code = `module.exports = ${code}`
  }
  return parseJS(code, options)
}

/**
 * 解析项目（统一接口）
 * JavaScript 是单文件语言，项目解析由 parser.ts 统一处理
 * @param _rootDir - 项目根目录（未使用）
 * @param _options - 解析选项（未使用）
 * @returns {Promise<any>} 解析结果
 */
// eslint-disable-next-line @typescript-eslint/no-unused-vars
async function parseProject(_rootDir: string, _options?: any): Promise<any> {
  return null
}

module.exports = {
  parseSingleFile,
  parseProject,
}
