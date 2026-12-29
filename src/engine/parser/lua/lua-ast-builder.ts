import * as lua from 'luaparse'
import { version } from '@ant-yasa/uast-spec'
import type {
  BinaryExpression,
  CompileUnit,
  Expression,
  FunctionDefinition,
  Identifier,
  Instruction,
  Literal,
  LVal,
  MemberAccess,
  Meta,
  ObjectExpression,
  ObjectProperty,
  ScopedStatement,
  SourceLocation,
  TupleExpression,
  VariableDeclaration,
} from '@ant-yasa/uast-spec'

// uast-spec 0.2.x has a closed list of languages. Keep this extension local to the Lua front end.
export type LuaCompileUnit = Omit<CompileUnit, 'language'> & { language: 'lua' }
type Position = SourceLocation['start']
type Target = lua.AssignmentStatement['variables'][number]

// @types/luaparse omits the range property supplied by ranges:true.
function range(node: lua.Node): [number, number] {
  return (node as lua.Node & { range: [number, number] }).range
}

function functionName(node: lua.Expression): string {
  if (node.type === 'Identifier') return node.name
  if (node.type === 'MemberExpression') return functionName(node.base) + node.indexer + node.identifier.name
  throw new SyntaxError('Invalid Lua function name')
}

const operators: Record<
  lua.BinaryExpression['operator'] | lua.LogicalExpression['operator'],
  BinaryExpression['operator']
> = {
  '+': '+',
  '-': '-',
  '*': '*',
  '/': '/',
  '%': '%',
  '^': '**',
  '//': '/',
  '..': '+',
  '&': '&',
  '|': '|',
  '~': '^',
  '<<': '<<',
  '>>': '>>',
  '==': '==',
  '~=': '!=',
  '<': '<',
  '<=': '<=',
  '>': '>',
  '>=': '>=',
  and: '&&',
  or: '||',
}

function tuple<T extends Expression>(items: T[]): T | TupleExpression {
  if (items.length === 1) return items[0]
  const { start, sourcefile } = items[0].loc
  return {
    type: 'TupleExpression',
    elements: items,
    loc: { start, end: items[items.length - 1].loc.end, sourcefile },
    _meta: {},
  }
}

function declaration(id: LVal, init: Expression | null = null, loc = id.loc): VariableDeclaration {
  return {
    type: 'VariableDeclaration',
    id,
    init,
    varType: { type: 'DynamicType', loc: id.loc, _meta: {} },
    loc,
    _meta: {},
  }
}

class LuaBuilder {
  // luaparse reads bytes in pseudo-latin1 mode. YASA columns count UTF-16 units from one.
  private readonly columns = new Map<number, number[]>()
  private readonly comments = new Map<number, number>()

  constructor(
    source: string,
    private readonly bytes: string,
    private readonly sourcefile: string
  ) {
    source.split(/\r\n|\n\r|[\r\n]/).forEach((line, index) => {
      if (line.length === Buffer.byteLength(line)) return
      const offsets = [1]
      let byte = 0
      let column = 1
      for (const ch of line) {
        byte += Buffer.byteLength(ch)
        column += ch.length
        offsets[byte] = column
      }
      this.columns.set(index + 1, offsets)
    })
  }

  private position({ line, column }: Position): Position {
    return { line, column: this.columns.get(line)?.[column] ?? column + 1 }
  }

  private span(node: lua.Node, _meta: Meta = {}) {
    // All luaparse nodes have locations when locations:true is enabled.
    const { start, end } = node.loc!
    return { loc: { start: this.position(start), end: this.position(end), sourcefile: this.sourcefile }, _meta }
  }

  build(chunk: lua.Chunk): LuaCompileUnit {
    for (const comment of chunk.comments ?? []) this.comments.set(...range(comment))
    return {
      type: 'CompileUnit',
      language: 'lua',
      languageVersion: '5.3',
      uri: this.sourcefile,
      version,
      body: chunk.body.map((stmt) => this.statement(stmt)),
      ...this.span(chunk),
    }
  }

  private block(node: lua.Node & { body: lua.Statement[] }): ScopedStatement {
    return { type: 'ScopedStatement', body: node.body.map((stmt) => this.statement(stmt)), ...this.span(node) }
  }

  private identifier(node: lua.Node, name: string): Identifier {
    return { type: 'Identifier', name, ...this.span(node) }
  }

  private target(node: Target): Identifier | MemberAccess {
    if (node.type === 'Identifier') return this.identifier(node, node.name)
    if (node.type === 'IndexExpression') {
      return {
        type: 'MemberAccess',
        object: this.expression(node.base),
        property: this.expression(node.index),
        computed: true,
        ...this.span(node, { computed: true }),
      }
    }
    return {
      type: 'MemberAccess',
      object: this.expression(node.base),
      property: this.identifier(node.identifier, node.identifier.name),
      computed: false,
      ...this.span(node, node.indexer === ':' ? { luaMethod: true } : {}),
    }
  }

  private functionDefinition(node: lua.FunctionDeclaration): FunctionDefinition {
    const id = node.identifier && this.target(node.identifier)
    // The shared AST annotator reads id.name for the call graph display name.
    if (id?.type === 'MemberAccess' && node.identifier) id.name = functionName(node.identifier)
    const modifiers = node.isLocal ? ['local'] : []
    const parameters = node.parameters.map((param) => {
      if (param.type === 'Identifier') return declaration(this.identifier(param, param.name))
      return { ...declaration(this.identifier(param, '...')), variableParam: true }
    })
    if (node.identifier?.type === 'MemberExpression' && node.identifier.indexer === ':') {
      modifiers.push('method')
      parameters.unshift(declaration(this.identifier(node.identifier.base, 'self')))
    }
    return {
      type: 'FunctionDefinition',
      id,
      modifiers,
      parameters,
      body: this.block(node),
      returnType: { type: 'DynamicType', ...this.span(node) },
      ...this.span(node),
    }
  }

  private table(node: lua.TableConstructorExpression): ObjectExpression {
    let index = 1
    const properties = node.fields.map((field, position): ObjectProperty => {
      const value = this.value(field.value, field)
      if (field.type !== 'TableValue') {
        return {
          type: 'ObjectProperty',
          key: this.expression(field.key),
          value,
          ...this.span(field, { computed: field.type === 'TableKey' }),
        }
      }
      // Only list fields consume an index. The final unparenthesized call or ... can yield any number of items.
      const key: Literal = { type: 'Literal', literalType: 'number', value: index++, ...this.span(field) }
      const luaExpands =
        position === node.fields.length - 1 &&
        (value.type === 'CallExpression' || field.value.type === 'VarargLiteral') &&
        !value._meta.luaSingle
      return { type: 'ObjectProperty', key, value, ...this.span(field, { luaList: true, luaExpands }) }
    })
    return { type: 'ObjectExpression', properties, ...this.span(node) }
  }

  // luaparse drops grouping parentheses, but in Lua (f()) and (...) produce exactly one value.
  // In an argument list, the closing parenthesis of the *outer* call does not count as grouping.
  private value(node: lua.Expression, owner: lua.Node): Expression {
    const expression = this.expression(node)
    if (expression.type !== 'CallExpression' && node.type !== 'VarargLiteral') return expression
    const end = range(owner)[1] - (owner.type === 'CallExpression' ? 1 : 0)
    let next = range(node)[1]
    while (next < end) {
      const commentEnd = this.comments.get(next)
      if (commentEnd !== undefined) next = commentEnd
      else if (/\s/.test(this.bytes[next])) next++
      else break
    }
    if (next < end && this.bytes[next] === ')') expression._meta.luaSingle = true
    return expression
  }

  private expression(node: lua.Expression): Expression {
    switch (node.type) {
      case 'Identifier':
      case 'IndexExpression':
      case 'MemberExpression':
        return this.target(node)
      case 'StringLiteral': {
        const str = node.raw.startsWith('[') ? node.value.replace(/\r\n|\n\r|\r/g, '\n') : node.value
        const bytes = Buffer.from(str, 'latin1')
        const decoded = bytes.toString('utf8')
        const utf8 = Buffer.from(decoded).equals(bytes)
        return {
          type: 'Literal',
          literalType: 'string',
          value: utf8 ? decoded : str,
          ...this.span(node, utf8 ? {} : { luaBytes: true }),
        }
      }
      case 'NumericLiteral': {
        const raw = this.bytes.slice(...range(node))
        const fraction = /^0x\.([\da-f]+)(?:p([+-]?\d+))?$/i.exec(raw)
        const value = fraction
          ? parseInt(fraction[1], 16) * 2 ** (Number(fraction[2] ?? 0) - 4 * fraction[1].length)
          : node.value
        return { type: 'Literal', literalType: 'number', value, ...this.span(node, { raw }) }
      }
      case 'BooleanLiteral':
        return { type: 'Literal', literalType: 'boolean', value: node.value, ...this.span(node) }
      case 'NilLiteral':
        return { type: 'Literal', literalType: 'null', value: null, ...this.span(node) }
      case 'VarargLiteral':
        return this.identifier(node, '...')
      case 'TableConstructorExpression':
        return this.table(node)
      case 'BinaryExpression':
      case 'LogicalExpression': {
        const operator = operators[node.operator]
        return {
          type: 'BinaryExpression',
          operator,
          left: this.expression(node.left),
          right: this.expression(node.right),
          ...this.span(node, operator === node.operator ? {} : { luaOperator: node.operator }),
        }
      }
      case 'UnaryExpression': {
        const argument = this.expression(node.argument)
        if (node.operator === '#') {
          return {
            type: 'MemberAccess',
            object: argument,
            property: this.identifier(node, 'length'),
            computed: false,
            ...this.span(node, { luaOperator: '#' }),
          }
        }
        const operator = node.operator === 'not' ? '!' : node.operator
        return { type: 'UnaryExpression', operator, argument, ...this.span(node, { luaOperator: node.operator }) }
      }
      case 'FunctionDeclaration':
        return this.functionDefinition(node)
      case 'CallExpression':
      case 'StringCallExpression':
      case 'TableCallExpression': {
        const args =
          node.type === 'CallExpression'
            ? node.arguments
            : [node.type === 'StringCallExpression' ? node.argument : node.arguments]
        return {
          type: 'CallExpression',
          callee: this.expression(node.base),
          arguments: args.map((arg) => this.value(arg, node)),
          ...this.span(node),
        }
      }
    }
  }

  private statement(node: lua.Statement): Instruction {
    switch (node.type) {
      case 'LocalStatement': {
        const id = tuple(node.variables.map((item) => this.target(item)))
        const init = node.init.length ? tuple(node.init.map((item) => this.value(item, node))) : null
        return declaration(id, init, this.span(node).loc)
      }
      case 'AssignmentStatement':
        return {
          type: 'AssignmentExpression',
          operator: '=',
          left: tuple(node.variables.map((item) => this.target(item))),
          right: tuple(node.init.map((item) => this.value(item, node))),
          ...this.span(node),
        }
      case 'ReturnStatement':
        return {
          type: 'ReturnStatement',
          isYield: false,
          argument: node.arguments.length ? tuple(node.arguments.map((item) => this.value(item, node))) : null,
          ...this.span(node),
        }
      case 'FunctionDeclaration':
        return this.functionDefinition(node)
      case 'CallStatement':
        return { type: 'ExpressionStatement', expression: this.expression(node.expression), ...this.span(node) }
      case 'DoStatement':
        return this.block(node)
      case 'BreakStatement':
        return { type: 'BreakStatement', ...this.span(node) }
      case 'LabelStatement':
      case 'GotoStatement':
        // UAST has labels but no jump node. Keep the jump distinct from a loop break.
        return {
          type: 'LabeledStatement',
          label: this.identifier(node.label, node.label.name),
          body: { type: 'Noop', ...this.span(node) },
          ...this.span(node, { luaGoto: node.type === 'GotoStatement' }),
        }
      case 'IfStatement': {
        let branch: Instruction | null = null
        for (let i = node.clauses.length - 1; i >= 0; --i) {
          const part = node.clauses[i]
          const block = this.block(part)
          branch =
            part.type === 'ElseClause'
              ? block
              : {
                  type: 'IfStatement',
                  test: this.expression(part.condition),
                  consequent: block,
                  alternative: branch,
                  ...this.span(i === 0 ? node : part),
                }
        }
        return branch!
      }
      case 'WhileStatement':
        return {
          type: 'WhileStatement',
          test: this.expression(node.condition),
          body: this.block(node),
          ...this.span(node),
        }
      case 'RepeatStatement':
        return {
          type: 'WhileStatement',
          isPostTest: true,
          test: {
            type: 'UnaryExpression',
            operator: '!',
            argument: this.expression(node.condition),
            ...this.span(node.condition),
          },
          body: this.block(node),
          ...this.span(node),
        }
      case 'ForNumericStatement': {
        const bounds = [node.start, node.end]
        if (node.step) bounds.push(node.step)
        return {
          type: 'RangeStatement',
          key: declaration(this.target(node.variable)),
          right: tuple(bounds.map((item) => this.expression(item))),
          body: this.block(node),
          ...this.span(node, { luaNumeric: true }),
        }
      }
      case 'ForGenericStatement': {
        const [first, ...rest] = node.variables.map((item) => this.target(item))
        return {
          type: 'RangeStatement',
          key: declaration(first),
          value: rest.length ? declaration(tuple(rest)) : null,
          right: tuple(node.iterators.map((expr) => this.value(expr, node))),
          body: this.block(node),
          ...this.span(node),
        }
      }
    }
  }
}

// luaparse requires a digit before the point in a hexadecimal numeral. Locate
// actual tokens on an equal-length buffer, leaving strings and comments intact.
function normalizeHexFractions(bytes: string): string {
  const masked = bytes.replace(/0x\.(?=[\da-f])/gi, '0x0')
  if (masked === bytes) return bytes
  const lexer = lua.parse(masked, { wait: true, luaVersion: '5.3', encodingMode: 'pseudo-latin1' })
  const parts: string[] = []
  let start = 0
  for (let token = lexer.lex(); token.range[0] < bytes.length; token = lexer.lex()) {
    const [offset, end] = token.range
    if (!/^0x\./i.test(bytes.slice(offset, offset + 3))) continue
    if (!/^0x\.[\da-f]+(?:p[+-]?\d+)?$/i.test(bytes.slice(offset, end))) {
      throw new SyntaxError('Invalid hexadecimal fraction at line ' + token.line)
    }
    parts.push(bytes.slice(start, offset + 2), '0')
    start = offset + 3
  }
  return parts.join('') + bytes.slice(start)
}

export function parseSingleFile(code: string, options: { sourcefile?: string } = {}): LuaCompileUnit {
  // Lua's file loader skips any initial line beginning with '#', including a shebang.
  const source = code.replace(/^\uFEFF/, '').replace(/^#[^\r\n]*/, (line) => ' '.repeat(line.length))
  const bytes = Buffer.from(source).toString('latin1')
  const chunk = lua.parse(normalizeHexFractions(bytes), {
    luaVersion: '5.3',
    locations: true,
    comments: true,
    ranges: true,
    encodingMode: 'pseudo-latin1',
  })
  return new LuaBuilder(source, bytes, options.sourcefile ?? '').build(chunk)
}
