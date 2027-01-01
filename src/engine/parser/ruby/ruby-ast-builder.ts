import { readFileSync } from 'node:fs'
import { WASI } from 'node:wasi'
import * as P from '@ruby/prism'
import { parsePrism } from '@ruby/prism/src/parsePrism.js'
import { version } from '@ant-yasa/uast-spec'
import type {
  CompileUnit,
  Expression,
  Instruction,
  Literal,
  VariableDeclaration,
  SourceLocation,
} from '@ant-yasa/uast-spec'

export type RubyCompileUnit = Omit<CompileUnit, 'language'> & { language: 'ruby' }

// The file parser registry is synchronous. Instantiate Prism once per worker.
function load() {
  const wasm = Reflect.get(globalThis, 'WebAssembly')
  const wasi = new WASI({ version: 'preview1' })
  const instance = new wasm.Instance(
    new wasm.Module(readFileSync(require.resolve('@ruby/prism/src/prism.wasm'))),
    wasi.getImportObject() as ConstructorParameters<typeof wasm.Instance>[1]
  )
  wasi.initialize(instance)
  return instance.exports
}
let parser: ReturnType<typeof load>

class Builder {
  private readonly lines = [0]
  constructor(
    private bytes: Buffer,
    private sourcefile: string
  ) {
    for (let i = 0; i < bytes.length; i++) if (bytes[i] === 10) this.lines.push(i + 1)
  }
  private position(offset: number) {
    let lo = 0,
      hi = this.lines.length
    while (lo + 1 < hi) {
      const mid = (lo + hi) >>> 1
      if (this.lines[mid] <= offset) lo = mid
      else hi = mid
    }
    return { line: lo + 1, column: this.bytes.toString('utf8', this.lines[lo], offset).length + 1 }
  }
  private span(n: P.Node, meta: Record<string, unknown> = {}) {
    const { startOffset, length } = n.location
    const loc: SourceLocation = {
      sourcefile: this.sourcefile,
      start: this.position(startOffset),
      end: this.position(startOffset + length),
    }
    return { loc, _meta: meta }
  }
  private id(n: P.Node, name: string) {
    return { type: 'Identifier' as const, name, ...this.span(n) }
  }
  private body(n: P.Node | null): Instruction[] {
    if (!n) return []
    return (n instanceof P.StatementsNode ? n.body : [n]).map((x) => this.statement(x))
  }
  private statement(n: P.Node): Instruction {
    if (n instanceof P.WhileNode || n instanceof P.UntilNode) {
      const test = this.expr(n.predicate)
      return {
        type: 'WhileStatement',
        test:
          n instanceof P.UntilNode
            ? { type: 'UnaryExpression', operator: '!', argument: test, ...this.span(n.predicate) }
            : test,
        body: { type: 'ScopedStatement', body: this.body(n.statements), ...this.span(n) },
        ...this.span(n),
      }
    }
    if (n instanceof P.BreakNode || n instanceof P.NextNode)
      return { type: n instanceof P.BreakNode ? 'BreakStatement' : 'ContinueStatement', ...this.span(n) }
    const value = this.expr(n)
    return value.type === 'CallExpression' ? { type: 'ExpressionStatement', expression: value, ...this.span(n) } : value
  }
  private params(n: P.Node | null): VariableDeclaration[] {
    if (!n) return []
    if (n instanceof P.BlockParametersNode) return this.params(n.parameters)
    return n.compactChildNodes().map((p) => ({
      type: 'VariableDeclaration',
      id: this.id(p, 'name' in p && typeof p.name === 'string' ? p.name : '*'),
      varType: { type: 'DynamicType', ...this.span(p) },
      init:
        p instanceof P.OptionalParameterNode || p instanceof P.OptionalKeywordParameterNode ? this.expr(p.value) : null,
      ...this.span(p, { parameter: p.constructor.name }),
    }))
  }
  private expr(n: P.Node | null): Expression {
    if (!n) throw new Error('Missing Ruby expression')
    const span = this.span(n)
    if (n instanceof P.SingletonClassNode && n.expression instanceof P.SelfNode) {
      const expressions = this.body(n.body)
      for (const method of expressions)
        if (method.type === 'FunctionDefinition') {
          method.modifiers.push('static')
          method._meta.receiver = 'self'
        }
      return { type: 'Sequence', expressions, ...this.span(n, { rubyKind: 'SingletonClassNode' }) }
    }
    if (n instanceof P.ClassNode || n instanceof P.ModuleNode) {
      const path = n.constantPath.location
      const name = this.bytes.toString('utf8', path.startOffset, path.startOffset + path.length)
      return {
        type: 'ClassDefinition',
        id: this.id(n.constantPath, name),
        supers: n instanceof P.ClassNode && n.superclass ? [this.expr(n.superclass)] : [],
        body: this.body(n.body),
        ...this.span(n, { rubyModule: n instanceof P.ModuleNode }),
      }
    }
    if (n instanceof P.DefNode || n instanceof P.BlockNode || n instanceof P.LambdaNode) {
      const def = n instanceof P.DefNode
      const receiver =
        def && n.receiver
          ? this.bytes.toString(
              'utf8',
              n.receiver.location.startOffset,
              n.receiver.location.startOffset + n.receiver.location.length
            )
          : ''
      return {
        type: 'FunctionDefinition',
        id: def ? this.id(n, n.name) : null,
        parameters: this.params(n.parameters),
        body: { type: 'ScopedStatement', body: this.body(n.body), ...span },
        returnType: { type: 'DynamicType', ...span },
        modifiers: def ? (receiver ? ['static'] : []) : ['block'],
        ...this.span(n, { receiver }),
      }
    }
    if (
      n instanceof P.CallNode ||
      n instanceof P.YieldNode ||
      n instanceof P.SuperNode ||
      n instanceof P.ForwardingSuperNode
    ) {
      const call = n instanceof P.CallNode
      const name = this.id(n, call ? n.name : n instanceof P.YieldNode ? 'yield' : 'super')
      const args = ('arguments_' in n ? n.arguments_?.arguments_ : null)?.map((x) => this.expr(x)) ?? []
      if ('block' in n && n.block) args.push(this.expr(n.block))
      return {
        type: 'CallExpression',
        callee:
          call && n.receiver
            ? { type: 'MemberAccess', object: this.expr(n.receiver), property: name, computed: false, ...span }
            : name,
        arguments: args,
        ...this.span(n, { forward: n instanceof P.ForwardingSuperNode, block: 'block' in n && !!n.block }),
      }
    }
    if (n instanceof P.SelfNode) return this.id(n, 'self')
    if (n instanceof P.ConstantPathNode)
      return this.id(n, this.bytes.toString('utf8', n.location.startOffset, n.location.startOffset + n.location.length))
    if (
      n instanceof P.LocalVariableWriteNode ||
      n instanceof P.LocalVariableOrWriteNode ||
      n instanceof P.LocalVariableAndWriteNode ||
      n instanceof P.InstanceVariableWriteNode ||
      n instanceof P.ConstantWriteNode ||
      n instanceof P.GlobalVariableWriteNode ||
      n instanceof P.ClassVariableWriteNode
    )
      return {
        type: 'AssignmentExpression',
        left: { ...this.id(n, n.name), _meta: 'depth' in n ? { depth: n.depth } : {} },
        right: this.expr(n.value),
        operator: '=',
        ...this.span(n, {
          rubyAssignment:
            n instanceof P.LocalVariableOrWriteNode ? '||=' : n instanceof P.LocalVariableAndWriteNode ? '&&=' : '=',
        }),
      }
    if (
      n instanceof P.LocalVariableReadNode ||
      n instanceof P.ConstantReadNode ||
      n instanceof P.InstanceVariableReadNode ||
      n instanceof P.GlobalVariableReadNode ||
      n instanceof P.ClassVariableReadNode
    )
      return { ...this.id(n, n.name), _meta: n instanceof P.LocalVariableReadNode ? { depth: n.depth } : {} }
    if (n instanceof P.StringNode || n instanceof P.SymbolNode) {
      return {
        type: 'Literal',
        literalType: 'string',
        value: String(n.unescaped.value),
        ...this.span(n, { rubySymbol: n instanceof P.SymbolNode, invalid: !n.unescaped.validEncoding }),
      }
    }
    if (n instanceof P.IntegerNode || n instanceof P.FloatNode) {
      const value = Number(n.value)
      return {
        type: 'Literal',
        literalType: 'number',
        value: Number.isSafeInteger(value) || n instanceof P.FloatNode ? value : String(n.value),
        ...this.span(n, { rubyFloat: n instanceof P.FloatNode }),
      }
    }
    if (n instanceof P.NilNode || n instanceof P.TrueNode || n instanceof P.FalseNode)
      return {
        type: 'Literal',
        literalType: n instanceof P.NilNode ? 'null' : 'boolean',
        value: n instanceof P.NilNode ? null : n instanceof P.TrueNode,
        ...span,
      }
    if (n instanceof P.HashNode || n instanceof P.KeywordHashNode) {
      return {
        type: 'ObjectExpression',
        properties: n.elements.map((p) =>
          p instanceof P.AssocNode
            ? { type: 'ObjectProperty', key: this.expr(p.key), value: this.expr(p.value), ...this.span(p) }
            : { type: 'SpreadElement', argument: this.expr(p), ...this.span(p) }
        ),
        ...this.span(n, { keyword: n instanceof P.KeywordHashNode }),
      }
    }
    if (n instanceof P.ReturnNode) {
      const items = n.arguments_?.arguments_ ?? []
      return {
        type: 'ReturnStatement',
        argument:
          items.length === 0
            ? null
            : items.length === 1
              ? this.expr(items[0])
              : { type: 'TupleExpression', elements: items.map((x) => this.expr(x)), ...span },
        isYield: false,
        ...span,
      }
    }
    if (n instanceof P.ArrayNode)
      return { type: 'TupleExpression', elements: n.elements.map((x) => this.expr(x)), ...span }
    if (n instanceof P.IfNode || n instanceof P.UnlessNode) {
      const alt = n instanceof P.IfNode ? n.subsequent : n.elseClause
      const empty: Literal = { type: 'Literal', value: null, literalType: 'null', ...span }
      const yes = n.statements ? this.expr(n.statements) : empty,
        no = alt ? this.expr(alt) : empty
      return {
        type: 'ConditionalExpression',
        test: this.expr(n.predicate),
        consequent: n instanceof P.IfNode ? yes : no,
        alternative: n instanceof P.IfNode ? no : yes,
        ...span,
      }
    }
    // Preserve nested calls and locations even for syntax without an exact UAST counterpart.
    return {
      type: 'Sequence',
      expressions: n.compactChildNodes().map((c) => this.statement(c)),
      ...this.span(n, { rubyKind: n.constructor.name }),
    }
  }
  build(root: P.ProgramNode): RubyCompileUnit {
    return {
      type: 'CompileUnit',
      language: 'ruby',
      languageVersion: '3.4',
      version,
      uri: this.sourcefile,
      body: this.body(root.statements),
      ...this.span(root),
    }
  }
}
export function parseSingleFile(code: string, options: { sourcefile?: string } = {}): RubyCompileUnit {
  const sourcefile = options.sourcefile ?? ''
  const bytes = Buffer.from(code)
  const result = parsePrism((parser ??= load()), bytes, { filepath: sourcefile, version: '3.4.0' })
  if (result.errors.length) throw new SyntaxError(result.errors[0].message)
  return new Builder(bytes, sourcefile).build(result.value)
}
