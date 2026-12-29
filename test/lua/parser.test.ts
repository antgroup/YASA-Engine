import { strict as assert } from 'node:assert'
import { describe, it } from 'mocha'
import { traverseFast } from '@ant-yasa/uast-spec'
import { parseSingleFile } from '../../src/engine/parser/lua/lua-ast-builder'

describe('Lua 5.3 UAST', () => {
  it('handles file headers and hexadecimal fractions without rewriting string contents or positions', () => {
    const line = "return 0X.Fp+4, 0x.8, '0x.8', [[0x.1]], next() -- 0x.F"
    const [ret] = parseSingleFile('# Lua input\n' + line).body
    assert.ok(ret.type === 'ReturnStatement' && ret.argument?.type === 'TupleExpression')
    const fields = ret.argument.elements
    assert.deepEqual(
      fields.slice(0, 4).map((el) => el.type === 'Literal' && el.value),
      [15, 0.5, '0x.8', '0x.1']
    )
    assert.equal(fields[0]._meta.raw, '0X.Fp+4')
    assert.deepEqual(fields[4].loc.start, { line: 2, column: line.indexOf('next') + 1 })
    assert.throws(() => parseSingleFile('return 0x.p2'), SyntaxError)
  })

  it('keeps simultaneous bindings, indexed writes and multiple return values together', () => {
    const unit = parseSingleFile('local a, b = 1, 2; a, t[b] = b, a; return a, t.b', { sourcefile: 'pair.lua' })
    assert.equal(unit.language, 'lua')
    assert.equal(unit.languageVersion, '5.3')
    const [decl, swap, ret] = unit.body
    assert.ok(decl.type === 'VariableDeclaration' && decl.id.type === 'TupleExpression')
    assert.deepEqual(
      decl.id.elements.map((el) => el.name),
      ['a', 'b']
    )
    assert.ok(decl.init?.type === 'TupleExpression')
    assert.ok(swap.type === 'AssignmentExpression' && swap.left.type === 'TupleExpression')
    assert.ok(swap.right.type === 'TupleExpression')
    assert.deepEqual(
      swap.right.elements.map((el) => el.name),
      ['b', 'a']
    )
    const field = swap.left.elements[1]
    assert.ok(field.type === 'MemberAccess' && field.computed)
    assert.ok(ret.type === 'ReturnStatement' && ret.argument?.type === 'TupleExpression')
    const read = ret.argument.elements[1]
    assert.ok(read.type === 'MemberAccess' && !read.computed)
    assert.equal(read.loc.sourcefile, 'pair.lua')
  })

  it('distinguishes methods, local functions, closures and shorthand calls', () => {
    const [fn, method, call, shorthand] = parseSingleFile(`local function make() return function(x) return x end end
function M.api:write(key, ...) self[key] = ... end
M.api:write 'name'
make{}`).body
    assert.ok(fn.type === 'FunctionDefinition' && fn.body.type === 'ScopedStatement')
    assert.deepEqual(fn.modifiers, ['local'])
    const returned = fn.body.body[0]
    assert.ok(returned.type === 'ReturnStatement' && returned.argument?.type === 'FunctionDefinition')
    assert.equal(returned.argument.id, null)
    assert.ok(method.type === 'FunctionDefinition' && method.id?.type === 'MemberAccess')
    assert.equal(method.id.name, 'M.api:write')
    assert.deepEqual(
      method.parameters.map((p) => p.id.name),
      ['self', 'key', '...']
    )
    assert.ok(method.parameters[2].variableParam)
    assert.ok(call.type === 'ExpressionStatement' && call.expression.type === 'CallExpression')
    assert.ok(call.expression.callee._meta.luaMethod)
    assert.deepEqual(
      call.expression.arguments.map((arg) => arg.type),
      ['Literal']
    )
    assert.ok(shorthand.type === 'ExpressionStatement' && shorthand.expression.type === 'CallExpression')
    assert.equal(shorthand.expression.arguments[0].type, 'ObjectExpression')
  })

  it('preserves value adjustment without treating outer calls or comments as parentheses', () => {
    const [first, second, plain, grouped, ret] = parseSingleFile(`local a,b = (pair())
a,b = pair()
send(pair() -- a closing ) in a comment
)
send((pair()))
return (...)`).body
    assert.ok(first.type === 'VariableDeclaration' && first.init?._meta.luaSingle)
    assert.ok(second.type === 'AssignmentExpression' && !second.right._meta.luaSingle)
    assert.ok(plain.type === 'ExpressionStatement' && plain.expression.type === 'CallExpression')
    assert.ok(!plain.expression.arguments[0]._meta.luaSingle)
    assert.ok(grouped.type === 'ExpressionStatement' && grouped.expression.type === 'CallExpression')
    assert.ok(grouped.expression.arguments[0]._meta.luaSingle)
    assert.ok(ret.type === 'ReturnStatement' && ret.argument?._meta.luaSingle)
  })

  it('decodes UTF-8, escapes, byte strings and long strings without shifting source columns', () => {
    const code = "local msg = '你好🌙'; emit(msg)\r\nreturn '\\x61\\n\\u{1F642}', '\\255', [=[\r\n一\r\n二]=]"
    const [msg, call, ret] = parseSingleFile(code).body
    assert.ok(msg.type === 'VariableDeclaration' && msg.init?.type === 'Literal')
    assert.equal(msg.init.value, '你好🌙')
    assert.equal(call.loc.start.column, code.indexOf('emit') + 1)
    assert.ok(ret.type === 'ReturnStatement' && ret.argument?.type === 'TupleExpression')
    const fields = ret.argument.elements
    assert.deepEqual(
      fields.map((el) => el.type === 'Literal' && el.value),
      ['a\n🙂', '\xff', '一\n二']
    )
    assert.equal(fields[1]._meta.luaBytes, true)
    assert.deepEqual(fields[2].loc.end, { line: 4, column: 5 })
  })

  it('exposes loop bodies, labels, elseif branches and operators to the UAST visitor', () => {
    const unit = parseSingleFile(`\uFEFF#!/usr/bin/env lua
::start::
for i = 10, 1, -1 do if i == 2 then break elseif i > 2 then emit(i) else do emit(0) end end end
for k, v in pairs(rows) do emit(k .. v) end
while ready do step() end
repeat count = count // 2 until count <= 1
if retry then goto start end`)
    const [label, numeric, generic, , repeat] = unit.body
    assert.ok(label.type === 'LabeledStatement' && !label._meta.luaGoto)
    assert.ok(numeric.type === 'RangeStatement' && numeric._meta.luaNumeric)
    assert.ok(numeric.right.type === 'TupleExpression' && numeric.right.elements.length === 3)
    assert.ok(generic.type === 'RangeStatement' && generic.right.type === 'CallExpression')
    assert.ok(repeat.type === 'WhileStatement' && repeat.isPostTest && repeat.test.type === 'UnaryExpression')
    assert.equal(repeat.test.operator, '!')
    const nodes: string[] = []
    const operators: string[] = []
    for (const stmt of unit.body) {
      traverseFast(stmt, (node) => {
        nodes.push(node.type)
        if (node._meta.luaOperator) operators.push(node._meta.luaOperator)
      })
    }
    assert.equal(nodes.filter((type) => type === 'IfStatement').length, 3)
    assert.equal(nodes.filter((type) => type === 'CallExpression').length, 5)
    assert.deepEqual(operators, ['-', '..', '//'])
  })

  it('rejects broken chunks and parses the next file independently', () => {
    assert.throws(() => parseSingleFile('local missing ='), SyntaxError)
    assert.deepEqual(parseSingleFile('--[[ nothing to run ]]').body, [])
  })
})
