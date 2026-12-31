import { strict as assert } from 'node:assert'
import { describe, it } from 'mocha'
import { LuaFlow } from '../../src/engine/analyzer/lua/lua-flow'
import { parseSingleFile } from '../../src/engine/parser/lua/lua-ast-builder'

// Compare definitions, not names: a shadowed function can have exactly the same spelling.
function targets(code: string, imports: Record<string, string> = {}) {
  const flow = new LuaFlow(3)
  for (const [sourcefile, input] of Object.entries({ 'main.lua': code, ...imports })) {
    flow.addModule(sourcefile, parseSingleFile(input, { sourcefile }))
  }
  flow.solve()
  return flow.calls.map(({ site, targets }) => [
    site.loc.start.line,
    ...Array.from(targets, (fn) => fn.node.loc.start.line).sort((a, b) => a - b),
  ])
}

describe('Lua function and module resolution', () => {
  it('binds locals after their initializers, swaps simultaneously and restores block scope', () => {
    assert.deepEqual(
      targets(`local function f() end
local function g() end
do
  local f = f
  local g = g
  f,g = g,f
  f()
  g()
end
f()
g()`),
      [
        [7, 2],
        [8, 1],
        [10, 1],
        [11, 2],
      ]
    )
  })

  it('distinguishes a recursive local function from an initializer using the outer binding', () => {
    assert.deepEqual(
      targets(`local function f() f() end
local f = function() f() end
f()`),
      [
        [1, 1],
        [2, 1],
        [3, 2],
      ]
    )
  })

  it('propagates later assignments through captured upvalues and returns callbacks', () => {
    assert.deepEqual(
      targets(`local cb
local function wrap()
  return function() cb() end
end
cb = function() end
local run = wrap()
run()`),
      [
        [3, 5],
        [6, 2],
        [7, 3],
      ]
    )
  })

  it('expands only the last unparenthesized result, including forwarded varargs', () => {
    assert.deepEqual(
      targets(`local function first() end
local function second() end
local function many(...) return ... end
local a,b = many(first,second)
local c,d = (many(first,second))
a()
b()
c()
d()`),
      [[4, 3], [5, 3], [6, 1], [7, 2], [8, 1], [9]]
    )
  })

  it('propagates an __index table and the receiver of a colon call', () => {
    assert.deepEqual(
      targets(`local methods = {}
function methods:run() self.callback() end
local function work() end
local inst = setmetatable({callback = work}, {__index=methods})
inst:run()`),
      [[2, 3], [4], [5, 2]]
    )
  })

  it('selects table entries by key type and joins possible callees', () => {
    assert.deepEqual(
      targets(`local function a() end
local function b() end
local t = { a, ["1"]=b }
t[1]()
t["1"]()
local chosen = flag and a or b
chosen()`),
      [
        [4, 1],
        [5, 2],
        [7, 1, 2],
      ]
    )
  })

  it('prioritizes a module file over init.lua and respects a shadowed require', () => {
    assert.deepEqual(
      targets(
        `local go = require "jobs"
go()
local function require(name) return function() end end
local other = require "jobs"
other()`,
        { 'jobs.lua': '\nreturn function() end', 'jobs/init.lua': 'return function() end' }
      ),
      [[1], [2, 2], [4, 3], [5, 3]]
    )
  })

  it('resolves self in exported methods even without a local caller', () => {
    assert.deepEqual(
      targets(`local api = {}
function api:start() self:ready() end
function api:ready() end
return api`),
      [[2, 3]]
    )
  })

  it('preserves multiple candidate definitions for an exported name', () => {
    const flow = new LuaFlow(1)
    const module = flow.addModule(
      'api.lua',
      parseSingleFile(`local function a() end
local function b() end
return { run = flag and a or b }`)
    )
    flow.solve()
    assert.deepEqual(
      flow
        .exportsOf(module)
        .map(([name, proc]) => [name, proc.node.loc.start.line])
        .sort(),
      [
        ['run', 1],
        ['run', 2],
      ]
    )
  })

  it('terminates cyclic imports and resolves the reachable methods', () => {
    assert.deepEqual(
      targets(
        `local a = require 'b'
local function run() a.work() end
return {run = run}`,
        {
          'b.lua': `local b = require 'main'

local function work() b.run() end
return {work=work}`,
        }
      ),
      [[1], [2, 3], [1], [3, 2]]
    )
  })
})
