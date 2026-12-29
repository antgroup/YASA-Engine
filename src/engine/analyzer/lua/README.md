# Lua 5.3 analysis

The Lua front end parses UTF-8 `.lua` files with [luaparse](https://github.com/fstirlitz/luaparse) and translates the syntax to YASA UAST. It requires no Lua interpreter. The analyzer never executes a chunk or loads a host module.

## Run an example

Save these two files under `sample/` in the repository root.

`sample/lib/jobs/init.lua`

```lua
local M = {}
local function upper(text)
  return string.upper(text)
end
function M:render(s)
  return upper(s)
end
function M:run(f, name)
  return f(self:render(name))
end
return M
```

`sample/main.lua`

```lua
local jobs = require "lib.jobs"
local function log(s) print(s) end
local function pair() return jobs, log end
local a, b = pair()
local run = a.run
run(a,b,"weekly")
local duplicate = { key = 1, ["key"] = 2 }
```

With the repository dependencies installed, run the following commands from the root.

```sh
node --require tsx/cjs src/main.ts --sourcePath sample/main.lua --dumpAST --report main.json
node --require tsx/cjs src/main.ts --sourcePath sample --language lua --dumpEntrypoint --report entries
node --require tsx/cjs src/main.ts --sourcePath sample --language lua --checkerIds lua_duplicate_table_key --dumpAllCG --report results
npm run test-lua
```

* `main.json` contains a Lua `CompileUnit` with source spans. A single file is recognized by extension. For a directory, use `--language lua` or `--analyzer LuaAnalyzer`.
* `entries/entrypoints.json` lists two chunks and the exported methods `render` and `run`. Run entry point collection separately because the engine skips interpretation in this mode.
* `results/callgraph.json` links line 6 of `main.lua` to `M:run` at line 8 of `init.lua`. The two calls on line 9 resolve to `M:render` in that module and `log` in the caller. Inspect `callSite.loc` and the target node's `funcDef.loc` to distinguish call sites from definitions. External calls such as `print` have no local definition.
* `results/quality.json` reports one duplicate key on line 7. The default Lua checker compares static keys inside each constructor independently. List fields receive indices starting at 1. It skips unknown keys and an expanding final list expression that might supply no values.

## How resolution works

The parser preserves local declarations, simultaneous assignments, multiple returns, implicit method receivers and the single-result effect of parentheses. Lua-specific details such as the original operator for `..` and `//` are kept in `_meta`. The engine's current UAST dependency has a closed language union, so the front end defines a local `LuaCompileUnit` type.

The analyzer indexes the parsed files before resolving `require("a.b")` against `a/b.lua` and then `a/b/init.lua` in the analysis root. It propagates possible values through lexical bindings, table fields, arguments, return positions and captured variables until no new targets appear. The same mechanism handles table-valued `__index` and cyclic imports. Lua functions are analyzed even when their callers are outside the project.

The graph is context-insensitive. Alternative branches, repeated table writes and different invocations may contribute multiple targets. The analyzer models neither runtime search paths nor native modules, dynamic code loading, function-valued metamethods or `goto` control-flow edges. Lua 5.4-only syntax is outside the grammar.
