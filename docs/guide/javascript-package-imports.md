# Local JavaScript package imports

When a JavaScript project uses a private package specifier, the call graph can now
link the call to a scanned file. The plain `JavaScriptAnalyzer` reads the nearest
`package.json` at or above the importer, stopping at the scan root.

## Try it

Put these files in a directory named `example`.

`package.json`

```json
{
  "imports": {
    "#greeting": { "import": "./greeting.mjs", "require": "./formal.cjs" },
    "#words/*": "./words/*.mjs"
  }
}
```

| File             | Contents                                                                                                               |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `main.mjs`       | `import { greet } from '#greeting'; import { word } from '#words/name'; function run() { return greet(word()) } run()` |
| `greeting.mjs`   | `export function greet(name) { return 'Hi ' + name }`                                                                  |
| `words/name.mjs` | `export function word() { return 'Ada' }`                                                                              |
| `formal.cjs`     | `exports.formal = function formal() { return 'Good day' }`                                                             |
| `index.cjs`      | `const { formal } = require('#greeting'); function welcome() { return formal() } welcome()`                            |

From a source checkout with dependencies installed, run the following command.
Use a fresh report directory.

```sh
node -r tsx/cjs src/main.ts --sourcePath example --language javascript \
  --analyzer JavaScriptAnalyzer --dumpAllCG --report example-report
```

Follow the edges in `example-report/callgraph.json`. The targets of calls from
`run` should have definitions in `greeting.mjs` and `words/name.mjs`. The target of
the call from `welcome` should have a definition in `formal.cjs`.

## Resolution rules

- Only literal `#` specifiers in a project scan are considered. Each nested package
  has its own scope, even if its manifest omits `imports`.
- Exact keys win over a pattern with a single star. Patterns favor the longest
  prefix, then the longest key. A matching null target blocks a broader pattern.
- Matching conditions are evaluated in declaration order. This analysis models
  `node`, `import` or `require` according to the syntax, and `default`. Other conditions
  are inactive, so runtime-specific settings can give different results.
- A local target must begin with `./` and point to an already parsed file. The
  analyzer reuses its AST and module cache, including in cycles. The resolver
  does not guess file extensions or load more dependencies.
- External packages, redirects to other aliases, arrays, percent escapes, query
  strings, linked files and computed specifiers are outside this subset. If the
  selection fails, YASA retains its existing module fallback. Single-file scans
  and the Egg analyzer's separate TypeScript path resolution are unchanged.
