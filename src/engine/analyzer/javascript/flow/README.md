# Function flow for JavaScript and TypeScript

Use `--dumpFunctionFlow` to inspect control flow and local definitions inside each function in a single source file. This mode uses the JS/TS UAST parser directly. It requires a JSON output file and runs without a checker or a database.

## Example

Save the following as `subtotal.ts`.

```ts
export function subtotal(prices: number[], discount: number) {
  let total = 0
  for (let i = 0; i < prices.length; i++) {
    if (prices[i] < 0) continue
    total += prices[i]
  }
  if (discount > 0) total -= discount
  return total
}
```

Run from the YASA-Engine root with the project dependencies installed.

```sh
node --require tsx/cjs src/main.ts --sourcePath subtotal.ts --dumpFunctionFlow --report reports/subtotal.json
```

The `continue` on line 4 jumps to the update `i++` on line 3. The return on line 8 has three possible definitions of `total`:

- Line 2 if no prices were added and no discount applied
- Line 5 if a price was added and no discount applied
- Line 7 if a discount applied

The update on line 5 can also receive its own previous value through the loop back edge.

## Reading the JSON

The report contains the input `file` and a `functions` array. Each function has a name and a UAST source location. Nested functions have separate graphs. Block IDs and instruction IDs are local to the function. Look them up by `id`, since unreachable instructions may leave gaps.

| Field | Meaning |
| --- | --- |
| `entry`, `exit` | Entry and exit block IDs |
| `blocks` | Basic blocks with ordered instruction IDs in `nodes` |
| `controlEdges` | Block-to-block edges with `from`, `to` and `kind` (next, true, false, back, break, continue, return or throw) |
| `nodes` | Instructions with UAST `type`, `role`, `loc`, local `reads` and possible `writes` |
| `dataEdges` | Definition-to-use edges with `from` and `to` instruction IDs and the `variable` read |
| `unsupported` | Locations of control statements treated as opaque fallthrough instructions |

Locations use the JS/TS UAST's one-based lines and columns with an exclusive end. Lowered constructs such as destructured parameters and `for...of` may include parser-generated temporary bindings.

## Analysis boundaries

- The CFG models statement-level branches, switch fallthrough, loops and explicit exits. Expressions stay inside their instruction. Conditional and short-circuit expression writes preserve earlier possible definitions. Branch conditions are not evaluated.
- Reaching definitions are computed to a fixed point for parameters, locals and static dotted paths such as `item.price`. Replacing `item` invalidates previous field definitions. Computed keys contribute reads, but the analysis does not resolve dynamic field names, aliases, captured variables or the effects of called functions.
- `try` statements and labeled control flow are reported in `unsupported`. The enclosing graph is partial in those cases. Implicit exceptions are not modeled.

Run the tests with `npx mocha --require tsx/cjs test/javascript/test-function-flow.ts`.
