# JavaScript and TypeScript control flow in finally

Use `js_unsafe_finally` to find explicit `return`, `throw`, `break` and `continue` statements that can replace a pending exit from a `try` or `catch` block. The checker walks each parsed file, including functions that have no configured entry point.

## Example

Save the following as `sample/resolve.ts`.

```ts
export function resolveJob(ok: boolean) {
  try {
    if (ok) return 'done'
    throw new Error('invalid state')
  } finally {
    return 'closed'
  }
}
```

Run from the repository root with YASA's dependencies installed.

```sh
node --require tsx/cjs src/main.ts --language javascript --analyzer JavaScriptAnalyzer --sourcePath ./sample --checkerIds js_unsafe_finally --report ./report
```

The finding in `report/quality.json` points to the return on line 6. It replaces both the successful return on line 3 and the exception on line 4. Move the unconditional return out of the cleanup block if those outcomes should reach the caller.

## Reading a finding

- `kind`, `start` and the optional `label` identify the escaping statement.
- `tryStart` and `finallyStart` identify the associated try statement and the opening brace of the innermost finally block crossed.
- `pendingExits` lists candidate explicit exits from the protected code. A call can also throw implicitly, so this list may be empty.

The checker resolves local jump targets, nested exception handlers and function boundaries. It ignores generator suspension. A nested finally that always transfers control through a direct jump or both arms of an if statement stops propagation of earlier exits. The analysis is structural and does not prove that a branch is reachable or that two conditions can hold together.

Run the focused tests with `node node_modules/mocha/bin/mocha --require tsx/cjs test/javascript/test-unsafe-finally.ts`.
