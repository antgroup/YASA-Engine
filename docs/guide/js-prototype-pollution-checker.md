# JavaScript/TypeScript prototype pollution checker

This optional checker reports potential CWE-1321 flows through dynamic property
traversal and configured deep-merge/path-set calls. It targets the new-checker
category described in the contest specification; scoring is determined upstream.

```sh
yasa2 --sourcePath ./src --language javascript \
  --checkerPackIds taint-flow-js-prototype-pollution \
  --ruleConfigFile resource/example-rule-config/rule_config_js_prototype_pollution.json \
  --report ./report --workerCount 1
```

From a checkout, use `node -r tsx/cjs src/main.ts` in place of `yasa2`.
The checker ID is `taint_flow_js_prototype_pollution`. Existing JavaScript packs
are unchanged. To combine packs, provide a comma-separated pack list and rule
blocks for the selected checkers.

## Entrypoints and sources

The checker reuses `JsTaintChecker`'s custom, callgraph-boundary, and file entries,
scoped identifier sources, member sources, and call-return rules. It also collects
exported utility functions, HTTP registration callbacks, and exported public class
methods so that library functions and Egg-style controllers are analyzed.
Exported utilities' parameters represent externally supplied library inputs;
registration callbacks seed their first parameter. Method bodies use configured
Egg request properties rather than marking an entire controller as input.

The example source rules cover `req.body`, `req.query`, `req.params`, common
`ctx`/`this.ctx` request properties, and `JSON.parse` returns. Treating every
`JSON.parse` return as external is a conservative configurable policy, including
when its input is a literal. Remove that return-source rule when all JSON inputs
already carry an appropriate source label. `ONLY_CUSTOM` disables automatic public
boundary seeding and collection; custom file/function entries and source scopes
still work. `SELF_COLLECT` omits custom entries.

## Assignment and call sinks

An assignment must write through a computed UAST `MemberAccess` and have actual
symbolic source evidence. Two computed keys in a nested chain must both be tainted.
A single computed write qualifies only with preceding dynamic-property traversal
or a recursive merge that passes the target's computed member to itself.
`Object.keys(source)`, `for-in` keys, and split-path array keys inherit the original
source trace. A tainted right-hand side by itself and a one-level cache write are
clean controls. Evidence is emitted through the standard taint/SARIF pipeline.
File entries keep SOURCE/SINK validation while allowing their empty function stack.

Example `FuncCallTaintSink` rules cover `lodash`/`_` `merge`, `defaultsDeep`, `set`,
`mergeWith`, `deepmerge`, and deep-mode `extend(true, target, source, ...)`.
Merge source arguments start after the target; the path of `set` is the relevant
argument, so a fixed safe path with a tainted value is not reported. Imports can
use aliases. A library name is a risk model, not proof that the installed release
is vulnerable; inspect the dependency version and its implementation.

## Guards and safe targets

Syntax evidence recognizes a dominating early return/throw/continue rejecting all
three keys `__proto__`, `constructor`, and `prototype`; equivalent safe branch
comparisons; a constant safe allowlist or complete denylist with `includes`; and
`Object.hasOwn` / `Object.prototype.hasOwnProperty.call` guards on the relevant
object/key. Guard checks apply at the traversal and write locations. An unrelated
key, a guard after a sink, or an incomplete denylist does not suppress a finding.

Targets initialized with `Object.create(null)`, Map/Set variants, and constant
aliases of those targets are excluded. Reassigned aliases are not presumed safe.
These are the stated target conventions, not a general proof that an arbitrary
nested object has a null prototype or that custom guards are sufficient.

## Verification and limits

Run `tsc --noEmit` and `test/javascript/test-js-prototype-pollution.ts` with Mocha
and `tsx/cjs`. All test source is parsed as static data and never executed.
Positive integration checks verify real SARIF source and sink endpoints; negative
checks assert zero findings in `scan_summary.json`.

The syntax model uses Babel bindings/locations alongside the UAST evaluator.
Registration callbacks are collected conservatively by conventional HTTP method
names; this is not a complete Express receiver-origin proof. Computed registrations,
custom wrappers, dynamic key-validation libraries, reflective writes, custom
collection classes, complex alias/reassignment flows, and arbitrary guard logic
are outside this model. Sanitization is local syntax evidence, not a general CFG
or security proof. The clean integration controls establish their exact cases;
they do not establish zero false positives for every hardened application.
