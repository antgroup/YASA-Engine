# Analyzer switch selection and union construction

This change fixes constant switch selection and constructor dispatch in
`src/engine/analyzer/common/analyzer.ts`. It adds
`test/common/test-analyzer-switch-and-union-new.ts`; checker registries, rules,
interfaces, utilities, and language-specific analyzers are unchanged.

## Root causes and behavior

The constant switch fast path accepted the first default while searching for an
explicit match. A leading default therefore hid a matching case. It also compared
case ASTs without evaluating constant identifiers. Java's parser represents a
default with a `Noop` test, which the original fast path did not recognize; a Java
switch with no matching case could skip default entirely.

The corrected search remembers default and evaluates explicit tests in order.
It recognizes scalar `Literal` values and evaluated `primitive` values, including
`raw_value`, without treating object-valued wrappers or unresolved primitives as
constants. Matching uses strict equality, preserving the base analyzer's existing
comparison policy. A tainted primitive represents unknown input and retains the
conservative path. An unknown case before a definite match also retains the
existing fork over all bodies. Case tests after a definite match are not evaluated.
An empty dynamic switch returns `UndefinedValue` without merging absent states.

Constructor dispatch previously dereferenced a missing callee and selected only
element zero of a union. It now evaluates arguments once, traverses nested unions
iteratively, skips repeated identities and cycles, and rejects missing AST bindings
and non-constructor sentinel/primitive values. A symbolic library constructor with
an AST binding and no `fdef` still follows the existing `buildNewObject` path.
Each candidate gets its own call information, constructor execution, and
`checkAtNewExprAfter` invocation. No candidates produce `UndefinedValue`; one result
is returned directly; multiple results are retained in a `UnionValue`.

Constructor alternatives also fork and merge memory state. The existing function
call implementation resets `brs`, which otherwise lets a later safe constructor
overwrite an earlier tainted assignment. A flag on the alternative states keeps
their branch path through constructor and nested function calls. Ordinary calls
retain the previous reset behavior. CLI tests check a shared variable written
through a nested helper as well as constructor sinks and returned object fields,
in both candidate orders.

This change retains the existing switch-body and fall-through model. Go has a
separate constructor override that reads `fclos.fdef`, and PHP has a separate
switch override. Those overrides are outside this patch. The cross-language CLI
verification uses Java, which exercises the base switch implementation.

| Scenario                                            | Original analyzer                               | Corrected analyzer                                                      |
| --------------------------------------------------- | ----------------------------------------------- | ----------------------------------------------------------------------- |
| Literal match after a leading default               | Executes default; misses matching sink          | Executes matching case; excludes default sink                           |
| Leading default, no matching case                   | Executes default for absent-test representation | Executes default for absent-test and Java `Noop` representations        |
| Evaluated constant case identifier                  | Can miss match and execute default              | Selects evaluated scalar match                                          |
| Dynamic discriminant                                | Forks over all bodies                           | Same conservative behavior                                              |
| Earlier unknown case test                           | Can suppress possible bodies                    | Preserves conservative forks                                            |
| Empty dynamic switch                                | Can throw while merging absent states           | Returns `UndefinedValue`                                                |
| Constructors `[SafeCtor, VulnCtor]`                 | Executes only safe constructor                  | Preserves both constructors, hooks, object taint, and writes            |
| Constructors `[VulnCtor, SafeCtor]`                 | Executes only vulnerable constructor            | Preserves both constructors and merges writes without overwriting taint |
| Null, undefined, missing AST, or empty union callee | Several representations throw `TypeError`       | Returns `UndefinedValue`; argument evaluation is retained               |
| Nested, repeated, or cyclic union entries           | Does not dispatch all valid entries             | Visits each valid identity once and terminates                          |
| Symbolic library constructor without `fdef`         | Builds an object                                | Retains library construction                                            |

## Reproducible regression evidence

Validation ran on Windows with Node.js `v26.13.1`, using baseline
`eb812a9abfc8faf6fdb41627f3519aa7ce126201` and branch
`fix/analyzer-switch-default-and-union-new` on 2026-12-28.
Full local logs and generated CLI inputs, rule files, reports, and command lines
are under the gitignored directory `logs/pr67-validation-artifacts`.

The same regression suite was run against the original analyzer and the corrected
analyzer. The original source was saved before editing; the before run restored
that exact source temporarily and restored the corrected source in `finally`.
The committed test assertions and CLI fixtures were identical in the two runs.

```text
regression-before.log
  17 passing (30s)
  30 failing
  Exit: 1
  Elapsed: 32713 ms

regression-after.log
  47 passing (34s)
  Exit: 0
  Elapsed: 37068 ms
```

The suite contains 30 targeted analyzer checks and 17 CLI assertions. CLI runs
launch `node --require tsx/cjs src/main.ts` in separate processes, parse real `.js`,
`.ts`, and `.java` files, and inspect emitted SARIF `sinkInfo.sinkRule` values.
They check inactive-branch exclusion, fallback execution, dynamic forks, evaluated
case identifiers, both constructor orders, returned field taint, nested constructor
side effects, and continued scanning after an unresolved constructor. Empty union
and null/undefined callee representations are exercised directly at the analyzer
boundary. CLI process exit and nonempty scan results are asserted.

Mocha was invoked programmatically with `node --require tsx/cjs`. The local runner
used this code:

```javascript
const Mocha = require('mocha')
const mocha = new Mocha({ timeout: 600000, reporter: 'spec' })
for (const file of process.argv.slice(2)) mocha.addFile(file)
mocha.run((failures) => process.exit(failures ? 1 : 0))
```

With that runner saved under the artifacts directory, the new suite command is:

```text
node --require tsx/cjs logs/pr67-validation-artifacts/run-mocha.cjs test/common/test-analyzer-switch-and-union-new.ts
```

Both required type checks completed successfully:

```text
tsc.log
  npx tsc --noEmit
  Exit: 0
  Elapsed: 10210 ms

tsc-change-impact.log
  npx tsc -p tsconfig.change-impact.json --noEmit
  Exit: 0
  Elapsed: 10228 ms
```

Whole-file Prettier checking of `analyzer.ts` already fails on the original
baseline (`prettier-analyzer-before.log`, exit 1). Unrelated formatting is preserved.
The edited methods were formatted and checked as standalone class fragments
(`prettier-edited-methods.log`, exit 0); the test suite also passes
`npx prettier --check` (`prettier-tests.log`, exit 0).

## Existing suites and baseline comparison

Every applicable TypeScript test file in `test/javascript`, `test/java`,
`test/php`, `test/rules-basic-handler`, and `test/callargs`, plus the root common
test files, was run in its own programmatic Mocha process. The Go and Python
directories were also checked. Benchmark preparation scripts were excluded.
JavaScript and Java benchmark fixtures were copied into this worktree from the
available baseline fixtures and local XAST checkout; PHP fixtures were obtained
from the repository and branch specified by `prepare-php-benchmark.ts`.
Long Windows paths were handled in the isolated fixture copies.

The following are the actual after-run counts, not an all-green claim:

| Existing group | Files loaded | Passing | Failing assertions/hooks |
| --- | ---: | ---: | ---: |
| JavaScript | 4 | 411 | 1 |
| Java | 11 | 35 | 213 |
| PHP | 2 | 8 | 266 |
| Rules/basic handlers | 15 | 144 | 16 |
| Call arguments | 3 | 116 | 0 |
| Root common tests | 11 | 81 | 6 |
| Go | 6 | 57 | 6 |
| Python | 8 | 27 | 16 |
| Total | 60 | 879 | 524 |

One Python file additionally fails during loading because `uast4py` is missing,
before Mocha can register its tests. The optional Java real-project suite and
unavailable Go/Python benchmark suites register no tests; their zero exit codes
are not counted as benchmark coverage. The existing JavaScript benchmark actually
executes and passes all 383 checks.

Every unsuccessful existing file was rerun with the exact original analyzer
source supplied through a process-local read hook. The hook changes no worktree
files. A separate control test reproduces the original switch failure under this
loader (`baseline-loader-control.log`). Passing/failing counts and the complete
sorted failing test titles match between original and corrected runs for every
unsuccessful file. The Python load error is also identical. Consequently, these
runs show **zero additional failing cases**, while the existing failures remain.

The remaining failures include the Windows `EPERM` symlink test, Java/PHP benchmark
expectation mismatches in this fixture layout, existing taint/entrypoint/map
assertions, the missing `better-sqlite3` native binding, missing parser runtime
binaries, and existing memory-guard/provenance assertions. They are reproduced
with the original source and are not repaired or hidden by this patch.

Exact run artifacts:

```text
existing-js-java-php.log
  17 files; 454 passing; 480 failing; Exit: 1
  Elapsed: 221611 ms
existing-common.log
  29 files; 341 passing; 22 failing; Exit: 1
  Elapsed: 99117 ms
existing-go-python.log
  14 files; 84 passing; 22 failing; one load error; Exit: 1
  Elapsed: 54457 ms
baseline-common-comparison.log
  All six unsuccessful files reproduce their baseline counts; Exit: 0
  Elapsed: 30848 ms
baseline-language-comparison.log
  All six unsuccessful files reproduce their baseline counts and failure titles; Exit: 0
  Elapsed: 98291 ms
baseline-go-python-comparison.log
  All five unsuccessful files reproduce their baseline outcomes and failure titles; Exit: 0
  Elapsed: 20364 ms
validation-summary.json
  files: 60
  passing: 879
  failing: 524
  zeroAdditionalFailures: true
```

The three `existing-*-summary.json` files list each test path, process exit code,
case counts, elapsed time, and its complete log filename. Each failing log has a
corresponding `baseline-existing-*.log`; `validation-summary.json` records their
case-title comparisons. Raw logs, CLI projects, and copied fixtures remain
gitignored.

Before committing, the temporary `node_modules` junction and top-level `report/`
are removed. The delivery patch contains only the analyzer, new regression
suite, and this guide. The exported format-patch is checked with
`git apply --check --index` against `worktrees/baseline`; delivery SHA and push
verification are recorded in `PR67_DESCRIPTION.md`.
