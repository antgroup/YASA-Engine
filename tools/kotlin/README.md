# Kotlin/JVM prototype

The baseline lockfile can build non-Kotlin frontends without the companion change. Kotlin parsing checks the installed LANGUAGE_KEYS before starting the compiler. For Kotlin analysis, follow the paired installation below.

Use isolated checkouts of YASA-Engine and YASA-UAST (0cf8089 with the corresponding Kotlin change). Tested on Linux x64, JDK 17, Node 22.22.2, npm, bash, tar, curl and sha256sum. Build the UAST package from its checked-in generated sources. The repository's full generator also rewrites unrelated metadata, so review its diff before committing any regenerated files.

From the engine root, with the UAST checkout at ../spec and an empty node_modules path, run the following in bash. Dependency resolution uses a temporary manifest so the engine lockfile and installed package contents stay untouched. The Linux esbuild package compensates for an optional dependency missing from this baseline's lockfile.

```bash
set -eu
root=$PWD
test ! -e node_modules
tmp=$(mktemp -d "$root/.kotlin-install.XXXXXX")
(
  cd ../spec/specification
  npm install --ignore-scripts --legacy-peer-deps --no-audit --no-fund
  npm run build
  node test/kotlin.cjs
  node_modules/.bin/tsc --noEmit --skipLibCheck --target es2020 --module commonjs test/kotlin-types.ts
  npm pack --silent --pack-destination "$tmp"
)
cp package.json package-lock.json "$tmp/"
(
  cd "$tmp"
  npm install --package-lock-only --ignore-scripts --no-audit --no-fund ./ant-yasa-uast-spec-0.0.0.tgz @esbuild/linux-x64@0.27.5
  npm ci --ignore-scripts --no-audit --no-fund
)
mv "$tmp/node_modules" .
npm_config_nodedir="$(dirname "$(command -v node)")/.." npm rebuild better-sqlite3 --build-from-source --offline
bash tools/kotlin/setup.sh
npm run test-kotlin
node_modules/.bin/tsc
KOTLIN_TEST_DIST=1 npm run test-kotlin
node dist/main.js --sourcePath test/kotlin/oop --language kotlin --checkerIds kotlin_reachability --report "$tmp/demo"
```

The local package version 0.0.0 comes from the UAST source. For release, replace this workflow with a published spec dependency in package.json and its lockfile. Reinstalling the current engine dependencies alone does not enable Kotlin.

## Frontend selection and dependencies

Use Node 22 and a full JDK 17. JAVA_HOME takes precedence over the javac on PATH. The CLI does not invoke Gradle, Maven, project executables or annotation processors.

* `--kotlinFrontend auto` (default) uses K1 for Kotlin alone and K2 for a directory containing .kt and .java files. Choose fir for Kotlin 2.2 source semantics or k2 for JVM call projection. Explicit k1 rejects mixed inputs.
* `--kotlinClasspath <paths>` accepts JARs and class directories separated by the platform delimiter, in lookup order. Quote paths with spaces. Relative paths use the CLI working directory. No wildcards, automatic dependency resolution or plugin loading.
* JVM mode (k2, 2.2.21) compiles a single source set against the explicit classpath and Java sources. The JDK compiler resolves Java back to the resulting Kotlin classes with -proc:none. ASM reads class files from the disposable output directory. No application class is loaded by the analyzer. The JVM call projection preserves owner, descriptor, invocation kind and debug line. External callees remain boundaries. It includes generated code and bootstrap references. Virtual references identify declared targets, without runtime receiver expansion. JVM signatures use descriptor syntax. Synthetic main wrappers are excluded from roots.
* JVM mode exports a projection of declarations and calls, with no expression operands or source CFG. Its report explicitly marks path exploration unavailable. The quality rule uses K2 UNREACHABLE_CODE diagnostics for simple call names at the reported position. Java diagnostics are compiler errors only. K1 retains full source-mode checks.

## FIR and multi-module analysis

Select --kotlinFrontend fir for Kotlin or mixed source analysis with the pinned 2.2.21 compiler. The PSI-backed FIR pipeline supplies resolved symbols and CFG nodes (firOp, next, dead), including compiler-generated steps. K1 and FIR share source lowering, bounded path evaluation and checker output. Their instruction indices and external generic signatures can differ. The bridge depends on internal compiler APIs. Revalidate it before changing the compiler. No K1 fallback is attempted.

Use --kotlinBuild gradle or --kotlinBuild maven with a reactor directory. Auto selects FIR for Kotlin-only modules and JVM projection for mixed builds. K1 is single-module only. Production roots are src/main/kotlin and src/main/java. Each module receives separate class output and a classpath built from visible dependencies plus the explicit global classpath. Sources include module id, direct requirements and compile visibility. FIR also compiles dependency outputs for downstream modules.

Only literal Gradle includes and project references (api, implementation, compileOnly), or one Maven modules list with literal group/artifact dependencies (compile, provided) are modeled. Use distinct module coordinates and unique source symbols. Dynamic scripts, custom layouts, plugins, Gradle variants, Maven version mediation, profiles, exclusions and automatic artifact downloads are outside this subset. Unsupported declarations can be missed. Check the reported module graph before interpreting results.

After build-kotlin, run npm run test-kotlin-fir and npm run test-kotlin-modules. For trusted fixtures only, KOTLIN_ORACLE_FRONTEND=fir node test/kotlin/oracle.cjs compares predicted values with JVM execution.

## Mixed source mode and suspension

Use explicit --kotlinFrontend fir for bidirectional Java/Kotlin source values. Auto for mixed projects still selects k2 JVM projection. The source bridge compiles an isolated module for classpath resolution, then attributes Java with JavacTask (-proc:none) and Kotlin with FIR. Java bodies are lowered to the shared UAST subset. Java source CFGs are built from attributed trees. Calls crossing the language boundary record entry lines and normal or abrupt completion in flow.paths[].calls[].boundary. Supported cases include ordinary method calls, standard Kotlin file facades, basic property accessors, Int expressions, locals, branches, constructors, throws and try/catch/finally. Unsupported Java trees can stop analysis. Java lambdas, custom JVM names, complex Java generics, all primitive conversions and resources are outside this subset.

The linker propagates class type arguments along source inheritance edges for ordinary invariant generic interfaces. It computes virtual targets across modules and uses allocation identities during path evaluation. Declaration-site and use-site in/out projections and star projections are modeled for simple classifier hierarchies. Nested variance, bridge methods and competing default implementations need further validation.

Suspension traces in flow.paths describe standard-library suspendCoroutine registration. Immediate resume and resumeWithException propagate a result or exception. Repeated completion raises IllegalStateException. An outstanding continuation stops the path with status suspended. In explicit FIR mode, supply --kotlinClasspath tools/kotlin/k2/kotlinx-coroutines-core-jvm.jar for the bundled test dependency. The path-local scheduler models launch and async with default arguments, direct child delay/yield statements, join, await, cancellation, supervisorScope and queued callbacks. flow.paths[].jobs lists the chosen virtual-time schedule. It bounds each path at 64 jobs and 512 scheduler steps. This is a cooperative single-dispatcher approximation. Other interleavings, arbitrary nested suspension, custom dispatchers, external callbacks, timeouts and complete cancellation propagation are outside the model.

Java loops support ordinary for, while and do-while including unlabeled break and continue. CFGs preserve branch continuations, reaching definitions and finally copies. Exception edges conservatively include possible handlers and escape. Initializers include instance fields, instance blocks, constructor delegation and simple static fields and blocks. Class initialization failures, hidden fields, resources and the complete JVM class initialization protocol are outside this subset.

Run npm run test-kotlin-k08 for Java CFG, variance and scheduling tests. KOTLIN_ADVANCED_ORACLE=1 adds a separate execution of trusted repository fixtures only.

Run npm run test-kotlin-source after build-kotlin. KOTLIN_SOURCE_ORACLE=1 enables the additional JVM comparison for the fixed trusted synthetic fixtures only. The analyzer never launches user mains.

## Local release preview

After installing Node dependencies with the matching UAST package, run `npm run build-kotlin`, `npm run test-kotlin-jvm`, then `npm run pack-kotlin`. To avoid downloads, set KOTLIN_OFFLINE=1 and KOTLIN_JAR_CACHE to a verified directory containing lib/ and k2/ from tools/kotlin. The setup checks every JAR against the committed SHA-256 manifests. The packer stages a fresh TypeScript build, runtime resources, both bridges and bundled Node dependencies under a private preview name. It does not publish. Use the generated archive from dist/kotlin-release in an empty directory:

```sh
npm install --offline --ignore-scripts --no-audit --no-fund /absolute/path/to/preview.tgz
node_modules/.bin/yasa-kotlin --sourcePath ./src --language kotlin --kotlinFrontend k2 --kotlinClasspath "libs/api.jar:build/classes" --checkerIds kotlin_reachability,kotlin_unreachable_call --report ./report
```

This is a Kotlin-specific Linux preview. Native SQLite features, public release licensing, non-Linux platforms and upstream dependency versioning require separate verification. The JDK and Node are external prerequisites.

## Quality rule and standard output

```sh
node dist/main.js --sourcePath test/kotlin/control --language kotlin --checkerIds kotlin_unreachable_call --report /tmp/yasa-kotlin-quality
node dist/main.js --sourcePath test/kotlin/advanced --language kotlin --checkerIds kotlin_reachability,kotlin_unreachable_call --report /tmp/yasa-kotlin-combined
```

The first command reports one unreachable call at Control.kt line 20, columns 5 through 8. The second reports zero warnings and includes the diagnostic graph. Check report.sarif and scan_summary.json in each fresh directory. In mixed runs with a taintflow findings bucket, the quality strategy uses kotlin-quality.sarif to avoid overwriting another report.

The quality rule uses explicit call instructions marked dead by Kotlin. Multiple compiler copies share a source location. A live copy suppresses the warning at that location. A method with no callers is not a violation. The rule does not depend on the presence of main or the path budget. Its findings pass through ResultManager and the registered kotlin_quality output strategy.

## Language coverage

The compiler bridge captures generic declaration bounds and inferred type arguments. Arguments are evaluated in source order, assigned to compiler parameter slots and completed using defaults in declaration order. Function values carry lexical frames. The evaluator handles captured mutation, multi-argument callbacks, primary data properties, shallow copy, componentN and local destructuring. List examples cover index operations, map, filter, fold, sum, forEach, mutation and iteration. Primitive-key maps and sets cover construction, lookup, replacement and deduplication.

## Reading the output

The K1 bridge uses Kotlin/JVM 1.9.25 with the standard library and optional explicit dependencies. The analyzer never executes Gradle or user code. The checker writes kotlin-reachability.json with three distinct views.

* The structural graph starts from top-level parameterless main functions without extension receivers. Edges distinguish direct, new, delegate, super, virtual and unresolved calls. The graph preserves possible implementations and includes syntactic calls in unreachable statements. It is independent of path exploration.
* controlFlow contains compiler pseudocode per source function and constructor. Indices identify instructions. next contains intra-graph successors, yes/no label conditional successors, and dead marks unreachable instructions. For local reads, definitions lists reaching writes by instruction index. A forward worklist unions predecessor definitions, killing older writes to the same Kotlin descriptor slot. This analysis runs to convergence independently of path budgets. Fields and interprocedural values are analyzed separately.
* flow paths start with fresh allocations and lexical scopes. writes records mutations. calls records call-site targets and completed results. results unions observed results by caller, line and column. Allocation numbers are path-local. An external Boolean is forked once per invocation. The analyzer replays alternative decisions with isolated state. Missing targets, unknowns and cutoffs are reported in notices or path status. Absence from observed does not establish unreachability.

Covered examples include nested fields, constructor properties, shared references, scope functions, simple data-class construction, is/when, as?, !!, Elvis, short circuit, if, while, do-while, inclusive integer ranges, jumps and explicit try/catch/finally. The analysis does not implement general symbolic constraint solving. The UAST interpreter explores at most 32 paths per analysis, 64 unknown decisions, depth 32 and 10,000 steps per path. Unknown data can produce infeasible alternatives. Operator overloads, implicit JVM exceptions, generated equality/hash methods, labeled returns, destructured lambda parameters, generic variance, inherited defaults, spread arguments, custom accessors, nested CFG edges across lambda boundaries and arbitrary collections remain incomplete. Both bridges accept saved sources via a JSON request on stdin, cap output at 64 MiB and time out after 90 seconds.

## Optional runtime comparison

After building dist, run `node test/kotlin/oracle.cjs` to instrument, compile and run only the bundled synthetic Flow.kt, Control.kt and Advanced.kt fixtures in a temporary directory. This separate test compares 25 JVM results to the analysis of the original uninstrumented files. Run it only with trusted test sources. The ordinary CLI and npm run test-kotlin do not execute the Kotlin fixtures.

## Interprocedural graph and source checkers

Select --kotlinFrontend fir and --checkerIds kotlin_reachability,kotlin_unreachable_call,kotlin_recursive_cycle to export kotlin-icfg.json, kotlin-reachability.json and report.sarif. Pure Kotlin K1 source mode also supports these rules. Mixed auto and explicit k2 produce a JVM projection without source ICFG. Choose fir explicitly for mixed projects.

The ICFG uses a shared source lowering alongside the original compiler CFGs. Procedure entries have distinct normal and exceptional endpoints. Push the site ID on a call edge and pop only that same ID on return and exception-return edges. Never traverse returns indiscriminately. External calls summarize both outcomes. Catch edges preserve handler order and type, with a conservative uncaught alternative. Branch and finally continuations are separate. Procedure exits are a least fixed point over locally reachable sites. reachableFromEntry is relative to the owning method. reachableFromRoots is a structural approximation for selected entrypoints. Spawn and callback edges record asynchronous or unresolved invocation relationships, not synchronous stack returns. The graph does not model all external callbacks, class initialization failures, reflection, coroutine interleavings or path conditions.

The opt-in kotlin_recursive_cycle checker consumes procedure summaries through CheckerManager compilation-unit and function-definition callbacks. It emits one warning per Kotlin definition participating in a reachable local cycle without a modeled normal or exceptional exit. It also analyzes definitions outside main reachability. Conservative external edges and incomplete dynamic binding can hide cycles. A warning is a code-quality signal, not proof of nontermination.

In addition to standard start/end events, source mode exposes unit, declaration, call syntax and entrypoint checkpoints. Instrumented invocation events use the source symbol, lexical frame and evaluated arguments. The after event includes exit plus res or exception. Intrinsic models and compiler-only instructions do not each generate a runtime call pair. Kotlin evaluation remains separate from the general symbolic value lattice.

Nested child suspend calls preserve the lexical stack across direct delays and supported expression operands. The scheduler tracks child ownership, joining, completion barriers and cancellation cleanup. A failed child may cancel its siblings and wake a waiting parent. This remains a bounded cooperative approximation, with no exhaustive concurrent scheduling.

Run npm run test-kotlin-k09 after build-kotlin. The test-only observer checks pairing using the real checker manager. KOTLIN_GRAPH_ORACLE=1 additionally executes only the bundled Tree.kt fixture on the JVM. Do not execute the deliberately recursive negative-control declarations.

## Typed exceptions, callbacks and shared checker data

Run npm run test-kotlin-k10 after build-kotlin. KOTLIN_TYPED_ORACLE=1 additionally compiles and runs only the bundled synthetic fixtures. Use a fresh report directory per run. Building the database binding requires Python 3, make, a C++ compiler and Node headers matching the local Node executable. The private bundle targets Linux x64 and the building Node ABI.

In kotlin-icfg.json, typedExits and typedReachable refine the structural graph. The exceptionTypes array on a handler or escape edge lists possible incoming types. An empty array means no type reached that edge in the model. The wildcard * denotes unknown exceptions. Standard mapped exception constructors are modeled as completing normally. Other library calls retain an unknown exceptional exit. Handler state tracks simple catch-variable rethrows. Nested shadowing and arbitrary heap aliases are outside this model.

Indirect calls merge known lambda origins by function and variable name. Task completion edges link the task body to the waiting site's continuation. A failed Deferred propagates to await, while join waits without rethrowing the child failure. These are dependencies, not stack returns. Cancellation of the waiter remains a separate possible exceptional path. Unknown calls retain structural external edges.

Checker callbacks expose source-order callArgs, parameter-order boundCall, symbolic ret on success and thrown on failure. Omitted arguments carry provided=false. The common database hooks pair opted-in invocations by row ID. This does not implement full symbolic execution.

## Path values and mixed-language verification

Run npm run test-kotlin-k11 after build-kotlin. Set KOTLIN_VALUE_ORACLE=1 to compile the fixed Java and Kotlin fixtures and compare twelve deterministic results with the JVM. The equal-deadline case is a separate two-outcome model test. Use an empty directory for KOTLIN_VALUE_REPORT.

The diagnostic checker value_flow_summary runs independently or alongside kotlin_reachability. It requests common valueFlow observations via the entrypoint callbacks. It has no dependency on a Kotlin report or parser. Java source participates through the Kotlin FIR mixed-project frontend.

```bash
node dist/main.js --language kotlin --kotlinFrontend fir --sourcePath test/kotlin/k11/mixed --checkerIds value_flow_summary --dataflowDbMode full --report "$(mktemp -d)"
```

value-flow.json groups results by entrypoint. Each point has an entry-local ID, path index, source position, operation and symbolic value projection. Join points use path -1. Scalar alternatives deduplicate by type and value, preserving all input edges. References retain path-local identity. Joins summarize observations after replay and do not alter sibling executions. Slots use lexical frames and field maps. Cross-path groups use the source site, target or slot name and caller context. Repeated visits to a loop site may contribute multiple values. The partial flag marks interrupted paths and exhausted path budgets. External approximations can still produce unknown values.

The database stores the explicit transfers through recordEdge. The fixture test compares endpoints and kind for every observed transfer, and separately checks callgraph return IDs. General slot_bind instrumentation is additional. The checked subset includes local and field stores and reads, operands, actuals, parameters, returns, throw and catch transfers and joins. There is no claim of exhaustive coverage for unknown libraries, containers, implicit receivers, unexecuted branches or suspended continuations.

Function references cover resolved top-level functions without a bound receiver. The scheduler uses integer virtual time and cooperative suspension. Timeout cancellation unwinds structured children. A nested withTimeoutOrNull only absorbs its own deadline. Equal deadlines branch between expiration and resumption within the path budget. This is a bounded approximation of scheduling.

## CFG states and native Java observations

After build-kotlin, run npm run test-kotlin-k12. With KOTLIN_CFG_ORACLE=1 the test also compiles fixed Kotlin fixtures, executes two large finite loops and checks thirteen deterministic outputs. Set KOTLIN_CFG_REPORT to a fresh directory to keep the evidence.

The Kotlin reachability report's companion kotlin-icfg.json now contains node.abstractState for each source procedure. Ranges are inclusive and null endpoints denote unbounded values. Absent names carry no known bound. A reachable conditional exposes branch.yes and branch.no. Each loop guard reports visits, the number of worklist evaluations, not the number of runtime iterations. Interval joins run independently of bounded path replay. The solver applies guard thresholds when widening a growing backedge. The strides map describes non-unit spacing relative to the lower endpoint. Intersecting a branch predicate rounds bounds inward to attainable residues. It tracks direct integer and boolean locals, simple comparisons, unit increments, additions and subtractions. Unknown writes lose their known bounds. It does not resolve alias effects across arbitrary calls, shadowing, full JVM numeric semantics or relational constraints. The diagnostic state does not suppress checker findings.

Use --language java --checkerIds value_flow_summary with test/kotlin/k12/java for the native Java example. The Java producer uses the ordinary main collector if no other entrypoints exist, and emits observed arguments, parameters and return or direct symbolic operand relationships. Its single attempt does not expose the Kotlin replay planner. The optional checker consumes the same entrypoint payload in Kotlin and Java. Use --language kotlin --kotlinFrontend fir for mixed source projects.

List and map slots use backing collection identity plus index or primitive key. The receiver chain covers explicit receivers and implicit calls on the current object. Suspended jobs save independent producer stacks. Resume and await edges match continuation and job identity. The tests verify reverse completion order and exclude cross-task transfers. General collection transformations, arbitrary nested continuation objects and preemptive scheduling remain outside this coverage.

### K13 normal-return summaries and branch filtering

Run `npm run test-kotlin-k13` after building. Set `KOTLIN_SUMMARY_ORACLE=1` to
compare two synthetic inputs against Kotlin/JVM. Select `kotlin_infeasible_call`
alone or with `kotlin_reachability`. The opt-in diagnostic concerns calls excluded
by normal-flow predicates in a function entered with unknown parameters. It
does not infer global dead code from a particular entrypoint.

The ICFG exposes `normalState`, rejected branch edges (`feasible: false`),
`summaries` and `summaryHits`. Summary keys include argument intervals, tracked
receiver identities and incoming field values. Writes are listed separately
from known postconditions. Unbounded endpoints serialize as null. Only generic
branch decisions can prune unresolved runtime conditions. Unsupported calls
invalidate potentially exposed heap facts (see K14). This pass targets acyclic first-order Kotlin with
simple integer expressions and explicit fields. It has a 16-frame limit,
500 nodes per body and a shared 50,000-unit work budget. Loop invariants
from the separate intraprocedural solver are not used for these diagnostics.
Exception paths, suspended continuations, custom accessors and unrestricted
dynamic dispatch are outside the proof model.

Native Java value observations include local bindings, assignment, object
field reads and writes, and nested operator inputs. Expression traversal is
bounded to depth 32 and 256 nodes. Inspect partial results before reuse.

### Receiver escape tracking (K14)

Run `npm run test-kotlin-k14` after compilation. In the normal-flow summary
pass an allocation with a simple scalar property constructor can carry a
private marker. An opaque call with resolved parameters can retain fields of
such an object when it is not passed to the call. This includes scalar
printing through a source wrapper. Passing an alias removes protection.
Writing a scalar after publication does not restore it. Protection at a
join requires all incoming paths to retain the marker. Reference stores
revoke private markers conservatively. Unresolved argument identity,
virtual calls and ambiguous receivers fall back to invalidation.

This is a restricted analysis of explicit, first-order state in synchronous
source code. Do not generalize the results to reflection, concurrent mutation,
delegated properties or implicit side effects of custom accessors. The
preview package is built locally and is not required for the source tests.
