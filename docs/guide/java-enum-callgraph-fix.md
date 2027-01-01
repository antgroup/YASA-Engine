# Java enum entrypoint traversal

Java projects containing even `public enum Tool { INFO, STATUS }` could hang
with `JavaAnalyzer` or `SpringAnalyzer` and the built-in
`taint_flow_java_input` checker, before call graph construction completed.

The Java parser represents each enum constant as a `NewExpression` with
`_meta.isEnumImpl` and a generated `ClassDefinition` extending the enclosing
enum. `JavaAnalyzer.processNewExpression` processes that class definition.
Inheritance copies the enclosing enum's constant members into the generated
class. These copies share member storage, so an inherited constant can have
itself as a member. This is a cyclic symbol graph, even though the Java class
hierarchy is acyclic.

`getJavaMainEntryPointAndSource` traversed class and package members in breadth
first order without recording visited symbols. It repeatedly expanded those
self-references during `JavaDefaultTaintChecker.prepareEntryPoints`. Both
analyzers use this collector. The Spring annotation collector already records
visited symbols.

The Java main collector now visits each symbol object once per invocation.
Object identity keeps distinct symbols with the same qualified name reachable,
while shared main closures and their parameter sources are collected once.
Enum initialization, constructors, inheritance, type resolution, and call graph
algorithms retain their existing behavior.

## Reproduce

Create `Tool.java` and `UseTool.java` in a fixture directory:

```java
public enum Tool { INFO, STATUS }
```

```java
public class UseTool {
  public Tool current() { return Tool.INFO; }
}
```

Run with an external process timeout of 20 seconds:

```sh
node --require tsx/cjs src/main.ts <fixture> --analyzer JavaAnalyzer --checkerIds taint_flow_java_input --workerCount 1
```

The baseline times out in main entrypoint collection; the fixed version completes.

## Regression coverage

`test/java/test-java-enum-callgraph-fix.ts` covers self-cycles, mutual cycles,
aliases, distinct symbols sharing a name, repeated collection, missing members,
and main parameter source metadata. Cycle unit tests bound member expansion so
they fail promptly on the baseline.

Fourteen real CLI scans cover both analyzers with top-level and nested enums,
fields and constructors, constant-specific overrides, interacting enums,
`name()`, `ordinal()`, static initialization, `switch`, and both enum `valueOf`
forms. The taint fixture checks one annotated source through a helper to its
sink, the exact sink line and trace, and exclusion of a constant-input route.
It runs with both default and CHA call graphs. Each child scan has a 60-second
timeout and writes its sources, report, and log under ignored
`logs/pr46-validation-artifacts/enum-regression`.

Run the suite programmatically:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const mocha = new Mocha(); mocha.addFile('test/java/test-java-enum-callgraph-fix.ts'); mocha.run(failures => { process.exitCode = failures ? 1 : 0; });"
```
