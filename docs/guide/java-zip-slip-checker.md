# Java archive extraction path traversal (Zip Slip, CWE-22)

`taint_flow_java_zip_slip` follows archive entry names to filesystem writes. It is opt-in, through the `taint-flow-java-zip-slip` pack or the checker ID. Existing default packs are unchanged.

## Running a scan

From a source checkout with dependencies installed:

```sh
npm install
node --require tsx/cjs src/main.ts --language java --sourcePath /path/to/project --checkerPackIds taint-flow-java-zip-slip --ruleConfigFile resource/example-rule-config/rule_config_java_zip_slip.json --report ./report/zip-slip --workerCount 0
```

The same write rules are built in, so a standalone scan also works:

```sh
node --require tsx/cjs src/main.ts --language java --sourcePath /path/to/project --checkerIds taint_flow_java_zip_slip --report ./report/zip-slip --workerCount 0
```

The example RuleConfig can be extended with ordinary `FuncCallTaintSink` rules and explicit entrypoints. A Java custom entrypoint uses the fully qualified owner in `packageName`, the method in `functionName`, and an optional project-relative `filePath`. `--entrypointMode ONLY_CUSTOM` restricts execution to those entrypoints; getter source recognition remains active inside called helpers.

## Sources, propagation and sinks

The return value of a type-proven archive entry `getName()` receives the distinct `JAVA_ZIP_ENTRY_INPUT` tag. Supported declaring types are:

- `java.util.zip.ZipEntry` and `java.util.jar.JarEntry`;
- Apache Commons Compress `ArchiveEntry`, `TarArchiveEntry` and `SevenZArchiveEntry`.

Type evidence comes from Java declarations, explicit/wildcard imports, fully qualified types, and recognized stream entry getters. `File.getName()` and unrelated classes with a `getName()` method are not archive sources. Utility extraction methods with public or package visibility are collected even without a main method or controller, and even when they have incoming graph edges. The standard Java callgraph and custom entrypoints also reach private helpers.

`new File(parent, name)`, `Paths.get(...)`, and `Path.resolve(...)` propagate the archive-name flow. File construction alone is not a finding. Supported destination arguments are:

| Write API | Zero-based destination argument |
| --- | --- |
| `new FileOutputStream(...)` | 0 |
| `Files.newOutputStream(...)` | 0 |
| `Files.copy(input, destination, ...)` | 1 |
| `Files.write(destination, ...)` | 0 |
| `FileUtils.copyInputStreamToFile(input, destination)` | 1 |

For library APIs missing from the symbol table, the checker supplies import-proven call types to the existing pruning pass and models path propagation locally. It does not disable Java pruning globally. Findings go through `buildTaintFinding`, the normal taint output strategy, and SARIF `codeFlows`; their first and last steps are the actual getter source and filesystem write.

## Confinement and basename controls

Suppression uses a forward must-analysis of the method's structured control flow. Facts identify the particular immutable name/path value. They survive a branch join only when all paths reaching the write establish the check. Reassignment, a non-terminating rejection branch, an unrelated checked path, a later check, or an exception caught before the write cannot establish confinement.

Recognized controls include:

- Normalized `Path.startsWith(Path)` confinement and `toRealPath(...).startsWith(...)`.
- Canonical string confinement with a separator boundary. `String.startsWith(directory)` alone does not establish a directory boundary.
- Rejection of `name.contains("..")` by a dominating `throw`, `return`, or loop `continue`.
- Returned basename values from `FilenameUtils.getName(name)` and `Paths.get(name).getFileName()`.

For example:

```java
Path base = destination.normalize();
Path output = base.resolve(entry.getName()).normalize();
if (!output.startsWith(base)) {
    throw new IOException("Entry outside destination");
}
Files.copy(input, output);
```

For legacy `File` code, include a boundary in a canonical string prefix:

```java
File output = new File(destination, entry.getName());
String prefix = destination.getCanonicalPath() + File.separator;
if (!output.getCanonicalPath().startsWith(prefix)) {
    throw new IOException("Entry outside destination");
}
new FileOutputStream(output);
```

Confinement passed to a helper is tracked through the particular call's arguments. A basename operation does not globally sanitize a raw alias. Sanitization information is kept outside shared symbolic values to avoid suppressing a different subsequent write.

## Validation and limits

The end-to-end suite creates Java source fixtures and invokes the real CLI in isolated processes. It never executes extraction code or constructs archives. It checks stream and enumeration extraction, all five source types, all five write APIs, helper arguments/returns, package utilities, custom entrypoints, standalone built-in rules, hardened controls and deliberately ineffective checks. Positive results must contain actual SOURCE-to-SINK SARIF locations; clean controls must have no findings.

```sh
npx tsc --noEmit
npx mocha --require tsx/cjs test/java/test-java-zip-slip-checker.ts
```

If an installed legacy Mocha CLI has a Node/yargs loader incompatibility, the same suite can run through Mocha's standard API without a helper script:

```sh
node --require tsx/cjs -e "const Mocha=require('mocha'); const suite=new Mocha({timeout:240000}); suite.addFile('test/java/test-java-zip-slip-checker.ts'); suite.run(failures=>{process.exitCode=failures?1:0})"
```

This is a static detector, not a proof that an extraction implementation is secure. It does not model filesystem races, symlinks, runtime mounts, every path wrapper, arbitrary subclass overrides, or every third-party archive API. A `..` rejection is recognized as a traversal policy, but production extraction should also enforce normalized/canonical destination confinement and appropriate absolute-path/link policies. `getFileName()` changes extraction semantics by discarding directory structure. Unsupported or ambiguous guards remain conservative findings. Passing the listed clean controls does not establish a universal zero-false-positive guarantee.
