# Django Ninja route metadata prototype

This development-stage helper identifies module-level Django Ninja operation declarations from UAST. It does not run a web application, create findings, or assert that a declared operation is reachable through a deployed URL configuration.

## Scope

- Recognize `NinjaAPI` and `Router` constructors from the `ninja` public API and track direct aliases.
- Recognize documented operation decorators and collect signature names.
- Report synchronous/asynchronous status, parameter kind, annotation category, and whether a default is present. An optional `defaultForm` distinguishes literal, call, and other expression forms without serializing the default value or callee. This is syntactic metadata, not dependency-injection or external-input identification. An optional `schemaDeclaration: true` marks a simple statically resolved `ninja.Schema` annotation; replaced or unrelated class names are not marked. This does not identify the request binding or security control.
- Distinguish unrelated constructors and invalidate names after reassignment or shadowing.
- Keep results isolated per module and per invocation.
- Resolve explicit project-local imports and static `add_router` relations, including nested router links.
- Distinguish API declarations, attached routers, and unattached routers without asserting runtime reachability.

## Diagnostic integration

The Python analyzer now has an integration hook for the existing opt-in `--dumpEntrypoint` mode. In that mode, it builds `django-ninja-metadata.json` alongside the existing `entrypoints.json` using already parsed Python files. The file contains schema version 1, a diagnostic kind, and static declarations. It does not change the default entrypoint list, taint propagation, or security reports. Module names are derived relative to the provided analysis root; files outside it or with ambiguous module identities are omitted. The report adapter has been tested using parser-generated fixture UAST and synthetic Windows paths; the previous CLI diagnostic revision was reported as passing in an offline local run; the additional source fixtures and optional signature field have been verified through the isolated suites. A fresh CLI regression for the latest fixture revision remains pending.

For statically declared standard HTTP verbs, `api_operation` now includes an optional `declaredHttpMethods` list. Both positional and keyword literal method lists are supported. It does not evaluate dynamic method expressions or copy URL paths. The document validator rejects empty, duplicate, invalid, or inconsistent declared method lists. HEAD and OPTIONS are not treated as direct decorators; Django Ninja documents `api_operation` for additional HTTP methods. See [HTTP methods](https://django-ninja.dev/guides/input/operations/).

## Validation

The isolated metadata tests use synthetic UAST nodes only, without starting the scanner or importing a real model or web application. Signature names are metadata, not proof of externally controlled input.

With the repository dependencies already installed, run `npm run test-django-ninja-metadata`.

For actual parser compatibility, parse the bundled `test/python/django-ninja-metadata-cases` directory with an installed YASA-UAST Python parser, preserving its relative file layout and emitting `.json` files. Set `DJANGO_NINJA_FIXTURE_UAST` to the resulting directory and run `npm run test-django-ninja-parser-compat`. These fixtures are source-parsed, not imported or executed.

The compatibility cases cover a single-module API with synchronous and asynchronous handlers, a structured schema annotation with keyword-only parameters and literal, call, and expression defaults, and a multi-module package containing an explicitly attached router and an unattached router. The assertions compare exact method, handler, signature, and registration metadata. A plain Python negative fixture checks that unrelated decorators are not identified, and the source-parsed signature fixture verifies that default contents and callee names do not appear in the diagnostic. A separate sidecar test verifies actual file output and clearing of old declarations without modifying the existing entrypoint report.

### CLI integration checks

Run `npm run test-django-ninja-cli-diagnostics` only in a network-isolated environment with the dependencies and Python parser already installed. Set `DJANGO_NINJA_OFFLINE_TEST=1` to acknowledge that precondition (the variable itself does not disable networking). If the SDK is outside the repository's `deps` directory, set `DJANGO_NINJA_UAST_SDK` to its local path.

The CLI tests exercise the existing opt-in diagnostic mode using only bundled fixtures: a directory, an individual Python file, and a non-Ninja file. They check both report files and expected static declarations. The contributor reported that the offline CLI integration and regression run passed.

### Local development validation

- Synthetic UAST checks: 27 passed (including the labeled evaluation and deterministic scale check below).
- Parser-generated UAST checks: 6 passed (YASA-UAST revision `0cf8089`).
- Diagnostic report adapter, consistency validator and sidecar writer checks: 11 passed.
- Strict standalone TypeScript type check: passed.

### Labeled metadata evaluation

The synthetic suite includes a manually specified set of 24 candidate declarations: 12 valid Ninja API/Router declarations and 12 unrelated or unknown-receiver declarations. All six supported decorator names are represented in both groups. The collector returned 12 true positives, 0 false positives, and 0 false negatives, giving precision, recall, and F1 of 100% on this small constructed sample. This is declaration identification, not vulnerability-detection accuracy or a representative real-project evaluation.

A separate mixed synthetic project of 200 independent modules checks that all expected declarations are preserved, unrelated receivers are excluded, and repeated calls are deterministic. In one local Node.js 22.16.0 run, collection took 5.69 ms and the observed process heap-used delta was 847,936 bytes (approximately 0.81 MiB). The delta is not peak memory consumption, depends on garbage collection, and excludes parser and full-engine execution. Neither timing nor heap delta is used as a flaky pass/fail threshold.

Reproduce these tests with `npm run test-django-ninja-metadata`. The combined synthetic, parser compatibility, and report-adapter suites passed all 44 checks in the local run; CLI checks were reported passing separately by the contributor.

A small metadata-only timing experiment on Node.js 22.16.0 used independent copies of the parsed basic fixture, one warm-up, and five measured repetitions per size. All expected declarations were present. These timings exclude Python parsing, scanner execution, and report generation; they are not a whole-engine throughput or security accuracy evaluation.

| Modules | Declarations | Median collector time |
| ---: | ---: | ---: |
| 100 | 200 | 2.90 ms |
| 500 | 1,000 | 19.76 ms |
| 1,000 | 2,000 | 20.12 ms |

## Independent metadata validation

The standalone `validateDjangoNinjaMetadataReport` helper checks a typed diagnostic report for inconsistent receiver/registration pairs, mismatched parameter names and signatures, and default expression metadata on parameters without defaults. It reports fixed issue codes and declaration/parameter indices, accepts earlier version-1 reports without `defaultForm`, and does not inspect Python source or produce security findings. The `validateDjangoNinjaMetadataDocument` helper additionally accepts deserialized JSON as unknown and rejects invalid version-1 document shapes before consistency checks. It is not registered as a YASA security Checker.

## Limitations

The diagnostic integration is opt-in and is not a new default security analysis checker. URLConf mounting, runtime reachability, dynamic declarations, and import shapes outside the supported subset are not resolved. A project-local `ninja` module is recognized by the project metadata API when it is present in the supplied module map. Cyclic imports are treated conservatively. Do not treat this as full framework support or as a security finding generator.
