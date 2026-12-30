# Litestar / Starlite framework adaptation

## Usage

This opt-in checker discovers registered HTTP and WebSocket handlers and models client-controlled inputs. It reuses YASA's Python symbolic interpreter and taint propagation rather than running the target application. Existing Python checker packs remain unchanged.

From the repository root, with the Python UAST SDK installed as described in the main README:

```sh
npx tsx src/main.ts --sourcePath /path/to/project --analyzer PythonAnalyzer \
  --checkerIds taint_flow_python_litestar_input \
  --ruleConfigFile resource/example-rule-config/rule_config_python_litestar.json \
  --uastSDKPath /path/to/uast4py --report ./litestar-report
```

The checker pack is `taint-flow-python-litestar`. Use the Python import root as the source path (for example, the directory containing the application's top-level package). The normal automatic-entrypoint mode is required. The example sink rules are independently configurable.

## Supported patterns

| Area | Static support |
| --- | --- |
| Entry points | `get`, `post`, `put`, `patch`, `delete`, `head`, `options`, generic `route`; low-level `websocket`, `websocket_listener`, `websocket_stream` |
| Registration | `Litestar([...])`, `Starlite([...])`, nested `Router(route_handlers=...)`, `Controller` and subclasses, application factories, `app.register`, literal registrations contributed by `on_app_init` callbacks and `InitPlugin` classes |
| Provenance | Public-framework imports, aliased imports, project-relative imports and module re-exports, local reassignment/shadowing, deduplicated registrations |
| Input | Handler parameters (including typed path/query/header/cookie/body/data), request `query_params`, `path_params`, `headers`, `cookies`, `url`, `json()`, `body()`, `form()`, `stream()`; WebSocket receive/iterator methods |
| Precision | Only statically registered route handlers; exclude declared dependency names, `NamedDependency`, legacy `Dependency()`, receiver objects and application/state members; preserve literal SQL parameter bindings |
| Flow | Reuse engine's propagation across assignments, functions and string operations; direct request/socket aliases tracked at their source locations |
| Sink examples | Command/code execution, SSRF, unsafe deserialization, SQL query text, file paths, Litestar `File` and `Redirect` |

The registration resolver uses the Python UAST's concrete node forms rather than matching arbitrary method names. It processes source declarations in order and uses a bounded fixed-point module index for imports. A route identity consists of its source file, function and definition line. Dependency keys are attached to each registered handler across application, router, controller and handler layers. Scoped parameter sources and exact-position request/socket accesses feed YASA's existing symbolic interpreter; the checker does not globally taint every `json()` or `get()` call.

## Tests

```sh
npm run test-litestar
```

Set `UAST4PY_PATH` to the Python UAST executable if a development SDK is not under `deps`. The tests parse Python using the real UAST parser and drive the engine's SARIF output. The synthetic fixture is analyzed statically and must not be executed.

The integration fixture has 6 registered handlers, 15 expected tainted sink sites and 11 explicitly checked safe sites. The expected positive sites cover path/query/body data, headers and cookies, interprocedural propagation, SQL text, file paths, redirects and WebSocket messages. Negative sites include a non-registered handler, dependency injection, constant values, request application/state fields, a reassigned alias and parameterized SQL.

On the same fixture, the original `taint_flow_python_input_inner` checker with its default example rules finds 0 valid entrypoints and 0 findings. The Litestar checker with its framework configuration finds 6 valid entrypoints and 15 findings (all 15 expected, no extra sink sites). This is a controlled comparison of framework coverage, not an estimate of undiscovered vulnerabilities in unrelated applications.

### Real projects: pinned revisions and route labels

The following projects are independent, public applications. Scan original source, without injecting security flaws. The gold labels are manually reviewed route handler definitions, not URL count (one decorated handler may serve multiple paths or methods).

| Project | Pinned commit | Manually labeled handlers | Recognized | FP | FN |
| --- | --- | ---: | ---: | ---: | ---: |
| [NLLB API](https://github.com/winstxnhdw/nllb-api) | `b31cf672c5c0966284132d9e908c482740fea611` | 7 | 7 | 0 | 0 |
| [Silero TTS API](https://github.com/twirapp/silero-tts-api-server) | `e9c846dd684ef68f0ccfa4c0bc4dcba5adc6af17` | 3 | 3 | 0 | 0 |

For these labeled handler sets, recognition precision = 10/10 and recall = 10/10 (100%). This limited two-project sample does not establish 100% recognition of every Litestar API. The validation program compares exact file/function/definition-line identities rather than only counts.

```sh
git clone https://github.com/winstxnhdw/nllb-api.git /tmp/nllb-api
git -C /tmp/nllb-api checkout b31cf672c5c0966284132d9e908c482740fea611
git clone https://github.com/twirapp/silero-tts-api-server.git /tmp/silero-api
git -C /tmp/silero-api checkout e9c846dd684ef68f0ccfa4c0bc4dcba5adc6af17
npx tsx test/python/validate-litestar-project.ts nllb /tmp/nllb-api
npx tsx test/python/validate-litestar-project.ts silero /tmp/silero-api
```

Run the checker command above for each project to reproduce the complete engine scan. Representative local Windows measurements (Node.js 22.16.0, YASA-UAST Python parser 0.2.22; Python parser launched via a local Windows quoting adapter, not a mocked AST):

| Project | Engine valid entrypoints | Findings | Elapsed | End-of-run RSS |
| --- | ---: | ---: | ---: | ---: |
| NLLB API | 7 | 0 | 20.227 s | 188.89 MB |
| Silero TTS API | 3 | 0 | 4.745 s | 149.35 MB |

The parser reported two Python-file parse failures in the NLLB checkout (server/plugins/consul.py and server/utils/has_internet_access.py; 52 of 54 Python files parsed); all seven manually labeled routes were successfully parsed and analyzed. The engine reported no matching configured sinks in the two real projects. Zero findings does not establish that those applications are secure. RSS is the engine's reported end-of-run memory, not peak memory. Timing depends on platform and cache; the validation script also emits parser and collector timings separately. The final source-label validation measured 2,115 ms parsing / 8 ms collection for NLLB (79 MB RSS), and 1,587 ms parsing / 6 ms collection for Silero (62 MB RSS). The complete scans above were completed before the final refactoring; the final collector and integration fixture were revalidated after refactoring.

### Regression and limitations

The nine Litestar tests pass. Type checking and lint on the added TypeScript sources have no errors (the existing CommonJS convention and several collector complexity warnings remain). In the adjacent Python test run, 54 tests passed and 3 failed; all three failures reproduce on the unmodified upstream commit `eb812a9abfc8faf6fdb41627f3519aa7ce126201`: a Windows FastAPI path separator assertion and two memory-guard mock-object failures. The external Python benchmark checkout was not present locally; full multi-language CI is not claimed.

This is a static model: dynamically generated routes, runtime imports, arbitrary plugin/autowiring logic, indirect application registration through unknown call wrappers, dynamically assembled dictionaries/lists, complex alias/control-flow joins, and dependency-provider output provenance are not fully modeled. Direct `scope` injection is intentionally not tainted wholesale. Third-party wrapper decorators and class-based WebSocket listener APIs are not inferred by name. The example sink configuration is not a complete vulnerability rule set, and this checker does not replace the default Python checker.

### References

- [Litestar applications and registration](https://docs.litestar.dev/latest/usage/applications.html)
- [Litestar dependency injection](https://docs.litestar.dev/2/usage/dependency-injection.html)
- [Litestar WebSocket APIs](https://docs.litestar.dev/main/usage/websockets.html)
- [Litestar parameters](https://docs.litestar.dev/latest/usage/routing/parameters.html)
