# Review command-line values in Node.js telemetry

Use the [telemetry RuleConfig](../../resource/example-rule-config/rule_config_js_telemetry.json) to review where JavaScript and TypeScript programs use `process.argv` in instrumentation. For example, a job ID can create a different performance mark for every run. A finding identifies a data flow. It does not establish that a subscriber or exporter received the value.

| Report attribute | API | Tracked argument |
| --- | --- | --- |
| `OpenTelemetrySpanAttribute` | [OpenTelemetry](https://opentelemetry.io/docs/languages/js/instrumentation/) `trace.getActiveSpan()?.setAttribute(key, value)` | The value, including calls through a saved span |
| `NodejsDiagnosticMessage` | [Diagnostics Channel](https://nodejs.org/api/diagnostics_channel.html#channelpublishmessage) `channel(name).publish(message)` | The message, including fields of a payload object |
| `NodejsPerformanceMarkName` | [Performance Hooks](https://nodejs.org/api/perf_hooks.html#performancemarkname-options) `performance.mark(name, options)` | The name, with or without options |

## Example

Save this as `sample/jobs.js`. YASA reads the source without executing the file.

```js
const { trace } = require('@opentelemetry/api')
const dc = require('node:diagnostics_channel')
const { performance } = require('node:perf_hooks')
const job = process.argv[2]
trace.getActiveSpan()?.setAttribute('job.name', job)
dc.channel('batch.job:done').publish({ job })
performance.mark(job)
performance.mark('batch', { detail: job })
```

From the repository root, run the existing JavaScript checker with this example configuration.

```sh
node --require tsx/cjs src/main.ts --language javascript --analyzer JavaScriptAnalyzer --checkerIds taint_flow_js_input --ruleConfigFile resource/example-rule-config/rule_config_js_telemetry.json --sourcePath sample --report report --workerCount 1
```

Expect three entries in `report/report.sarif` on lines 5–7. The final call uses a fixed mark name. The configuration selects full traces to retain file-level calls and leaves the default JavaScript rules unchanged.

The expressions match module-qualified names for ES imports and CommonJS `require` calls. They cover both bare and `node:` built-in module names. The channel pattern accepts a single factory call with no nested parentheses. Calls through unrecognized wrappers or detached methods are outside this example.
