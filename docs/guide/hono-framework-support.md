# Hono framework support

Use `JavaScriptAnalyzer` for JavaScript and TypeScript Hono applications. No Hono runtime installation or framework-specific parser is required for analysis.

```sh
yasa2 --sourcePath ./src --language javascript \
  --checkerPackIds taint-flow-hono \
  --ruleConfigFile resource/example-rule-config/rule_config_hono.json \
  --report ./report
```

The checker is `taint_flow_hono_input`. Its rules are also included as a separate block in `resource/example-rule-config/rule_config_js.json`. To analyze Hono alongside the existing JavaScript checkers, use `--checkerPackIds taint-flow-javascript-default,taint-flow-hono` with that combined rule configuration. The existing default JavaScript pack keeps its checker list.

## Entrypoints

Route receivers must originate from `new Hono()` resolved from the `hono` module, or from `createFactory()` in `hono/factory` followed by `createApp()`. Named imports, aliases, CommonJS imports, fluent registrations, `basePath()`, mounted sub-routers, and factory handler groups are supported. Arbitrary methods named `get` or `post` do not qualify.

The collector recognizes `get`, `post`, `put`, `delete`, `patch`, `all`, `on`, `use`, `head`, and `options`. It collects inline arrow functions, async callbacks, function expressions, and referenced local or imported handlers, including `createMiddleware` wrappers. Deferred export lookup handles middleware definitions populated after cyclic route registrations. TypeScript handler imports may use extensionless or `.js` specifiers. Each callback in a middleware chain is an entrypoint; the same function registered more than once is analyzed once. The first argument receives a modeled Hono Context. `ONLY_CUSTOM` disables automatic collection.

## Sources and propagation

The checker marks return values of these methods on the modeled Context's `req` object:

`query`, `queries`, `param`, `header`, `cookie`, `json`, `text`, `parseBody`, `formData`, `arrayBuffer`, `blob`, and `valid`.

It also marks `req.url`, `req.path`, and `req.raw`. The existing JavaScript engine carries those values through assignments, concatenation, helper calls, `await`, and destructuring. Context itself is not marked as untrusted data.

## Sinks and sanitizers

The example rules cover command execution, dynamic code, file reads and deletion, SQL queries, outbound HTTP requests, HTML responses, and redirects. `html()` and `redirect()` require a modeled Context receiver. `text()` and `json()` responses are not XSS sinks. Qualified import identities allow aliases such as `import { execSync as run } from 'node:child_process'` to match their configured sink.

The example `hono-parse-int` sanitizer applies to the result of `parseInt`. A sanitized value suppresses the matching flow; the original request value remains tainted. Configure additional sanitizers through YASA's existing sanitizer rules and list their IDs on the relevant sinks.

## Verification and limits

Run `test/javascript/test-hono-taint.ts` with Mocha and `tsx/cjs`, then run `tsc --noEmit`. The integration suite checks emitted SARIF for findings and the scan summary for clean scans. YASA emits no `report.sarif` when there are no taint findings.

Automatic collection covers registrations reached during the engine's preprocessing. It does not expand third-party middleware implementations, dynamically computed method names, custom Hono subclasses, OpenAPI-specific route builders, or registrations nested inside a factory `initApp` option callback. Error handlers with a different Context argument position are outside this collector's route-method model. Mounted route prefixes are not reconstructed as endpoint metadata.
