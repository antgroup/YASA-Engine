# Next.js framework support

Analyze Next.js JavaScript and TypeScript with the existing `JavaScriptAnalyzer`:

```sh
yasa2 --sourcePath ./my-next-app --language javascript \
  --checkerPackIds taint-flow-nextjs-default \
  --ruleConfigFile resource/example-rule-config/rule_config_nextjs.json \
  --report ./report --workerCount 1
```

From a source checkout, replace `yasa2` with `node -r tsx/cjs src/main.ts`.
The checker ID is `taint_flow_nextjs_input`; the dedicated pack also enables
`callgraph` and `sanitizer`. Direct `--checkerIds taint_flow_nextjs_input` use
loads the same checker and applies its configured sanitizers. To combine packs,
use a comma-separated `--checkerPackIds` list and a rule configuration containing
a block for each selected checker. Existing JavaScript default packs are unchanged.

## Entrypoints

* App Router: named HTTP method exports (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`,
  `HEAD`, `OPTIONS`) in `app/**/route.{js,ts,jsx,tsx}`, including `src/app`.
  Function declarations, local export aliases, function expressions, and arrow
  functions are supported. The request and route-context arguments are sources;
  `await context.params` and destructured route parameters are supported.
* Pages Router: default exports and `module.exports` handlers in `pages/api/**`,
  including `src/pages/api`. Only the first argument is a source; `res` is an output.
* Server Actions: exported async functions in files with a top-level `'use server'`
  directive, and async functions containing their own `'use server'` directive.
  All action parameters are external input. In a server file, an exported factory
  call with exactly one inline async callback also exposes that callback as the
  action implementation. Factory-returned closures can share allocation sites;
  the collector uses the distinct callback definition and exported action name.
* Server Components: default functions in `app/**/page` and `app/**/layout` are
  analyzed for `next/headers` reads. Component props are not blanket-tainted.

Configuration exports such as `dynamic`, `runtime`, `revalidate`, and `maxDuration`
are not entrypoints. Files marked `'use client'` are excluded. `ONLY_CUSTOM` keeps
only automatically recognized entries matching `entrypoints` file/function rules.

## Sources and propagation

App Router request reads include `json`, `text`, `formData`, `headers`, `cookies`,
`url`, and `nextUrl.searchParams.get`. Pages API reads include `req.body`,
`req.query`, `req.cookies`, `req.headers`, and `req.url`. Imported `cookies()` and
`headers()` from `next/headers` are sources in recognized server entrypoints;
import aliases, namespace imports, and awaited calls work. A shadowing local
binding does not become a framework source.

The existing evaluator propagates taint through assignments, concatenation,
helper calls, awaited values, and destructuring. Request arguments are modeled
conservatively as tainted values, including their fields and method returns.
This is not field-level validation or a complete model of every Next.js type.

## Sinks and sanitizers

`rule_config_nextjs.json` defines command execution (`child_process`), dynamic
code (`eval`, `vm`), raw SQL (`prisma.$queryRawUnsafe`, `sequelize.query`), outgoing
HTTP (`fetch`, `axios`, `http`), filesystem, HTML response, and redirect rules.
Imported sink aliases are matched through canonical module identities.
Redirects include `NextResponse.redirect`, `next/navigation.redirect`, and
Pages response `res.redirect`. The JSON file is the complete sink/argument list.

The configured sanitizers are `parseInt`, `Number`, `encodeURIComponent`, and
`path.basename`; each sink lists the sanitizer IDs it accepts. Sanitization
applies to a returned value, preserving the original input as untrusted.
These example sanitizer policies require review for the application's intended
sink: encoding a string is not universal validation of a URL or a command.

## Verification and boundaries

Run `tsc --noEmit` and `test/js/nextjs/test-nextjs-checker.ts` with Mocha and
`tsx/cjs`. The suite contains 55 checks, including wrapper-action positive and negative controls.
Fixtures are static parser
inputs and are never run as applications. Empty taint scans have no `report.sarif`;
use `scan_summary.json` for their zero-finding result.

Cross-module re-exports, imported or ambiguous multi-callback action wrappers, middleware/proxy conventions,
route generation, runtime-computed exports, framework package internals, and
browser-only flows are outside the collector's direct syntax model. A single-inline-callback wrapper is
modeled conservatively: callback parameters
are external inputs without reconstructing the factory's authentication, schema
validation, or injected user context. Other factory return values are not presumed
to be actions.
No claim of complete Next.js version coverage or vulnerability recall follows
from the integration suite or an application producing zero alerts.
