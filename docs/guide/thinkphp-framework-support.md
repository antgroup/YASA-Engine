# ThinkPHP 5/6/8 framework support

Analyze ThinkPHP PHP source with its dedicated optional pack:

```sh
yasa2 --sourcePath ./my-thinkphp-app --language php \
  --checkerPackIds taint-flow-thinkphp-default \
  --ruleConfigFile resource/example-rule-config/rule_config_thinkphp.json \
  --report ./report --workerCount 1
```

From a checkout, replace `yasa2` with `node -r tsx/cjs src/main.ts`.
The checker is `taint_flow_thinkphp_input`; its pack also enables `callgraph` and
`sanitizer`. No framework runtime, Composer installation, or project execution is
needed. Existing PHP packs and their entrypoint behavior are unchanged.

## Controllers and routes

Controller classes can live below `app/controller/**`, `app/*/controller/**`, or
`application/*/controller/**`. Class names need no `Controller` suffix. Classes
extending `think\Controller` or `app\BaseController`, including import aliases,
and classes with public action parameters typed with an imported `think\Request`
are recognized outside those directories. A Request import used only elsewhere
in a service file is insufficient to turn its service methods into HTTP actions.
The PHP parser currently lowers type hints to dynamic types, so the last fallback
checks the original method signature.

Public methods, including implicit-public and zero-parameter methods, are entries.
Private/protected/abstract methods, magic methods, `initialize`, and singleton/DI
helpers are excluded. Direct conventional actions are collected even without an
explicit route, reflecting ThinkPHP's conventional dispatch.

`think\facade\Route` / `think\Route` static `get`, `post`, `put`, `delete`, `patch`,
`any`, and `rule` registrations collect closures and literal controller bindings.
Bare `Route` in a `route/` directory is also supported. Referenced closures and
array-form controller bindings are handled when the evaluator resolves them.
`$this->app->route` and imported `think\admin\Library::$sapp->route` registrations
are also recognized, including callback definitions in plugin boot methods.
Repeated references to an action are analyzed once. `ONLY_CUSTOM` filters the
recognized framework entries by configured relative file/function rules;
`SELF_COLLECT` uses automatic collection.

## Sources and propagation

All action arguments are external inputs, including route scalars and injected
Request objects. The checker marks `input(...)`, `request()->param/get/post/put/
delete/request/cookie/header/server/file`, `$this->request` getters, and imported
Request facade getters. Aliased imports work. PHP superglobals `$_GET`, `$_POST`,
`$_REQUEST`, `$_COOKIE`, `$_FILES`, and `$_SERVER` are sources. Arbitrary unrelated
objects with a `get` method are not automatically request sources.

Existing PHP evaluator propagation covers variables, concatenation, arrays, and
helper calls. A `curl_setopt` URL argument propagates to its handle before
`curl_exec`. Framework sources are active only while a collected ThinkPHP entry
is analyzed. Optional custom source rules continue to use the common source API.

## Sinks and sanitizers

The example rules cover `Db::query`, `Db::execute`, `whereRaw`, `whereExp`'s
expression argument, `orderRaw`, `fieldRaw`, and raw `having`. Standard
`where('id', $id)` is not a SQL sink. Other rules cover command/code execution,
file paths, `include`/`require`, `unserialize`, `curl_exec`, `echo`, `View::display`,
and `redirect`. Dynamic include paths use the parser's original `dynamicFrom`
expression and retain the actual include location in SARIF.

Sanitizers are selected per sink: `intval`/`floatval` for numeric values,
`addslashes` for the example SQL policy, `htmlspecialchars` for HTML,
`escapeshellarg` for shell arguments, and `basename` for file paths. Numeric
`input('id/d')` and `input('id/f')` filters produce clean numeric values.
Sanitizing a returned value does not validate the original input; HTML or SQL
escaping does not suppress command findings. Review these example policies in
context: escaping alone is not a universal SQL or filesystem security guarantee.

## Verification and boundaries

Run `tsc --noEmit` and `test/php/test-thinkphp-checker.ts` with Mocha and `tsx/cjs`.
Integration checks invoke `execute`, verify entry counts, findings and SARIF
SOURCE/SINK traces, and assert clean summaries for parameterized and sanitized
controls. Fixtures are static strings, never executed as PHP.

This is a shared convention model for ThinkPHP 5, 6, and 8; it does not execute
those framework versions or claim complete behavioral equivalence. Other instance
router aliases, dynamically constructed route strings, reflection,
complex boot-time callback captures, vendor-only controller code, custom inherited filters,
complex request aliases, and precise ORM receiver types are outside the model.
Literal controller binding currently matches the class/method name and can
collect multiple same-named classes in different applications. Raw ORM method
names are conservative sink patterns. Template engines, URL destination validation,
and application authorization require separate review. Zero alerts in a real
project is not a finding of vulnerability absence.
