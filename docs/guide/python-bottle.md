# Python Bottle 框架污点分析适配

本文档说明 YASA 对 Python [Bottle](https://bottlepy.org/) Web 框架的适配范围、实现方式、使用方法和验证结果。

## 1. 支持的路由与入口点模式

`taint_flow_python_bottle_input` 会在分析开始时静态扫描 Python 模块 AST，支持以下常见路由注册方式：

| 路由写法 | 示例 |
| --- | --- |
| `from bottle import route/get/post/...` 装饰器 | `@route('/user')`、`@get('/user/<id>')` |
| `import bottle` 模块装饰器 | `@bottle.route('/user')`、`@bottle.post('/user')` |
| `Bottle()` / `bottle.Bottle()` 实例装饰器 | `app = Bottle()` + `@app.get('/user')` |
| `default_app()` 默认应用实例 | `app = default_app()` + `@app.route('/user')` |
| 路由别名导入 | `from bottle import get as bottle_get` |
| 函数内工厂创建的应用实例 | `def create_app(): api = Bottle(); @api.get('/health') ...` |
| 命令式回调注册（关键字参数） | `app.route('/user', callback=handler)` |
| 命令式回调注册（位置参数） | `app.get('/user', handler)`、`app.route('/user', 'POST', handler)` |
| 立即执行的装饰器工厂 | `app.route('/user')(handler)` |
| 跨文件导入回调 | `from .handlers import run_cmd as run_view` + `app.get('/run', run_view)` |
| 模块限定回调 | `from . import handlers` + `app.route('/inspect', callback=handlers.inspect_user)` |
| 模块别名回调 | `import pkg.views as v` + `app.route('/detail', callback=v.detail)` |

每个识别到的路由回调都会生成一个 `HTTP` 类型的 `functionCall` entrypoint；入口点执行时，Bottle 请求对象相关访问会作为污点 source 参与数据流追踪。

## 2. 请求 Source 适配

Bottle 的请求对象通过 `request`（或 `bottle.request`）暴露输入。适配器会确保以下 source 路径被注册到 Python 污点规则中：

- `request` / `bottle.request`
- `request.query`、`request.forms`、`request.params`、`request.json`
- `request.GET`、`request.POST`、`request.FILES`、`request.COOKIES`
- `request.environ`、`request.headers`、`request.body`、`request.files`
- `request.auth`、`request.url`、`request.path`
- 常用读取方法：`request.query.get`、`request.forms.get`、`request.params.get`、`request.GET.get`、`request.POST.get`、`request.FILES.get`、`request.COOKIES.get`、`request.headers.get`、`request.environ.get`

污点传播到 Python 既有 sink 规则（命令执行、代码执行、SQL 注入、路径穿越、SSRF 等）时产生 finding。

## 3. 实现说明

- `src/checker/taint/python/bottle-util.ts`
  - 解析 Bottle import、路由别名、`Bottle()`/`bottle.Bottle()`/`default_app()` 应用绑定
  - 识别装饰器式与命令式路由注册，并按方法签名区分 `route(path, method, callback)` 与 `get/post/... (path, callback)` 的回调参数
  - 解析相对/包导入回调，将跨文件回调映射到候选模块与真实函数名
- `src/checker/taint/python/bottle-taint-checker.ts`
  - 遍历 CompileUnit AST 收集路由入口点
  - 通过 fclos 索引解析同文件及跨文件回调，生成 `EntryPoint`
  - 注入 Bottle request source 路径
- `resource/checker/checker-config.json`、`resource/checker/checker-pack-config.json`
  - 注册 `taint_flow_python_bottle_input`，并加入 Python 默认/内置 checker pack
- `resource/example-rule-config/rule_config_python.json`
  - 在 Python 示例规则中启用 Bottle checker

## 4. 使用方式

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/bottle/project \
  --language python \
  --checkerPackIds taint-flow-python-default \
  --ruleConfigFile resource/example-rule-config/rule_config_python.json \
  --report /tmp/bottle-report \
  --uastSDKPath deps
```

仅验证 Bottle checker 时可使用：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/bottle/project \
  --language python \
  --checkerIds taint_flow_python_bottle_input \
  --ruleConfigFile resource/example-rule-config/rule_config_python.json \
  --report /tmp/bottle-only-report \
  --uastSDKPath deps
```

报告输出到指定目录的 `report.sarif`，摘要信息在 `scan_summary.json`。

## 5. 测试与验证

### 5.1 单元测试与集成测试

- `test/python/test-bottle-util.ts`：12 个测试全部通过，覆盖装饰器、命令式回调、位置/关键字参数、别名导入、`default_app()`、工厂内应用绑定、跨文件回调解析及 source 路径。
- `test/python/test-bottle-integration.ts`：1 个端到端测试通过。合成项目包含 3 个文件、6 个 Bottle 路由（含 4 个跨文件回调）以及 1 个 Flask 干扰文件；Bottle checker 输出 6 个 entrypoint、12 条 finding，命中 `decorator_route`、`plain_route`、`run_cmd`、`login`、`inspect_user`、`save_file`，不误报 `safe_handler` 和 Flask 干扰文件。
- `npx tsc --noEmit` 通过。

### 5.2 真实开源项目验证

测试环境：Linux x64，2 vCPU，3.9 GiB 内存，Node.js v22.24.0，单个 YASA CLI 进程（`npx tsx src/main.ts`）。使用 `taint-flow-python-default` 默认包和 `rule_config_python.json` 扫描以下公开项目：

| 项目 | 版本 | 文件数 | 代码行数 | Entrypoints | Sources | Sinks | Findings | 扫描耗时 | 峰值 RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [pybites/pytip](https://github.com/pybites/pytip) | `83b02ab` | 9 | 300 | 22 | 166 | 15 | 0 | 9.48s | 204.0 MB |
| [gkalmoukis/employee-scheduling](https://github.com/gkalmoukis/employee-scheduling) | `bfc6399` | 10 | 646 | 25 | 628 | 0 | 0 | 15.46s | 220.6 MB |
| [digiator42/Vulnerable-Bottle-App](https://github.com/digiator42/Vulnerable-Bottle-App) | `a87df85` | 25 | 1717 | 64 | 2368 | 707 | 139 | 12.69s | 226.4 MB |

说明：

- 默认包会同时启用通用 Python checker，因此表中的 entrypoint/source 数包含通用分析器贡献；仅启用 `taint_flow_python_bottle_input` 时，Vulnerable-Bottle-App 中静态可解析的 6 个 Bottle 回调路由会被识别为 HTTP entrypoint（`serve_static`、`serve_media`、`main_view`、`routes_view`、`login`、`logout`），跨文件回调 3 类（别名函数、包内函数、模块限定回调）由集成测试验证。
- 峰值 RSS 为包含 `npx`/`tsx` 启动开销的整个 CLI 子进程最大常驻内存（通过 Python `resource.getrusage(RUSAGE_CHILDREN).ru_maxrss` 采集）。三组扫描峰值内存 204–226 MB，在 3.9 GiB 测试环境中占用平稳。

### 5.3 API 识别准确率

以人工标注的 Bottle 直接路由处理函数为基准，对比仅启用 `taint_flow_python_bottle_input` 时识别出的 HTTP entrypoint：

| 项目 | 人工标注处理函数 | 识别到的处理函数 | 准确率 |
| --- | ---: | ---: | ---: |
| [pybites/pytip](https://github.com/pybites/pytip) | 2 | 2 | 100% |
| [gkalmoukis/employee-scheduling](https://github.com/gkalmoukis/employee-scheduling) | 7 | 7 | 100% |
| [digiator42/Vulnerable-Bottle-App](https://github.com/digiator42/Vulnerable-Bottle-App) | 6 | 6 | 100% |
| **合计** | **15** | **15** | **100%** |

统计口径：

- 按路由处理函数去重：pytip 的 `index` 同时绑定 `/` 和 `/<tag>`，employee-scheduling 的 `options_handler` 同时绑定 2 条 `OPTIONS` 路由，均只计 1 个处理函数；按路由路径注册条数计则为 17/17。
- Vulnerable-Bottle-App 只统计 `add_routes(app)` 中可直接静态确定回调的 6 条路由；通过循环、`import_module` 动态导入和运行时拼接生成的路由不计入本表，属于下方已知边界。

## 6. 已知边界

- 路由路径或回调来自运行时动态构造（如 `for` 循环遍历模块函数、`import_module` 动态导入）时，AST 静态扫描无法枚举所有运行时回调；此类场景依赖默认 Python checker 的通用函数/调用图分析，Bottle checker 只收集可静态确定的回调名称。
- 回调参数为函数调用返回值（如闭包工厂 `trigger_view(...)`）时，不会将其臆测为具体函数入口点。
- 跨文件解析覆盖相对导入、包导入和模块别名导入；若使用动态 `importlib` 或非标准路径加载，需要额外配置或由通用分析器处理。
