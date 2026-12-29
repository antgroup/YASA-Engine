# Go Echo v4 框架污点分析适配

本文档说明 YASA 对 Go [Echo v4](https://github.com/labstack/echo) Web 框架的适配范围、实现方式、使用方法、测试和性能验证结果。

## 1. 支持的入口点模式

`echo-entrypoint-collect-checker` 会收集以下 Echo 路由与回调作为 HTTP 入口点：

| 写法 | 示例 |
| --- | --- |
| 标准 HTTP 方法注册 | `e.GET("/run", handler)`、`e.POST(...)`、`e.PUT(...)`、`e.DELETE(...)`、`e.PATCH(...)`、`e.HEAD(...)`、`e.OPTIONS(...)`、`e.TRACE(...)`、`e.CONNECT(...)` |
| 任意方法与路由缺失处理 | `e.Any("/path", handler)`、`e.RouteNotFound("/*", handler)` |
| 路由组 | `g := e.Group("/api")` + `g.GET("/file", handler)` |
| 底层路由注册 | `e.Add(method, path, handler)`、`e.Match(methods, path, handler)` |
| 路由组/中间件 | `e.Use(...)`、`e.Pre(...)`、`g.Use(...)`，以及 Echo 内置中间件配置中的回调字段 |
| 文件与静态资源 | `e.File(...)`、`e.FileFS(...)`、`e.StaticFS(...)` 相关文件系统回调 |
| 自定义错误处理 | `e.HTTPErrorHandler = customError` |
| Binder / Renderer / Filesystem | `e.Binder`、`e.Renderer`、`e.Filesystem` 中绑定的回调函数 |
| 回退策略 | 如果未能从路由注册中自动收集入口点，则扫描带 `echo.Context` 参数的函数并补充为入口点 |

每个识别到的路由回调都会生成一个 `functionCall` 类型的 `HTTP` entrypoint，并参与 Go 污点追踪。

## 2. Source 与 Sink 适配

### 2.1 Echo Source

`rule_config_go.json` 为 Echo 补充了以下请求读取 API（兼容 `echo.Context`、`*echo.Context`、`github.com/labstack/echo/v4.Context` 类型写法）：

- `QueryParam`、`QueryParams`
- `Param`、`ParamNames`、`ParamValues`
- `FormValue`、`FormParams`
- `Cookie`、`Cookies`
- `Bind`

### 2.2 Echo Sink

- `Render`
- `HTML`、`JSON`、`XML`、`String` 等响应方法的规则按仓库现有 Go sink 配置生效
- `File`、`Attachment`、`Inline` 等文件/响应输出

污点从 Echo source 传播到 `exec.Command`、`os.Open` 等既有 Go sink 时产生 finding。

## 3. 实现说明

- `src/checker/taint/go/echo-entrypoint-collect-checker.ts`
  - 识别 `github.com/labstack/echo/v4.New()` 创建的 Echo 实例及其 route/group 调用
  - 支持 `GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS/TRACE/CONNECT/Any/RouteNotFound/Add/Match/File/FileFS` 等路由入口
  - 支持 `Use/Pre/Group` 的中间件回调、Echo 内置中间件配置结构中的函数字段，以及 `HTTPErrorHandler`、`Binder`、`Renderer`、`Filesystem` 赋值
  - 在自动收集为空时，按 `echo.Context` 参数签名回退扫描入口点
- `src/engine/analyzer/golang/common/go-analyzer.ts`
  - 将 `github.com/labstack/echo/v4` 默认包名映射为 `echo`
- `resource/checker/checker-config.json`、`resource/checker/checker-pack-config.json`
  - 注册 `echo-entrypoint-collect-checker`，并加入 Go 默认/内部 checker pack
- `resource/example-rule-config/rule_config_go.json`
  - 增加 Echo source/sink 规则

## 4. 使用方式

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/echo/project \
  --language golang \
  --analyzer GoAnalyzer \
  --checkerPackIds taint-flow-golang-default \
  --ruleConfigFile resource/example-rule-config/rule_config_go.json \
  --report /tmp/echo-report \
  --uastSDKPath deps
```

仅验证 Echo 入口点与污点分析时可使用：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/echo/project \
  --language golang \
  --analyzer GoAnalyzer \
  --checkerIds echo-entrypoint-collect-checker,taint_flow_go_input \
  --ruleConfigFile resource/example-rule-config/rule_config_go.json \
  --report /tmp/echo-only-report \
  --uastSDKPath deps
```

报告输出到指定目录的 `report.sarif`，摘要信息在 `scan_summary.json`。

## 5. 测试与验证

### 5.1 自动化测试

- `test/go/test-echo-integration.ts`：1 个端到端集成测试通过。合成项目覆盖：
  - 直接路由：`e.GET`、`e.POST`
  - 路由组：`e.Group("/api")` + `api.GET`
  - 中间件：`api.Use(...)`
  - 错误处理：`e.HTTPErrorHandler`
  - Source：`c.QueryParam`、`c.Param`、`c.Bind`
  - Sink：`exec.Command`、`c.File`
  - 负样本：`safeHandler` 和 `customError` 不产生污点 finding
- 集成测试结果：4 条 finding，全部为 `functionCall` 入口点
- `npx tsc --noEmit` 通过
- `npm run test-echo` 已加入 `npm run test-all`

### 5.2 真实开源项目验证

测试环境：Linux x64，2 vCPU，3.9 GiB 内存，Node.js v22.24.0，单个 YASA CLI 进程（`npx tsx src/main.ts`）。

| 项目 | 版本 | 文件数 | 代码行数 | Entrypoints | Sources | Sinks | Findings | 扫描耗时 | 峰值 RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [ansharw/RESTful_API](https://github.com/ansharw/RESTful_API) | `45f101b` | 27 | 1,205 | 14 | 489 | 148 | 35 | 32.17s | 237.1 MB |
| [hyacinthus/restdemo](https://github.com/hyacinthus/restdemo) | `2b6f27b` | 10 | 924 | 12 | 1,120 | 952 | 16 | 33.64s | 216.0 MB |

说明：

- 表中的 Entrypoints 为扫描摘要中的有效入口点总数，包含 `main`、通用中间件/回调函数，以及 Echo 路由处理函数；RESTful_API 中识别到 11 个路由处理函数，restdemo 中识别到 9 个路由处理函数。
- 两个真实项目的检测耗时都在 33 秒左右，峰值 RSS 在 216–237 MB 之间；在测试环境 3.9 GiB 内存下占用平稳，没有出现异常内存增长。

### 5.3 API 识别准确率

以人工标注的 Echo 路由处理函数为基准，对比 YASA 实际执行的路由入口点（直接路由、Group 路由和 HTTPErrorHandler 回调）：

| 项目 | 人工标注处理函数 | 识别到的处理函数 | 准确率 |
| --- | ---: | ---: | ---: |
| 合成测试项目 `test/go/echo-cases` | 6 | 6 | 100% |
| `ansharw/RESTful_API` | 11 | 11 | 100% |
| `hyacinthus/restdemo` | 9 | 9 | 100% |
| **合计** | **26** | **26** | **100%** |

统计口径：

- 按处理后函数去重；同一个函数绑定多个路由只计一次。
- `safeHandler` 和 `customError` 也纳入了入口点识别验证，但因为没有污点流到 sink，不产生 finding。
- 人工标注仅包含可静态确定的直接路由和错误处理回调；通过 `wrapper.Wrap` 等高阶函数动态包装后的间接回调、运行时拼接路由路径的情况不计入本表（见已知边界）。

## 6. 已知边界

- 路由处理函数被自定义高阶函数（例如 `wrapper.Wrap(handler)` 返回一个新函数）包装后，当前静态分析不会穿透包装层解析原始处理函数。
- 通过运行时循环、反射或动态字符串拼接构造的路由路径无法完整枚举，只能收集静态可直接确定的函数引用。
- 中间件配置中未在 `ConfigObjectCollectionTable` 或 `handleKnownEchoMiddlewares` 覆盖的第三方扩展字段，不会自动作为入口点收集；需要按具体中间件补充映射或在 PR 中说明。
- `echo.Context` 参数签名回退只收集带该参数类型的函数，可能包含未实际注册为路由的辅助函数；这是自动收集失败时的兜底策略。