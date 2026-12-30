# Go Goji 框架污点分析适配

本文说明 YASA 对 Goji 框架（[goji.io](https://github.com/goji/goji) v2 与 [zenazn/goji](https://github.com/zenazn/goji) v1）的路由入口采集和污点分析支持。

## 支持范围

入口采集由 `goji-entrypoint-collect-checker` 完成，已加入 `taint-flow-golang-default` 和 `taint-flow-golang-inner` 规则包。

- goji.io v2：识别 `goji.NewMux()`、`goji.SubMux()` 和 `*goji.Mux` 上的 `Handle`、`HandleFunc`；支持 `pat.Get`/`pat.Post` 等路由 pattern；handler 的 `*http.Request` 参数注入 `GO_INPUT`；`pat.Param` 作为返回值污点源。
- zenazn/goji v1：识别包级 `goji.Get`/`Post`/`Put`/`Delete`/`Patch`/`Head`/`Options`/`Connect`/`Trace`/`Handle`/`NotFound`，以及 `web.New()` 创建的子路由对象上的同名方法；支持标准 `(http.ResponseWriter, *http.Request)` 和 `(web.C, http.ResponseWriter, *http.Request)` 两种 handler 签名。
- 中间件：goji.io v2 的 `Use(func(http.Handler) http.Handler)` 会尝试符号执行返回值中的 handler；goji v1 的 `web.C.URLParams` 字段作为污点源加入规则配置。
- 路由注册藏在循环、切片或依赖注入封装中、主流程无法直接解析到具体 handler 时，按标准 handler 或 `web.C` handler 签名兜底采集。

## 实现说明

- `src/checker/taint/go/goji-entrypoint-collect-checker.ts`
  - 采集 goji.io v2 Mux 与 zenazn/goji v1 包级/路由对象上的注册调用，登记为 `functionCall` 类型的 HTTP entrypoint
  - 根据 handler 参数形态区分 `*http.Request` 的标准签名与 `web.C` 的 v1 签名，给请求/上下文参数注入 `GO_INPUT`
  - 支持 `http.HandlerFunc` 包装、`ServeHTTP` 对象与匿名闭包
  - 主流程没有采集到路由时按 handler 参数签名兜底
- `resource/checker/checker-config.json`、`resource/checker/checker-pack-config.json`
  - 注册 `goji-entrypoint-collect-checker`，并加入 Go 默认/内部 checker pack
- `resource/example-rule-config/rule_config_go.json`
  - 增加 `pat.Param`、`web.GetURLParams` 返回值污点源与 `web.C.URLParams` 字段污点源规则

## 使用方式

使用默认 Go 规则包扫描：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/goji-project \
  --language golang \
  --analyzer GoAnalyzer \
  --checkerPackIds taint-flow-golang-default \
  --ruleConfigFile resource/example-rule-config/rule_config_go.json \
  --report /tmp/goji-report \
  --uastSDKPath deps
```

仅验证 Goji 入口点与污点分析时可使用：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/goji-project \
  --language golang \
  --analyzer GoAnalyzer \
  --checkerIds goji-entrypoint-collect-checker,taint_flow_go_input \
  --ruleConfigFile resource/example-rule-config/rule_config_go.json \
  --report /tmp/goji-only-report \
  --uastSDKPath deps
```

报告输出到指定目录的 `report.sarif`，摘要信息在 `scan_summary.json`。

## 测试与验证

### 自动化测试

- `test/go/goji-cases/` 为合成测试夹具，覆盖 goji.io v2 的 `HandleFunc`、`Handle`、`pat.Param`，以及 zenazn/goji v1 的包级 `Get`/`Post`、`web.New()` 子路由、`web.C.URLParams`。
- `test/go/test-goji-integration.ts` 为端到端集成测试，验证：
  - `v2ParamHandler`、`v2QueryHandler`、`v1ParamHandler`、`v1QueryHandler` 四个处理函数产生 `Command` 类型 finding
  - `pat.Param` 路径参数、`r.URL.Query().Get` 查询参数和 `web.C.URLParams` 路径参数均能到达 sink
  - `safeHandler` 不产生污点 finding
  - 所有 finding 的入口点类型均为 `functionCall`
- `npm run test-goji`：1 个集成测试通过
- `npx tsc --noEmit` 通过
- `npm run test-goji` 已加入 `npm run test-all`

### 真实开源项目验证

测试环境：Linux x64，2 vCPU，3.9 GiB 内存，Node.js v22.24.0，单个 YASA CLI 进程（`npx tsx src/main.ts`），启用 `goji-entrypoint-collect-checker,taint_flow_go_input`。

| 项目 | 版本 | 文件数 | 代码行数 | Entrypoints | Sources | Sinks | Findings | 扫描耗时 | 峰值 RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [zenazn/goji/example](https://github.com/zenazn/goji/tree/master/example) | `master` 浅克隆 | 3 | 276 | 35 | 35 | 0 | 0 | 26.35s | 197.8 MB |
| [richo/roving](https://github.com/richo/roving) | `master` 浅克隆 | 28 | 3,999 | 81 | 25 | 60 | 0 | 37.26s | 311.8 MB |

说明：

- 表中的 Entrypoints 为扫描摘要中的入口点总数，包含多个 `main`、包初始化函数、兜底采集的用户函数和路由处理函数；验证口径以 `goji.Get`/`goji.Post`/`mux.HandleFunc` 注册的回调函数为准。
- `zenazn/goji/example` 使用包级 `goji.Get`、`goji.Post` 和 `web.New()` 子路由，覆盖 v1 的主要注册方式。
- `richo/roving` 使用 goji.io v2 的 `goji.NewMux()`、`mux.HandleFunc(pat.Get(...), ...)`，并在 `/admin/fuzzer/:fuzzerId/input/:type/:name` 等路由中使用 `pat.Param` 读取多个路径参数。

### API 识别准确率

以人工标注的路由处理函数为基准，对比 YASA 实际识别的入口点函数（按函数名去重）：

| 项目 | 人工标注处理函数 | 识别到的处理函数 | 准确率 |
| --- | ---: | ---: | ---: |
| 合成测试项目 `test/go/goji-cases` | 4 | 4 | 100% |
| `zenazn/goji/example` | 8 | 8 | 100% |
| `richo/roving` | 10 | 10 | 100% |
| **合计** | **22** | **22** | **100%** |

统计口径：

- 按唯一命名路由处理函数去重；同一个函数绑定多条路由只计一次。
- `http.RedirectHandler` 等标准库 handler 不计入命名处理函数；匿名闭包、`safeHandler` 等无污点流的处理函数也纳入入口识别验证，只是不产生 finding。
- 通过应用自定义高阶函数返回 `http.Handler` 的包装器（如 `httplog` 示例中的 `logger.Handler(...)`）不穿透为原始处理函数，不在本表统计范围内。

## 已知边界

- 兜底模式按标准 handler 或 `web.C` handler 签名扫描，可能把少量同签名的辅助函数计入入口。
- 路由注册如果来自运行时动态拼接、反射或依赖注入容器中无法静态解析的接口调用，静态分析无法完整展开。
- zenazn/goji v1 的 `web.MiddlewareType`（`func(*web.C, http.Handler) http.Handler`）中间件没有做返回值符号执行；goji.io v2 的 `Use` 中间件会尝试展开，但应用自定义高阶包装器仍可能无法穿透。
