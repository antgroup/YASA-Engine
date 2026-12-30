# Go chi 框架污点分析适配

本文说明 YASA 对 [go-chi/chi](https://github.com/go-chi/chi)（v5）的路由入口采集和污点分析支持。

## 支持范围

入口采集由 `chi-entrypoint-collect-checker` 完成，已加入 `taint-flow-golang-default` 和 `taint-flow-golang-inner` 规则包。

- 识别 `chi.NewRouter()`、`chi.Router` 以及 `github.com/go-chi/chi/v5`、`github.com/go-chi/chi` 下创建的路由对象。
- 路由注册：`Get`、`Post`、`Put`、`Delete`、`Patch`、`Head`、`Options`、`Connect`、`Trace`、`Handle`、`HandleFunc`、`Mount`。
- 路由方法与兜底：`Method`、`MethodFunc`、`NotFound`、`MethodNotAllowed`。
- 路由分组：`Group`、`Route` 回调中的子路由。
- 中间件：`Use`、`With`，以及返回 `http.HandlerFunc` 的中间件闭包。
- handler 写法：普通函数、`http.HandlerFunc(handler)`、实现 `ServeHTTP` 的对象和匿名闭包。
- handler 的 `*http.Request` 参数会注入 `GO_INPUT`；`URLParam`、`URLParamFromCtx` 作为返回值污点源加入 `rule_config_go.json`。
- 如果主流程没有自动采集到路由，会兜底扫描参数为 `(http.ResponseWriter, *http.Request)` 的函数。

## 实现说明

- `src/checker/taint/go/chi-entrypoint-collect-checker.ts`
  - 采集 `chi.NewRouter()` / `chi.Router` 上的路由注册，并将路由回调登记为 `functionCall` 类型的 HTTP entrypoint
  - 支持普通函数、`http.HandlerFunc(...)`、实现 `ServeHTTP` 的对象和匿名闭包形式的 handler
  - 处理 `Group`、`Route` 回调和 `Use`/`With` 中间件
  - 主流程没有采集到路由时，按 `(http.ResponseWriter, *http.Request)` 参数签名兜底
- `resource/checker/checker-config.json`、`resource/checker/checker-pack-config.json`
  - 注册 `chi-entrypoint-collect-checker`，并加入 Go 默认/内部 checker pack
- `resource/example-rule-config/rule_config_go.json`
  - 增加 `URLParam`、`URLParamFromCtx` 污点源规则

## 使用方式

使用默认 Go 规则包扫描：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/chi-project \
  --language golang \
  --analyzer GoAnalyzer \
  --checkerPackIds taint-flow-golang-default \
  --ruleConfigFile resource/example-rule-config/rule_config_go.json \
  --report /tmp/chi-report \
  --uastSDKPath deps
```

仅验证 Chi 入口点与污点分析时可使用：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/chi-project \
  --language golang \
  --analyzer GoAnalyzer \
  --checkerIds chi-entrypoint-collect-checker,taint_flow_go_input \
  --ruleConfigFile resource/example-rule-config/rule_config_go.json \
  --report /tmp/chi-only-report \
  --uastSDKPath deps
```

报告输出到指定目录的 `report.sarif`，摘要信息在 `scan_summary.json`。

## 测试与验证

### 自动化测试

- `test/go/chi-cases/` 为合成测试夹具，覆盖 `Get`、`Post`、`HandleFunc`、`Method`、`MethodFunc`、`Mount`、`Use`、`NotFound`、`MethodNotAllowed`，以及 `URLParam`、`URLParamFromCtx` 两个污点源和 `exec.Command` sink。
- `test/go/test-chi-integration.ts` 为端到端集成测试，验证：
  - `cmdHandler`、`ctxHandler`、`mountHandler` 三个处理函数产生 `Command` 类型的 finding
  - 同一处理函数绑定多条路由时不会改变入口函数维度的结果
  - `safeHandler` 不产生污点 finding
  - 所有 finding 的入口点类型均为 `functionCall`
- `npm run test-chi`：1 个集成测试通过（合成夹具共 6 条 finding，按入口函数去重为 3 条）
- `npx tsc --noEmit` 通过
- `npm run test-chi` 已加入 `npm run test-all`

### 真实开源项目验证

测试环境：Linux x64，2 vCPU，3.9 GiB 内存，Node.js v22.24.0，单个 YASA CLI 进程（`npx tsx src/main.ts`），启用 `chi-entrypoint-collect-checker,taint_flow_go_input`。

| 项目 | 版本 | 文件数 | 代码行数 | Entrypoints | Sources | Sinks | Findings | 扫描耗时 | 峰值 RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [vadxq/go-rest-starter](https://github.com/vadxq/go-rest-starter) | `2a96dc7` | 47 | 5,986 | 116 | 326 | 56 | 21 | 99.13s | 489.4 MB |
| [kyawmyintthein/golangRestfulAPISample](https://github.com/kyawmyintthein/golangRestfulAPISample) | `a495f1a` | 53 | 2,216 | 55 | 12 | 0 | 0 | 42.52s | 251.0 MB |

说明：

- 表中的 Entrypoints 为扫描摘要中的入口点总数，包含 `main`、兜底采集的用户函数和路由处理函数。
- `go-rest-starter` 的路由分布在 `Route`、`Group` 和多个子路由注册函数中；`golangRestfulAPISample` 的路由注册位于依赖注入链中，主要由 handler 签名兜底采集。

### API 识别准确率

以人工标注的 Chi 路由处理函数为基准，对比 YASA 实际识别的入口点函数（按函数名去重）：

| 项目 | 人工标注处理函数 | 识别到的处理函数 | 准确率 |
| --- | ---: | ---: | ---: |
| 合成测试项目 `test/go/chi-cases` | 4 | 4 | 100% |
| `go-rest-starter` | 12 | 12 | 100% |
| `golangRestfulAPISample` | 4 | 4 | 100% |
| **合计** | **20** | **20** | **100%** |

统计口径：

- 按唯一命名路由处理函数去重；同一个函数绑定多个路由只计一次。
- `safeHandler` 等无污点流的处理函数也纳入入口识别验证，只是不产生 finding。
- 匿名闭包、第三方 Swagger handler，以及通过接口/依赖注入间接注册且无法静态绑定到具体函数的 handler 不计入本表。

## 已知边界

- 兜底模式按 `(http.ResponseWriter, *http.Request)` 签名扫描，可能把少量同签名的辅助函数计入入口。
- 路由注册如果来自运行时动态拼接、反射或依赖注入容器中无法静态解析的接口调用，静态分析无法完整展开。
- 通过应用自定义高阶函数包装后的 handler 不会被穿透为原始处理函数；需要由包装器本身符合标准 handler 签名或直接传入路由注册方法。
