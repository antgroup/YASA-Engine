# Go Hertz 框架污点分析适配

本文说明 YASA 对 [cloudwego/hertz](https://github.com/cloudwego/hertz) 的路由入口采集和污点分析支持。

## 支持范围

入口采集由 `hertz-entrypoint-collect-checker` 完成，已加入 `taint-flow-golang-default` 和 `taint-flow-golang-inner` 规则包。

- 识别 `server.Default(...)`、`server.New(...)` 以及 `route.RouterGroup`、`route.Engine`、`server.Hertz` 类型的路由对象。
- 路由注册：`GET`、`POST`、`PUT`、`DELETE`、`PATCH`、`HEAD`、`OPTIONS`、`Any`、`Handle`。
- 带 EX 后缀的写法：`GETEX`、`POSTEX`、`PUTEX`、`DELETEEX`、`HEADEX`、`AnyEX`、`HandleEX`。
- 分组与中间件：`Group`、`Use`、`NoRoute`、`NoMethod`，支持嵌套 `Group`。
- 标准 handler `func(context.Context, *app.RequestContext)` 的第二个参数会注入 `GO_INPUT`。
- `rule_config_go.json` 补充了 Hertz 的请求 source，包括 `*app.RequestContext` 上常用的 `Query`、`FormValue`、`PostForm`、`Param`、`Header`、`Cookie`、`Body`、`GetQuery`、`PostArgs`、`Bind*` 方法，以及 `*protocol.Request`、`*protocol.RequestHeader`、`*protocol.URI`、`*protocol.Args` 字段访问。
- 对生成代码中 `append(mw(), handler)...`、`r.Group("/", mw()...)` 这类变参路由，自动采集到的非 main 入口不超过 1 个时，会按 `(context.Context, *app.RequestContext)` 签名兜底扫描，并按位置去重。

## 实现说明

- `src/checker/taint/go/hertz-entrypoint-collect-checker.ts`
  - 采集 `server.New` / `server.Default`、`route.Engine`、`route.RouterGroup` 上的路由注册，并将路由回调登记为 `functionCall` 类型的 HTTP entrypoint
  - 支持普通函数、`app.HandlerFunc(...)` 和匿名闭包形式的 handler
  - 处理 `Group`、`Use`、`NoRoute`、`NoMethod` 以及 EX 后缀路由方法
  - 主流程没有采集到足够路由时，按 `(context.Context, *app.RequestContext)` 参数签名兜底，并按注册位置去重
- `resource/checker/checker-config.json`、`resource/checker/checker-pack-config.json`
  - 注册 `hertz-entrypoint-collect-checker`，并加入 Go 默认/内部 checker pack
- `resource/example-rule-config/rule_config_go.json`
  - 增加 Hertz 请求参数读取方法、请求字段访问和 `Param` 等污点源规则

## 使用方式

使用默认 Go 规则包扫描：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/hertz-project \
  --language golang \
  --analyzer GoAnalyzer \
  --checkerPackIds taint-flow-golang-default \
  --ruleConfigFile resource/example-rule-config/rule_config_go.json \
  --report /tmp/hertz-report \
  --uastSDKPath deps
```

仅验证 Hertz 入口点与污点分析时可使用：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/hertz-project \
  --language golang \
  --analyzer GoAnalyzer \
  --checkerIds hertz-entrypoint-collect-checker,taint_flow_go_input \
  --ruleConfigFile resource/example-rule-config/rule_config_go.json \
  --report /tmp/hertz-only-report \
  --uastSDKPath deps
```

报告输出到指定目录的 `report.sarif`，摘要信息在 `scan_summary.json`。

## 测试与验证

### 自动化测试

- `test/go/hertz-cases/` 为合成测试夹具，覆盖 `server.Default`、`GET`、`POST`、`Any`、`Group`、`NoRoute`、`NoMethod`，以及 `c.Query`、`c.Param` 两个请求 source 和 `exec.Command` sink。
- `test/go/test-hertz-integration.ts` 为端到端集成测试，验证：
  - `paramHandler`、`queryHandler` 两个处理函数产生 `Command` 类型的 finding
  - `safeHandler` 不产生污点 finding
  - 所有 finding 的入口点类型均为 `functionCall`
- `npm run test-hertz`：1 个集成测试通过（合成夹具共 2 条 finding，按入口函数去重为 2 条）
- `npx tsc --noEmit` 通过
- `npm run test-hertz` 已加入 `npm run test-all`

### 真实开源项目验证

测试环境：Linux x64，2 vCPU，3.9 GiB 内存，Node.js v22.24.0，单个 YASA CLI 进程（`npx tsx src/main.ts`），启用 `hertz-entrypoint-collect-checker,taint_flow_go_input`。

| 项目 | 版本 | 文件数 | 代码行数 | Entrypoints | Sources | Sinks | Findings | 扫描耗时 | 峰值 RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [gjing1st/hertz-admin](https://github.com/gjing1st/hertz-admin) | `88abae4` | 83 | 7,433 | 119 | 2,080 | 2,374 | 23 | 92.82s | 714.9 MB |
| [ararchch/api-gateway](https://github.com/ararchch/api-gateway) | `cfcb5cc` | 28 | 3,863 | 112 | 27 | 22 | 6 | 40.00s | 318.8 MB |

说明：

- 表中的 Entrypoints 为扫描摘要中的入口点总数，包含 `main`、兜底采集的用户函数和路由处理函数。
- `hertz-admin` 的路由处理函数通过 `api.Register` / `router.Register` 等注册函数绑定到 `server.Hertz` 路由对象。
- `api-gateway` 的 Hertz 入口位于 `gateway-server/main.go`，通过 `h.POST("/:service/:version/:method", HandlePostRequest)` 注册；仓库中其余目录为 Kitex RPC 服务，不包含 Hertz 路由。

### API 识别准确率

以人工标注的 Hertz HTTP 路由处理函数为基准，对比 YASA 实际识别的入口点函数（按函数名去重）：

| 项目 | 人工标注处理函数 | 识别到的处理函数 | 准确率 |
| --- | ---: | ---: | ---: |
| 合成测试项目 `test/go/hertz-cases` | 3 | 3 | 100% |
| `hertz-admin` | 8 | 8 | 100% |
| `api-gateway` | 1 | 1 | 100% |
| **合计** | **12** | **12** | **100%** |

统计口径：

- 按唯一命名路由处理函数去重；同一个函数绑定多个路由只计一次。
- 通过应用自定义高阶函数间接传入的 handler 不计入本表，例如 `hertz-admin` 中由 `controller.Query` / `controller.Mutation` 包装后传入的控制器方法。
- 匿名闭包、第三方中间件和无法静态绑定到具体函数的 handler 不计入本表。

## 已知边界

- 兜底逻辑只在自动采集到的非 main 入口不超过 1 个时启用，避免普通多路由项目重复添加入口。
- 生成代码中只被动态拼接、没有标准 Hertz handler 签名的处理函数，仍依赖自动路由采集。
- 通过应用自定义高阶函数包装后的 handler 不会被穿透为原始处理函数；需要由包装器本身符合标准 handler 签名或直接传入路由注册方法。
- `hertz-admin` 中通过 `controller.Query` / `controller.Mutation` 包装的 26 个控制器方法实际识别到 22 个（缺少 `UpdateUser`、`ResetPassword`、`UpdateRole`、`UpdateMenu`），这类高阶包装写法不计入上面的准确率表，但在实际项目中可能存在漏采。
