# Go httprouter 框架污点分析适配

本文说明 YASA 对 [julienschmidt/httprouter](https://github.com/julienschmidt/httprouter) 的路由入口采集和污点分析支持。

## 支持范围

入口采集由 `httprouter-entrypoint-collect-checker` 完成，已加入 `taint-flow-golang-default` 和 `taint-flow-golang-inner` 规则包。

- 识别 `httprouter.New()` 以及 `github.com/julienschmidt/httprouter` 下创建/传递的 `*httprouter.Router`。
- 路由注册：`GET`、`HEAD`、`OPTIONS`、`POST`、`PUT`、`PATCH`、`DELETE`，以及 `Handle`、`Handler`、`HandlerFunc`。
- handler 写法：普通 `httprouter.Handle` 函数、匿名闭包、`http.HandlerFunc(handler)` 包装、实现 `ServeHTTP` 的对象。
- handler 的 `*http.Request` 与 `httprouter.Params` 参数会注入 `GO_INPUT`；`Params.ByName` 作为返回值污点源加入 `rule_config_go.json`。
- 路由注册位于循环、切片或依赖注入封装中、主流程无法直接解析到具体 handler 时，按 `(http.ResponseWriter, *http.Request, httprouter.Params)` 签名兜底采集。

## 实现说明

- `src/checker/taint/go/httprouter-entrypoint-collect-checker.ts`
  - 采集 `httprouter.New()` / `httprouter.Router` 上的路由注册，并登记为 `functionCall` 类型的 HTTP entrypoint
  - 支持普通函数、匿名闭包、`http.HandlerFunc(...)` 与 `ServeHTTP` 对象
  - 主流程没有采集到路由时，按 `httprouter.Handle` 参数签名兜底
  - 路由注册 `Handler` / `HandlerFunc` 的第 3 个参数按 `http.Handler` 形式继续展开
- `resource/checker/checker-config.json`、`resource/checker/checker-pack-config.json`
  - 注册 `httprouter-entrypoint-collect-checker`，并加入 Go 默认/内部 checker pack
- `resource/example-rule-config/rule_config_go.json`
  - 增加 `httprouter.Params.ByName` 返回值污点源规则（`GO_INPUT`）

## 使用方式

使用默认 Go 规则包扫描：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/httprouter-project \
  --language golang \
  --analyzer GoAnalyzer \
  --checkerPackIds taint-flow-golang-default \
  --ruleConfigFile resource/example-rule-config/rule_config_go.json \
  --report /tmp/httprouter-report \
  --uastSDKPath deps
```

仅验证 httprouter 入口点与污点分析时可使用：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/httprouter-project \
  --language golang \
  --analyzer GoAnalyzer \
  --checkerIds httprouter-entrypoint-collect-checker,taint_flow_go_input \
  --ruleConfigFile resource/example-rule-config/rule_config_go.json \
  --report /tmp/httprouter-only-report \
  --uastSDKPath deps
```

报告输出到指定目录的 `report.sarif`，摘要信息在 `scan_summary.json`。

## 测试与验证

### 自动化测试

- `test/go/httprouter-cases/` 为合成测试夹具，覆盖 `GET`、`POST`、`Handle`、`HandlerFunc`、`Handler`，以及请求查询参数和 `Params.ByName` 路径参数到 `exec.Command` sink 的数据流。
- `test/go/test-httprouter-integration.ts` 为端到端集成测试，验证：
  - `paramHandler`、`queryHandler`、`handlerFuncHandler` 三个处理函数产生 `Command` 类型 finding
  - `params.ByName` 路径参数和 `r.URL.Query().Get` 查询参数均能到达 sink
  - 同一处理函数绑定多条路由时不会改变入口函数维度的结果
  - `safeHandler` 不产生污点 finding
  - 所有 finding 的入口点类型均为 `functionCall`
- `npm run test-httprouter`：1 个集成测试通过
- `npx tsc --noEmit` 通过
- `npm run test-httprouter` 已加入 `npm run test-all`

### 真实开源项目验证

测试环境：Linux x64，2 vCPU，3.9 GiB 内存，Node.js v22.24.0，单个 YASA CLI 进程（`npx tsx src/main.ts`），启用 `httprouter-entrypoint-collect-checker,taint_flow_go_input`。

| 项目 | 版本 | 文件数 | 代码行数 | Entrypoints | Sources | Sinks | Findings | 扫描耗时 | 峰值 RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [pankajkhairnar/GoShort](https://github.com/pankajkhairnar/GoShort) | `main` 浅克隆 | 2 | 266 | 12 | 18 | 0 | 0 | 26.48s | 222.7 MB |
| [gsingharoy/httprouter-tutorial/part4](https://github.com/gsingharoy/httprouter-tutorial/tree/master/part4) | `master` 浅克隆 | 8 | 285 | 10 | 19 | 6 | 2 | 26.65s | 219.7 MB |

说明：

- 表中的 Entrypoints 为扫描摘要中的入口点总数，包含 `main`、兜底采集的用户函数和路由处理函数；验证口径以 `GET`/`POST`/`Handle` 注册的回调函数为准。
- `httprouter-tutorial/part4` 的路由在循环中通过 `router.Handle(route.Method, route.Path, handle)` 动态注册，同时外层还有 `Logger` 包装；适配器通过 `(http.ResponseWriter, *http.Request, httprouter.Params)` 签名兜底识别 4 个路由处理函数，并命中 `BookCreate` 的反序列化链路。

### API 识别准确率

以人工标注的路由处理函数为基准，对比 YASA 实际识别的入口点函数（按函数名去重）：

| 项目 | 人工标注处理函数 | 识别到的处理函数 | 准确率 |
| --- | ---: | ---: | ---: |
| 合成测试项目 `test/go/httprouter-cases` | 4 | 4 | 100% |
| `GoShort` | 3 | 3 | 100% |
| `httprouter-tutorial/part4` | 4 | 4 | 100% |
| **合计** | **11** | **11** | **100%** |

统计口径：

- 按唯一命名路由处理函数去重；同一个函数绑定多个路由只计一次。
- 匿名闭包、`safeHandler` 等无污点流的处理函数也纳入入口识别验证，只是不产生 finding。
- 通过 `http.HandlerFunc` / `http.Handler` 注册且内部再包装的函数按注册处实际处理函数统计；完全动态生成、反射注册或无法静态绑定到具体函数的 handler 不计入。

## 已知边界

- 兜底模式按 `(http.ResponseWriter, *http.Request, httprouter.Params)` 签名扫描，可能把少量同签名的辅助函数计入入口。
- 路由注册如果来自运行时动态拼接、反射或依赖注入容器中无法静态解析的接口调用，静态分析无法完整展开。
- 通过应用自定义高阶函数返回 `httprouter.Handle` 的包装器不会被穿透为原始处理函数；需要由包装器本身符合 `httprouter.Handle` 签名或直接传入路由注册方法。
