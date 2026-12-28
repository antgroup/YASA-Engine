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

## 使用方式

使用默认 Go 规则包扫描：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/chi-project \
  --language go \
  --checkerPackIds taint-flow-golang-default \
  --ruleConfigFile resource/example-rule-config/rule_config_go.json \
  --report /tmp/chi-report
```

报告输出到指定目录的 `report.sarif`，摘要信息在 `scan_summary.json`。

## 验证结果

- `npx tsc --noEmit` 通过。
- 合成样例覆盖 `Get/Post/Handle/Method/MethodFunc/Mount/HandleFunc/Group/Route/With/Use/URLParam` 等写法：12 个有效入口，22 条 findings。
- 真实项目 `go-rest-starter`：16 个入口，12 条 findings，路由自动采集正常。
- 真实项目 `golangRestfulAPISample`：路由注册藏在依赖注入和接口调用中，通过 handler 签名兜底采集到 9 个入口。

## 已知边界

- 兜底模式按 `(http.ResponseWriter, *http.Request)` 签名扫描，可能把少量同签名的辅助函数计入入口。
- 路由注册如果来自运行时动态拼接或反射，静态分析无法完整展开。