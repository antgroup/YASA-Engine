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

## 使用方式

使用默认 Go 规则包扫描：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/hertz-project \
  --language go \
  --checkerPackIds taint-flow-golang-default \
  --ruleConfigFile resource/example-rule-config/rule_config_go.json \
  --report /tmp/hertz-report
```

报告输出到指定目录的 `report.sarif`，摘要信息在 `scan_summary.json`。

## 验证结果

- `npx tsc --noEmit` 通过。
- 合成样例覆盖 `server.New`、普通路由、EX 路由、`Group`、嵌套 `Group`、`NoRoute`、`NoMethod`、`Use` 和 `app.HandlerFunc`：12 个入口，12 条 findings。
- 合成变参样例 `hertz_append`：2 个入口，1 条 findings，`append(mw(), handler)...` 中的 handler 可以被兜底采集。
- 真实项目 `hertz-admin`：13 个入口，10 条 findings。
- 真实项目 `TikGok`：6 个 main 和 17 个 handler，共 23 个入口，3 条 findings。

## 已知边界

- 兜底逻辑只在自动采集到的非 main 入口不超过 1 个时启用，避免普通多路由项目重复添加入口。
- 生成代码中只被动态拼接、没有标准 Hertz handler 签名的处理函数，仍依赖自动路由采集。