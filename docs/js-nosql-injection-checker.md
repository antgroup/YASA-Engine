# YASA JavaScript / TypeScript NoSQL 注入检测器（CWE-943）技术文档与测试报告

本文档说明 YASA 新增的 **JavaScript / TypeScript NoSQL 注入检测器**（`taint_flow_js_nosql_injection` / `taint-flow-js-nosql`）的设计原理、风险分级、净化与守卫建模、使用方法以及在真实开源项目上的实测结果（对应 Issue #63）。

---

## 1. 核心文件与变更范围

本检测器完全独立封装于 `src/checker/taint/js/nosql/` 下，不侵入 `JsAnalyzer` 核心引擎，变更清单如下：

| 文件路径 | 职责说明 |
| --- | --- |
| `src/checker/taint/js/nosql/nosql-provenance.ts` | 导入溯源与模型追踪（`mongodb` / `mongoose` / `@nestjs/mongoose` / `monk` / `nedb` / `@typegoose/typegoose`）、跨文件模型导出/导入不动点传播、类型守卫行号区间分析、风险分级评估、HTTP Handler 入口自动发现与未解析相对导入补连边 |
| `src/checker/taint/js/nosql/js-nosql-injection-checker.ts` | `taint_flow_js_nosql_injection` Checker 实现：串联多框架污点标签兼容、细粒度 `misc_` 净化标记（不清空原始污点以防止 `$where` 漏报）与动态计算键可追踪源补齐 |
| `resource/example-rule-config/rule_config_js_nosql.json` | 专用规则配置（覆盖 Express `req.*`、Fastify `request.*`、Koa `ctx.*` 默认输入源） |
| `resource/checker/checker-config.json` | 注册 `taint_flow_js_nosql_injection` |
| `resource/checker/checker-pack-config.json` | 注册 `taint-flow-js-nosql` 检查包（`taint_flow_js_nosql_injection` + `callgraph` + `sanitizer`） |
| `test/javascript/test-js-nosql-injection-checker.ts` | 9 组完整 `JsAnalyzer.analyzeProject` 端到端对抗测试（正样本 + 误报抑制 + 守卫绕过 + 跨文件净化传播） |

---

## 2. 检测能力与误报抑制设计

### 2.1 三级风险分类（`SINK Attribute`）

| 风险类别 | 典型触发场景 | 是否可被 `String()` / `typeof === 'string'` / `$eq` 净化 |
| --- | --- | --- |
| **`NoSQLWhereCodeInjection`** | `$where`、`$function`、`$accumulator`、`mapReduce(...)` 接收未净化污点（含 `var query = { $where: ... }; collection.find(query)` 间接传递） | **否**（MongoDB 在服务端以 JavaScript 执行 `$where` 等操作符，原生强转无法阻止代码注入） |
| **`NoSQLRegexInjection`** | `{ field: { $regex: tainted } }` 或 `.regex(tainted)` 未经过正则转义 | **否**（需通过 `escapeRegExp` / `escapeStringRegexp` 转义元字符） |
| **`NoSQLOperatorInjection`** | `find(req.body)`、`findOne({ username: req.body.username })`、展开 `{ ...req.body }`、动态计算键 `{ [req.query.k]: v }`、`aggregate(req.body.pipeline)`、`updateOne`、`deleteMany`、`distinct`、`findById`、`.where().equals()` | **是**（可被类型强转、`mongo-sanitize` / `sanitizeFilter`、`$eq` 安全等值包裹及 `typeof` / `ObjectId.isValid` 守卫净化） |

### 2.2 导入溯源防误报（Import Provenance）

- 仅当调用接收者具备明确 NoSQL 驱动/ODM 溯源时才触发检查：
  - `mongoose.model(...)` / `model(...)` / `connection.model(...)` / `getModelForClass(...)`
  - `new MongoClient(...)` / `client.db(...).collection(...)` / `db.collection(...)`
  - `monk(...).get(...)` / `new Datastore(...)`（`nedb` / `nedb-promises` / `@seald-io/nedb`）
  - TypeScript 字段与 NestJS 装饰器：`@InjectModel(...)`、`Model<T>`、`Collection<T>`、`Db`、`MongoClient`
  - 跨文件模型导出/导入（`module.exports = Model`、`export default Model`、`export const Model = ...`），最多 3 轮不动点传播。
- 非 Mongo 接收者（如 `Array.prototype.find`、`Map.prototype.delete`、无驱动导入的自定义 `repo.findOne(req.body)`）**零误报**。
- 递归穿透 `TryStatement`、`IfStatement`、`WhileStatement`、`ForStatement` 与 `AwaitExpression`，准确识别 `try { var collection = db.collection('notes') }` 等真实业务写法。

### 2.3 净化函数、安全写法与守卫感知

- **原生类型强转**：`String(x)`、`Number(x)`、`parseInt(x)`、`parseFloat(x)`、`Boolean(x)`、`x.toString()`、`new ObjectId(x)` / `ObjectId(x)`。通过 `ret.misc_.nosqlPrimitiveSanitized = true` 跨文件透传，**不清空底层污点标签**，因此同一个强转值若随后流入 `$where` 仍会被准确检出。
- **对象级净化**：`mongo-sanitize`、`express-mongo-sanitize`、`mongoose.sanitizeFilter(...)`。
- **MongoDB `$eq` 字面量等值包裹**：`{ email: { $eq: req.body.email } }`（仅当值为非对象表达式时抑制 `NoSQLOperatorInjection`，与 CodeQL `NoSQLInjection` 语义对齐）。
- **正则转义**：`escapeRegExp`、`escapeRegex`、`escapeStringRegexp`（支持 `escape-string-regexp` 与 `lodash` 导入）。
- **类型守卫区间分析**：支持正向分支 `if (typeof x === 'string') { ... }`、早返回/抛异常 `if (typeof x !== 'string') return; ...` 以及 `ObjectId.isValid(x)` / `_.isString(x)`；守卫**绝不抑制** `$where` 代码注入。
- **多框架标签兼容**：独立运行使用 `JS_NOSQL_INPUT`，亦可与 `taint_flow_js_input`、`taint_flow_express_input`、`taint_flow_nestjs_input` 组合复用其污点标签。
- **`entryPointMode` 兼容**：严格遵循 `ONLY_CUSTOM` 模式；默认自动发现具名 HTTP Handler、`exports.<handler>`、`module.exports = { handler: ... }`、类方法与路由回调引用。

---

## 3. 使用方式

```bash
# 使用 taint-flow-js-nosql 检查包独立扫描
npx tsx src/main.ts \
  --sourcePath /path/to/project/src \
  --checkerPackIds taint-flow-js-nosql \
  --language javascript \
  --ruleConfigFile resource/example-rule-config/rule_config_js_nosql.json \
  --report /path/to/report

# 运行端到端测试套件
npx mocha --require tsx/cjs test/javascript/test-js-nosql-injection-checker.ts
```

---

## 4. 验证与测试报告

### 4.1 测试环境与自动化测试结果

- **YASA 版本**：v0.3.3（Node.js v24.16.0，Windows）
- **端到端测试套件**（`test/javascript/test-js-nosql-injection-checker.ts`）：**9 / 9 passing（0 failing）**
  - Mongoose `find` / `findOne` / `findOneAndUpdate` / `deleteMany` / `aggregate` / `distinct`
  - 原生 `mongodb` `client.db().collection()` 与跨文件导出模型
  - `$where`（含 `String()` 强转与 `typeof` 守卫绕过）与 `mapReduce` 升级为 `NoSQLWhereCodeInjection`
  - 对象展开 `{ ...req.body }`、动态计算键 `{ [req.query.field]: 'ok' }`、未转义 `$regex` 与链式 `.where().equals()`
  - 非 Mongo `Array.find` / `Map.delete` / 无溯源自定义 repo 零误报
  - `String` / `Number` / `.toString()` / `new ObjectId` / `mongo-sanitize` / `sanitizeFilter` / `escapeStringRegexp` / `$eq` 安全等值包裹零误报
  - `typeof === 'string'` 正向分支、`typeof !== 'string'` 早返回、`ObjectId.isValid` 守卫零误报
  - Koa `ctx.request.body` / Fastify `request.body` 与 `ONLY_CUSTOM` 模式遵循
  - 跨文件 3 跳 `controller -> service -> model` 原生强转标记传播（安全调用 0 告警、危险调用 1 告警）
- **回归测试**（含 JS/Rules/CallArgs 既有套件）：**180 / 180 passing（0 failing）**
- **静态检查**：`npx tsc --noEmit` 0 errors、`npm run typecheck` 0 errors、`node check-requires.js` 1,366 require() 全通过、ESLint（两个新增 TS 源文件）**0 errors, 0 warnings**。

### 4.2 真实开源仓库端到端实测

| 开源项目 | 规模 | 自动识别入口 | 总耗时 / 峰值 RSS | Findings | 关键验证结果 |
| --- | --- | --- | --- | --- | --- |
| [snoopysecurity/dvws-node](https://github.com/snoopysecurity/dvws-node) (`src/`) | 40 files / 4,559 LOC | 52 | 9.79s / 318 MB | **22**（1 `NoSQLWhereCodeInjection` + 21 `NoSQLOperatorInjection`） | 精准检出 `controllers/notes.js:161-166`（`search_note`：`req.body.search` → `var query = { $where: ... }` → `collection.find(query)`，输出完整 4 步 SARIF 调用链）；正确放过常量 `$where`（`notes.js:191` `display_all`）和 `cookies.find(...)`（`users.js:38`）；同时检出 `notes.js:133/143`、`users.js:163` 等真实未校验查询 |
| [sahat/hackathon-starter](https://github.com/sahat/hackathon-starter) (`controllers/` + `models/`) | 9 files / 5,053 LOC | 79 | 9.25s / 426 MB | **7**（由优化前的 13 降至 7） | 实测发现并新增 `{ field: { $eq: val } }` 安全等值包裹规则后，精准消除全部 6 条 `$eq` 误报；剩余 7 条中 6 条为底层引擎 `req.user.id` / `req.session.*` 同对象污点扩散，1 条为 `controllers/webauthn.js:62` 经 `Buffer.from(...)` 转换后的 binary 查询（详见第 5 节已知边界） |

---

## 5. 已知边界与后续改进方向

1. **底层 `req` 对象成员污点隔离**：在 `dvws-node` 与 `hackathon-starter` 中观察到 `req.query.*` / `req.body.*` 触发后，部分框架挂在 `req` 上的会话属性（如 `req.decoded.user`、`req.user.id`、`req.session.twoFactorPendingUserId`）可能被 `JsAnalyzer` 视为同源受污染属性，后续可结合引擎级源属性精确隔离进一步压低误报。
2. **`Buffer.from(...)` / `String.prototype.toLowerCase()` 等非对象返回值**：将 `Buffer.from(x)` 等确认返回原始/二进制类型的调用纳入安全转换列表可进一步消除如 `webauthn.js:62` 的误报。
3. **动态路由内联箭头回调**：类似 `router.get('/path', (req, res) => ...)` 的匿名内联路由回调建议配合独立 Express/Koa/Fastify 框架适配 Checker 联合使用。
