# YASA NestJS 框架污点分析适配指南与实测报告

本文档说明 YASA 针对 **TypeScript / JavaScript NestJS** 框架的自动入口采集、装饰器污点源建模、跨文件构造器依赖注入（DI）连边机制，以及在真实开源 NestJS 项目上的验证结果（对应 Issue #64）。

---

## 1. 架构概览与核心文件

NestJS 框架适配完全集成在 YASA 现有 `JavaScriptAnalyzer` 分析管线中，不侵入通用 JS 分析内核，新增与配置变更如下：

| 文件路径 | 职责说明 |
| --- | --- |
| `src/engine/analyzer/javascript/nestjs/entrypoint-collector/nestjs-entrypoint.ts` | 基于 `@nestjs/*` 导入溯源识别 NestJS 类/方法/参数装饰器，采集多协议入口点、生命周期入口、自定义 `createParamDecorator` 及参数级污点源 |
| `src/engine/analyzer/javascript/nestjs/entrypoint-collector/nestjs-di-resolver.ts` | 解析 TypeScript 构造器参数属性（含 `@Inject(TOKEN)`）与 `@Module({ providers: [{ provide, useClass }] })`，在符号分析前完成跨文件 DI 实例绑定与方法 `_this` 修复 |
| `src/checker/taint/js/nestjs/nestjs-taint-checker.ts` | `taint_flow_nestjs_input` Checker：串联 DI 连边、入口注册、参数/成员/返回值污点源注入、`ExecutionContext.switchToHttp().getRequest()` 及 `JSON.parse` / `req.get()` 污点传播 |
| `resource/example-rule-config/rule_config_nestjs.json` | NestJS 专用规则配置（请求属性源 + 命令执行、代码执行、TypeORM/Prisma/Sequelize/Knex SQLi、文件读写/`sendFile`、Axios/`HttpService`/`fetch` SSRF、重定向、模板注入与反序列化 Sink） |
| `resource/checker/checker-config.json` | 注册 `taint_flow_nestjs_input` |
| `resource/checker/checker-pack-config.json` | 注册 `taint-flow-nestjs` 检查包（包含 `taint_flow_nestjs_input`、`callgraph`、`sanitizer`） |
| `resource/example-rule-config/rule_config_js.json` | 将 `taint_flow_nestjs_input` 纳入默认 JS 规则配置 |
| `test/javascript/test-nestjs-taint-checker.ts` | DI 解析单测与 7 组完整 `JsAnalyzer.analyzeProject` 端到端集成测试 |

---

## 2. 支持的 NestJS 协议、装饰器与生命周期

### 2.1 入口点识别矩阵

| 协议 / 分类 | 类装饰器 / 接口 | 方法装饰器 / 钩子方法 | `EntryPoint.attribute` |
| --- | --- | --- | --- |
| **HTTP** | `@Controller` | `@Get`, `@Post`, `@Put`, `@Delete`, `@Patch`, `@Options`, `@Head`, `@All`, `@Sse` | `HTTP` |
| **GraphQL** | `@Resolver` | `@Query`, `@Mutation`, `@Subscription`, `@ResolveField` | `GraphQL` |
| **WebSocket** | `@WebSocketGateway` | `@SubscribeMessage` | `WebSocket` |
| **Microservices / gRPC** | `@Controller` / `@Injectable` | `@MessagePattern`, `@EventPattern`, `@GrpcMethod`, `@GrpcStreamMethod` | `RPC` |
| **Middleware** | `implements NestMiddleware` | `use(req, res, next)` | `Middleware` |
| **Guard** | `implements CanActivate` | `canActivate(context)` | `Guard` |
| **Pipe** | `implements PipeTransform` | `transform(value, metadata)` | `Pipe` |
| **Interceptor** | `implements NestInterceptor` | `intercept(context, next)` | `Interceptor` |

### 2.2 精准污点源建模与防误报设计

1. **装饰器来源溯源（Import Provenance）**：
   - 仅当文件显式从官方 NestJS 包（`@nestjs/common`、`@nestjs/core`、`@nestjs/graphql`、`@nestjs/websockets`、`@nestjs/microservices`、`@nestjs/platform-express`、`@nestjs/platform-fastify`）导入装饰器时才触发识别。
   - 完整支持默认命名导入、别名导入（`import { Controller as Ctrl, Query as Q } from '@nestjs/common'`）及命名空间导入（`import * as nest from '@nestjs/common'` -> `@nest.Controller` / `@nest.Body`）。
   - 普通项目或其它框架中同名的 `@Controller` / `@Get` / `@Query` 不会产生误报。
2. **输入参数与非输入参数隔离**：
   - 自动标记输入参数装饰器：`@Body`、`@Query`、`@Param`、`@Headers`、`@Req`、`@Request`、`@Ip`、`@HostParam`、`@UploadedFile`、`@UploadedFiles`、`@Session`、`@Args`、`@Context`、`@Root`、`@MessageBody`、`@Payload`、`@Ctx`。
   - 自动发现跨文件 `createParamDecorator(...)` 定义的自定义参数装饰器（如 `@User()` / `@CurrentUser()`）并标记对应形参为污点源。
   - 显式排除 `@Res`、`@Response`、`@Next`、`@ConnectedSocket`，避免将响应对象或控制流回调误标为外部输入。
3. **ExecutionContext 与调用返回值污点传播**：
   - 在 Guard / Interceptor 中自动识别 `context.switchToHttp().getRequest()`、`switchToWs().getData()`、`switchToRpc().getData()` 返回值作为污点源。
   - 对受污染输入经过 `JSON.parse(...)` 或受污染请求对象的 `req.get(...)` / `req.header(...)` 自动透传 `NESTJS_INPUT` 污点标签。
4. **`entryPointMode` 兼容**：
   - 当配置 `entryPointMode = 'ONLY_CUSTOM'` 时，严格跳过 NestJS 自动入口采集，仅执行自定义规则入口。

---

## 3. 跨文件构造器依赖注入（DI）连边机制

NestJS 业务逻辑广泛采用 `Controller -> Service -> Repository` 的多层构造器注入模式。由于 UAST 解析 TypeScript 构造器参数属性（如 `constructor(private readonly usersService: UsersService)` 或 `constructor(@Inject('CMD_RUNNER') private readonly runner: any)`）时会擦除部分类型注解与参数属性装饰器，YASA 在 `nestjs-di-resolver.ts` 中结合 AST 与 `sourceCodeCache` 实现了两级 DI 解析：

1. **类型依赖绑定**：解析 `private/protected/public/readonly` 参数属性及构造器体内的 `this.x = param` 赋值，按同文件类 -> 相对路径 import（兼容 Windows/POSIX 路径与 `.ts`/`.js`/`index.ts` 扩展名补全）-> 项目唯一类名三级解析目标服务类符号，并将其写入宿主类字段。
2. **自定义 Provider Token 绑定**：扫描所有 `@Module({ providers: [{ provide: TOKEN, useClass: ImplClass }] })` 声明，建立 `TOKEN -> ImplClass` 映射，自动连接 `@Inject(TOKEN)` 参数字段。
3. **类方法 `_this` 引用保障**：在 `startAnalyze()` 阶段（切换 `TemporarySymbolTableManager` 前）完成类符号与成员方法的 `_this` 绑定，使每入口符号解释在保持 `TemporarySymbolTableManager` 隔离的同时完整支持多跳跨文件 `this.service.repo.method(tainted)` 调用传播。

---

## 4. 使用方式

### 使用 `taint-flow-nestjs` 检查包（推荐）

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/nestjs-project/src \
  --checkerPackIds taint-flow-nestjs \
  --language javascript \
  --ruleConfigFile resource/example-rule-config/rule_config_nestjs.json \
  --report /path/to/report
```

### 运行单元测试与端到端测试

```bash
npx mocha --require tsx/cjs test/javascript/test-nestjs-taint-checker.ts
```

---

## 5. 真实开源 NestJS 项目验证报告

按照 Issue #64 验收标准，我们在 **3 个真实开源 NestJS 代码库**（覆盖企业级 REST、自定义参数装饰器、Middleware/Guard/Pipe/Interceptor、跨文件 DI、GraphQL、WebSocket、Microservices 及 gRPC）上执行了完整 `src/main.ts` CLI 扫描，并与人工/静态核对的 Ground Truth 入口清单逐一比对。

### 5.1 入口识别精度与性能汇总

| 开源项目 | 分析文件数 / LOC | Ground Truth 入口数 | YASA 识别入口数 | 入口召回率 / 精确率 | DI 绑定数 | 总耗时（`startAnalyze` / `symbolInterpret`） | 峰值 RSS | Findings |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [lujakob/nestjs-realworld-example-app](https://github.com/lujakob/nestjs-realworld-example-app) (`src/`) | 35 files / 1,209 LOC | 23 (21 HTTP + 2 Lifecycle) | **23** (21 HTTP + 2 Lifecycle) | **100.0% / 100.0%** | 5 | 9.19s (12ms / 529ms) | 309 MB | 0 |
| [brocoders/nestjs-boilerplate](https://github.com/brocoders/nestjs-boilerplate) (`src/`) | 157 files / 6,425 LOC | 26 (24 HTTP + 2 Lifecycle) | **26** (24 HTTP + 2 Lifecycle) | **100.0% / 100.0%** | 23 | 8.79s (22ms / 1.33s) | 323 MB | **1** |
| [nestjs/nest official samples](https://github.com/nestjs/nest/tree/master/sample) (`02-gateways`, `03-microservices`, `04-grpc`, `23-graphql-code-first`) | 37 files / 936 LOC | 14 (3 HTTP + 5 GraphQL + 2 WS + 3 RPC + 1 Lifecycle) | **14** (3 HTTP + 5 GraphQL + 2 WS + 3 RPC + 1 Lifecycle) | **100.0% / 100.0%** | 1 | 5.53s (9ms / 157ms) | 236 MB | 0 |
| **合计** | **229 files / 8,570 LOC** | **63** | **63** | **100.0% / 100.0%** | **29** | — | — | **1** |

### 5.2 关键验证细节

1. **`lujakob/nestjs-realworld-example-app`**：
   - 完整识别全部 5 个 Controller 的 21 个 HTTP 路由、`AuthMiddleware.use`、`ValidationPipe.transform`，以及 `src/user/user.decorator.ts` 中通过 `createParamDecorator` 定义的 `@User()` 自定义参数装饰器，共标记 31 个参数污点源并完成 5 条 Controller -> Service DI 连边。
2. **`brocoders/nestjs-boilerplate`**：
   - 157 个 TypeScript 文件在 8.79s 内完成全量解析与符号解释；完整识别 9 个 Controller 的 24 个 HTTP 路由、`RolesGuard.canActivate` 与 `ResolvePromisesInterceptor.intercept`，并完成 23 条跨文件 DI 连边。
   - 端到端检出真实文件下载路由 `FilesLocalController.download`（`src/files/infrastructure/uploader/local/files.controller.ts:60-61`）的污点流并输出合法 SARIF 报告（`report.sarif`）：
     - **Source**：`@Param('path') path: string`（第 60 行）
     - **Sink**：`response.sendFile(path, { root: './files' })`（第 61 行，`NodejsPathTraversal`；注：该项目通过 `{ root: './files' }` 做了 Express 根目录限定，静态污点流检出验证了 Source -> Sink 端到端链路与 SARIF 输出的正确性）。
3. **`nestjs/nest` 官方多协议样例集**：
   - 同时覆盖 `@WebSocketGateway` + `@SubscribeMessage`（`events.gateway.ts`）、`@MessagePattern`（`math.controller.ts`）、`@GrpcMethod` / `@GrpcStreamMethod`（`hero.controller.ts`）、`@Resolver` + `@Query` / `@Mutation` / `@Subscription`（`recipes.resolver.ts`）以及 `LoggingInterceptor.intercept`，全部 14 个多协议入口 100% 命中。

---

## 6. 已知边界与后续扩展方向

- **动态容器解析**：通过 `ModuleRef.get(...)` 或 `useFactory` 异步工厂函数动态构造的 provider 暂未建模。
- **继承控制器路由**：子类继承父类抽象 Controller 中带装饰器的路由方法暂未沿原型链展开，后续可结合类继承图扩展。
- **装饰器参数级校验管道语义**：如 `class-validator` / `ParseIntPipe` 等内置 Sanitizer 后续可在规则中补充细粒度净化规则以进一步降低潜在误报。
