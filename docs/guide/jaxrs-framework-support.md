# Java / Jakarta JAX-RS 框架静态污点分析适配指南

本文档介绍 YASA 对 **Java EE / Jakarta EE JAX-RS RESTful Web Services** 标准及主流实现（**Eclipse Jersey**、**JBoss RESTEasy**、**Quarkus REST / RESTEasy Reactive**、**Apache CXF** 等）的框架级入口采集、污点源建模、容器上下文追踪与净化器支持。

---

## 1. 概述与架构

在传统 Java SAST 扫描中，若未对 JAX-RS 规范做专门建模，分析器往往只能依赖全量调用图边界盲扫，既无法精准区分 `@QueryParam` / `@BeanParam` 等外部可控输入与 `@Context SecurityContext` 等容器内部对象，也容易漏掉**类字段属性注入**、**接口契约注解继承**及 **`@POST`/`@PUT`/`@PATCH` 无注解请求体反序列化 DTO**。

YASA 通过新增以下核心组件完成对 `javax.ws.rs.*`（JAX-RS 1.x / 2.x）与 `jakarta.ws.rs.*`（Jakarta RESTful Web Services 3.x / 4.x）的原生支持：

- **入口与污点源采集器**：`src/engine/analyzer/java/jaxrs/entrypoint-collector/jaxrs-default-entrypoint.ts`
- **JAX-RS 污点分析检查器**：`src/checker/taint/java/jaxrs-taint-checker.ts`
  - 检查器 ID：`taint_flow_jaxrs_input`
  - 默认规则包 ID：`taint-flow-jaxrs-default`（集成 `taint_flow_jaxrs_input`、`callgraph`、`sanitizer`）
- **示例规则配置**：`resource/example-rule-config/rule_config_jaxrs.json`

---

## 2. 支持的 JAX-RS 语法与污点建模能力

### 2.1 资源类与 HTTP 路由入口（EntryPoints）
同时兼容 `javax.ws.rs.*` 与 `jakarta.ws.rs.*` 命名空间（含全限定注解写法）：

1. **资源类与子资源定位器**：
   - 类级 `@Path` / `@ApplicationPath` 标记的根资源类（Root Resource Class）；
   - 方法级 HTTP 动词注解：`@GET`、`@POST`、`@PUT`、`@DELETE`、`@PATCH`、`@HEAD`、`@OPTIONS`；
   - 方法级 `@Path` 子资源方法与子资源定位器（Sub-Resource Locator）。
2. **接口契约式 JAX-RS 资源（Interface-Driven Contract）**：
   - 支持在 Java `interface` 或抽象基类上声明 `@Path`、`@GET`/`@POST` 及 `@PathParam`/`@QueryParam`，而在实现类（`implements XxxApi`）中省略注解的企业级分层写法，自动将入口绑定到具体实现方法并映射对应形参污点源。
3. **非服务端客户端隔离**：
   - 自动排除导入了 `retrofit2.http.*` 或 `feign.*` 的声明式 HTTP 客户端接口文件，避免误将出站客户端当作入站服务端入口。

### 2.2 参数、字段与请求体污点源（Taint Sources）

| 污点源类别 | 支持的注解 / API 形态 | 说明 |
| :--- | :--- | :--- |
| **方法形参绑定** | `@QueryParam`、`@PathParam`、`@HeaderParam`、`@CookieParam`、`@FormParam`、`@MatrixParam`、`@BeanParam` | 同时兼容 Quarkus REST `@RestQuery`/`@RestPath`/`@RestHeader`/`@RestCookie`/`@RestForm`/`@RestMatrix`/`@MultipartForm` 及 Jersey `@FormDataParam` |
| **资源类 / DTO 字段与 Setter 注入** | 类成员变量或 Setter 方法上的 `@QueryParam`、`@PathParam`、`@HeaderParam`、`@CookieParam`、`@FormParam`、`@MatrixParam`、`@BeanParam` | 支持方法体内通过裸标识符 `field`、`this.field`、`bean.field` 或 `bean.getField()` 访问 |
| **无注解请求实体（Entity Body）** | `@POST`、`@PUT`、`@PATCH` 资源方法上的无绑定注解形参（允许带 `@Valid`、`@NotNull` 等校验注解） | 自动将请求体字符串、字节流或反序列化 POJO DTO（含 `dto.getXxx()` 属性读取）标记为 `JAVA_INPUT`；`@GET`/`@DELETE`/`@HEAD`/`@OPTIONS` 无注解参数与 `@Context`/`@Suspended` 容器注入参数不会误标 |
| **`@Context` 容器上下文读取器** | `UriInfo.getQueryParameters()`、`getPathParameters()`、`getPath()`、`getPathSegments()`、`getRequestUri()`、`getAbsolutePath()`；`HttpHeaders.getRequestHeader()`、`getRequestHeaders()`、`getHeaderString()`、`getCookies()`；`PathSegment.getMatrixParameters()`；`Form.asMap()` | 自动建模返回值污点源，并跨 `MultivaluedMap.getFirst()`、`Map.get()`、`URI.toString()`、`Cookie.getValue()` 持续传递污点链路 |

### 2.3 内置与示例汇聚点（Sinks）及净化器（Sanitizers）

`rule_config_jaxrs.json`（及检查器无配置回退默认集）覆盖 7 类主流 Java Web 高危漏洞汇聚点：

1. **命令执行（`JavaCommandExec`）**：`Runtime.exec`、`Runtime.getRuntime().exec`、`new ProcessBuilder(...)`、`ProcessBuilder.command`
2. **SQL 注入（`JavaSQLInjection`）**：`Statement.executeQuery/execute/executeUpdate`、`Connection.prepareStatement`、`EntityManager.createNativeQuery/createQuery`、`JdbcTemplate.query/execute`
3. **JNDI 注入（`JavaJNDIInjection`）**：`Context.lookup`、`InitialContext.lookup`、`DirContext.lookup`
4. **服务端请求伪造（`JavaSSRF`）**：`new URL(...)`、`URL.openConnection/openStream`、JAX-RS `Client.target(...)`、`HttpClient.send`、`CloseableHttpClient.execute`
5. **路径穿越与任意文件读写（`JavaPathTraversal`）**：`new File(...)`、`new FileInputStream/FileOutputStream/FileReader/FileWriter(...)`、`Paths.get(...)`、`Files.readAllBytes/readString/newInputStream/write(...)`
6. **XML 外部实体注入（`JavaXXE`）**：`DocumentBuilder.parse`、`SAXParser.parse`、`XMLReader.parse`、`SAXReader.read`、`SAXBuilder.build`、`Unmarshaller.unmarshal`
7. **开放重定向（`JaxrsOpenRedirect`）**：`Response.seeOther(...)`、`Response.temporaryRedirect(...)`、`ResponseBuilder.location(...)`、`HttpServletResponse.sendRedirect(...)`

同时内置标准类型强转与文件名净化器，消除常见误报：
- 数值 / 布尔 / UUID 强类型解析：`Integer.parseInt`、`Integer.valueOf`、`Long.parseLong`、`Double.parseDouble`、`Boolean.parseBoolean`、`UUID.fromString`
- 路径基名提取：`FilenameUtils.getName`、`FilenameUtils.getBaseName`

---

## 3. 快速上手命令行示例

### 使用 `taint-flow-jaxrs-default` 规则包扫描 JAX-RS / Jersey / Quarkus REST 项目

```bash
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts \
  --sourcePath /path/to/your-jaxrs-project \
  --language java \
  --checkerPackIds taint-flow-jaxrs-default \
  --ruleConfigFile resource/example-rule-config/rule_config_jaxrs.json \
  --report ./report
```

### 仅使用内置默认规则快速扫描（免外部 `--ruleConfigFile`）

```bash
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts \
  --sourcePath /path/to/your-jaxrs-project \
  --language java \
  --checkerIds taint_flow_jaxrs_input \
  --report ./report
```

扫描完成后，可在 `./report/report.sarif` 中查看完整的 `SOURCE -> CALL -> ARG PASS -> Var Pass -> SINK` 跨方法污点追踪报告。
