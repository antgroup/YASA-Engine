# Java Servlet / Filter 框架污点分析支持指南

YASA 提供了专用的 Java Servlet / Filter 框架污点分析 Checker（`taint_flow_java_servlet_input`）与规则包（`taint-flow-java-servlet`），同时兼容 **Java EE (`javax.servlet.*`)** 与 **Jakarta EE (`jakarta.servlet.*`)** 生态（如 Tomcat、Jetty、Undertow、WildFly 以及 OWASP Java Benchmark 等靶场）。

---

## 1. 核心能力

### 1.1 自动入口点采集（EntryPoint Collector）
采集器位于 `src/engine/analyzer/java/servlet/entrypoint-collector/servlet-default-entrypoint.ts`，支持以下识别方式：

- **Servlet 类识别（含多层传递继承）**：
  - 继承 `HttpServlet` / `GenericServlet` 或实现 `Servlet`（如 `BaseServlet extends HttpServlet` → `AdminServlet extends BaseServlet`）。
  - 标注 `@WebServlet`（兼容 `javax.servlet.annotation.WebServlet` 与 `jakarta.servlet.annotation.WebServlet`）。
  - 自动采集生命周期方法：`doGet`、`doPost`、`doPut`、`doDelete`、`doHead`、`doOptions`、`doTrace`、`service`。
- **Filter 类识别（含 Spring Filter 子类）**：
  - 实现 `Filter` 或继承 `HttpFilter` / `GenericFilterBean` / `OncePerRequestFilter`。
  - 标注 `@WebFilter`。
  - 自动采集处理方法：`doFilter`、`doFilterInternal`。
- **精准签名校验**：仅采集包含 `HttpServletRequest` / `ServletRequest`（及 `Wrapper` / `MultipartHttpServletRequest`）请求参数的具体实现方法，自动跳过抽象类、接口以及非 Servlet 普通类中同名的 `doGet(String)` 方法。

### 1.2 精细化 Source 识别（防误报设计）
Checker 位于 `src/checker/taint/java/java-servlet-taint-checker.ts`，**不粗粒度污染整颗 `req` 对象或 `resp`/`chain` 参数**，而是按 Receiver 类型与方法白名单精准引入 `JAVA_INPUT` 污点：

- **`HttpServletRequest` / `ServletRequest` 攻击者可控读取 API**：
  - 参数与表单：`getParameter`、`getParameterValues`、`getParameterMap`、`getParameterNames`
  - 请求头：`getHeader`、`getHeaders`、`getHeaderNames`、`getIntHeader`、`getDateHeader`
  - URL 与路径：`getQueryString`、`getPathInfo`、`getPathTranslated`、`getRequestURI`、`getRequestURL`、`getServletPath`
  - 请求体与上传：`getInputStream`、`getReader`、`getPart`、`getParts`
  - Cookie 与主机标识：`getCookies`、`getRemoteHost`、`getRemoteUser`、`getRequestedSessionId`、`getServerName`
- **Cookie & Multipart Part 载体追踪**：
  - `Cookie.getValue()`、`getName()`、`getComment()`、`getPath()`、`getDomain()`
  - `Part.getSubmittedFileName()`、`getInputStream()`、`getHeader()`、`getContentType()`、`getName()`
- **安全元数据显式排除（避免误报）**：
  - `getContextPath()`、`getScheme()`、`getProtocol()`、`getMethod()`、`getLocalPort()`、`getContentLength()`、`isSecure()`、`getCharacterEncoding()` 等服务端/协议元数据绝不引入污点。
- **键灵敏 Request/Session Attribute 传播**：
  - 追踪同一入口内 `request.setAttribute("key", tainted)` → `request.getAttribute("key")`（以及 `session.setAttribute` → `session.getAttribute`），不同 key 之间严格隔离。

---

## 2. 使用方式

使用内置规则包 `taint-flow-java-servlet` 与示例规则文件 `resource/example-rule-config/rule_config_java_servlet.json`：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/your/servlet-project \
  --language java \
  --checkerPackIds taint-flow-java-servlet \
  --ruleConfigFile resource/example-rule-config/rule_config_java_servlet.json \
  --report ./report
```

或仅显式指定 Checker ID：

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/your/servlet-project \
  --language java \
  --checkerIds taint_flow_java_servlet_input,callgraph,sanitizer \
  --ruleConfigFile resource/example-rule-config/rule_config_java_servlet.json \
  --report ./report
```

---

## 3. 覆盖漏洞类型（示例规则）

`resource/example-rule-config/rule_config_java_servlet.json` 预置了以下 Servlet 高频 Sink 与 Sanitizer：

- 命令注入（`Runtime.exec`、`ProcessBuilder`）
- SQL 注入（`Statement.executeQuery` / `execute` / `executeUpdate` / `addBatch`、`Connection.prepareStatement`）
- 反射型 XSS（`PrintWriter.println` / `print` / `write`、`response.getWriter().println`，配套 `HtmlUtils.htmlEscape`、`StringEscapeUtils.escapeHtml4`、`ESAPI.encodeForHTML`、`Encode.forHtml` Sanitizer）
- 开放重定向（`HttpServletResponse.sendRedirect`，配套 `URLEncoder.encode` Sanitizer）
- HTTP 响应头注入（`HttpServletResponse.setHeader` / `addHeader`）
- 请求转发注入（`HttpServletRequest.getRequestDispatcher`）
- 路径穿越（`Files.readAllBytes` / `readString` / `newInputStream`、`FileInputStream`）
- JNDI 注入（`InitialContext.lookup`）、SSRF（`URL`、`CloseableHttpClient.execute`）、反序列化（`ObjectInputStream`）
