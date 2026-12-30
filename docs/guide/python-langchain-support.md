# Python LangChain 框架污点分析适配文档

## 1. 背景与适配目标

LangChain（含 `langchain`、`langchain_core`、`langchain_community`、`langchain_experimental`、模型集成包及 `langserve`）是 Python 生态常用的 LLM / Agent 应用编排框架。其执行与数据流特征不同于传统 Web 路由框架：

1. **多形态 Agent/Tool/Chain 入口**：包括继承 `BaseTool` / `StructuredTool` / `Tool` 的 `_run` / `_arun` 方法、来自 LangChain 导入的 `@tool`（含别名）与 `@chain` 装饰器函数、通过 `Tool(func=...)` / `StructuredTool.from_function(func=..., coroutine=...)` 编程式注册的回调、自定义 `Chain` / `Runnable` 子类方法、`BaseCallbackHandler` 回调，以及 `langserve.add_routes(app, runnable, path=...)` 暴露的路由链。
2. **LCEL 管道组合语法（`|` / `.pipe()` / `RunnableSequence`）**：现代 LangChain 广泛使用按位或运算符 `|` 拼接执行管道（例如 `prompt | llm | StrOutputParser() | RunnableLambda(fn)` 或 `{"cmd": RunnablePassthrough()} | prompt | fn`），并叠加 `.with_config()` / `.with_retry()` / `.bind()` 等修饰器。在 UAST/PythonAnalyzer 中 `|` 会规约为 `BinaryExprValue`，需在调用 `.invoke()` / `.ainvoke()` / `.batch()` / `.stream()` 时按阶段顺序展开并执行内部函数与分支映射。
3. **框架特有安全汇点**：LangChain 生态包含多类高危执行、加载与反序列化 API（如 `PythonREPLTool`、`ShellTool`、`SQLDatabase.run`、`WebBaseLoader`、`load_prompt`、`langchain_core.load.loads`、`FAISS.load_local`、`PromptTemplate(..., template_format="jinja2")`、`TextLoader` 等），其中部分 API 属于条件敏感汇点（如 `FAISS.load_local` 仅在 `allow_dangerous_deserialization=True` 时触发，`PromptTemplate` 仅在 `template_format="jinja2"` 时构成模板注入）。

本适配基于 YASA 的 Python 分析引擎，实现了**入口点收集、LCEL/Runnable 运行时调用建模与 LangChain 专属污点检查器**三层支持。

---

## 2. 总体架构与文件清单

| 模块层级 | 文件路径 | 核心职责 |
| :--- | :--- | :--- |
| 公共定义与注册表 | `src/engine/analyzer/python/langchain/langchain-common.ts` | 维护 LangChain 生态包白名单（排除 `langchain_tests` / `*.testing`）、构造器与汇点分类表、文件级导入别名注册表及关键字参数提取辅助函数。 |
| 入口点收集器 | `src/engine/analyzer/python/langchain/entrypoint-collector/langchain-entrypoint.ts` | 静态收集 `BaseTool`/`Chain`/`Runnable`/`BaseCallbackHandler` 子类（含多级继承）、LangChain 导入的 `@tool`/`@chain` 装饰器函数，以及 `Tool`/`StructuredTool.from_function` 绑定的目标函数，排除 `self`/`run_manager`/`callbacks`/`config`/`run_id` 等框架元数据参数。 |
| LCEL 与调用建模 | `src/engine/analyzer/python/langchain/langchain-call-model.ts` | 接入 `handlePythonFrameworkCall`：标记 LangChain 构造器返回对象元数据；展开 `BinaryExprValue('|')`、`RunnableSequence`、`.pipe()` 管道并顺序执行 `RunnableLambda`/Python 闭包/字典 `RunnablePassthrough` + `operator.itemgetter` 分支；保留 `.with_config`/`.with_retry`/`.bind` 元数据；支持 `AgentExecutor` 工具分发与 `langserve.add_routes` 路由入口触发。 |
| 专属污点 Checker | `src/checker/taint/python/langchain-taint-checker.ts` | 实现 `taint_flow_python_langchain_input`：检测 7 类 LangChain 专属汇点、接收 LCEL/AgentExecutor 内置危险工具的 sink 上报、透传 `.content`/`.text`/`.page_content`/`.output` 响应属性污点，并支持独立规则包 `taint-flow-python-langchain` 运行。 |
| 框架接入与配置 | `src/engine/analyzer/python/common/entrypoint-collector/python-entrypoint.ts`<br>`src/engine/analyzer/python/framework-call-model.ts`<br>`resource/checker/checker-config.json`<br>`resource/checker/checker-pack-config.json` | 挂载入口点收集器与调用模型；将 `taint_flow_python_langchain_input` 加入 `taint-flow-python-default`、`taint-flow-python-inner` 以及独立的 `taint-flow-python-langchain` 规则包。 |
| 测试套件 | `test/python/test-langchain-taint.ts`<br>`test/python/langchain-cases/01..19_*.py` | 21 项自动化测试（1 项静态收集单测 + 19 项端到端正负例集成测试 + 1 项独立规则包验证）。 |

---

## 3. 支持的 LangChain API 矩阵

### 3.1 入口点（EntryPoints）
- **工具子类**：直接或间接继承 `BaseTool` / `StructuredTool` / `Tool` 的 `_run`、`_arun`、`run`、`arun`（`attribute: LangChainTool`）。
- **装饰器入口**：确认源自 LangChain 导入的 `@tool`（含别名与带参调用）及 `@chain`（`attribute: LangChainTool` / `LangChainChain`）。
- **编程式工具绑定**：`Tool(func=...)`、`Tool.from_function(...)`、`StructuredTool(func=...)`、`StructuredTool.from_function(func=..., coroutine=...)`。
- **自定义链与可运行对象**：继承 `Chain` / `LLMChain` 的 `_call` / `_acall`，以及继承 `Runnable` / `RunnableSerializable` 的 `invoke` / `ainvoke`。
- **回调处理器**：继承 `BaseCallbackHandler` / `AsyncCallbackHandler` 的 `on_llm_end`、`on_llm_new_token`、`on_chat_model_start`、`on_tool_start`、`on_tool_end`、`on_agent_action`、`on_agent_finish`、`on_chain_start`、`on_chain_end`、`on_retriever_end`。
- **LangServe 路由暴露**：`langserve.add_routes(app, runnable, path=...)`。

### 3.2 LCEL 与运行时传播建模
- **管道组合**：`|`（`BinaryExprValue`）、`.pipe(next)`、`RunnableSequence(first, middle, last)`。
- **分支与取值**：字典字面量分支、`RunnableParallel`、`RunnablePassthrough`、`operator.itemgetter("k")`（按字典键分别保留污点，未受污染常量分支不产生误报）。
- **修饰器透传**：`.bind`、`.bind_tools`、`.with_config`、`.with_retry`、`.with_fallbacks`、`.with_types`、`.with_listeners`、`.with_structured_output`、`.partial`。
- **执行与响应传播**：`.invoke` / `.ainvoke` / `.batch` / `.abatch` / `.stream` / `.astream` / `.run` / `.arun` / `.predict` / `.format` / `.format_prompt` / `.format_messages`，以及响应对象 `.content` / `.text` / `.page_content` / `.output` 属性访问。
- **Agent 分发**：`AgentExecutor(agent=..., tools=[...])` 与 `initialize_agent(tools, ...)` 向已注册工具分发输入污点。

### 3.3 专属安全汇点（Sinks）

| 告警类别 | 覆盖 API | 触发条件 |
| :--- | :--- | :--- |
| `LangChainCodeExec` | `PythonREPL`、`PythonREPLTool`、`PythonAstREPLTool`、`PALChain`、`LLMMathChain`、`create_pandas_dataframe_agent`、`create_csv_agent`、`create_python_agent` | 污点流入 `.run` / `.invoke` / 直接调用（pandas/csv agent 显式 `allow_dangerous_code=False` 时不报） |
| `LangChainCommandExec` | `ShellTool`、`BashProcess` | 污点流入 `.run` / `.invoke` / `.arun` / `.ainvoke` |
| `LangChainSqlInjection` | `SQLDatabase.run` / `run_no_throw`、`QuerySQLDataBaseTool`、`QuerySQLDatabaseTool`、`SQLDatabaseChain` | 污点流入 SQL 执行参数 |
| `LangChainSSRF` | `WebBaseLoader`、`UnstructuredURLLoader`、`RecursiveUrlLoader`、`SitemapLoader`、`SeleniumURLLoader`、`PlaywrightURLLoader`、`AsyncHtmlLoader`、`AsyncChromiumLoader`、`Requests*Tool`、`RequestsWrapper` / `TextRequestsWrapper` | 污点流入 URL 参数（常量 URL 不报） |
| `LangChainDeserialization` | `load_prompt`、`load_chain`、`load_agent`、`langchain_core.load.loads` / `load`、`langchain.load.loads` / `load`、`FAISS.load_local` | 路径或负载携带污点；`FAISS.load_local` 仅在 `allow_dangerous_deserialization=True` 时上报 |
| `LangChainTemplateInjection` | `PromptTemplate`、`ChatPromptTemplate` 及其 `.from_template` | 模板参数携带污点且显式指定 `template_format="jinja2"`（默认 `f-string` 不报） |
| `LangChainPathTraversal` | `TextLoader`、`PyPDFLoader`、`CSVLoader`、`DirectoryLoader`、`JSONLoader`、`UnstructuredFileLoader`、`ReadFileTool`、`WriteFileTool`、`DeleteFileTool`、`CopyFileTool`、`MoveFileTool` | 文件路径参数携带污点 |

---

## 4. 使用方式

### 4.1 随默认 Python 规则包运行

```bash
yasa --language python \
  --checkerPackIds taint-flow-python-default \
  --ruleConfigFile resource/example-rule-config/rule_config_python.json \
  --report ./report \
  /path/to/langchain-app
```

### 4.2 仅运行 LangChain 规则包

```bash
yasa --language python \
  --checkerPackIds taint-flow-python-langchain \
  --ruleConfigFile resource/example-rule-config/rule_config_python.json \
  --report ./report \
  /path/to/langchain-app
```

### 4.3 运行本模块测试套件

```bash
npm run test-langchain
```

---

## 5. 测试与真实项目验证结果

### 5.1 自动化测试套件（21/21 通过）

运行 `npm run test-langchain`、`npm run typecheck`、`node check-requires.js` 与 ESLint 检查（4 个新增源码文件 `0 errors`），全部 21 项测试通过（覆盖 `BaseTool` 多级继承、别名 `@tool`/`@chain`、`StructuredTool.from_function`、LCEL `|` / `RunnableSequence` / `.pipe()` / `RunnableLambda` / `RunnablePassthrough` / `itemgetter`、7 类专属汇点、6 项安全/非 LangChain 干扰 0 误报对照，以及独立 `taint-flow-python-langchain` 规则包）。

### 5.2 真实开源 LangChain 仓库验证

在 3 个官方 `langchain-ai` 仓库上运行全量静态采集对照与端到端扫描：

| 开源项目 | 文件数 / 代码行 | LangChain 文件识别 | 采集到的框架入口点 | 耗时（`default` / `langchain`） | 峰值 RSS（`default` / `langchain`） | 复核结果 |
| :--- | :---: | :---: | :--- | :---: | :---: | :--- |
| `langchain-ai/streamlit-agent`（`streamlit_agent/`） | 13 / 874 LoC | 10/10 识别，3/3 非框架排除 | 11（`LangChainCallback`） | 5.38s / 1.59s | 262 MB / 232 MB | 0 误报 |
| `langchain-ai/langserve`（`examples/`） | 26 / 2,767 LoC | 26/26 识别 | 9（4 `LangChainRunnable` + 5 `LangChainTool`） | 2.93s / 1.95s | 278 MB / 266 MB | 0 误报 |
| `langchain-ai/chat-langchain`（`src/`） | 26 / 6,242 LoC | 17/17 识别，9/9 非框架排除 | 5（`LangChainTool`） | 25.13s / 2.65s | 554 MB / 275 MB | `langchain` 规则包检出 `@tool check_links` -> `_check_urls_async` -> `_check_single_url` -> `httpx.AsyncClient.get`（17 步异步跨函数数据流，原仓库已通过自定义 `_PublicAddressTransport` 缓解），LangChain 专属汇点 0 误报 |
| **合计** | **65 / 9,883 LoC** | **53/53 识别，12/12 排除（100%）** | **25** | **33.44s / 6.19s** | **≤ 554 MB / ≤ 275 MB** | **0 专属汇点误报** |

---

## 6. 已知边界说明

- 仅对导入 LangChain 官方生态包前缀（`langchain`、`langchain_core`、`langchain_community`、`langchain_experimental`、官方模型/向量库扩展包及 `langserve`）的源文件启用规则与 LCEL 建模；第三方自定义封装包（如独立命名空间下的自定义装饰器）不会被误判为 LangChain 框架模块。
- 当业务代码通过自定义 `httpx` Transport 或运行时网络白名单在底层做 SSRF 缓解（如 `chat-langchain` 中的 `_PublicAddressTransport`）时，静态分析仍会报告参数到 HTTP 客户端的数据流路径，需要人工结合运行时防护逻辑确认可利用性。
