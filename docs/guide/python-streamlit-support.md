# Python Streamlit 框架污点分析适配文档

## 1. 背景与适配目标

Streamlit 是 Python 生态广泛用于数据应用与大模型（LLM/Agent）交互前端的开源框架。其执行模型区别于传统 WSGI/ASGI 路由框架：

1. **脚本顶层重执行模型**：用户每次交互都会自顶向下重跑应用脚本及 `pages/*.py`，而非仅触发路由函数。
2. **多形态入口**：除脚本顶层执行外，还包括 `@st.fragment` / `@st.dialog` 局部重渲染装饰器、`st.Page(fn)` / `st.navigation(...)` 多页注册，以及组件 `on_click` / `on_change` 回调函数。
3. **布局容器代理**：`st.sidebar`、`st.columns(...)`、`st.tabs(...)`、`st.container()`、`st.expander()`、`st.form()`、`st.popover()`、`st.empty()`、`st.status()`、`st.chat_message()` 等容器均可承载用户输入组件与渲染输出。
4. **共享会话状态**：用户输入组件声明 `key="k"` 后，其值会同步映射到 `st.session_state["k"]` / `st.session_state.k` / `st.session_state.get("k")`；而未绑定输入组件的内部配置键（如 `st.session_state["internal_mode"] = "safe_default"`）不应被误标为污点。
5. **条件敏感安全汇点**：`st.markdown` / `st.write` / `st.caption` 默认转义 HTML，仅当显式传入 `unsafe_allow_html=True` 时构成 XSS 风险；`st.html` / `st.components.v1.html` 始终渲染原始 HTML；`st.components.v1.iframe` 与 `st.link_button` 分别存在 Iframe / URL 注入风险。

本适配基于 YASA 的 Python 分析引擎，实现了面向 Streamlit 框架的**入口点收集、运行时调用建模与专属污点检查器**三层支持。

---

## 2. 总体架构与文件清单

| 模块层级 | 文件路径 | 核心职责 |
| :--- | :--- | :--- |
| 公共定义与注册表 | `src/engine/analyzer/python/streamlit/streamlit-common.ts` | 维护 Streamlit 输入组件、回调组件、容器方法、HTTP 源、装饰器入口及安全汇点集合；提供 `analyzeStreamlitImports`（自动排除 `streamlit.testing` 测试模块）、符号模块链路判定，以及按文件维护的 `streamlitFiles` / `fileWidgetKeys` / `fileContainerVars` 注册表。 |
| 入口点与静态预收集 | `src/engine/analyzer/python/streamlit/entrypoint-collector/streamlit-entrypoint.ts` | 静态识别 `@st.fragment` / `@st.experimental_fragment` / `@st.dialog` / `@st.experimental_dialog`（标记 `skipDecorators = true`）、`st.Page(fn)`、`on_click` / `on_change` 回调入口；收集拆包/赋值的容器变量（如 `col1, col2 = st.columns(2)`）和输入组件字面量 `key="..."`。 |
| 运行时调用建模 | `src/engine/analyzer/python/streamlit/streamlit-call-model.ts` | 接入 `handlePythonFrameworkCall`：实现容器返回值标记与多容器数组拆包展开、输入组件与 HTTP API 返回值 `PYTHON_INPUT` 源标记（受 `BasicRuleHandler.getPreprocessReady()` 与当前 EntryPoint 双重门控，避免 `preProcess` 误报）、`session_state.get` 非组件键误传播抑制，以及 `on_click` / `on_change` 回调实参（`args`/`kwargs`）分发。 |
| 专属污点 Checker | `src/checker/taint/python/streamlit-taint-checker.ts` | 实现 `taint_flow_python_streamlit_input`：补充去重后的 Streamlit 文件级 `fileBegin` 入口点；处理 `st.sidebar` 容器标记、`st.query_params` / `st.context.{headers,cookies,url,ip_address}` HTTP 源标记、基于组件键注册表的 `st.session_state` 键级污点标记，以及条件敏感汇点判定。 |
| 框架接入与配置 | `src/engine/analyzer/python/common/entrypoint-collector/python-entrypoint.ts`<br>`src/engine/analyzer/python/framework-call-model.ts`<br>`src/checker/taint/python/python-default-taint-checker.ts`<br>`src/checker/taint/python/python-taint-checker.ts`<br>`resource/checker/checker-config.json`<br>`resource/checker/checker-pack-config.json` | 接入 Python 框架入口点收集与调用模型；支持入口点透传 `skipDecorators`；将 `taint_flow_python_streamlit_input` 注册进 `taint-flow-python-default`、`taint-flow-python-inner` 以及独立的 `taint-flow-python-streamlit` 规则包。 |
| 测试套件 | `test/python/test-streamlit-taint.ts`<br>`test/python/streamlit-cases/01..15_*.py` | 16 项自动化测试（1 项静态收集单测 + 15 项端到端扫描集成用例，覆盖正例、负例与同对象混合键隔离）。 |

---

## 3. 支持的 Streamlit API 矩阵

### 3.1 入口点（EntryPoints）
- **脚本顶层入口**：所有导入运行时 `streamlit` 模块的应用文件（`ENGIN_START_FILE_BEGIN`，自动排除 `streamlit.testing.*` 测试文件）。
- **装饰器入口**：`@st.fragment`、`@st.experimental_fragment`、`@st.dialog`、`@st.experimental_dialog`（含带参装饰器，跳过外部装饰器壳以直接分析原函数体）。
- **多页导航入口**：`st.Page(page_func, ...)` / `st.navigation(...)`。
- **组件回调入口**：支持 `on_click` / `on_change` 回调的 24 类组件，并在运行时支持 `args=(...)` 与 `kwargs={...}` 污点实参传递。

### 3.2 污点源（Sources，标签 `PYTHON_INPUT`）
- **用户输入组件（21 类）**：`text_input`、`text_area`、`chat_input`、`file_uploader`、`camera_input`、`audio_input`、`selectbox`、`multiselect`、`radio`、`select_slider`、`pills`、`segmented_control`、`color_picker`、`number_input`、`slider`、`date_input`、`time_input`、`data_editor`、`checkbox`、`toggle`、`feedback`。
- **HTTP 请求与上下文源**：`st.query_params`（含下标、属性及 `.get` / `.get_all` / `.to_dict`）、`st.experimental_get_query_params()`、`st._get_websocket_headers()`、`st.context.{headers, cookies, url, ip_address}`（含 `.get()`）。
- **`st.session_state` 键级传播**：仅当键名 `k` 已通过输入组件 `key="k"` 静态/动态注册，或被显式赋入携带 `PYTHON_INPUT` 标签的值时，才对 `st.session_state["k"]` / `st.session_state.k` / `st.session_state.get("k")` 传播污点；对同 `session_state` 中的内部安全键做键级隔离，同时保留 `st.session_state.get("safe", default_val)` 中 `default_val` 的污点。

### 3.3 布局容器传播（Containers）
- `st.sidebar`、`st.columns(...)`（支持元组拆包与下标访问）、`st.tabs(...)`（支持元组拆包与下标访问）、`st.container()`、`st.expander()`、`st.form()`、`st.popover()`、`st.empty()`、`st.status()`、`st.chat_message()`。
- 支持 `import streamlit as st`、`import streamlit.components.v1 as components` 及 `from streamlit import text_input, html` 等多种导入写法。

### 3.4 专属安全汇点（Sinks）
- **`StreamlitXSS`（条件敏感）**：`st.markdown` / `st.write` / `st.caption` 仅当 `unsafe_allow_html=True` 时上报；默认转义调用不触发告警。
- **`StreamlitXSS`（原始 HTML）**：`st.html`、`st.components.v1.html`。
- **`StreamlitIframeInjection`**：`st.components.v1.iframe`（`src` 参数）。
- **`StreamlitURLInjection`**：`st.link_button`（`url` 参数，位置索引 1 或关键字参数 `url`）。
- 同时复用 `rule_config_python.json` 中的全部通用 Python 汇点（命令执行、路径遍历、SQL 注入、SSRF、反序列化等）。

---

## 4. 使用方式

### 4.1 随默认 Python 规则包运行

```bash
yasa --language python \
  --checkerPackIds taint-flow-python-default \
  --ruleConfigFile resource/example-rule-config/rule_config_python.json \
  --report ./report \
  /path/to/streamlit-app
```

### 4.2 仅运行 Streamlit 规则包

```bash
yasa --language python \
  --checkerPackIds taint-flow-python-streamlit \
  --ruleConfigFile resource/example-rule-config/rule_config_python.json \
  --report ./report \
  /path/to/streamlit-app
```

### 4.3 运行本模块单元测试与集成测试

```bash
npm run test-streamlit
```

---

## 5. 测试与真实项目验证结果

### 5.1 自动化测试套件（16/16 通过）

运行 `npm run test-streamlit`、TypeScript 类型检查（`npx tsc --noEmit`）、依赖校验（`node check-requires.js`）及 ESLint 检查（4 个新增源码文件 `0 errors`）：

| 编号 | 测试用例 | 覆盖场景 | 预期与实际结果 |
| :--- | :--- | :--- | :--- |
| 00 | 静态入口与注册表收集 | `@st.fragment` / `@st.dialog` / `st.Page` / `on_click` / 拆包容器 / 组件 `key` / 非 Streamlit 排除 | 通过 |
| 01 | `01_widget_cmd_T.py` | `st.text_input`、`st.chat_input` -> `os.system` | 检出 L5, L8（通过） |
| 02 | `02_containers_T.py` | `st.sidebar`、`col1, col2 = st.columns(2)`、`tab1, tab2 = st.tabs(...)` 容器传播 | 检出 L5, L9, L13（通过） |
| 03 | `03_markdown_xss_T.py` | `st.markdown(..., unsafe_allow_html=True)`、`st.html`、`components.html` | 检出 L5, L6, L7（通过） |
| 04 | `04_markdown_safe_F.py` | `st.markdown(user_input)`（未开启 `unsafe_allow_html`）与 `unsafe_allow_html=False` | 0 误报（通过） |
| 05 | `05_iframe_and_link_T.py` | `components.iframe`、`st.link_button` | 检出 L5, L6（通过） |
| 06 | `06_query_params_and_context_T.py` | `st.query_params`、`st.experimental_get_query_params`、`st.context.headers` | 检出 L5, L8, L11, L14（通过） |
| 07 | `07_session_state_widget_key_T.py` | 绑定组件 `key="user_cmd"` 的 `session_state["user_cmd"]` / `.user_cmd` / `.get("user_cmd")` | 检出 L7, L10, L13（通过） |
| 08 | `08_session_state_safe_key_F.py` | 内部安全键 `st.session_state["internal_mode"]` 与 `.get("internal_mode")` | 0 误报（通过） |
| 09 | `09_callback_on_click_args_T.py` | `st.button(..., on_click=fn, args=(user_cmd,))` 回调实参污点传递 | 检出 L7（通过） |
| 10 | `10_callback_session_state_T.py` | 零参 `on_click` 回调内部读取组件绑定的 `st.session_state` | 检出 L8（通过） |
| 11 | `11_fragment_and_dialog_T.py` | `@st.fragment` 与 `@st.dialog` 装饰器函数入口 | 检出 L7, L12（通过） |
| 12 | `12_multipage_navigation_T.py` | `st.Page(admin_page)` + `st.navigation(...)` 多页入口 | 检出 L6（通过） |
| 13 | `13_direct_import_T.py` | `from streamlit import text_input, html` 直接导入 | 检出 L4（通过） |
| 14 | `14_non_streamlit_decoy_F.py` | 未导入 Streamlit 的同名 `text_input` / `markdown` 干扰文件 | 0 误报（通过） |
| 15 | `15_mixed_session_state_T.py` | 同一 `st.session_state` 共存脏组件键 `mixed_cmd` 与安全键 `safe_cfg` | 仅检出 L7, L10，L8/L9 0 误报（通过） |

回归验证：`npm run test-fastapi-backgroundtasks`、`npm run test-callargs`（86 passing）、`npm run test-match-field`（37 passing）全部通过。

### 5.2 真实开源 Streamlit 项目验证

在独立进程中对 2 个官方/高星开源 Streamlit 仓库进行了全量扫描与 Python AST 基准对照测试：

| 开源项目 | 文件数 / 代码行 | 运行时文件分类 | UAST 可见 Streamlit API 识别率 | 扫描耗时 (`default` / `streamlit`) | 峰值内存 RSS | 扫描结果与人工复核 |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `streamlit/llm-examples` | 7 / 289 LOC | 6/6 应用文件识别，1/1 测试文件 (`app_test.py`) 排除 | 47 / 47 (100%) | 2.09s / 1.45s | 255.4 MB / 225.2 MB | 0 告警（0 误报）；登记 4 个 `text_input(..., key=...)` |
| `langchain-ai/streamlit-agent` | 13 / 874 LOC | 10/10 应用文件识别，3/3 非 Streamlit 文件排除 | 98 / 98 (100%) | 5.17s / 4.25s | 261.9 MB / 259.1 MB | `default` 检出 1 条真报、0 误报；识别 `chat_pandas_df.py` 的 `on_change=clear_submit` 回调入口 |
| **合计** | **20 / 1,163 LOC** | **16/16 应用文件、4/4 非应用文件** | **145 / 145 (100%)** | **7.26s / 5.70s** | **≤ 262 MB** | **1 条真报、0 误报、无 `preProcess` 重复告警** |

**真实项目检出案例复核（`langchain-ai/streamlit-agent`）**：
- 文件位置：`streamlit_agent/chat_with_documents.py`
- 污点路径：L83 `uploaded_files = st.sidebar.file_uploader(...)` -> L91 `configure_retriever(uploaded_files)`（跨 `@st.cache_resource` 装饰函数调用）-> L24 `temp_filepath = os.path.join(temp_dir.name, file.name)`（未对 `file.name` 调用 `os.path.basename` 清洗）-> L25 `with open(temp_filepath, "wb") as f:`（`PythonPathTraversal`）。

### 5.3 已知边界说明
- Python 语法中不带 `as var` 的纯布局上下文语句（如 `with st.sidebar:`、`with st.form("f"):`）在 `uast4py` 解析阶段其头部上下文表达式会规约为 `Noop`，但语句体内部的 `st.text_input`、`st.form_submit_button` 等数据流调用均保留并可识别；带变量绑定的 `with st.form("f") as f:` 则保留变量声明并完成容器变量登记与传播。
