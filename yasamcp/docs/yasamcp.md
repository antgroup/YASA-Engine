# yasamcp

**yasamcp** 是基于静态分析引擎 [yasa](https://github.com/antgroup/YASA-Engine) 的仓库结构化查询工具：先用 CLI `init` 把代码工程预处理为结构化缓存，再用 CLI 查询、或启动 MCP 进程供 Claude Code / Codex 调用，对类、函数、调用图、关键字等做毫秒级查询。

支持 Java / Python / Go / JavaScript / PHP。

> ⚠️ **`init` 只能通过 CLI 执行，MCP 不提供 `init`**：预处理耗时长（数十秒到数分钟），经 MCP 调用极易因超时断链。务必先在终端 `yasamcp init <项目>` 生成缓存，再让 MCP 进程消费。

## 目录

- [安装](#安装)
- [提供的工具](#提供的工具)
- [快速使用](#快速使用)
- [CLI 工具](#cli-工具)
- [MCP 工具](#mcp-工具)
- [CC / Codex 集成](#cc--codex-集成)
- [参与贡献](#参与贡献)
- [许可证](#许可证)

## 安装

yasamcp 由一个 **CLI 二进制** + **4 个 native 引擎**（`yasa` / `codegraph` / `ripgrep` / `scc`，按 OS+架构分平台）组成。仅支持 `mac-arm64` / `mac-x64` / `linux-x64`，其余平台会报错退出。统一安装到 `~/.yasamcp/`：

```
~/.yasamcp/
  ├─ tools/<平台>/{yasa,codegraph,ripgrep,scc}   # native 引擎(OSS 下载)
  ├─ yasamcp-cli/yasamcp                          # CLI 二进制(GitHub 下载)
  └─ config.json                                  # {"binary_path":"~/.yasamcp/tools"}
```

### 一键安装（无需 clone）

```bash
curl -fsSL https://raw.githubusercontent.com/antgroup/YASA-Engine/out2github-linwei-yasamcp-20260924/yasamcp/script/install.sh | sh
```

也支持传参数（`--home`、`--skip-path`、`--tools`、`--yasamcp` 等同样可用）：

```bash
curl -fsSL https://raw.githubusercontent.com/antgroup/YASA-Engine/out2github-linwei-yasamcp-20260924/yasamcp/script/install.sh | sh -s -- --home /opt/yasamcp
```

### 已 clone 本仓库

```bash
bash script/install.sh
```

脚本依次做：检测 OS+架构 → 从 OSS 下载 4 个 native 引擎到 `~/.yasamcp/tools/<平台>/` → 从 [GitHub Releases](https://github.com/antgroup/YASA-Engine/releases) 解析最新 release tag 并下载 `yasamcp-<plat>.tar.gz` 到 `~/.yasamcp/yasamcp-cli/` → 写 `config.json` → 把 `~/.yasamcp/yasamcp-cli` 加入 `PATH`、导出 `YASA_MCP_BIN_DIR=~/.yasamcp/tools` → 末尾自检 `yasamcp --version`。

**自动跳过已安装部件**：若 `tools/<平台>` 下 4 个引擎目录齐全，跳过引擎下载；若 `yasamcp-cli/yasamcp` 已存在且可执行，跳过 CLI 下载。重复运行只会补装缺失部分，不会覆盖已装好的。

### 可配置安装

| 选项 / 环境变量 | 作用 |
|----------------|------|
| `--home <目录>` ／ `YASAMCP_HOME` | 自定义安装目录（默认 `~/.yasamcp`） |
| `--skip-path` | 不改 shell rc（不写 `PATH`/`YASA_MCP_BIN_DIR`） |
| `--tools <文件>` | 用本地 OSS 引擎压缩包，跳过联网下载引擎 |
| `--yasamcp <文件>` | 用本地 yasamcp 压缩包，跳过联网下载 CLI |
| `YASAMCP_VERSION` | 要安装的 release tag，默认 `latest`（解析最新版）；可设 `yasamcp-v1.0.3` 固定版本 |
| `YASAMCP_REPO` | 发布仓库，默认 `antgroup/YASA-Engine` |
| `YASAMCP_ASSET` | 资源文件名，默认 `yasamcp-<平台>.tar.gz` |

```bash
bash script/install.sh --home /opt/yasamcp             # 安装到自定义目录
bash script/install.sh --skip-path                      # 不改 shell rc
```

**GitHub 下载慢时挂代理**：`curl` 会自动识别 `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` 环境变量。若直连 GitHub 很慢（国内常见），把代理传给脚本即可秒下：

```bash
HTTPS_PROXY=http://127.0.0.1:7890 bash script/install.sh   # 换成你本地代理地址
```

> `curl | sh` 方式同样支持代理：`HTTPS_PROXY=http://127.0.0.1:7890 curl -fsSL <url> | sh`。

### 脚本下载失败？手动下载再装（兜底）

如果脚本联网下载卡住或失败（比如 GitHub 访问受限），自己用浏览器/代理把两个产物下到本地，再让脚本跳过联网、直接用本地包安装即可。

**要下载的两个产物**（按你的平台替换 `<plat>`：mac-ARM 用 `darwin-aarch64`，mac-Intel 用 `darwin-x86-64`，Linux-x64 用 `linux-x86-64`）：

1. **native 引擎压缩包**（OSS，国内快）：
   `https://yasa.oss-cn-beijing.aliyuncs.com/<plat>.zip`
2. **yasamcp CLI 压缩包**（GitHub Releases）：
   `https://github.com/antgroup/YASA-Engine/releases/download/<version>/yasamcp-<plat>.tar.gz`
   （`<version>` 取最新 tag，见 [Releases](https://github.com/antgroup/YASA-Engine/releases)，例如 `yasamcp-v1.0.3`）

下载好之后，把两个文件路径传给脚本——脚本检测到本地包就跳过联网下载，只做解压、写 `config.json`、配置 `PATH`：

```bash
bash script/install.sh \
  --tools   ~/Downloads/darwin-aarch64.zip \
  --yasamcp ~/Downloads/yasamcp-darwin-aarch64.tar.gz
```

> 也可以只传其中一个：脚本会联网下载缺失的另一部分。比如只本地备了 yasamcp CLI，引擎仍联网拉：

```bash
bash script/install.sh --yasamcp ~/Downloads/yasamcp-darwin-aarch64.tar.gz
```

> 浏览器下载通常比脚本直连快很多是因为浏览器走了代理/VPN；把同样的代理用 `HTTPS_PROXY=...` 传给脚本，脚本下载就和浏览器一样快。

### 验证

```bash
yasamcp --version        # 确认 CLI 可运行
yasamcp -h               # 查看命令列表
```

若 `yasamcp` 命令找不到：`source ~/.zshrc`（macOS）或 `source ~/.bashrc`（Linux）让 `PATH` 生效。

### 日志

CLI 与 MCP 进程的运行日志按天写入 `~/.yasamcp/logs/YYYY-MM-DD.log`（每行带时间戳与阶段耗时），排障时直接查看当天日志文件即可。

## 提供的工具

| CLI 子命令 | MCP 工具 | 作用 |
|------------|----------|------|
| `init` | —— | 初始化项目分析缓存（仅 CLI） |
| `status` | —— | 查询缓存状态（仅 CLI） |
| `search` | `search_symbol` | 统一符号搜索 |
| `class` | `get_class_by_name` | 按类名查类定义 |
| `func` | `get_function` | 按名 / 文件 / 代码片段查函数定义 |
| `keywords` | `get_file_by_keyword` | 按关键字搜文件内容 |
| `api` | `get_api_by_name` | 按接口名反查实现函数 |
| `callers` | `get_reference_by_function` | 查函数被调用的位置 |
| `callees` | `get_function_by_call` | 根据调用点反查被调用函数 |
| `callgraph` | `get_call_graph` | 获取函数调用图 |
| `hierarchy` | `get_type_hierarchy_by_class_name` | 查询类/接口继承与实现层级 |
| —— | `get_import_by_file` | 查询指定文件的 import 语句（仅 MCP） |
| `server` | —— | 启动 MCP 常驻进程（供 CC/Codex spawn） |

MCP 共 **10 个只读查询工具**，完整参数与输入输出示范见下方 [CLI 工具](#cli-工具) 与 [MCP 工具](#mcp-工具) 章节。


## 快速使用

```bash
# 1. 预处理生成缓存（init 只能用 CLI；耗时较长）
yasamcp init /path/to/project
# 缓存落在 <project>/.yasa/yasamcp/，含 project_config.json / yasa.db / .codegraph/codegraph.db

# 2. 检查缓存状态
yasamcp status -p /path/to/project
# 合法：分析已完成；非法：分析数据不完整 / 分析已过期 / 无分析结果（提示执行 init）

# 3. 查询（非 init 工具必填 -p/--project，加 -j 以 JSON 输出）
yasamcp search HttpUtil -p /path/to/project
yasamcp class HttpUtil -p /path/to/project -j
```

## CLI 工具

通用约定：非 `init` 工具需 `-p/--project <项目>`（或环境变量 `YASA_MCP_PROJECT`），`-j/--json` JSON 输出，`-h` 查看帮助。标注「多值」的参数支持一次传多个。

### `init` —— 初始化缓存

> 默认安装后引擎路径已写入 `~/.yasamcp/config.json`，无需 `-b`；若未用安装脚本或想覆盖引擎目录，可加 `-b <引擎目录>`。

```bash
yasamcp init /path/to/project
yasamcp init /path/to/project --no-progress      # CI 场景关进度条
```

### `status` —— 查缓存状态

```bash
yasamcp status -p /path/to/project
```

### `search` —— 统一符号搜索

```bash
yasamcp search HttpUtil -p /path/to/project --max-results 10
yasamcp search HttpUtil OrderService -p /path/to/project -k class -j
```

### `class` —— 查询类定义

```bash
yasamcp class HttpUtil -p /path/to/project
yasamcp class HttpUtil Order -p /path/to/project --include-methods -j
```

### `func` —— 查询函数定义

按入参互斥路由：`--name/--fqn` 按名查；`--file-path` 按文件查；`--code` 按代码片段定位。优先级 `name/fqn > file_path > code`。

```bash
yasamcp func --name handleRequest -p /path/to/project
yasamcp func --file-path src/main/Foo.java -p /path/to/project --detail full
```

### `keywords` —— 按关键字搜文件内容

CLI 的 `keywords` 在只有一个关键字时支持 `--use-regex`。传入多个关键字时按普通文本搜索，文件命中任一项即可返回。

MCP 的 `get_file_by_keyword` 仅在 `keyword` 为字符串时使用 `use_regex`。列表始终按普通文本搜索，包括单元素列表。例如开启正则时，`"a.b"` 可以匹配 `axb`，而 `["a.b"]` 只匹配字面量 `a.b`。

```bash
yasamcp keywords Logger Timer -p /path/to/project
yasamcp keywords "TODO|FIXME" -p /path/to/project --use-regex
```

### `api` —— 按接口名反查实现

```bash
yasamcp api /api/order/query -p /path/to/project
yasamcp api UserService.query -p /path/to/project -j
```

### `callers` —— 查函数被调用位置

```bash
yasamcp callers handleRequest -p /path/to/project
yasamcp callers handleRequest --file-path src/web/Foo.java --line 42 -p /path/to/project
```

### `callees` —— 根据调用点反查被调用函数

```bash
yasamcp callees "service.query(" -p /path/to/project
yasamcp callees "mapper.insert(" --file-path src/svc/X.java --line 88 -p /path/to/project
```

### `callgraph` —— 获取调用图

```bash
yasamcp callgraph Controller.query -p /path/to/project --depth 3
yasamcp callgraph handle -p /path/to/project --maxcallees 5 -j
```

### `hierarchy` —— 查询类型继承/实现层级

```bash
yasamcp hierarchy com.example.api.RequestValidator -p /path/to/project
yasamcp hierarchy com.example.api.RequestValidator -p /path/to/project --direction down --max-depth 3 -j
yasamcp hierarchy com.example.impl.JsonValidator -p /path/to/project --include-jdk-types -j
```

### `server` —— 启动 MCP 进程

> 默认安装后无需 `-b`（引擎经 `~/.yasamcp/config.json` 自动定位）；完整客户端集成配置见 [CC / Codex 集成](#cc--codex-集成)。

```bash
yasamcp server
yasamcp server -t streamable-http --port 8000
```

完整参数表见 `yasamcp <子命令> -h`。

## MCP 工具

yasamcp 以 MCP 常驻进程（默认 stdio）对外提供 **10 个只读查询工具**：`search_symbol` / `get_class_by_name` / `get_function` / `get_file_by_keyword` / `get_api_by_name` / `get_function_by_call` / `get_reference_by_function` / `get_call_graph` / `get_type_hierarchy_by_class_name` / `get_import_by_file`。

通用约定：
- 每个工具都需 `project_path`（**必填**，`string`）：已通过 CLI `init` 分析好、缓存就绪的项目路径。
- `get_type_hierarchy_by_class_name` 按 OSS26 接口约定使用 `repository_path`（含义同上，指向同一仓库路径），其余工具使用 `project_path`。
- 标注「多值」的参数接受单值或字符串数组，传多个时一次性查询多个结果。
- 部分 MCP 客户端（如 Codex）会把数组形参序列化成 JSON 字符串（如 `["A","B"]` 传成 `"[\"A\",\"B\"]"`），yasamcp 入口已自动还原为列表，按多值查询，客户端无需特殊处理。

| MCP 工具 | 作用 | 多值参数 |
|----------|------|----------|
| `search_symbol` | 统一符号搜索（函数/类/接口/文件） | `search` |
| `get_class_by_name` | 按类名查类定义，可返回方法列表 | `name`、`class_fqn` |
| `get_function` | 按名/文件/代码片段查询函数定义 | `name`、`function_fqn`、`file_path` |
| `get_file_by_keyword` | 按关键字搜文件内容 | `keyword` |
| `get_api_by_name` | 按接口名反查实现函数 | `api_name` |
| `get_function_by_call` | 根据调用点反查被调用函数 | —— |
| `get_reference_by_function` | 查函数被调用的位置 | —— |
| `get_call_graph` | 获取函数调用图 | —— |
| `get_type_hierarchy_by_class_name` | 查询类/接口的祖先链、后代链、每跳关系及循环继承 | —— |
| `get_import_by_file` | 查询指定文件 import 语句 | —— |

`get_type_hierarchy_by_class_name` 返回单个对象：`root` / `kind` / `direction` / `ancestors` / `descendants` / `total_ancestors` / `total_descendants` / `has_cycle` / `cycles`。`direction` 支持 `up`（父类/父接口）、`down`（子类/实现）、`both`（默认）；`max_depth=-1` 表示不限深度；`include_jdk_types=true` 时向上链保留 `java.*` / `javax.*` 等 JDK 类型。

> ⚠️ **`init` 不在 MCP 工具中**。MCP 进程只用于只读查询，不写缓存、不跑增量；初始化必须先用 CLI `yasamcp init`。

### 输入输出示范

以 xast sast-java 仓库查询 `HttpUtil` 类为例。

**输入**（MCP 工具 `get_class_by_name` 的 `arguments`）：

```json
{
  "project_path": "/path/to/sast-java",
  "name": ["HttpUtil"],
  "max_results": 10
}
```

**输出**（`class_fqn` / `file_path` / `location` / `content` / `methods`）：

```json
{
  "results": [
    {
      "class_fqn": "com.sast.astbenchmark.common.utils::HttpUtil",
      "file_path": "src/main/java/com/sast/astbenchmark/common/utils/HttpUtil.java",
      "location": {
        "file_path": "src/main/java/com/sast/astbenchmark/common/utils/HttpUtil.java",
        "start_line": 20, "start_column": 0,
        "end_line": 109, "end_column": 1
      },
      "content": "public class HttpUtil {\n    public static String doGet(...) { ... }\n    public static String doPost(...) { ... }\n}",
      "methods": []
    }
  ],
  "truncated": false,
  "total_count": 1
}
```

> `content` 为类完整源码（此处为节省篇幅做了省略）；`location` 含起止行列；`methods` 在未传 `include_methods` 时为空。

更多工具的输入输出约定见 `tests/integration/test_cases/`（基于 xast 各语言模块构造，含 `*_input.json` 与 `*.expected.json` 对照）。

## CC / Codex 集成

> 前置：目标项目已 `yasamcp init <项目>` 生成缓存（仅 CLI 可初始化，MCP 不提供 `init`）。

以 macOS arm64（默认安装到 `~/.yasamcp/`）为例。安装脚本已写入 `~/.yasamcp/config.json`（`{"binary_path":"~/.yasamcp/tools"}`），`yasamcp` 启动时会自动读取它定位 native 引擎（mac-arm64 对应 `~/.yasamcp/tools/darwin-aarch64/`），所以 `server` 无需 `-b`。

> ⚠️ CC/Codex 是直接 spawn 进程、不经过 shell，配置里的路径必须是**绝对路径**——`~` 和 `$HOME` 都不会展开。把下面 `yourname` 换成你的 macOS 用户名（`echo $HOME` 查看，例如 `/Users/zhangsan`）。

先确认二进制和配置就绪：

```bash
ls -l ~/.yasamcp/yasamcp-cli/yasamcp          # 默认安装的 CLI 二进制
cat ~/.yasamcp/config.json                     # {"binary_path":"/Users/yourname/.yasamcp/tools"}
```

**Claude Code**（`~/.claude.json` 的 `mcpServers`）：

```json
{
  "mcpServers": {
    "yasamcp": {
      "type": "stdio",
      "command": "/Users/yourname/.yasamcp/yasamcp-cli/yasamcp",
      "args": ["server"],
      "env": {}
    }
  }
}
```

**Codex**（`~/.codex-ds/config.toml`）：

```toml
[mcp_servers.yasamcp]
command = "/Users/yourname/.yasamcp/yasamcp-cli/yasamcp"
args = ["server"]
startup_timeout_sec = 60

[mcp_servers.yasamcp.env]
```

> 想让 MCP 进程不依赖 `config.json` 也能定位引擎，可在 `env` 里显式补 `"YASA_MCP_BIN_DIR": "/Users/yourname/.yasamcp/tools"`（Codex TOML 同理加 `YASA_MCP_BIN_DIR = "..."`）；二者配其一即可，默认 `config.json` 已自动覆盖。

**验证**：重启会话 → `/mcp` 看到 `yasamcp` 及 10 个工具即成功（`Auth: Unsupported` 对本地 stdio 属正常，不阻断调用）→ 让模型带 `project_path` 调一个工具验证有结果。若返回「未找到已初始化的项目，请先通过 yasamcp init 生成分析结果」，说明该 `project_path` 缓存缺失/过期，回终端执行 `yasamcp init <项目路径>`。

## 参与贡献

### 开发环境

```bash
git clone <repo-url> && cd yasa_mcp
uv sync --extra test --extra packaging      # 或 pip install -e ".[test,packaging]"
bash script/build_macos_arm64.sh           # 产出 dist/yasamcp/yasamcp
```

### 运行集成测试

集成测试需要 **xast 靶场**：[alipay/ant-application-security-testing-benchmark](https://github.com/alipay/ant-application-security-testing-benchmark)。测试框架会自动准备靶场——首次运行时 `conftest` 调用 `tests/integration/yasamcp_client_integration/prepare_dataset.py`，从 GitHub clone xast 并把 5 个语言模块（sast-java / sast-go / sast-js / sast-php / sast-python3）复制到 `tests/dataset/{lang}/`，再对每个项目 `init` 生成缓存。后续运行会复用已有 dataset 与缓存。

**确保能从 GitHub clone xast**：优先 SSH（`git@github.com:alipay/...`），失败自动回退 HTTPS；两者都失败时脚本会提示配置 GitHub 公钥后重试（`ssh -T git@github.com`）。若离线/CI 想跳过拉取，可设 `YASA_AUTO_FETCH=0`（缺失用例按 skip 处理）。

集成测试用例位于 `tests/integration/test_cases/`（按语言分目录，各含 `*_input.json` 与 `*.expected.json`）。

运行命令（`YASAMCP_BINARY` 指向打包好的 CLI，`YASA_BIN_DIR` 指向 native 引擎根）：

```bash
# CLI 通道（pytest）
YASAMCP_BINARY=dist/yasamcp/yasamcp \
YASA_BIN_DIR=/path/to/yasa_mcp_bin \
python -m pytest tests/integration/yasamcp_client_integration/test_cli_tools.py -q -p no:cacheprovider

# MCP 通道（脚本，端到端 spawn yasamcp server）
YASAMCP_BINARY=dist/yasamcp/yasamcp \
YASA_BIN_DIR=/path/to/yasa_mcp_bin \
python tests/integration/yasamcp_client_integration/test_mcp_server.py

# 也可单独准备靶场（不跑测试）
python tests/integration/yasamcp_client_integration/prepare_dataset.py
```

期望：CLI 全绿、MCP 全绿、无 failed（缓存就绪后热请求通常 <100ms）。

## 许可证

yasamcp 采用 Apache License 2.0；集成的第三方工具（`codegraph` MIT / `ripgrep` MIT / `scc` MIT·Unlicense / `duckdb` MIT）声明与版权见 [NOTICE.md](NOTICE.md)。
