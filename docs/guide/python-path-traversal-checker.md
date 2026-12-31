# Python 边界校验与前缀绕过感知路径遍历检查器（CWE-22 / CWE-73）

## 概述

`taint_flow_python_path_traversal`（规则包 `taint-flow-python-path-traversal`）针对 Python 文件读写、删除与下载场景提供上下文与边界校验感知的路径遍历检测，覆盖：

- 裸内置 `open()`、`io.open()`
- `pathlib.Path` 实例上的 `open` / `read_text` / `read_bytes` / `write_text` / `write_bytes` / `unlink` / `rmdir`
- `os.remove` / `os.unlink` / `os.rmdir` / `os.chmod` / `os.chown`
- `shutil.rmtree` / `shutil.copy` / `shutil.copy2` / `shutil.move` / `shutil.copytree`
- Web 文件下载响应：`flask.send_file`、`fastapi.responses.FileResponse`、`starlette.responses.FileResponse`（以及目录参数被污染时的 `flask.send_from_directory`）

## 反绕过与误报控制

- **识别真实路径边界防护（0 误报）**：
  - `os.path.commonpath`、`Path.is_relative_to` / `Path.relative_to`、`safe_join`；
  - 显式追加路径分隔符（`os.path.abspath(base) + os.sep` 或末尾 `'/'`）的 `startswith` 校验；
  - `os.path.basename`、`werkzeug.utils.secure_filename`（经由 YASA 原生传播型污点标签跨变量与 `os.path.join` 跟踪）；
  - 静态基目录下的 `flask.send_from_directory("/static", filename)` 与静态路径下的文件内容写入。
- **保留常见弱防护绕过告警**：
  - 缺少末尾路径分隔符的 `full_path.startswith(os.path.abspath(BASE_DIR))`（可被同级前缀目录 `/app/workspace_secret` 绕过）；
  - 仅做 `filename.replace("../", "")` 的弱字符串替换（可被 `....//` 绕过）。

## 使用与测试

```bash
# 运行专项扫描
npx tsx src/main.ts \
  --sourcePath /path/to/python/project \
  --language python \
  --checkerPackIds taint-flow-python-path-traversal \
  --report ./report_path_traversal

# 运行端到端正负例回归测试
npm run test-python-path-traversal
```
