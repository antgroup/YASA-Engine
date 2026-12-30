# Python 子进程与 Shell 感知命令注入检查器（CWE-78）

## 1. 背景与目标

Python 通用规则将 `subprocess.run` / `subprocess.Popen` / `subprocess.call` 统一配置为 `args: ["*"]`，导致两类问题：
1. **安全参数列表误报**：`subprocess.run(["git", "show", user_ref])` 默认 `shell=False` 且首元素为固定可执行程序，不经过 shell 解释，却会触发命令注入误报；
2. **解释器绕过与净化识别不足**：`subprocess.run(["/bin/bash", "-c", tainted])`、`asyncio.create_subprocess_exec("/bin/sh", "-c", tainted)` 虽为列表形态但实际调用 shell 解释器执行命令；同时 `shlex.quote()` 与 `int()` / `float()` 数值强转缺乏净化识别。

## 2. 覆盖范围

- **`subprocess` 族**：`run`、`Popen`、`call`、`check_output`、`check_call`（区分 `shell=True`、默认 `shell=False` 下 `argv[0]` 受控、`sh`/`bash`/`zsh`/`cmd.exe`/`powershell` + `-c`/`/c` 绕过与安全常量参数列表），以及 `getoutput` / `getstatusoutput`。
- **`os` / `asyncio` / `pty`**：`os.system`、`os.popen`、`os.exec*`、`os.spawn*`、`asyncio.create_subprocess_shell`、`asyncio.create_subprocess_exec`、`pty.spawn`。
- **净化与误报控制**：识别 `shlex.quote`、`shlex.join`、`int`、`float`、`bool`、`len`（以及对已净化值的 `str()` 包装）净化；依赖文件级导入表门控，非命令执行模块同名 `run()` 不触发告警。

## 3. 使用与测试

```bash
yasa --language python --checkerPackIds taint-flow-python-cmdi --report ./report /path/to/app
npm run test-python-cmdi
```
