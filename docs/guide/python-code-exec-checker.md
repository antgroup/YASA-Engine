# Python 动态代码执行与导入注入检查器（CWE-94 / CWE-95）

## 1. 背景与目标

Python 通用规则在检测 `eval`、`exec`、`compile` 时通常只按函数短名匹配，导致两类问题：
1. **非内置同名方法误报**：AI/Web 项目中大量存在 PyTorch `model.eval()`、正则 `re.compile(pattern)` 以及自定义对象的 `.exec()` 调用，并非 Python 内置代码执行函数；
2. **动态导入与解释器接口覆盖不足**：`importlib.import_module`、`runpy.run_module` / `run_path`、`builtins.eval`、`code.InteractiveInterpreter.runsource` 等动态加载/执行入口缺乏上下文感知建模，且 `ast.literal_eval`、字面量代码配合受控 `locals`、模块白名单校验场景需要区分。

## 2. 覆盖范围

- **内置动态执行**：`eval`、`exec`、`compile`、`__import__`（以及显式导入的 `builtins.eval` / `exec` / `compile` / `__import__`），仅检查第 0 参数（代码或模块名），跳过 `globals`/`locals`/`filename` 辅助参数，并识别局部同名导入对内置函数的遮蔽。
- **动态加载与解释器**：`importlib.import_module`、`importlib.__import__`、`runpy.run_module`、`runpy.run_path`、`code.InteractiveInterpreter` / `InteractiveConsole` 的 `runsource`/`runcode`/`push`。
- **误报控制**：自动忽略 `ast.literal_eval`、常量字面量、`int`/`float`/`bool`/`len` 数值转换及其 `str()` 包装、同函数前置模块白名单校验，以及 `model.eval()`、`re.compile()` 等非内置成员方法调用。

## 3. 使用与测试

```bash
yasa --language python --checkerPackIds taint-flow-python-code-exec --report ./report /path/to/app
npm run test-python-code-exec
```
