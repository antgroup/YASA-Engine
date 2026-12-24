# YASA 本地命令行（CLI）与 RuleConfig 规则配置速查指南

[English](README.md) | [语雀完整官方文档](https://www.yuque.com/u22090306/bebf6g)

## 1. 常用命令行扫描参数

```bash
npx tsx src/main.ts \
  --sourcePath <待分析项目目录或单文件> \
  --language <javascript|java|php|python|golang> \
  --checkerPackIds <规则包ID> \
  --ruleConfigFile <规则配置.json> \
  --report <报告输出目录> \
  [--checkerIds <检查器ID>] \
  [--entrypointMode <BOTH|SELF_COLLECT|ONLY_CUSTOM>] \
  [--single] \
  [--workerCount 0]
```

| 参数 | 说明 |
| :--- | :--- |
| `--sourcePath <path>` | 待分析的源代码根目录或单个源文件路径。 |
| `--language <lang>` | 指定分析语言（`javascript`、`java`、`php`、`python`、`golang`）。 |
| `--checkerPackIds <id>` | 指定内置规则包（如 `taint-flow-js-default`、`taint-flow-java-default`、`taint-flow-php-default`）。 |
| `--checkerIds <ids>` | 指定单个或多个 Checker ID（如 `taint_flow_js_input`、`taint_flow_java_input`、`taint_flow_php_input`）。 |
| `--ruleConfigFile <file>` | 指定 `RuleConfig` JSON 文件路径；仓库内置示例位于 `resource/example-rule-config/`。 |
| `--entrypointMode <mode>` | 入口收集模式：`BOTH`（默认，自动收集 + 自定义）、`SELF_COLLECT`（仅自动收集）、`ONLY_CUSTOM`（仅使用 `RuleConfig` 中的 `entrypoints`）。 |
| `--single` | 单文件分析模式（当 `--sourcePath` 指向单个文件时自动启用）。 |
| `--dumpAST` / `--dumpCG` | 仅导出统一抽象语法树（`ast.json`）或调用图（Call Graph），便于调试解析结果。 |
| `--report <dir>` | 扫描结果输出目录（生成 `report.sarif`、`scan_summary.json` 等文件）。 |

## 2. 内置 RuleConfig 示例路径

仓库内置的多语言规则配置模板位于 [`resource/example-rule-config/`](../../resource/example-rule-config/)（注意不是旧路径 `resource/checker/`）：

- JavaScript / TypeScript：`resource/example-rule-config/rule_config_js.json`
- Java / Spring：`resource/example-rule-config/rule_config_java.json`
- PHP：`resource/example-rule-config/rule_config_php.json`
- Python：`resource/example-rule-config/rule_config_python.json`
- Go：`resource/example-rule-config/rule_config_go.json`

## 3. 自定义 Entrypoint 与污点源（Source）常见注意事项

1. **Java 自定义 `entrypoints` 必填完整限定类名 `packageName`**：
   在 `taint_flow_java_input` 下配置自定义入口时，`packageName` 需填写**包名 + 类名的完整全限定名**（引擎通过 `topScope.context.packages` 定位类作用域），例如：
   ```json
   {
     "entrypoints": [
       {
         "attribute": "CustomJavaEntry",
         "packageName": "org.example.service.LookupService",
         "filePath": "LookupService.java",
         "functionName": "lookup"
       }
     ]
   }
   ```
2. **`TaintSource` 作用域字段**：
   当无需限定特定文件与函数行号范围时，建议显式将 `"scopeFile"` 与 `"scopeFunc"` 均设为 `"all"`；若需限定到单个文件或函数，请填写相对于 `--sourcePath` 的路径与目标函数名。
