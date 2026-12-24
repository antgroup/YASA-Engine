# YASA Local CLI & RuleConfig Quick Guide

[简体中文](README_ZH.md) | [Official Yuque Documentation](https://www.yuque.com/u22090306/bebf6g)

## 1. Common CLI Options

```bash
npx tsx src/main.ts \
  --sourcePath <project_dir_or_file> \
  --language <javascript|java|php|python|golang> \
  --checkerPackIds <checker_pack_id> \
  --ruleConfigFile <path/to/rule_config.json> \
  --report <output_report_dir> \
  [--checkerIds <checker_id>] \
  [--entrypointMode <BOTH|SELF_COLLECT|ONLY_CUSTOM>] \
  [--single] \
  [--workerCount 0]
```

| Option | Description |
| :--- | :--- |
| `--sourcePath <path>` | Target project directory or single source file to analyze. |
| `--language <lang>` | Target language (`javascript`, `java`, `php`, `python`, `golang`). |
| `--checkerPackIds <id>` | Built-in checker pack ID (e.g. `taint-flow-js-default`, `taint-flow-java-default`, `taint-flow-php-default`). |
| `--checkerIds <ids>` | Specific checker ID(s) (e.g. `taint_flow_js_input`, `taint_flow_java_input`, `taint_flow_php_input`). |
| `--ruleConfigFile <file>` | Path to custom JSON rule configuration. Built-in examples live under `resource/example-rule-config/`. |
| `--entrypointMode <mode>` | `BOTH` (default), `SELF_COLLECT` (framework/callgraph entrypoints only), or `ONLY_CUSTOM` (only `entrypoints` declared in `ruleConfigFile`). |
| `--single` | Analyze a single file directly instead of scanning a project directory. |
| `--dumpAST` / `--dumpCG` | Export parsed UAST JSON (`ast.json`) or Call Graph without running full taint rules. |
| `--report <dir>` | Output directory for SARIF (`report.sarif`), `scan_summary.json`, and diagnostics logs. |

## 2. Example RuleConfig Files

Built-in reference configurations are located in [`resource/example-rule-config/`](../../resource/example-rule-config/):

- JavaScript / TypeScript: `resource/example-rule-config/rule_config_js.json`
- Java / Spring: `resource/example-rule-config/rule_config_java.json`
- PHP: `resource/example-rule-config/rule_config_php.json`
- Python: `resource/example-rule-config/rule_config_python.json`
- Go: `resource/example-rule-config/rule_config_go.json`

## 3. Custom Entrypoint & Source Configuration Tips

1. **Java Custom Entrypoints (`packageName` Required)**:
   When using `--entrypointMode ONLY_CUSTOM` (or custom `entrypoints`) with `taint_flow_java_input`, set `packageName` to the **fully qualified class name** (package + class), e.g.:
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
2. **Global vs. Scoped `TaintSource`**:
   Use `"scopeFile": "all"` and `"scopeFunc": "all"` to mark an identifier/parameter globally across analyzed entrypoints, or specify a relative file path and function name to scope taint introduction to a specific function.
