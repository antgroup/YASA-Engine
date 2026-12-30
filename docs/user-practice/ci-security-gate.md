# CI security gate exit codes

By default, a successful YASA scan exits with code 0 even when security findings are reported. Use `--failOnFindings` to opt in to a CI gate for the taint-flow security findings from a completed full scan.

```sh
yasa2 --sourcePath ./src --language javascript --checkerPackIds taint-flow-javascript-default --report ./yasa-report --failOnFindings
```

| Exit status | Meaning |
| --- | --- |
| 0 | Successful scan with no taint-flow findings, or the gate was not enabled. |
| 1 | Successful scan and at least one taint-flow security finding. |
| 10–30 | Existing configuration, parsing, report, or engine failure codes. |

The gate does not change the selected checkers or the report contents. Reports are generated before code 1 is returned, and call-graph-only output is not treated as a security finding. Findings retained after a memory-guard flush also count toward the gate. AST-only dumps and incremental finding-cache runs cannot be combined with this option. Use a full scan for this gate.

Preserve the report as a CI artifact even when the exit code indicates findings. A nonzero status due to a scan error is different from a completed scan with findings.
