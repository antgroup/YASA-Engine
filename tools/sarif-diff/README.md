# Compare two saved YASA reports

Use this offline command to review two complete SARIF reports from the same project.
Run it from a YASA source checkout with dependencies installed. It reads both reports
into memory and writes to stdout. It does not scan the project or open any of the
source files referenced by the reports.

```sh
npm run compare:reports -- before.sarif after.sarif
npm run --silent compare:reports -- before.sarif after.sarif --json --fail-on-added
```

For example, suppose a formatting rule reports lines 3 and 4 in the baseline and
lines 3 and 7 in the current file. Even though the totals are equal, one occurrence
is new and one is absent.

```text
Baseline: 2  Current: 2
Added: 1  Retained: 1  Absent: 1
+ [0:1] "LINT001" "src/sample.ts":7:0
= [0:0] -> [0:0] "LINT001" "src/sample.ts":3:0
- [0:1] "LINT001" "src/sample.ts":4:0
```

Each `[run:result]` points to zero-based indices in the original report. The line
and column use the values recorded by the writer, including zero. An absent record
means only that it was not matched in the current report. Check the source and
scan configuration before concluding that an issue was fixed.

## Matching

- The key uses the tool driver name (when available), rule identity, and the first
  physical location's artifact URI, `uriBaseId`, start line and optional start
  column. Missing columns differ from zero.
- Rule identity uses `ruleId`, then `rule.id`, then the ID at `ruleIndex` in this
  run's `tool.driver.rules`. An index of -1 means unspecified. An unresolved
  non-negative index is an input error. For YASA results without a rule ID or
  index, the exact `message.text` is used, shown as `(title)` in text output.
- Common local path spellings are normalized for comparison, including backslashes,
  leading `./`, Windows drive letters and local `file:///` URIs. Directory names
  and case are preserved. Different roots, file renames, shifted lines or changed
  fallback titles may produce an addition and an absence.
- Runs from the same producer are pooled. Repeated keys are paired one-to-one
  in input order. A retained pair means its matching fields agree. Other fields,
  including severity, snippets and flows, can differ.
- Use comparable full reports with the same rules and checkout layout. This
  command does not merge partial reruns or infer edits from Git.

## Inputs, output and exit codes

This supports the YASA subset of SARIF 2.1.0. At least one run is required. Each run
must include an explicit `results` array, which may be empty. Each result must have
a usable rule ID or title, an artifact URI and a non-negative integer start line.
If invocation records are present, each must indicate successful execution.

Use `npm run --silent` with `--json` for a single JSON object. The object contains
`schemaVersion` (1), `counts` (baseline, current, added, retained, absent) and three
arrays. `added` contains current references, `absent` contains baseline references,
and `retained` contains pairs of `baseline` and `current` references. Each reference
includes `run`, `result`, `ruleId`, `uri`, `line` and `column`. Review file paths
before sharing the output. Messages and snippets are omitted.

| Code | Meaning                                                                                               |
| ---- | ----------------------------------------------------------------------------------------------------- |
| 0    | Comparison succeeded, including changes in report-only mode                                           |
| 1    | `--fail-on-added` was supplied and additions were found. The report is still printed.                 |
| 2    | Invalid arguments, unreadable file or unsupported input. Diagnostic on stderr, no partial comparison. |

## Verification

```sh
npm run test-sarif-diff
node_modules/.bin/tsc -p tools/sarif-diff
```
