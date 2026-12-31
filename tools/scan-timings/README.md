# Review saved scan timings

Use these commands from a YASA source checkout with dependencies installed. Save each
`scan_summary.json` in a separate directory before the next scan overwrites the report.
Neither command starts the analyzer or modifies the files.

| Question                                          | Command                                               | Order                        |
| ------------------------------------------------- | ----------------------------------------------------- | ---------------------------- |
| How much slower was this scan? Should CI flag it? | `npm run compare:scans -- baseline.json current.json` | Baseline first, then current |
| Was this a spike or part of a trend?              | `npm run report:trends -- history/`                   | UTC scan start time          |

Both commands default to text. For machine-readable output, use `npm run --silent` with
`--json`. Invalid input exits with code 2, a diagnostic on stderr and no partial report.

## Compare two scans

```sh
npm run --silent compare:scans -- baseline.json current.json \
  --max-increase-pct 15 --max-increase-ms 200 --json
```

For a baseline of `{"totalTimeMs":1000,"parseMs":300}` and a current summary of
`{"totalTimeMs":1250,"parseMs":320}`, the total increases by 250 ms (25%).
This exceeds both limits. Raising the absolute limit to 250 ms makes it pass.

| Exit | Status       | Meaning                                                                     |
| ---- | ------------ | --------------------------------------------------------------------------- |
| 0    | `report`     | No limit supplied                                                           |
| 0    | `pass`       | At least one supplied limit was respected                                   |
| 1    | `regression` | All supplied limits strictly exceeded, comparison still available on stdout |

Only the total determines the outcome. Supply either limit or both as non-negative
decimal numbers without units. An absolute limit prevents a small change on a short
scan from failing a percentage check. Checks use JavaScript number precision before
display rounding.

Each summary needs `totalTimeMs`. Available stages are shown individually.
A missing or null stage is `n/a` (JSON `null`) and a stage absent on both sides is omitted.
Delta is current minus baseline. A zero baseline has no percentage. The percentage
limit alone then allows zero extra milliseconds. The JSON object contains
`schemaVersion` (1), `status`, `limits`, `changedContext` and `timings`. Each timing
includes `metric`, `baselineMs`, `currentMs`, `deltaMs` and `deltaPct`.

## Inspect a history

```sh
npm run report:trends -- day1.json day2.json day3.json --window 2
npm run --silent report:trends -- history/ --metric parseMs --window 5 --json
```

Pass individual files or directories. Directories are searched recursively for
`scan_summary.json`, including in hidden directories. Each directory must contain a
summary. Overlapping inputs are deduplicated by real path.

Use at least two summaries with matching non-blank `projectName` and `language`.
Each needs a unique UTC `scanStartTime` (for example, `2026-01-01T12:00:00.123Z`
or whole seconds ending in `Z`) and a value for the selected metric. The timeline
uses scan start times even when the files have been copied or reordered.

- Each bar is scaled to the longest duration. A dash represents zero.
- `--window` takes a positive integer, default 3. The trailing window ends at
  the displayed scan. Until a full window is available its median is `n/a`
  (JSON `null`). For even windows the two central durations are averaged.
- For 100, 110, 900, 120 and 130 ms, the three complete three-scan windows have
  medians of 110, 120 and 130 ms. The raw series still shows the spike.
- History statistics include the minimum, median, nearest-rank 95th percentile and
  maximum. For fewer than 20 observations p95 is the maximum.

A successful history report exits with 0. The JSON object contains `schemaVersion` (1),
`metric`, `windowSize`, `changedContext`, `stats` and `series`. Each observation
contains `scanStartTime`, `durationMs` and `rollingMedianMs`.

## Interpreting results

All measured durations must be non-negative safe integers in milliseconds. Track
`totalTimeMs` (default), `parseMs`, `parseCodeMs`, `preloadMs`, `processModuleMs`,
`startAnalyzeMs` or `symbolInterpretMs`. Stages can overlap, so do not add them up.

Both commands warn about changes in YASA version, workers, graph and dump settings,
file, line and entry point counts, and rule configuration. Pairwise comparisons also
flag different project names and languages. History flags changes in project path.
Only field names are reported. The warnings do not affect exit codes.

Keep unrelated projects in separate archives even if they have the same name.
Use comparable hardware, inputs, cache state and settings before drawing conclusions.
Treat the original summaries as private.

## Verify both commands

```sh
npm run test-scan-timings
npm run typecheck
```
