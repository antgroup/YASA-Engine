# Limit automatic parser workers

A CI runner may share a large host with several jobs. To limit parser child processes
for a JavaScript, Java or PHP project, put the following in `parser.json` and
pass it through the existing configuration option.

```json
{
  "workerCount": 0,
  "parserWorkerBudget": { "totalMB": 1024, "perWorkerMB": 512 }
}
```

```sh
node -r tsx/cjs src/main.ts --configFilePath parser.json --language javascript --sourcePath ./project --dumpCG --report ./report
```

The example allows up to two parser children. Both fields are positive integers in
MiB. Set `totalMB` to the amount left for child processes after reserving memory
for the parent and other jobs. Choose `perWorkerMB` using representative workloads.
These estimates control process count only. Actual memory use can exceed them.
The per-process heap settings do not change.

## How the pool is sized

The parser first removes cache hits. Fewer than ten remaining files are parsed in
the main process, as before. For larger jobs the pool size is the smallest of

- 40% of the parallelism available to Node.js, rounded up, with a maximum of 16
- the number of files still needing parsing
- `totalMB / perWorkerMB`, rounded down

When Node.js lacks `os.availableParallelism()`, the CPU estimate uses the host CPU
count. If the allowance cannot fit one worker, the main process parses the files.
A malformed budget also selects the main process and emits a warning when the
parser would have started a pool.

In budgeted mode, `scan_summary.json` records the selected parser pool size in
`parallelWorkers`. A value of zero means the file parser needed no children.
Python and Go use separate project parsers outside this pool.

The default `workerCount` of one and positive manual overrides bypass the budget.
With `workerCount: 0` but no budget, the existing host-based policy is unchanged.
