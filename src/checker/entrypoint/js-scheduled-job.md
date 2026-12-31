# Node.js scheduled job entry points

Enable `js_scheduled_job_entrypoints` with `JavaScriptAnalyzer` to analyze JavaScript and TypeScript jobs that a scheduler calls. The checker resolves registrations during module initialization and adds function entries to the standard YASA analysis. No timer or scheduler package is needed for the scan.

| Package | Registration | Entry function |
| --- | --- | --- |
| [node-cron](https://nodecron.com/api-reference.html) | `schedule`, `createTask` | Second argument |
| [node-schedule](https://github.com/node-schedule/node-schedule) | `scheduleJob` | Job following the schedule specification, with or without a leading job name |
| [cron](https://github.com/kelektiv/node-cron) | `new CronJob`, `CronJob.from` | Positional or configured `onTick` |

## Example

Save this file as `sample/jobs.ts`.

```ts
import cron from 'node-cron'
import { CronJob } from 'cron'

function summarize() {
  return 'daily'
}
cron.schedule('0 2 * * *', summarize)
cron.schedule('0 3 * * *', summarize)
CronJob.from({ cronTime: '0 6 * * *', onTick: () => summarize() })
```

Run from the repository root with YASA's dependencies installed.

```sh
node --require tsx/cjs src/main.ts --language javascript --analyzer JavaScriptAnalyzer --sourcePath ./sample --checkerIds js_scheduled_job_entrypoints --dumpEntrypoint --report ./report
```

In `report/entrypoints.json`, expect one `node-cron.schedule` entry for `summarize` on line 4 and one `cron.CronJob.from` entry for the arrow on line 9. The `attribute` field identifies the API. The location points to the handler definition. Reusing a handler with the same API produces one entry per definition, even with different schedules. Omit `--dumpEntrypoint` to run symbolic interpretation.

## Scope

The checker collects potential entries, including tasks created in a stopped state. It skips completion callbacks, background script paths, and handlers that the analyzer cannot resolve to function definitions. It does not validate schedules or predict when a job runs. Use a fresh analysis because loading a saved context can skip registration calls. `--entrypointMode ONLY_CUSTOM` disables automatic collection.
