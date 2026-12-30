# Resource
[Official Documentation](https://www.yuque.com/u22090306/bebf6g)

## Query available CLI options

Run `yasa2 --help-json` to check whether the installed engine supports an option before starting a scan. From a source checkout with dependencies installed, this example checks for `--incrementalMode` and prints `true` or `false`.

```sh
node -r tsx/cjs src/main.ts --help-json | node -p 'JSON.parse(require("node:fs").readFileSync(0,"utf8")).options.some(o => o.long === "--incrementalMode")'
```

The command writes one JSON object to standard output and exits without reading scan settings or generating a report. Put `--help-json` before the `--` separator. It takes precedence over scan options. A required value such as the file name in `--report --help-json` is consumed by its option.

The object contains `schemaVersion` (currently `1`), `name`, `version` and an `options` array. Each public option includes its `long` and `short` names, `flags`, `group`, `description` and `value`. Missing names or groups are `null`. The `value` field indicates whether the option takes a value (`required`, `optional` or `none`). Match the option name in scripts. Group headings and descriptions are display text.
