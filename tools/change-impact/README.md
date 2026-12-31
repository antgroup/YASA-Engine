# Change Impact Lookup

`impact-lookup.ts` is the TypeScript entrypoint for DB-backed change impact lookup. It reads an existing `dataflow.db` and a list of changed ranges, then prints impacted entrypoints and evidence stats.

## CLI

```bash
npx tsx tools/change-impact/impact-lookup.ts \
  --db /path/to/dataflow.db \
  --changes '[{"file":"src/example.ts","startLine":1,"endLine":3}]'
```

For a large list of changes, use `--changes @changes.json` or pipe one UTF-8 JSON array to `--changes -`:

```bash
printf '%s\n' '[{"file":"src/example.ts","startLine":1,"endLine":3}]' | \
  npx tsx tools/change-impact/impact-lookup.ts --db /path/to/dataflow.db --changes -
```

The CLI reads until EOF before validating the array. It rejects `--changes -` at an interactive terminal.

## Test

```bash
npx mocha --require tsx/cjs tools/change-impact/impact-lookup.test.ts
```

The test builds a minimal SQLite fixture in a temporary directory. Historical replay scripts and generated result snapshots are task artifacts, not part of the published CLI surface.
