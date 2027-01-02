# Change Impact Lookup

`impact-lookup.ts` is the TypeScript entrypoint for DB-backed change impact lookup. It reads an existing `dataflow.db` and a list of changed ranges, then prints impacted entrypoints and evidence stats.

## CLI

```bash
npx tsx tools/change-impact/impact-lookup.ts \
  --db /path/to/dataflow.db \
  --changes '[{"file":"src/example.ts","startLine":1,"endLine":3}]'
```

## Explaining callee matches

Pass `--explain` or call `lookup(changes, { explain: true })` to include
`callee_qid_evidence`. Each record pairs the input `change` with the actual
lookup `range` (the input itself or an enclosing function) and a candidate `qid`.

- `name_fallback` uses the name candidates without a symbol filter.
- `range_symbol_filter` intersects entrypoint IDs with the symbol matches for
  the whole range. This does not establish a symbol match on each call row.

`candidate_count` counts distinct candidate entrypoints for that QID.
`filtered_count` counts those rejected by the symbol filter. Only surviving
entries present in the final output appear in `entrypoint_ids`. A rejected
group remains visible with an empty list. A range without candidates adds no
records. The same entrypoint can appear under several ranges or QIDs.

## Test

```bash
npx mocha --require tsx/cjs tools/change-impact/impact-lookup.test.ts
```

The test builds a minimal SQLite fixture in a temporary directory. Historical replay scripts and generated result snapshots are task artifacts, not part of the published CLI surface.
