# Export a reduced SARIF report

To discuss the shape of a result with another team, enable a second output in
your JSON scan configuration. This option defaults to off.

```json
{
  "emitRedactedSarif": true
}
```

Pass the configuration to a normal CLI scan with
`--configFilePath ./settings.json --report ./fresh-output`. Use a fresh output
directory for each scan and keep the incremental cache separate.

**Review only `report.redacted.sarif` for sharing.** The original `report.sarif`,
logs, caches, scan summary and other files can still contain source text or
absolute paths. Do not upload the entire output directory. Nothing is sent
automatically.

The extra file has one YASA run. It includes results from earlier memory
flushes and the last batch. A published incremental merge replaces these
batches, including when the CLI reuses a baseline without further analysis.
A successful scan without results produces an empty list. The export uses
this scan's in-memory data, so it does not re-read a previous primary report.

| Kept                                                     | Removed or replaced                                                                     |
| -------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| Result order, recognized SARIF level and simple rule IDs | Free-text messages, source snippets, properties, call graphs and YASA-specific metadata |
| Positive line and column coordinates, when available     | Each distinct nonempty URI becomes a local label such as `artifact-1`                   |
| Code flows, threads and step order                       | Unknown locations receive a generic label                                               |

Rule IDs may contain up to 128 ASCII letters, digits, underscores, hyphens or
dots. IDs outside this set are omitted. Missing IDs stay absent. Labels are
assigned in encounter order without a mapping file. Two spellings of the same
path can have different labels. Do not use labels to correlate separate runs.

This is data minimization. Rule IDs, coordinates, counts and repeated patterns
can still identify a project. Review the result against your disclosure policy.

An invalid option type returns configuration error 10. The export refuses
an existing destination or a non-regular primary report. Incremental exports
also refuse pre-existing primary or incremental output. A missing merged
report or a publication failure returns report error 13. Use a filesystem
that supports hard links. The CLI writes a temporary file one result at a
time and links it into place without replacing existing files. Check the
exit code before consuming the output.

```sh
node_modules/.bin/mocha --require tsx/cjs test/redacted-sarif.test.ts
```
