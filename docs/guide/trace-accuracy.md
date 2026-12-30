# Trace accuracy across existing reports

Run `npm run trace-accuracy-all -- report/js report/java/report.sarif` from the repository root to combine reports from several scans. This command reads saved reports and does not start a scan. With no arguments it searches `./report`.

Directories are searched recursively for `.sarif` and `.sarif.json` files. The search skips symbolic links inside directories. Repeated paths and overlapping inputs count once. Use a directory containing only the runs you want to compare.

The command uses the same hop criteria as `npm run trace-accuracy -- report/report.sarif`. It adds the counts before calculating the percentage. Reports scoring 1/1 and 0/3 give 1/4 (25%). A report without evaluable hops contributes no hops. If none are evaluable, the result is `N/A`.

A missing input, an empty selection, malformed JSON or a missing `runs` array causes a nonzero exit without a partial total.
