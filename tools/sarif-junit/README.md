# Export YASA findings as JUnit XML

Run from the repository root with Python 3.10+ and a saved YASA SARIF 2.1.0 file.

    python tools/sarif-junit/sarif_junit.py results.sarif -o findings.xml
    python tools/sarif-junit/sarif_junit.py results.sarif --fail-on-findings
    python -m unittest discover -s tools/sarif-junit

Publish findings.xml as a JUnit artifact in your CI job. Use a fresh output path per build. Without -o the XML goes to stdout. Existing files are never overwritten.

Each run becomes one suite. Every result, including warnings, becomes one failed case. Counts describe reported findings only. An empty results array generates zero cases. Case names include the first location when available and an ordinal to distinguish repeated findings. YASA results without ruleId use the label YASA.

Exit 0 means conversion succeeded. With --fail-on-findings, exit 1 means at least one result was exported. Exit 2 signals invalid input or an I/O error. CI publishers may independently mark a job unstable on failed cases.

The converter reads the whole report into memory and expects the YASA results array. It does not evaluate suppressions. The XML omits snippets and traces, but paths and messages may still contain private information.
