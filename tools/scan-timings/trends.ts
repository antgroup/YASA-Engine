/** Build a chronological series from archived YASA scan summaries. */
import { realpathSync, statSync } from 'node:fs'
import { Command, CommanderError, Option } from 'commander'
import glob from 'fast-glob'
import type { Summary } from './summary'
import { changedFields, historyFields, metrics, milliseconds, readSummary } from './summary'

interface Sample {
  scanStartTime: string
  durationMs: number
}

/**
 * Expand archive directories, ignoring unrelated JSON files. A file listed twice counts once.
 * @param input File or archive directory
 * @param index Argument index
 * @returns {string[]} Canonical paths
 */
function expand(input: string, index: number): string[] {
  let paths: string[]
  try {
    const path = realpathSync(input)
    paths = statSync(path).isDirectory()
      ? glob
          .sync('**/scan_summary.json', {
            cwd: path,
            absolute: true,
            followSymbolicLinks: false,
            onlyFiles: true,
            dot: true,
          })
          .sort()
      : [path]
    if (paths.some((file) => !statSync(file).isFile())) throw new Error()
    paths = paths.map((file) => realpathSync(file))
  } catch {
    throw new Error(`Cannot read input #${index + 1}`)
  }
  if (!paths.length) throw new Error(`No scan_summary.json files in input #${index + 1}`)
  return paths
}

/**
 * Validate the UTC start time emitted by YASA. File modification time changes when copying archives.
 * @param source Scan summary
 * @param metric Selected duration field
 * @param label Diagnostic label
 * @returns {Sample} Only public timestamp and duration
 */
function sample(source: Summary, metric: string, label: string): Sample {
  const time = source.scanStartTime
  if (typeof time !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(time))
    throw new Error(`Missing or invalid UTC scanStartTime in ${label}`)
  const date = new Date(time)
  const canonical = time.length === 20 ? time.replace('Z', '.000Z') : time
  if (!Number.isFinite(date.getTime()) || date.toISOString() !== canonical)
    throw new Error(`Invalid scanStartTime in ${label}`)
  const durationMs = milliseconds(source[metric], `${label}.${metric}`)
  return { scanStartTime: date.toISOString(), durationMs }
}

/**
 * Compute a median without changing the order of the timeline.
 * @param values Sorted, nonempty durations
 * @returns {number} Middle observation or mean of the two central observations
 */
function median(values: number[]): number {
  const mid = Math.floor(values.length / 2)
  return values.length % 2 ? values[mid] : (values[mid - 1] + values[mid]) / 2
}

/**
 * Refuse to combine unidentified or unrelated scans.
 * @param first First summary
 * @param current Summary under review
 * @param label Input label
 */
function checkIdentity(first: Summary, current: Summary, label: string): void {
  for (const key of ['projectName', 'language']) {
    const value = current[key]
    if (typeof value !== 'string' || !value.trim()) throw new Error(`Missing or invalid ${key} in ${label}`)
    if (first[key] !== value) throw new Error(`Different ${key} in ${label}`)
  }
}

/**
 * Summarize a single project's history, retaining only a small subset of each record.
 * @param inputs Saved files or directories
 * @param metric Timing field
 * @param windowSize Trailing sample count
 * @returns {object} Versioned report with nearest-rank p95 and trailing medians
 */
export default function trends(inputs: string[], metric: string, windowSize: number) {
  if (!metrics.includes(metric)) throw new Error('Unknown timing metric')
  if (!Number.isSafeInteger(windowSize) || windowSize < 1) throw new Error('Window must be a positive integer')
  const paths = [...new Set(inputs.flatMap(expand))]
  if (paths.length < 2) throw new Error('Need at least two distinct scan summaries')
  const changed = new Set<string>()
  const times = new Set<string>()
  let first: Summary | undefined
  const samples = paths.map((path, index) => {
    const label = `summary #${index + 1}`
    const summary = readSummary(path, label)
    const point = sample(summary, metric, label)
    if (times.has(point.scanStartTime)) throw new Error(`Duplicate scanStartTime in ${label}`)
    times.add(point.scanStartTime)
    first ??= summary
    checkIdentity(first, summary, label)
    for (const key of changedFields(first, summary, historyFields)) changed.add(key)
    return point
  })
  samples.sort((a, b) => a.scanStartTime.localeCompare(b.scanStartTime))
  const ascending = (a: number, b: number) => a - b
  const durations = samples.map((point) => point.durationMs)
  const sorted = [...durations].sort(ascending)
  const count = sorted.length
  const stats = {
    count,
    minMs: sorted[0],
    medianMs: median(sorted),
    p95Ms: sorted[Math.ceil((count * 95) / 100) - 1],
    maxMs: sorted[count - 1],
  }
  const series = samples.map((point, i) => ({
    ...point,
    rollingMedianMs: i + 1 < windowSize ? null : median(durations.slice(i + 1 - windowSize, i + 1).sort(ascending)),
  }))
  return {
    schemaVersion: 1,
    metric,
    windowSize,
    changedContext: historyFields.filter((key) => changed.has(key)),
    stats,
    series,
  }
}

/**
 * Draw bars on one zero-based scale so a quiet run remains comparable to a spike.
 * @param report Validated history
 * @returns {string} Text suitable for build logs
 */
function format(report: ReturnType<typeof trends>): string {
  const { metric, stats, changedContext, series, windowSize } = report
  const { count, minMs, medianMs, p95Ms, maxMs } = stats
  const lines = [
    `${metric} | ${count} scans | min ${minMs} | median ${medianMs} | p95 ${p95Ms} | max ${maxMs} ms`,
    `Start (UTC)                Time (ms)   Median(${windowSize}) ms   Duration`,
  ]
  for (const { scanStartTime, durationMs, rollingMedianMs } of series) {
    const bar = durationMs ? '#'.repeat(Math.max(1, Math.round((24 * durationMs) / maxMs))) : '-'
    lines.push(
      [scanStartTime, String(durationMs).padStart(11), String(rollingMedianMs ?? 'n/a').padStart(14), ' ', bar].join(
        ' '
      )
    )
  }
  if (changedContext.length) lines.push(`Scan context varies: ${changedContext.join(', ')}`)
  return lines.join('\n')
}

/** Print one complete report, or a diagnostic and exit code 2 for invalid input. */
function main(): void {
  const cli = new Command()
    .name('report:trends')
    .description('Show the duration history of saved YASA scans in UTC start time order.')
    .argument('<inputs...>', 'summary files or directories containing scan_summary.json files')
    .addOption(new Option('--metric <field>', 'duration to track').choices(metrics).default('totalTimeMs'))
    .option('--window <count>', 'number of consecutive scans in each rolling median', '3')
    .option('--json', 'emit one JSON object')
    .exitOverride()
  try {
    cli.parse()
    const { metric, window, json } = cli.opts<{ metric: string; window: string; json?: boolean }>()
    const result = trends(cli.args, metric, /^\d+$/.test(window) ? Number(window) : NaN)
    console.log(json ? JSON.stringify(result) : format(result))
  } catch (error) {
    if (error instanceof CommanderError && error.exitCode === 0) return
    if (!(error instanceof CommanderError))
      console.error(error instanceof Error ? error.message : 'Cannot build history')
    process.exitCode = 2
  }
}

if (require.main === module) main()
