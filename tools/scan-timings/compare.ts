/** Compare two saved YASA scan summaries without loading the analyzer. */
import { Command, CommanderError, InvalidArgumentError } from 'commander'
import type { Summary } from './summary'
import { changedFields, milliseconds, readSummary, stages } from './summary'

interface Limits {
  maxIncreaseMs?: number
  maxIncreasePct?: number
}

/**
 * Compute a signed change for one metric. Nested stages cannot be summed.
 * @param metric Name of the timing field
 * @param baselineMs Reference measurement
 * @param currentMs New measurement
 * @returns {object} Both measurements and available deltas
 */
function compareTiming(metric: string, baselineMs: number | null, currentMs: number | null) {
  const deltaMs = baselineMs === null || currentMs === null ? null : currentMs - baselineMs
  const deltaPct = deltaMs !== null && baselineMs !== null && baselineMs > 0 ? (deltaMs * 100) / baselineMs : null
  return { metric, baselineMs, currentMs, deltaMs, deltaPct }
}

/**
 * Compare unrounded values. A zero baseline has no percentage and allows zero extra milliseconds.
 * @param deltaMs Change in total time
 * @param deltaPct Percentage change or null for a zero baseline
 * @param limits Allowed increases
 * @returns {string} Outcome for the configured limits
 */
function checkLimits(deltaMs: number, deltaPct: number | null, limits: Limits) {
  const { maxIncreaseMs, maxIncreasePct } = limits
  if (maxIncreaseMs === undefined && maxIncreasePct === undefined) return 'report'
  if (deltaMs <= (maxIncreaseMs ?? 0)) return 'pass'
  if (maxIncreasePct !== undefined && deltaPct !== null && deltaPct <= maxIncreasePct) return 'pass'
  return 'regression'
}

/**
 * Compare the end-to-end increase against all configured limits, before formatting.
 * @param baseline Reference summary
 * @param current New summary
 * @param limits Optional CI thresholds
 * @returns {object} Report containing only timing data, limit settings and changed field names
 */
export default function compareScans(baseline: Summary, current: Summary, limits: Limits = {}) {
  const before = milliseconds(baseline.totalTimeMs, 'baseline.totalTimeMs')
  const after = milliseconds(current.totalTimeMs, 'current.totalTimeMs')
  const total = compareTiming('totalTimeMs', before, after)
  const timings = [total]
  for (const key of stages) {
    if (baseline[key] == null && current[key] == null) continue
    timings.push(
      compareTiming(
        key,
        baseline[key] == null ? null : milliseconds(baseline[key], `baseline.${key}`),
        current[key] == null ? null : milliseconds(current[key], `current.${key}`)
      )
    )
  }
  const changedContext = changedFields(baseline, current)
  const status = checkLimits(after - before, total.deltaPct, limits)
  return { schemaVersion: 1, status, limits, changedContext, timings }
}

/**
 * Render a compact plain-text report for a terminal or build log.
 * @param report Machine-readable comparison
 * @returns {string} Human-readable table
 */
function formatReport(report: ReturnType<typeof compareScans>): string {
  const { maxIncreasePct, maxIncreaseMs } = report.limits
  const column = (value: string | number | null) => String(value ?? 'n/a').padStart(11)
  const row = (label: string, ...values: (string | number | null)[]) =>
    [label.padEnd(19), ...values.map(column)].join(' ')
  const lines = [row('Metric (ms)', 'Baseline', 'Current', 'Delta', 'Change')]
  for (const timing of report.timings) {
    const { metric, baselineMs, currentMs, deltaMs, deltaPct } = timing
    const checked = metric === 'totalTimeMs' && maxIncreasePct !== undefined
    const pct = deltaPct === null ? 'n/a' : `${checked ? String(deltaPct) : deltaPct.toFixed(2)}%`
    lines.push(row(metric, baselineMs, currentMs, deltaMs, pct))
  }
  if (maxIncreaseMs !== undefined) lines.push(`Allowed increase: ${maxIncreaseMs} ms`)
  if (maxIncreasePct !== undefined) {
    const note = report.timings[0].baselineMs === 0 ? ' (percentage limit alone allows 0 ms at a zero baseline)' : ''
    lines.push(`Allowed increase: ${maxIncreasePct}%${note}`)
  }
  if (report.changedContext.length) lines.push(`Scan context changed: ${report.changedContext.join(', ')}`)
  lines.push(`Status: ${report.status}`)
  return lines.join('\n')
}

/**
 * Parse an explicit non-negative threshold, including zero.
 * @param value Option text
 * @param previous Previous value if this option was repeated
 * @returns {number} Limit for the increase over the baseline
 */
function parseLimit(value: string, previous?: number): number {
  if (previous !== undefined) throw new InvalidArgumentError('Specify each limit only once.')
  const n = Number(value)
  if (!/^\d+(?:\.\d+)?$/.test(value) || !Number.isFinite(n)) {
    throw new InvalidArgumentError('Expected a non-negative decimal number.')
  }
  return n
}

/** Run the comparison command. Exit codes 0, 1 and 2 distinguish success, regression and bad input. */
function main(): void {
  const program = new Command()
    .name('compare:scans')
    .description('Compare two scan_summary.json files. Only totalTimeMs is checked against limits.')
    .argument('<baseline>')
    .argument('<current>')
    .option('--max-increase-ms <ms>', 'allowed increase in milliseconds', parseLimit)
    .option('--max-increase-pct <percent>', 'allowed increase as a percentage of baseline time', parseLimit)
    .option('--json', 'write one JSON object to stdout')
    .addHelpText(
      'after',
      '\nIf both limits are set, only exceeding both fails. At a zero baseline the percentage limit alone allows 0 ms.\nExit: 0 success, 1 regression, 2 input error.'
    )
    .exitOverride()
  try {
    program.parse()
    const { maxIncreaseMs, maxIncreasePct, json } = program.opts<Limits & { json?: boolean }>()
    const baseline = readSummary(program.args[0], 'baseline summary')
    const current = readSummary(program.args[1], 'current summary')
    const result = compareScans(baseline, current, { maxIncreaseMs, maxIncreasePct })
    console.log(json ? JSON.stringify(result) : formatReport(result))
    if (result.status === 'regression') process.exitCode = 1
  } catch (error) {
    if (error instanceof CommanderError && error.exitCode === 0) return
    if (!(error instanceof CommanderError)) console.error(error instanceof Error ? error.message : 'Comparison failed')
    process.exitCode = 2
  }
}

if (require.main === module) main()
