import { readFileSync } from 'node:fs'
import { Command, CommanderError } from 'commander'

type Fields = Record<string, unknown>
interface Driver {
  name: string | null
  rules: unknown
}
interface Reference {
  run: number
  result: number
  ruleId: string | null
  uri: string
  line: number
  column: number | null
}

const object = (value: unknown, label: string): Fields => {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`Expected an object at ${label}`)
  return value as Fields
}
const text = (value: unknown, label: string): string => {
  if (typeof value !== 'string' || !value.trim()) throw new Error(`Expected text at ${label}`)
  return value
}
const position = (value: unknown, label: string): number => {
  // YASA preserves zero-based columns and may use zero for an unavailable line.
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Invalid position at ${label}`)
  }
  return value
}

/**
 * Normalize common local path spellings independently of the host OS. Keep directories and case.
 * @param original Artifact URI as saved by YASA
 * @returns {string} Location key for comparison only
 */
function pathKey(original: string): string {
  let uri = original.replace(/\\/g, '/').replace(/^(\.\/)+/, '')
  if (/^file:\/\/\//i.test(uri)) {
    uri = uri.slice('file://'.length)
    try {
      uri = decodeURI(uri)
    } catch {
      // Some writers emit literal percent signs in file names.
    }
    if (/^\/[A-Za-z]:\//.test(uri)) uri = uri.slice(1)
  }
  return uri.replace(/^[a-z]:\//, (drive) => drive.toUpperCase())
}

const ruleFor = (item: Fields, rules: unknown, label: string): string | null => {
  let id = item.ruleId
  if (id === undefined && item.rule !== undefined) id = object(item.rule, `${label}.rule`).id
  if (id !== undefined) return text(id, `${label}.ruleId`)
  if (item.ruleIndex === undefined || item.ruleIndex === -1) return null
  const index = position(item.ruleIndex, `${label}.ruleIndex`)
  if (!Array.isArray(rules) || index >= rules.length) throw new Error(`Unresolved rule index at ${label}`)
  return text(object(rules[index], `${label}.ruleIndex`).id, `${label}.ruleIndex`)
}

/**
 * Keep original result coordinates for inspection. Do not print messages, snippets or flows.
 * @param raw One result in a saved run
 * @param run Zero-based run index
 * @param result Zero-based result index within the run
 * @param driver Tool name and rule table for this run
 * @param label Diagnostic label for this result
 * @returns {object} Match key and a small public reference
 */
function entry(raw: unknown, run: number, result: number, driver: Driver, label: string) {
  const item = object(raw, label)
  const ruleId = ruleFor(item, driver.rules, label)
  // The built-in YASA writer can supply a title without a SARIF rule ID.
  const title = ruleId ? null : text(object(item.message, `${label}.message`).text, `${label}.message.text`)
  if (!Array.isArray(item.locations) || !item.locations.length) throw new Error(`Missing locations at ${label}`)
  const loc = object(item.locations[0], `${label}.locations[0]`)
  const physical = object(loc.physicalLocation, `${label}.physicalLocation`)
  const artifact = object(physical.artifactLocation, `${label}.artifactLocation`)
  const uri = text(artifact.uri, `${label}.uri`)
  const base = artifact.uriBaseId === undefined ? null : text(artifact.uriBaseId, `${label}.uriBaseId`)
  const region = object(physical.region, `${label}.region`)
  const line = position(region.startLine, `${label}.startLine`)
  const column = region.startColumn === undefined ? null : position(region.startColumn, `${label}.startColumn`)
  const ref: Reference = { run, result, ruleId, uri, line, column }
  const key = JSON.stringify([driver.name, ruleId, title, base, pathKey(uri), line, column])
  return { key, ref }
}

const readDriver = (run: Fields, label: string): Driver => {
  const tool = run.tool === undefined ? {} : object(run.tool, `${label}.tool`)
  const driverData: Fields = tool.driver === undefined ? {} : object(tool.driver, `${label}.driver`)
  return {
    name: driverData.name === undefined ? null : text(driverData.name, `${label}.driver.name`),
    rules: driverData.rules,
  }
}

/**
 * Read every run. An absent results list or unsuccessful invocation is not a zero-result scan.
 * @param input Parsed SARIF
 * @param side Baseline or current
 * @returns {Array} Ordered occurrences, including duplicates
 */
function entries(input: unknown, side: string) {
  const log = object(input, side)
  if (log.version !== '2.1.0') throw new Error(`Expected SARIF 2.1.0 in ${side}`)
  if (!Array.isArray(log.runs) || !log.runs.length) throw new Error(`Expected at least one run in ${side}`)
  return log.runs.flatMap((value: unknown, i: number) => {
    const label = `${side}.runs[${i}]`
    const run = object(value, label)
    if (!Array.isArray(run.results)) throw new Error(`Missing results array in ${label}`)
    if (
      run.invocations !== undefined &&
      (!Array.isArray(run.invocations) ||
        run.invocations.some((inv: unknown) => object(inv, `${label}.invocations`).executionSuccessful !== true))
    ) {
      throw new Error(`Incomplete invocation in ${label}`)
    }
    const driver = readDriver(run, label)
    return run.results.map((item: unknown, j: number) => entry(item, i, j, driver, `${label}.results[${j}]`))
  })
}

/**
 * Pair occurrences in report order, consuming each baseline row at most once.
 * @param baseline First saved report
 * @param current Second saved report
 * @returns {object} Counts and original references for all three groups
 */
export default function compareReports(baseline: unknown, current: unknown) {
  const before = entries(baseline, 'baseline')
  const after = entries(current, 'current')
  const pools = new Map<string, Reference[]>()
  for (let i = before.length - 1; i >= 0; i--) {
    const { key, ref } = before[i]
    const pool = pools.get(key)
    if (pool) pool.push(ref)
    else pools.set(key, [ref])
  }

  const added: Reference[] = []
  const retained: { baseline: Reference; current: Reference }[] = []
  const matched = new Set<Reference>()
  for (const { key, ref } of after) {
    const previous = pools.get(key)?.pop()
    if (previous) {
      matched.add(previous)
      retained.push({ baseline: previous, current: ref })
    } else added.push(ref)
  }
  const absent = before.map((row) => row.ref).filter((ref) => !matched.has(ref))
  const counts = {
    baseline: before.length,
    current: after.length,
    added: added.length,
    retained: retained.length,
    absent: absent.length,
  }
  return { schemaVersion: 1, counts, added, retained, absent }
}

const read = (file: string, side: string): unknown => {
  let content: string
  try {
    content = readFileSync(file, 'utf8')
  } catch {
    throw new Error(`Cannot read ${side} report`)
  }
  try {
    return JSON.parse(content.replace(/^\uFEFF/, ''))
  } catch {
    throw new Error(`Invalid JSON in ${side} report`)
  }
}

// JSON already escapes ASCII control characters. Also escape terminal and direction controls.
const printable = (value: unknown) =>
  JSON.stringify(value).replace(
    /[\u007f-\u009f\u2028-\u202e\u2066-\u2069]/g,
    (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`
  )

const format = (report: ReturnType<typeof compareReports>): string => {
  const { counts, added, retained, absent } = report
  const index = (ref: Reference) => `[${ref.run}:${ref.result}]`
  const describe = (ref: Reference) => {
    const rule = ref.ruleId === null ? '(title)' : printable(ref.ruleId)
    const column = ref.column === null ? '' : `:${ref.column}`
    return `${rule} ${printable(ref.uri)}:${ref.line}${column}`
  }
  const lines = [
    `Baseline: ${counts.baseline}  Current: ${counts.current}`,
    `Added: ${counts.added}  Retained: ${counts.retained}  Absent: ${counts.absent}`,
  ]
  for (const ref of added) lines.push(`+ ${index(ref)} ${describe(ref)}`)
  for (const pair of retained) {
    lines.push(`= ${index(pair.baseline)} -> ${index(pair.current)} ${describe(pair.current)}`)
  }
  for (const ref of absent) lines.push(`- ${index(ref)} ${describe(ref)}`)
  return lines.join('\n')
}

/** Run the offline comparison without loading the analyzer. */
function main(): void {
  const cli = new Command()
    .name('compare:reports')
    .description('Compare two complete YASA SARIF reports. Absent means no longer reported, not necessarily fixed.')
    .argument('<baseline>')
    .argument('<current>')
    .option('--json', 'emit one JSON object on stdout')
    .option('--fail-on-added', 'exit 1 if there are new results')
    .exitOverride()
  try {
    cli.parse()
    const flags = cli.opts<{ json?: boolean; failOnAdded?: boolean }>()
    const report = compareReports(read(cli.args[0], 'baseline'), read(cli.args[1], 'current'))
    console.log(flags.json ? printable(report) : format(report))
    if (flags.failOnAdded && report.counts.added) process.exitCode = 1
  } catch (error) {
    if (error instanceof CommanderError && error.exitCode === 0) return
    if (!(error instanceof CommanderError)) console.error(error instanceof Error ? error.message : 'Comparison failed')
    process.exitCode = 2
  }
}
if (require.main === module) main()
