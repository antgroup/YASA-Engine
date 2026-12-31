import fs from 'node:fs'
import path from 'node:path'
import type { SarifLocation, SarifLog, SarifResult } from './incremental-findings'

const levels = new Set(['error', 'warning', 'note', 'none'])

/**
 * Keep SARIF coordinates only. Synthetic steps sometimes carry zero or negative coordinates.
 * @param value Coordinate from the original report
 * @returns {number | undefined} Valid coordinate when present
 */
function coordinate(value?: number): number | undefined {
  return value !== undefined && Number.isSafeInteger(value) && value > 0 ? value : undefined
}

/**
 * Build a location from an allowlist. Never pass through nested snippets, names or properties.
 * @param input Source location
 * @param files URI aliases local to this export
 * @returns {object} Location with an opaque file label and optional region
 */
function location(input: SarifLocation | undefined, files: Map<string, string>) {
  const { artifactLocation, region } = input?.physicalLocation ?? {}
  const uri = artifactLocation?.uri
  if (typeof uri !== 'string' || !uri) return { message: { text: 'Location unavailable' } }
  if (!files.has(uri)) files.set(uri, `artifact-${files.size + 1}`)
  const startLine = coordinate(region?.startLine)
  return {
    physicalLocation: {
      artifactLocation: { uri: files.get(uri) },
      region: startLine
        ? {
            startLine,
            startColumn: coordinate(region?.startColumn),
            endLine: coordinate(region?.endLine),
            endColumn: coordinate(region?.endColumn),
          }
        : undefined,
    },
  }
}

/**
 * Retain rule identifiers with simple names and the structure of the trace.
 * @param result A YASA result including any internal metadata
 * @param files URI aliases local to this export
 * @returns {object} Minimal result with no copied message or source text
 */
function redact(result: SarifResult, files: Map<string, string>) {
  const id = result.ruleId ?? result.rule?.id
  return {
    ruleId: typeof id === 'string' && /^[a-zA-Z0-9_.-]{1,128}$/.test(id) ? id : undefined,
    level: result.level && levels.has(result.level) ? result.level : undefined,
    message: { text: 'YASA result (details withheld)' },
    locations: result.locations?.map((item) => location(item, files)),
    codeFlows: result.codeFlows?.map((flow) => ({
      threadFlows: flow.threadFlows?.map((thread) => ({
        locations: thread.locations?.map((step) => ({ location: location(step.location, files) })),
      })),
    })),
  }
}

/**
 * Project one result at a time rather than cloning the entire report or re-reading report.sarif.
 * @param fd Exclusive staging file
 * @param reports Completed YASA batches in order
 */
function writeResults(fd: number, reports: SarifLog[]): void {
  const files = new Map<string, string>()
  fs.writeFileSync(fd, '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"yasa"}},"results":[')
  let separator = ''
  for (const report of reports) {
    for (const run of report.runs ?? []) {
      for (const result of run.results ?? []) {
        fs.writeFileSync(fd, separator + JSON.stringify(redact(result, files)))
        separator = ','
      }
    }
  }
  fs.writeFileSync(fd, ']}]}\n')
}

/** Per-scan output. The primary SARIF and the incremental index keep their original contents. */
export default class RedactedSarif {
  private readonly destination: string

  private reports: SarifLog[] | null = []

  /**
   * Refuse an occupied destination, including dangling symlinks, before the analyzer writes.
   * @param directory Report output directory
   * @param incremental Whether prior incremental products could be re-used
   */
  constructor(
    private readonly directory: string,
    incremental = false
  ) {
    this.destination = path.join(directory, 'report.redacted.sarif')
    const primary = fs.lstatSync(path.join(directory, 'report.sarif'), { throwIfNoEntry: false })
    if (primary && !primary.isFile()) throw new Error('Expected a regular report.sarif file')
    if (incremental && (primary || fs.lstatSync(path.join(directory, 'incremental'), { throwIfNoEntry: false }))) {
      throw new Error('Choose a fresh report directory for an incremental redacted export.')
    }
    if (fs.lstatSync(this.destination, { throwIfNoEntry: false })) {
      throw new Error('report.redacted.sarif already exists. Choose a fresh report directory.')
    }
  }

  /**
   * Use in-memory reports from this invocation, including previously flushed batches.
   * @param report Accumulated or final results from the output strategy
   */
  include(report?: SarifLog): void {
    if (report && this.reports && !this.reports.includes(report)) this.reports.push(report)
  }

  /**
   * A published incremental merge supersedes all selected-rerun batches.
   * @param report Final published report
   */
  readonly onMerged = (report: SarifLog | null): void => {
    this.reports = report ? [report] : null
  }

  /** Publish atomically without overwriting a file created during the scan. */
  publish(): void {
    if (!this.reports) throw new Error('No valid merged SARIF. No redacted copy was created.')
    const stage = fs.mkdtempSync(path.join(this.directory, '.yasa-redacted-'))
    const temp = path.join(stage, 'results')
    try {
      const fd = fs.openSync(temp, 'wx', 0o600)
      try {
        writeResults(fd, this.reports)
      } finally {
        fs.closeSync(fd)
      }
      fs.linkSync(temp, this.destination)
    } finally {
      fs.rmSync(stage, { recursive: true, force: true })
    }
  }
}
