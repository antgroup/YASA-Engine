/** Shared input and field definitions for the two scan timing commands. */
import { readFileSync } from 'node:fs'
import { isDeepStrictEqual } from 'node:util'

export type Summary = Record<string, unknown>

export const stages = ['parseMs', 'parseCodeMs', 'preloadMs', 'processModuleMs', 'startAnalyzeMs', 'symbolInterpretMs']
export const metrics = ['totalTimeMs', ...stages]

const settings = [
  'parallelWorkers',
  'cgAlgorithm',
  'dumpAllCG',
  'dumpAST',
  'fileCount',
  'lineCount',
  'entryPointCount',
  'ruleConfig',
]
// Archives require the same project name and language. A pair can span separate checkouts.
const pairFields = ['projectName', 'yasaVersion', 'language', ...settings]
export const historyFields = ['projectPath', 'yasaVersion', ...settings]

/**
 * Compare recorded settings without returning their values.
 * @param first Reference summary
 * @param next Another scan
 * @param fields Ordered field names to compare
 * @returns {string[]} Names of fields with different values
 */
export function changedFields(first: Summary, next: Summary, fields = pairFields): string[] {
  return fields.filter((key) => !isDeepStrictEqual(first[key], next[key]))
}

/**
 * Read an input without echoing its path, JSON excerpts or rule configuration in diagnostics.
 * @param file File from the command line
 * @param label Diagnostic label for this input
 * @returns {Summary} Parsed summary
 */
export function readSummary(file: string, label: string): Summary {
  let content: string
  try {
    content = readFileSync(file, 'utf8')
  } catch {
    throw new Error(`Cannot read ${label}`)
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(content.replace(/^\uFEFF/, ''))
  } catch {
    throw new Error(`Invalid JSON in ${label}`)
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Expected a JSON object for ${label}`)
  }
  return parsed as Summary
}

/**
 * YASA uses Date.now() for these durations. Missing stages are distinct from measured zeroes.
 * @param raw Value in scan_summary.json
 * @param field Diagnostic label
 * @returns {number} Time in milliseconds
 */
export function milliseconds(raw: unknown, field: string): number {
  if (typeof raw !== 'number' || !Number.isSafeInteger(raw) || raw < 0) {
    throw new Error(`${field} must be a non-negative integer in milliseconds`)
  }
  return raw
}
