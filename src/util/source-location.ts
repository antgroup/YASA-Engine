export interface FlowLocation {
  sourcefile: string
  startLine: number
  startColumn: number
  endLine: number
  endColumn: number
}

/**
 * Parse `<file>:<startLine>:<startColumn>:<endLine>:<endColumn>`.
 *
 * The four coordinates are always the last four fields. Any colons before them
 * belong to the file path, including Windows drive letters and file names that
 * themselves contain colons.
 * @param location raw `<file>:<startLine>:<startColumn>:<endLine>:<endColumn>` value
 * @returns {FlowLocation | null} parsed path and coordinates, or null when the value is incomplete
 */
export function parseFlowLocation(location: string): FlowLocation | null {
  if (typeof location !== 'string') return null
  const parts = location.split(':')
  if (parts.length < 5) return null
  const sourcefile = parts.slice(0, -4).join(':')
  if (!sourcefile) return null
  const coordinateParts = parts.slice(-4)
  if (coordinateParts.some((part) => part.trim() === '')) return null
  const [startLine, startColumn, endLine, endColumn] = coordinateParts.map(Number)
  if (![startLine, startColumn, endLine, endColumn].every(Number.isInteger)) return null
  return { sourcefile, startLine, startColumn, endLine, endColumn }
}

/**
 * Return the source-file portion of a location-string CLI option. Invalid
 * values keep the historical first-field fallback so callers can still report
 * the input they were given.
 * @param location raw flow location option value
 * @returns {string} the source-file portion used to key FlowConfig source/sink maps
 */
export function flowLocationSourceFile(location: string): string {
  const parsed = parseFlowLocation(location)
  if (parsed) return parsed.sourcefile
  return location.split(':')[0] ?? ''
}
