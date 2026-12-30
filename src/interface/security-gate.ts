interface SecurityFindingSnapshot {
  current?: Record<string, unknown>
  flushed?: Record<string, unknown>
}

/**
 * Recognize only actual taint-flow result entries.
 * @param findings - A category-indexed set of findings.
 * @returns {boolean} Whether the set contains taint-flow findings.
 */
function hasTaintFindings(findings: Record<string, unknown> | undefined): boolean {
  return Array.isArray(findings?.taintflow) && findings.taintflow.length > 0
}

/**
 * A security gate is opt-in and must never replace an existing scan failure.
 * @param enabled - Whether the gate was explicitly enabled.
 * @param exitCode - The existing process status.
 * @param getFindings - Lazy lookup of current and flushed findings.
 * @returns {boolean} Whether a successful scan should return the findings status.
 */
export function shouldFailOnFindings(
  enabled: boolean | undefined,
  exitCode: number | string | null | undefined,
  getFindings: () => SecurityFindingSnapshot
): boolean {
  if (enabled !== true || Number(exitCode ?? 0) !== 0) return false
  const { current, flushed } = getFindings()
  // The memory guard flushes findings to disk and clears the current batch.
  return hasTaintFindings(current) || hasTaintFindings(flushed)
}

interface SecurityGateOptions {
  failOnFindings?: boolean
  incrementalCache?: string
  incrementalRuntime?: { cacheDir?: string }
  dumpAST?: boolean
  dumpAllAST?: boolean
}

/**
 * A cache-only or AST-only invocation cannot prove a clean full scan.
 * @param options - Effective scan configuration.
 * @returns {boolean} Whether the selected mode is incompatible with the gate.
 */
export function hasIncompatibleSecurityGateMode(options: SecurityGateOptions): boolean {
  return (
    options.failOnFindings === true &&
    Boolean(options.incrementalCache || options.incrementalRuntime?.cacheDir || options.dumpAST || options.dumpAllAST)
  )
}
