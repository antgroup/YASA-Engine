import * as os from 'node:os'
import type { IConfig } from '../config'

/**
 * Keep the existing CPU share and process ceiling for both automatic sizing modes.
 * @param cpus Host CPU count, or available parallelism when a budget is active
 * @returns {number} CPU-based limit
 */
export function autoWorkerCount(cpus: number): number {
  return Math.min(Math.ceil(cpus * 0.4), 16)
}

/**
 * Preserve the fixed worker setting, including the default of one.
 * @param config Current scan settings
 * @returns {boolean} Whether the automatic parser pool should use a memory budget
 */
export function usesWorkerBudget(config: Pick<IConfig, 'workerCount' | 'parserWorkerBudget'>): boolean {
  return config.workerCount === 0 && config.parserWorkerBudget !== undefined
}

/**
 * Read the parallelism available to this process. Older Node releases only expose host CPUs.
 * @returns {number} Positive CPU count, falling back to one if the OS cannot report one
 */
function availableCpus(): number {
  try {
    return os.availableParallelism?.() || os.cpus().length || 1
  } catch {
    return 1
  }
}

/**
 * Bound the file parser's auto-sized child pool. The estimate applies to children only.
 * @param budget Combined memory allowance and estimated cost per worker in MiB
 * @param pendingFiles Uncached files awaiting parsing
 * @param cpus Available CPU parallelism
 * @returns {number | null} Pool size, zero for inline parsing, or null for invalid budget settings
 */
export function budgetedWorkerCount(
  budget: IConfig['parserWorkerBudget'],
  pendingFiles: number,
  cpus = availableCpus()
): number | null {
  if (!budget) return null
  const { totalMB, perWorkerMB } = budget
  if (!Number.isSafeInteger(totalMB) || totalMB <= 0 || !Number.isSafeInteger(perWorkerMB) || perWorkerMB <= 0) {
    return null
  }
  return Math.min(autoWorkerCount(cpus), pendingFiles, Math.floor(totalMB / perWorkerMB))
}
