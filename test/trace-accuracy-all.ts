import * as fs from 'fs'
import * as path from 'path'
import { computeAccuracyFromSarif, formatReport, mergeAccuracyStats } from './trace-accuracy'

// Resolve explicit arguments once. Directory entries that are links are not followed.
function collectReports(input: string, reports: Set<string>): void {
  const root = fs.realpathSync(input)
  if (fs.statSync(root).isFile()) {
    reports.add(root)
    return
  }
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const file = path.join(root, entry.name)
    if (entry.isDirectory()) collectReports(file, reports)
    else if (entry.isFile() && /\.sarif(?:\.json)?$/i.test(entry.name)) reports.add(file)
  }
}

function readReport(file: string) {
  try {
    const data = JSON.parse(fs.readFileSync(file, 'utf8'))
    if (!Array.isArray(data?.runs)) throw new Error('Expected a SARIF runs array')
    return computeAccuracyFromSarif(data)
  } catch (error) {
    throw new Error(`${file}: ${error instanceof Error ? error.message : String(error)}`)
  }
}

function main(args: string[]): void {
  const reports = new Set<string>()
  for (const input of args.length ? args : ['report']) collectReports(input, reports)
  if (!reports.size) throw new Error('No SARIF files found')
  // Keep only the counters from each file. Pool the hops before calculating the percentage.
  const totals = mergeAccuracyStats(Array.from(reports, readReport))
  console.log(`SARIF files: ${reports.size}`)
  console.log(formatReport(totals))
}

if (require.main === module) {
  try {
    main(process.argv.slice(2))
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error))
    process.exitCode = 1
  }
}
