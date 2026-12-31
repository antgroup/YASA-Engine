import * as assert from 'assert'
import { describe, it } from 'mocha'
import type { IConfig } from '../src/config'

const { PerformanceTracker } = require('../src/util/performance-tracker')

interface OverviewInput {
  single: boolean
  sourcePath: string
  sourceCodeCache?: Map<string, string[]>
}

function assertCounts(input: OverviewInput, files: number, lines: number) {
  const Config: IConfig = require('../src/config')
  const hadSingle = Object.prototype.hasOwnProperty.call(Config, 'single')
  const hadReportDir = Object.prototype.hasOwnProperty.call(Config, 'reportDir')
  const { single, reportDir } = Config
  try {
    Config.single = input.single
    Config.reportDir = ''
    const analyzer = {
      options: { sourcePath: input.sourcePath },
      sourceCodeCache: input.sourceCodeCache,
      fileManager: {
        'project/lib/a.js': { astNode: { loc: { end: { line: 13 } } } },
        'project/src/app/a.js': { astNode: { loc: { end: { line: 8 } }, _meta: { endLine: 38 } } },
        'project\\src\\app\\b.js': { astNode: { _meta: { endLine: 4 } } },
      },
    }
    const overview = new PerformanceTracker().collectAnalysisOverview(analyzer, {})
    assert.strictEqual(overview.fileCount, files)
    assert.strictEqual(overview.lineCount, lines)
  } finally {
    if (hadReportDir) Config.reportDir = reportDir
    else delete Config.reportDir
    if (hadSingle) Config.single = single
    else delete Config.single
  }
}

describe('PerformanceTracker analysis overview', () => {
  it('counts cached files and lines before consulting the file manager', () => {
    const sourceCodeCache = new Map([
      ['project/src/app/a.js', ['first', 'next']],
      ['project/src/app/b.js', ['second']],
    ])
    assertCounts({ single: true, sourcePath: 'src/app/a.js', sourceCodeCache }, 2, 3)
  })

  it('keeps both counts at zero for an empty source cache', () => {
    assertCounts({ single: true, sourcePath: 'src/app/a.js', sourceCodeCache: new Map() }, 0, 0)
  })

  it('matches a backslash source path and prefers loc over metadata', () => {
    assertCounts({ single: true, sourcePath: 'src\\app\\a.js' }, 1, 8)
  })

  it('matches a backslash file name and uses metadata when loc is missing', () => {
    assertCounts({ single: true, sourcePath: 'src/app/b.js' }, 1, 4)
  })

  it('counts every managed file outside single-file mode', () => {
    assertCounts({ single: false, sourcePath: 'src/app/a.js' }, 3, 25)
  })
})
