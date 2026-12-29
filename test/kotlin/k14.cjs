const fs = require('node:fs')
const path = require('node:path')
const os = require('node:os')
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const bin = process.env.YASA_KOTLIN_BIN || path.resolve(__dirname, '../../dist/main.js')
const root = process.env.KOTLIN_EFFECT_REPORT || fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-effects-'))
try {
  for (const frontend of ['fir', 'k1']) {
    const out = path.join(root, frontend)
    execFileSync(
      process.execPath,
      [
        fs.realpathSync(bin),
        '--language',
        'kotlin',
        '--kotlinFrontend',
        frontend,
        '--sourcePath',
        path.join(__dirname, 'k14'),
        '--report',
        out,
        '--checkerIds',
        'kotlin_infeasible_call',
      ],
      { timeout: 120000 }
    )
    const results = JSON.parse(fs.readFileSync(path.join(out, 'report.sarif'), 'utf8')).runs[0].results
    const lines = results.map((r) => r.locations[0].physicalLocation.region.startLine).sort((a, b) => a - b)
    assert.deepEqual(lines, [12, 15, 19])
    console.log('PASS', frontend, 'private fields retained, passed and conditionally escaped objects invalidated')
  }
} finally {
  if (!process.env.KOTLIN_EFFECT_REPORT) fs.rmSync(root, { recursive: true, force: true })
}
