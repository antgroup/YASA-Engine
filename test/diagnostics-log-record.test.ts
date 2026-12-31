import * as assert from 'assert'
import { execFileSync } from 'child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'fs'
import { describe, it } from 'mocha'
import { tmpdir } from 'os'
import { join } from 'path'

const message = 'first\n"second"\r\n路径\\file'
const later = Date.UTC(2024, 1, 29, 3, 4, 5, 678)

function localTime(ms: number) {
  // Historical UTC offsets can include seconds, which getTimezoneOffset() drops.
  const d = new Date(ms)
  const local = Date.UTC(d.getFullYear(), d.getMonth(), d.getDate(), d.getHours(), d.getMinutes(), d.getSeconds())
  return new Date(local).toISOString().slice(0, 19).replace('T', ' ')
}

// The logger keeps its descriptor open. Let the child exit before reading and removing the file.
function readLog(scenario: string) {
  const cwd = mkdtempSync(join(tmpdir(), 'yasa-record-'))
  try {
    execFileSync(process.execPath, ['-r', require.resolve('tsx/cjs'), __filename, scenario], { cwd, timeout: 15000 })
    const file = join(cwd, 'records', 'yasa-diagnostics-log.txt')
    return existsSync(file) ? readFileSync(file, 'utf8') : undefined
  } finally {
    rmSync(cwd, { recursive: true, force: true })
  }
}

if (require.main === module) {
  const Config = require('../src/config')
  Config.reportDir = 'records'
  const { logDiagnostics } = require('../src/util/diagnostics-log-util')
  switch (process.argv[2]) {
    case 'invalid':
      assert.throws(() => logDiagnostics(''), /log_key/)
      assert.throws(() => logDiagnostics(42), /log_key/)
      break
    case 'lines':
      logDiagnostics('start', { string2: message })
      logDiagnostics('end', { string2: 'done' })
      break
    case 'fields':
      logDiagnostics('empty', { string1: '', string2: '', string3: '', number1: 0, number2: 0, number3: 0 })
      logDiagnostics('values', { string1: 'a', string2: 'b', string3: 'c', number1: -1, number2: 2, number3: 3 })
      logDiagnostics('omitted')
      break
    case 'dates':
      logDiagnostics('timestamps', { date1: 0, date2: later })
      logDiagnostics('reverse', { date1: later, date2: 0 })
      logDiagnostics('objects', { date1: new Date(later), date2: new Date(0) })
      break
    default:
      throw new Error('Unknown log scenario')
  }
} else {
  describe('Diagnostics log records', function () {
    this.timeout(20000)

    it('rejects empty and non-string keys before creating the log', () => {
      assert.strictEqual(readLog('invalid'), undefined, 'invalid key created a file')
    })

    it('appends one terminated JSON line per call even with embedded newlines', () => {
      const lines = readLog('lines')!.split('\n')
      assert.strictEqual(lines.length, 3, 'record boundaries')
      assert.strictEqual(lines[2], '')
      const first = JSON.parse(lines[0])
      const second = JSON.parse(lines[1])
      assert.deepStrictEqual([first.log_key, first.string2], ['start', message], 'first record')
      assert.deepStrictEqual([second.log_key, second.string2], ['end', 'done'])
    })

    it('preserves empty strings and zeros and writes null for omitted fields', () => {
      const rows = readLog('fields')!.trimEnd().split('\n').map(line => JSON.parse(line))
      const values = rows.map(r => [r.string1, r.string2, r.string3, r.number1, r.number2, r.number3])
      assert.deepStrictEqual(values[0], ['', '', '', 0, 0, 0], 'empty strings and zeros')
      assert.deepStrictEqual(values[1], ['a', 'b', 'c', -1, 2, 3], 'field positions')
      assert.deepStrictEqual(values[2], [null, null, null, null, null, null], 'omitted values')
      assert.deepStrictEqual([rows[2].date1, rows[2].date2], [null, null], 'omitted dates')
    })

    it('formats timestamps including zero and Date objects in local time', () => {
      const rows = readLog('dates')!.trimEnd().split('\n').map(line => JSON.parse(line))
      assert.deepStrictEqual([rows[0].date1, rows[0].date2], [localTime(0), localTime(later)], 'timestamps')
      assert.deepStrictEqual([rows[1].date1, rows[1].date2], [localTime(later), localTime(0)], 'second timestamp')
      assert.deepStrictEqual([rows[2].date1, rows[2].date2], [localTime(later), localTime(0)], 'Date objects')
    })
  })
}
