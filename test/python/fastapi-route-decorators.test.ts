import { strict as assert } from 'node:assert'
import { execFileSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import Database from 'better-sqlite3'
import { describe, it } from 'mocha'

describe('FastAPI route decorators', function () {
  this.timeout(60000)

  it('indexes multi-method and TRACE handlers on FastAPI apps and routers', function () {
    const root = path.resolve(__dirname, '../..')
    const parser = process.env.UAST4PY_PATH || path.join(root, 'deps/uast4py/uast4py')
    if (!fs.existsSync(parser)) this.skip()

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fastapi-routes-'))
    try {
      const project = path.join(dir, 'project')
      const report = path.join(dir, 'report')
      fs.mkdirSync(project)
      fs.writeFileSync(path.join(project, 'main.py'), `from fastapi import FastAPI, APIRouter

app = FastAPI()
orders = APIRouter()

@app.get("/ready")
def ready():
    return True

@app.api_route("/quote", methods=["GET", "POST"])
def quote(units: int):
    return round(units * 1.25, 2)

@orders.api_route("/receipt", methods=["GET", "HEAD"])
async def receipt(order_id: str):
    return order_id.upper()

@orders.trace("/health")
def trace_health():
    return "ok"

app.include_router(orders)

class Metrics:
    def trace(self, name):
        return lambda fn: fn

metrics = Metrics()

@metrics.trace("batch")
def batch():
    return 1
`)
      execFileSync(process.execPath, [
        '-r', require.resolve('tsx/cjs'), path.join(root, 'src/main.ts'), project,
        '--language', 'python', '--workerCount', '1', '--uastSDKPath', path.resolve(parser),
        '--checkerIds', 'callchain_python', '--dataflowDbMode', 'incremental-facts', '--report', report,
      ], { cwd: dir, stdio: 'pipe' })

      const db = new Database(path.join(report, 'dataflow.db'), { readonly: true, fileMustExist: true })
      try {
        const names = db.prepare('SELECT func_name FROM entrypoints ORDER BY func_name').pluck().all()
        assert.deepEqual(names, ['quote', 'ready', 'receipt', 'trace_health'])
      } finally {
        db.close()
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})
