import * as assert from 'assert'
import * as path from 'path'
import { collectLitestarRoutes } from '../../src/engine/analyzer/python/litestar/entrypoint-collector/litestar-entrypoint'

const { parseProject } = require('../../src/engine/parser/python/python-ast-builder')

// Manually reviewed handler definitions in the exact revisions documented in the guide.
// Each identity includes a file, function name and definition line, not merely a count.
const expected: Record<string, string[]> = {
  nllb: [
    'server/api/health.py:health:7',
    'server/api/v4/language.py:language:20',
    'server/api/v4/translator.py:unload_model:39',
    'server/api/v4/translator.py:load_model:67',
    'server/api/v4/translator.py:tokens:93',
    'server/api/v4/translator.py:translator_get:111',
    'server/api/v4/translator.py:translator_stream:153',
  ],
  silero: ['app/app.py:generate:34', 'app/app.py:speakers:70', 'app/app.py:docs:75'],
}

async function main() {
  const [project, directory] = process.argv.slice(2)
  assert.ok(project && directory && expected[project], 'Usage: validate-litestar-project.ts nllb|silero <project root>')
  const root = path.resolve(directory)
  const start = performance.now()
  const asts = await parseProject(root, { uastSDKPath: process.env.UAST4PY_PATH || path.join(__dirname, '../../deps') })
  const parsedAt = performance.now()
  const routes = collectLitestarRoutes(asts, root)
  const collectedAt = performance.now()
  const actual = routes
    .map((r) => [path.relative(root, r.filename).replace(/\\/g, '/'), r.node.id.name, r.node.loc.start.line].join(':'))
    .sort()
  const labels = expected[project].slice().sort()
  const truePositive = actual.filter((id) => labels.includes(id)).length
  console.log(
    JSON.stringify(
      {
        project,
        parsedFiles: Object.keys(asts).length,
        parseMs: Math.round(parsedAt - start),
        collectMs: Math.round(collectedAt - parsedAt),
        rssMB: Math.round(process.memoryUsage().rss / 1024 / 1024),
        expected: labels,
        actual,
        truePositive,
        falsePositive: actual.length - truePositive,
        falseNegative: labels.length - truePositive,
      },
      null,
      2
    )
  )
  assert.deepStrictEqual(actual, labels)
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
