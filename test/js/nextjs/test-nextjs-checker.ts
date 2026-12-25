import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
const { execute } = require('../../../src/interface/starter')
const Config = require('../../../src/config')
const { inspectNextjsModule } = require('../../../src/checker/taint/js/nextjs-entrypoint-collector')
const RULES = path.resolve(__dirname, '../../../resource/example-rule-config/rule_config_nextjs.json')

// These strings are static parser inputs. They are never executed or imported.
async function scan(file: string, source: string, direct = false) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-nextjs-'))
  try {
    const filename = path.join(root, file)
    fs.mkdirSync(path.dirname(filename), { recursive: true })
    fs.writeFileSync(filename, source, 'utf8')
    Object.assign(Config, { single: false, dumpCG: false, dumpAllCG: false, dumpAST: false, dumpAllAST: false,
      checkerIds: [], checkerPackIds: [], language: undefined, analyzer: undefined, ruleConfigFile: '', reportDir: '', entryPointMode: 'BOTH' })
    const report = path.join(root, 'report')
    const start = performance.now()
    const result = await execute(null, [root, '--language', 'javascript', '--ruleConfigFile', RULES,
      ...(direct ? ['--checkerIds', 'taint_flow_nextjs_input'] : ['--checkerPackIds', 'taint-flow-nextjs-default']), '--report', report])
    return { findings: result?.taintflow || [], summary: JSON.parse(fs.readFileSync(path.join(report, 'scan_summary.json'), 'utf8')), ms: performance.now() - start }
  } finally { fs.rmSync(root, { recursive: true, force: true }) }
}
const cp = `import * as child_process from 'child_process';\n`
const fsp = `import * as fs from 'fs';\n`
const tests: [string, string, string, number, number?][] = [
  ['wrapped server action formData', 'app/actions.ts', `'use server'; ${cp} export const submit = validate(schema, async (data, formData) => { child_process.exec(formData.get('command')); });`, 1],
  ['wrapped server action parsed data', 'app/actions.ts', `'use server'; ${cp} export const submit = validate(schema, async (data, formData) => { child_process.exec(data.command); });`, 1],
  ['wrapped action export alias', 'app/actions.ts', `'use server'; ${cp} const submit = validate(schema, async (data) => { child_process.exec(data.command); }); export { submit as save };`, 1],
  ['unexported wrapper callback is not an action', 'app/actions.ts', `'use server'; ${cp} const submit = validate(schema, async (data) => { child_process.exec(data.command); });`, 0, 0],
  ['wrapper outside server file is not an action', 'lib/actions.ts', `${cp} export const submit = validate(schema, async (data) => { child_process.exec(data.command); });`, 0, 0],
  ['ambiguous multiple callbacks are not collected', 'app/actions.ts', `'use server'; export const submit = wrap(async(a)=>a, async(b)=>b);`, 0, 0],
  ['POST await json command', 'app/api/route.ts', cp + `export async function POST(req) { const body = await req.json(); child_process.exec(body.command); }`, 1],
  ['POST await json SQL', 'src/app/api/route.ts', `export async function POST(req) { const body = await req.json(); prisma.$queryRawUnsafe(body.query); }`, 1],
  ['GET searchParams SSRF', 'app/proxy/route.js', `export function GET(req) { return fetch(req.nextUrl.searchParams.get('url')); }`, 1],
  ['GET redirect', 'app/go/route.ts', `import { NextResponse } from 'next/server'; export function GET(req) { return NextResponse.redirect(req.nextUrl.searchParams.get('url')); }`, 1],
  ['dynamic context.params', 'app/items/[slug]/route.ts', fsp + `export function GET(req, context) { fs.readFileSync(context.params.slug); }`, 1],
  ['destructured params', 'app/items/[slug]/route.ts', fsp + `export function GET(req, { params }) { fs.readFileSync(params.slug); }`, 1],
  ['Next 15 awaited params', 'app/items/[slug]/route.ts', fsp + `export async function GET(req, context) { const params = await context.params; fs.readFileSync(params.slug); }`, 1],
  ['headers import', 'app/api/route.ts', `import { headers } from 'next/headers'; export function GET() { fetch(headers().get('x-target')); }`, 1],
  ['awaited headers import alias', 'app/api/route.ts', `import { headers as requestHeaders } from 'next/headers'; export async function GET() { fetch((await requestHeaders()).get('x-target')); }`, 1],
  ['awaited cookies', 'app/api/route.ts', `import { cookies } from 'next/headers'; export async function GET() { fetch((await cookies()).get('dummy').value); }`, 1],
  ['server component headers', 'app/page.tsx', `import { headers } from 'next/headers'; export default async function Page() { return fetch((await headers()).get('x-target')); }`, 1],
  ['layout cookies', 'src/app/layout.tsx', `import { cookies } from 'next/headers'; export default function Layout() { return fetch(cookies().get('target').value); }`, 1],
  ['Pages req.query', 'pages/api/users.ts', `export default function handler(req, res) { res.send(req.query.id); }`, 1],
  ['Pages anonymous default body', 'src/pages/api/users.ts', cp + `export default async (req, res) => { child_process.exec(req.body.command); };`, 1],
  ['Pages CommonJS', 'pages/api/nested/users.js', cp + `module.exports = (req, res) => { child_process.exec(req.cookies.command); };`, 1],
  ['server file formData', 'app/actions.ts', `'use server'; ${cp} export async function submit(formData) { child_process.exec(formData.get('dummy')); }`, 1],
  ['inline server directive', 'app/actions.ts', cp + `export async function submit(payload) { 'use server'; child_process.exec(payload.command); }`, 1],
  ['server action all args', 'actions.ts', `'use server'; ${cp} export const submit = async (id, payload) => { child_process.exec(payload.command); };`, 1],
  ['server action headers', 'actions.ts', `'use server'; import { headers } from 'next/headers'; export async function submit() { fetch((await headers()).get('x-target')); }`, 1],
  ['exported arrow GET', 'app/api/route.ts', `export const GET = async (request) => fetch(request.url);`, 1],
  ['request headers reader', 'app/api/route.ts', `export const GET = (req) => fetch(req.headers.get('x-target'));`, 1],
  ['request cookies reader', 'app/api/route.ts', `export const GET = (req) => fetch(req.cookies.get('target').value);`, 1],
  ['numeric sanitizer', 'app/api/route.ts', `export function GET(req) { prisma.$queryRawUnsafe(parseInt(req.nextUrl.searchParams.get('id'), 10)); }`, 0],
  ['basename sanitizer', 'app/api/route.ts', fsp + `import * as path from 'path'; export function GET(req) { fs.readFileSync(path.basename(req.nextUrl.searchParams.get('file'))); }`, 0],
  ['Number sanitizer', 'app/api/route.ts', `export function GET(req) { prisma.$queryRawUnsafe(Number(req.nextUrl.searchParams.get('id'))); }`, 0],
  ['encoded redirect', 'app/api/route.ts', `import { redirect } from 'next/navigation'; export function GET(req) { redirect(encodeURIComponent(req.url)); }`, 0],
  ['unrelated helper export', 'lib/helper.ts', cp + `export async function GET(req) { child_process.exec(req.url); }`, 0, 0],
  ['config exports only', 'app/api/route.ts', `export const dynamic = 'force-dynamic'; export const revalidate = 0; export const runtime = 'nodejs';`, 0, 0],
  ['non-exported method', 'app/api/route.ts', `function GET(req) { fetch(req.url); }`, 0, 0],
  ['unrelated cookies import', 'app/api/route.ts', `import { cookies } from 'cookie-helper'; export function GET() { fetch(cookies().get('target')); }`, 0],
  ['shadowed headers import', 'app/api/route.ts', `import { headers } from 'next/headers'; export function GET() { const headers = () => ({ get: () => 'dummy' }); fetch(headers().get('target')); }`, 0],
  ['Pages response stays clean', 'pages/api/users.ts', `export default function handler(req, res) { fetch(res.url); }`, 0],
  ['sanitizer does not clean original input', 'app/api/route.ts', fsp + `import * as path from 'path'; export function GET(req) { const clean = path.basename(req.url); fs.readFileSync(req.url); }`, 1],
  ['basename does not sanitize SQL', 'app/api/route.ts', `import * as path from 'path'; export function GET(req) { prisma.$queryRawUnsafe(path.basename(req.url)); }`, 1],
  ['client component', 'app/page.tsx', `'use client'; import { headers } from 'next/headers'; export default function Page() { fetch(headers().get('target')); }`, 0, 0],
  ['unrelated API path', 'lib/pages/api-helper.ts', `export default function handler(req) { fetch(req.url); }`, 0, 0],
  ['imported command alias', 'app/api/route.ts', `import { exec as execute } from 'child_process'; export function GET(req) { execute(req.url); }`, 1],
  ['navigation redirect alias', 'app/api/route.ts', `import { redirect as go } from 'next/navigation'; export function GET(req) { go(req.url); }`, 1],
]
for (const reader of ['text', 'formData', 'arrayBuffer']) tests.push([`await request.${reader}`, 'app/api/route.ts', cp + `export async function POST(req) { const data = await req.${reader}(); child_process.exec(data); }`, 1])
for (const method of ['PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']) tests.push([`${method} export`, 'app/api/route.jsx', `export function ${method}(req) { return fetch(req.url); }`, 1])

describe('Next.js framework checker', function () {
  this.timeout(120000)
  for (const [name, file, source, expected, entrypoints = 1] of tests) {
    it(name, async () => {
      const { findings, summary } = await scan(file, source)
      assert.strictEqual(findings.length, expected, `${name}: ${JSON.stringify(findings.map((f: any) => f.ruleName))}`)
      assert.strictEqual(summary.entryPointCount, entrypoints)
      for (const finding of findings) assert.strictEqual(finding.kind, 'NEXTJS_INPUT')
    })
  }
  it('loads by direct checker ID, including sanitizers', async () => {
    assert.strictEqual((await scan('app/api/route.ts', tests.find(([name]) => name === 'POST await json command')![2], true)).findings.length, 1)
    assert.strictEqual((await scan('app/api/route.ts', tests.find(([name]) => name === 'numeric sanitizer')![2], true)).findings.length, 0)
  })
  it('requires async functions for server actions and ignores config exports', () => {
    const metadata = inspectNextjsModule(`'use server'; export function helper(value) { return value; } export const runtime = 'nodejs';`, 'actions.ts')
    assert.strictEqual(metadata.functions.length, 0)
  })
  it('normalizes Windows routing paths', () => {
    assert.strictEqual(inspectNextjsModule('export function GET(req) {}', 'C:\\project\\app\\api\\route.ts').functions.length, 1)
  })
})
