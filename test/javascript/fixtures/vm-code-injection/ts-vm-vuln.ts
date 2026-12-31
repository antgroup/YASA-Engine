import * as vm from 'node:vm'

interface MockRequest {
  query: Record<string, string>
  body: Record<string, string>
}

interface MockResponse {
  send(value: string): void
}

export function tsVulnRunInNewContext(req: MockRequest, res: MockResponse): void {
  const expr: string = req.query.expr
  const out = vm.runInNewContext(`1 + ${expr}`, { base: 10 })
  res.send(String(out))
}

export function tsVulnNewScript(req: MockRequest, res: MockResponse): void {
  const code: string = req.body.code
  const script = new vm.Script(code, { filename: 'ts-eval.js' })
  res.send(String(script.runInThisContext()))
}

export function tsSafeSandboxData(req: MockRequest, res: MockResponse): void {
  const userVal: string = req.query.val
  const out = vm.runInNewContext('x + 1', { x: userVal })
  res.send(String(out))
}
