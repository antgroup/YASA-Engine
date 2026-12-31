import * as vmMod from 'node:vm'
import { runInNewContext as runCtx, Script as VmScript, compileFunction as compileFn } from 'vm'

export function vulnRunInThisContext(req, res) {
  const code = req.query.code
  const out = vmMod.runInThisContext(code)
  res.send(String(out))
}

export function vulnRunInNewContext(req, res) {
  const code = req.body.expr
  const out = runCtx(code, { answer: 42 })
  res.send(String(out))
}

export function vulnRunInContext(req, res) {
  const code = req.query.script
  const sandbox = vmMod.createContext({ base: 10 })
  const out = vmMod.runInContext(code, sandbox)
  res.send(String(out))
}

export function vulnNewScript(req, res) {
  const code = req.query.code
  const script = new VmScript(code, { filename: 'user.js' })
  res.send(String(script.runInThisContext()))
}

export function vulnCompileFunction(req, res) {
  const code = req.body.fnBody
  const fn = compileFn(code, ['x'])
  res.send(String(fn(1)))
}

export function vulnTemplateLiteral(req, res) {
  const userExpr = req.query.expr
  const code = `1 + ${userExpr}`
  const out = vmMod.runInNewContext(code, {})
  res.send(String(out))
}

export function vulnStringConcat(req, res) {
  const userExpr = req.params.op
  const code = 'result = ' + userExpr
  const out = vmMod.runInThisContext(code)
  res.send(String(out))
}
