export function vulnNewFunctionBody(req, res) {
  const body = req.query.body
  const fn = new Function('a', 'return ' + body)
  res.send(String(fn(2)))
}

export function vulnNewFunctionParam(req, res) {
  const param = req.query.param
  const fn = new Function(param, 'return 1')
  res.send(String(fn(2)))
}

export function vulnCallFunction(req, res) {
  const body = req.body.body
  const fn = Function(body)
  res.send(String(fn()))
}

export function vulnGlobalThisFunction(req, res) {
  const body = req.query.body
  const fn = new globalThis.Function('x', body)
  res.send(String(fn(1)))
}

export function vulnGlobalFunction(req, res) {
  const body = req.query.body
  const fn = global.Function(body)
  res.send(String(fn()))
}

export function vulnEval(req, res) {
  const code = req.query.code
  const out = eval(code)
  res.send(String(out))
}

export function vulnGlobalThisEval(req, res) {
  const code = req.query.code
  const out = globalThis.eval(code)
  res.send(String(out))
}

export function vulnGlobalEval(req, res) {
  const code = req.query.code
  const out = global.eval(code)
  res.send(String(out))
}
