const vm = require('vm')
const { runInNewContext } = require('node:vm')
const CjsScript = require('vm').Script

const MUTATED_ALLOWED = ['add', 'sub']
const ALIASED_ALLOWED = ['mul', 'div']
const ALIAS_REF = ALIASED_ALLOWED

function vulnCjsVm(req, res) {
  const code = req.query.code
  const out = vm.runInThisContext(code)
  res.send(String(out))
}

function vulnCjsDestructured(req, res) {
  const code = req.body.expr
  const out = runInNewContext(code, { a: 1 })
  res.send(String(out))
}

function vulnCjsScript(req, res) {
  const code = req.query.src
  const script = new CjsScript(code)
  res.send(String(script.runInThisContext()))
}

function vulnMutatedAllowlist(req, res) {
  const op = req.query.op
  MUTATED_ALLOWED.push(op)
  if (MUTATED_ALLOWED.includes(op)) {
    vm.runInNewContext(op, {})
  }
  res.send('ok')
}

function vulnAliasMutatedAllowlist(req, res) {
  const op = req.query.op
  ALIAS_REF.push(op)
  if (ALIASED_ALLOWED.includes(op)) {
    vm.runInThisContext(op)
  }
  res.send('ok')
}

function vulnShadowedNumber(req, res) {
  function Number(val) {
    return val
  }
  const code = Number(req.query.code)
  eval(code)
  res.send('ok')
}

function vulnStatefulRegexG(req, res) {
  const code = req.query.code
  if (/^[a-zA-Z0-9_]+$/g.test(code)) {
    eval(code)
  }
  res.send('ok')
}

function vulnStatefulRegexY(req, res) {
  const code = req.query.code
  const re = /^[a-zA-Z0-9_]+$/y
  if (re.test(code)) {
    eval(code)
  }
  res.send('ok')
}

function vulnDynamicRegExpG(req, res) {
  const code = req.query.code
  const re = new RegExp('^[a-zA-Z0-9_]+$', 'g')
  if (re.test(code)) {
    eval(code)
  }
  res.send('ok')
}

module.exports = {
  vulnCjsVm,
  vulnCjsDestructured,
  vulnCjsScript,
  vulnMutatedAllowlist,
  vulnAliasMutatedAllowlist,
  vulnShadowedNumber,
  vulnStatefulRegexG,
  vulnStatefulRegexY,
  vulnDynamicRegExpG,
}
