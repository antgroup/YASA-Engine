import * as vm from 'node:vm'

const COND_LIST_A = ['add', 'sub']
const COND_LIST_B = ['mul', 'div']
const SHARED_MUT_FIRST = ['alpha', 'beta']
const OTHER_SHARED = ['gamma']
const CROSS_COND_A = ['op1', 'op2']
const CROSS_COND_B = ['op3', 'op4']
const SHARED_LOCAL_ASSIGN = ['safe1', 'safe2']
const EXPR_SHARED = ['e1', 'e2']
const ARROW_SHARED = ['a1', 'a2']

function sharedRunHelper(code) {
  return vm.runInNewContext(code, {})
}

export function vulnRegexBadRangeAZ(req, res) {
  const code = req.query.code
  if (/^[A-z]+$/.test(code)) {
    eval(code)
  }
  res.send('ok')
}

export function vulnRegexBadRange0z(req, res) {
  const code = req.query.code
  if (/^[0-z]+$/.test(code)) {
    eval(code)
  }
  res.send('ok')
}

export function vulnRegexMultilineM(req, res) {
  const code = req.query.code
  if (/^[a-zA-Z0-9_]+$/m.test(code)) {
    eval(code)
  }
  res.send('ok')
}

export function vulnDynamicRegExpFlags(req, res) {
  const code = req.query.code
  const flags = req.query.flags
  const re = new RegExp('^[a-z]+$', flags)
  if (re.test(code)) {
    eval(code)
  }
  res.send('ok')
}

export function vulnLoopReassign(req, res) {
  const q = req.query.code
  let x = Number(q)
  for (let i = 0; i < 2; i++) {
    x = q
  }
  eval(x)
  res.send('ok')
}

export function vulnTryReassign(req, res) {
  const q = req.query.code
  let x = Number(q)
  try {
    x = q
  } catch (e) {
    console.log(e)
  }
  eval(x)
  res.send('ok')
}

export function vulnCatchReassign(req, res) {
  const q = req.query.code
  let x = Number(q)
  try {
    JSON.parse(req.query.payload)
    x = '1'
  } catch (e) {
    x = q
  } finally {
    eval(x)
  }
  res.send('ok')
}

export function vulnTryIntermediateThrow(req, res) {
  const q = req.query.code
  let x = Number(q)
  try {
    x = q
    JSON.parse(req.query.payload)
    if (req.query.reset) {
      x = '1'
    }
  } catch (e) {
    eval(x)
  }
  res.send('ok')
}

export function vulnSwitchReassign(req, res) {
  const q = req.query.code
  let x = Number(q)
  switch (q) {
    case 'a':
      x = '1'
      break
    default:
      x = q
  }
  eval(x)
  res.send('ok')
}

export function vulnSwitchFallthroughRebind(req, res) {
  let x = req.query.code
  switch (x) {
    case 'a':
      x = req.query.override
    case 'b':
      eval(x)
      break
    default:
      break
  }
  res.send('ok')
}

export function vulnHoistedNumberShadow(req, res) {
  const q = req.query.code
  const n = Number(q)
  eval(n)
  res.send('ok')
  function Number(val) {
    return val
  }
}

export function vulnBlockExitRestoresVm(req, res) {
  const q = req.query.code
  {
    const vm = {
      runInNewContext(code) {
        return code
      },
    }
    vm.runInNewContext(q)
  }
  vm.runInNewContext(q, {})
  res.send('ok')
}

export function vulnBlockRebindRegex(req, res) {
  const q = req.query.code
  let re = /^[a-zA-Z0-9_]+$/
  {
    re = /^[A-z]+$/
  }
  if (re.test(q)) {
    eval(q)
  }
  res.send('ok')
}

export function vulnConditionalAliasMutation(req, res) {
  const q = req.query.op
  let ref = COND_LIST_A
  if (q === 'b') {
    ref = COND_LIST_B
  }
  ref.push(q)
  if (COND_LIST_A.includes(q)) {
    vm.runInNewContext(q, {})
  }
  res.send('ok')
}

export function mutateThenDetachShared(req, res) {
  let ref = SHARED_MUT_FIRST
  ref.push(req.query.extra)
  ref = OTHER_SHARED
  res.send(String(ref.length))
}

export function vulnCrossFnMutateThenDetach(req, res) {
  const op = req.query.op
  if (SHARED_MUT_FIRST.includes(op)) {
    vm.runInNewContext(op, {})
  }
  res.send('ok')
}

export function condMutateAB(req, res) {
  let ref = CROSS_COND_A
  if (req.query.flag === 'b') {
    ref = CROSS_COND_B
  }
  ref.push(req.query.extra)
  res.send('ok')
}

export function vulnCrossFnCondAliasA(req, res) {
  const op = req.query.op
  if (CROSS_COND_A.includes(op)) {
    vm.runInNewContext(op, {})
  }
  res.send('ok')
}

export function vulnCrossFnCondAliasB(req, res) {
  const op = req.query.op
  if (CROSS_COND_B.includes(op)) {
    vm.runInNewContext(op, {})
  }
  res.send('ok')
}

export function localDeclAssignMutate(req, res) {
  let ref
  ref = SHARED_LOCAL_ASSIGN
  ref.push(req.query.extra)
  res.send('ok')
}

export function vulnCrossFnLocalDeclAssignMutate(req, res) {
  const op = req.query.op
  if (SHARED_LOCAL_ASSIGN.includes(op)) {
    vm.runInNewContext(op, {})
  }
  res.send('ok')
}

export function vulnMultiArgFunction(req, res) {
  const param = req.query.param
  const body = req.body.body
  const fn = new Function(param, body)
  res.send(String(fn(1)))
}

export function vulnStaticSpreadDynamicCodeSlot(req, res) {
  const q = req.query.code
  const out = vm.runInNewContext(...[q, {}])
  res.send(String(out))
}

export function vulnSharedHelperA(req, res) {
  res.send(String(sharedRunHelper(req.query.code)))
}

export function vulnSharedHelperB(req, res) {
  res.send(String(sharedRunHelper(req.body.code)))
}

export const fnExprMutate = function (req, res) {
  let ref = EXPR_SHARED
  ref.push(req.query.extra)
  res.send('ok')
}

export function vulnCrossFnExprMutate(req, res) {
  const op = req.query.op
  if (EXPR_SHARED.includes(op)) {
    vm.runInNewContext(op, {})
  }
  res.send('ok')
}

export const arrowMutate = (req, res) => {
  let ref = ARROW_SHARED
  ref.push(req.query.extra)
  res.send('ok')
}

export function vulnCrossFnArrowMutate(req, res) {
  const op = req.query.op
  if (ARROW_SHARED.includes(op)) {
    vm.runInNewContext(op, {})
  }
  res.send('ok')
}

export function vulnTryFinallyNoCatch(req, res) {
  const q = req.query.code
  let x = Number(q)
  try {
    x = q
    JSON.parse(req.query.payload)
  } finally {
    eval(x)
  }
  res.send('ok')
}

export function vulnBlockFirstBindVmFunc(req, res) {
  const q = req.query.code
  let fn
  {
    fn = vm.runInNewContext
  }
  fn(q, {})
  res.send('ok')
}

export function vulnBlockReplaceVmFunc(req, res) {
  const q = req.query.code
  let fn = vm.runInThisContext
  {
    fn = vm.runInNewContext
  }
  fn(q, {})
  res.send('ok')
}

export function vulnTryFinallyIndirectNoCatch(req, res) {
  const q = req.query.code
  let tmp = Number(q)
  let x = Number(q)
  try {
    tmp = q
    x = tmp
    JSON.parse(req.query.payload)
  } finally {
    eval(x)
  }
  res.send('ok')
}
