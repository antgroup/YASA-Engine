const vm = require('node:vm')

const DETACHED_ALLOWED = ['add', 'sub']
const OTHER_LIST = ['mul', 'div']
const MODULE_SHADOW_SAFE = ['ms1', 'ms2']

function runWithParamRequire(req, res, require) {
  const fakeVm = require('node:vm')
  res.send(String(fakeVm.runInThisContext(req.query.code)))
}

function safeShadowedEval(req, res) {
  function eval(val) {
    return val
  }
  const userInput = req.query.code
  res.send(String(eval(userInput)))
}

function safeLocalRequire(req, res) {
  function require() {
    return {
      runInNewContext(val) {
        return val
      },
    }
  }
  const fakeVm = require('vm')
  res.send(String(fakeVm.runInNewContext(req.query.code)))
}

function safeParamRequireHelper(req, res) {
  const fakeRequire = () => ({
    runInThisContext(val) {
      return val
    },
  })
  runWithParamRequire(req, res, fakeRequire)
}

function safeHoistedFunctionShadow(req, res) {
  const userInput = req.query.code
  const fn = Function(userInput)
  res.send(String(fn()))
  function Function(val) {
    return () => val
  }
}

function safeBlockScopeNumberRestore(req, res) {
  const raw = req.query.n
  let localOut = ''
  {
    const Number = (val) => val
    localOut = String(Number(raw))
  }
  const safeVal = Number(raw)
  eval(safeVal)
  res.send(localOut)
}

function safeBlockDeclareRegexRestore(req, res) {
  const name = req.query.name
  const re = /^[a-zA-Z0-9_]+$/
  let innerOk = false
  {
    const re = /^[A-z]+$/
    innerOk = re.test('ok')
  }
  if (re.test(name)) {
    vm.runInNewContext(name, { sample: 1 })
  }
  res.send(String(innerOk))
}

function safeBlockRebindVmLocal(req, res) {
  const fakeVm = {
    runInNewContext(code) {
      return code
    },
  }
  let vmRef = vm
  {
    vmRef = fakeVm
  }
  res.send(String(vmRef.runInNewContext(req.query.code)))
}

function safeLocalAllowlistMutator(req, res) {
  const LOCAL_OPS = ['add', 'sub']
  LOCAL_OPS.push(req.query.op)
  res.send(String(LOCAL_OPS.length))
}

function safeLocalAllowlistIndependent(req, res) {
  const LOCAL_OPS = ['add', 'sub']
  const op = req.query.op
  if (LOCAL_OPS.includes(op)) {
    vm.runInNewContext(op, { add: 1, sub: 2 })
  }
  res.send('ok')
}

function safeAllSafeControlFlow(req, res) {
  const raw = req.query.n
  let x = Number(raw)
  for (let i = 0; i < 2; i++) {
    x = parseInt(raw, 10)
  }
  try {
    x = parseFloat(raw)
  } catch (e) {
    x = Boolean(raw)
  } finally {
    vm.runInNewContext(x, {})
  }
  switch (raw) {
    case 'a':
      x = '1'
      break
    default:
      x = '2'
  }
  eval(x)
  res.send('ok')
}

function safeCatchOverwriteConstant(req, res) {
  const q = req.query.code
  let x = Number(q)
  try {
    JSON.parse(req.query.payload)
    x = '1'
  } catch (e) {
    x = '2'
  } finally {
    eval(x)
  }
  res.send('ok')
}

function detachThenMutateHelper(req, res) {
  let ref = DETACHED_ALLOWED
  ref = OTHER_LIST
  ref.push(req.query.extra)
  res.send(String(ref.length))
}

function safeDetachedAliasAllowlist(req, res) {
  const op = req.query.op
  if (DETACHED_ALLOWED.includes(op)) {
    vm.runInNewContext(op, { add: 1, sub: 2 })
  }
  res.send('ok')
}

function safeStaticSpreadStaticCodeSlot(req, res) {
  const userInput = req.query.x
  const out = vm.runInNewContext(...['x + 1', { x: userInput }])
  res.send(String(out))
}

function mutateSameNameLocalShadow(req, res) {
  const MODULE_SHADOW_SAFE = ['localOnly']
  MODULE_SHADOW_SAFE.push(req.query.extra)
  res.send(String(MODULE_SHADOW_SAFE.length))
}

function safeModuleAllowlistUnshadowed(req, res) {
  const op = req.query.op
  if (MODULE_SHADOW_SAFE.includes(op)) {
    vm.runInNewContext(op, { ms1: 1, ms2: 2 })
  }
  res.send('ok')
}

function safeTryFinallyOverwriteConstant(req, res) {
  const q = req.query.code
  let x = Number(q)
  try {
    JSON.parse(req.query.payload)
    x = '1'
  } finally {
    x = '2'
    eval(x)
  }
  res.send('ok')
}

function safeBlockDeclareVmFuncRestore(req, res) {
  const q = req.query.code
  const fn = (val) => val
  let innerVal = ''
  {
    const fn = vm.runInNewContext
    innerVal = String(fn('1 + 1', {}))
  }
  res.send(String(fn(q)) + innerVal)
}

function safeEvalNonFirstArg(req, res) {
  const userInput = req.query.x
  const out = eval('1 + 1', userInput)
  res.send(String(out))
}

module.exports = {
  safeShadowedEval,
  safeLocalRequire,
  safeParamRequireHelper,
  safeHoistedFunctionShadow,
  safeBlockScopeNumberRestore,
  safeBlockDeclareRegexRestore,
  safeBlockRebindVmLocal,
  safeLocalAllowlistMutator,
  safeLocalAllowlistIndependent,
  safeAllSafeControlFlow,
  safeCatchOverwriteConstant,
  detachThenMutateHelper,
  safeDetachedAliasAllowlist,
  safeStaticSpreadStaticCodeSlot,
  mutateSameNameLocalShadow,
  safeModuleAllowlistUnshadowed,
  safeTryFinallyOverwriteConstant,
  safeBlockDeclareVmFuncRestore,
  safeEvalNonFirstArg,
}
