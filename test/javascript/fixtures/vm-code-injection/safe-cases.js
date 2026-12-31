import * as vm from 'node:vm'

const ALLOWED_OPS = ['add', 'sub', 'mul']
const ALLOWED_SET = new Set(['alpha', 'beta'])
const OPS_CTX = { add: 1, sub: 2, mul: 3 }
const SET_CTX = { alpha: 1, beta: 2 }

export function safeSandboxDataNewContext(req, res) {
  const userInput = req.query.x
  const out = vm.runInNewContext('x + 1', { x: userInput })
  res.send(String(out))
}

export function safeSandboxDataRunInContext(req, res) {
  const userInput = req.query.x
  const ctx = vm.createContext({ result: userInput })
  const out = vm.runInContext('result', ctx)
  res.send(String(out))
}

export function safeScriptOptionsOnly(req, res) {
  const userFile = req.query.file
  const script = new vm.Script('1 + 1', { filename: userFile })
  res.send(String(script.runInThisContext()))
}

export function safeCompileFunctionOptions(req, res) {
  const userFile = req.query.file
  const fn = vm.compileFunction('return a + 1', ['a'], { filename: userFile })
  res.send(String(fn(1)))
}

export function safeStaticEvalAndFunction(req, res) {
  const unused = req.query.unused
  const a = eval('1 + 1')
  const fn = new Function('x', 'return x + 1')
  res.send(String(a + fn(2) + unused.length))
}

export function safeFakeVmObject(req, res) {
  const fakeVm = {
    runInNewContext(code) {
      return code
    },
    Script: class {
      constructor(code) {
        this.code = code
      }
    },
  }
  const userInput = req.query.code
  const out = fakeVm.runInNewContext(userInput)
  const sc = new fakeVm.Script(userInput)
  res.send(String(out + sc.code))
}

export function safeShadowedFunction(req, res) {
  function Function(val) {
    return () => val
  }
  const userInput = req.query.code
  const fn = new Function(userInput)
  res.send(String(fn()))
}

export function safeShadowedGlobalThis(req, res) {
  const globalThis = {
    eval(val) {
      return val
    },
    Function(val) {
      return () => val
    },
  }
  const userInput = req.query.code
  res.send(String(globalThis.eval(userInput) + globalThis.Function(userInput)()))
}

export function safeStableAllowlistArray(req, res) {
  const op = req.query.op
  if (ALLOWED_OPS.includes(op)) {
    vm.runInNewContext(op, OPS_CTX)
  }
  res.send('ok')
}

export function safeStableAllowlistSet(req, res) {
  const op = req.query.op
  if (ALLOWED_SET.has(op)) {
    vm.runInNewContext(op, SET_CTX)
  }
  res.send('ok')
}

export function safeStrictEqualityGuard(req, res) {
  const op = req.query.op
  const add = 1
  if (op === 'add') {
    eval(op)
  }
  res.send(String(add))
}

export function safeNumericAndBooleanCoercion(req, res) {
  const raw = req.query.n
  const a = Number(raw)
  const b = parseInt(raw, 10)
  const c = parseFloat(raw)
  const d = Boolean(raw)
  vm.runInNewContext(a, {})
  eval(b)
  new Function(c)
  vm.runInThisContext(d)
  res.send('ok')
}

export function safeStrictRegexGuard(req, res) {
  const name = req.query.name
  const ctx = { sample: 1 }
  if (/^[a-zA-Z0-9_]+$/.test(name)) {
    vm.runInNewContext(name, ctx)
  }
  const re = new RegExp('^[a-zA-Z0-9_]+$')
  if (re.test(name)) {
    vm.runInNewContext(name, ctx)
  }
  res.send('ok')
}

export function safeEarlyReturnAllowlist(req, res) {
  const op = req.query.op
  if (!ALLOWED_OPS.includes(op)) {
    return res.send('bad')
  }
  vm.runInNewContext(op, OPS_CTX)
  res.send('ok')
}
