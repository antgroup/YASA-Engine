// Test-only observer. Every call still runs the unmodified manager method.
const fs = require('node:fs')
const path = require('node:path')
const Module = require('node:module')
const file = path.join(process.env.KOTLIN_TEST_HOME, 'dist/engine/analyzer/common/checker-manager.js')
const load = Module.prototype.load
Module.prototype.load = function (filename) {
  const ret = load.call(this, filename)
  if (filename === file) {
    Module.prototype.load = load
    observe(this.exports.prototype)
  }
  return ret
}
function observe(manager) {
  const events = []
  const ids = new WeakMap()
  let serial = 0
  for (const checkpoint of [
    'CompileUnit',
    'EndOfCompileUnit',
    'FunctionDefinition',
    'FuncCallSyntax',
    'SymbolInterpretOfEntryPointBefore',
    'SymbolInterpretOfEntryPointAfter',
    'FunctionCallBefore',
    'FunctionCallAfter',
  ]) {
    const key = 'checkAt' + checkpoint
    const original = manager[key]
    manager[key] = function (...args) {
      const info = args[4]
      if (info?.fclos && !ids.has(info.fclos)) ids.set(info.fclos, ++serial)
      const data = info?.callInfo
      const scalar = (v) => (v?.vtype === 'primitive' ? v.value : v?.vtype)
      events.push({
        checkpoint,
        target: info?.target,
        exit: info?.exit,
        id: ids.get(info?.fclos),
        args: data?.callArgs?.args.map((a) => [a.name, scalar(a.value), scalar(a.value?.members?.get('value'))]),
        params: data?.boundCall?.params.map((p) => [p.name, p.provided, p.argIndexes]),
        ret: scalar(info?.ret),
        thrown: scalar(info?.thrown),
      })
      return original.apply(this, args)
    }
  }
  process.on('exit', () => fs.writeFileSync(process.env.KOTLIN_EVENTS, JSON.stringify(events, null, 2)))
}
