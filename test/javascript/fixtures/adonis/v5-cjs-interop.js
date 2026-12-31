// Transpiled CJS default-export interop fixture for AdonisJS v5 IoC Route module.
// Separated from v6; assumes an IoC-compatible loader resolving `@ioc:Adonis/Core/Route`.
const { exec } = require('child_process')
const Route = require('@ioc:Adonis/Core/Route').default

Route.post('/cjs/v5/:cmd', (ctx) => {
  const paramVal = String(ctx.request.param('cmd') || '')
  exec(paramVal)
})

module.exports = { Route }
