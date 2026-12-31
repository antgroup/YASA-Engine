// Transpiled CJS default-export interop fixture for AdonisJS v6.
// Requires explicit `.default` access matching the ESM default export contract.
const { exec } = require('child_process')
const router = require('@adonisjs/core/services/router').default
const { default: routerAlias } = require('@adonisjs/core/services/router')
const apiRouter = routerAlias

router.get('/cjs/v6/plain', (ctx) => {
  const plain = String(ctx.request.plainCookie('cmd') || '')
  exec(plain)
})

apiRouter.post('/cjs/v6/headers', ({ request }) => {
  const hdrs = request.headers()
  const cmd = String(hdrs['x-run'] || '')
  exec(cmd)
})

module.exports = { router, apiRouter }
