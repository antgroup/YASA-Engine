import { exec } from 'child_process'
import router from '@adonisjs/core/services/router'

function shadowedRouter(router) {
  router.get('/shadowed', (ctx) => {
    const cmd = String(ctx.request.input('cmd') || '')
    exec(cmd)
  })
}

router.get('/safe-controls', (ctx) => {
  exec('echo static literal')
  const methodName = String(ctx.request.method() || 'GET')
  exec(methodName)
  const headersFnRef = String(typeof ctx.request.headers)
  exec(headersFnRef)
  const rawHttpVersion = String(ctx.request.request.httpVersion || '')
  exec(rawHttpVersion)
  const rawComplete = String(ctx.request.request.complete)
  exec(rawComplete)
  let req = ctx.request
  req = { input: () => 'safe-constant' }
  exec(String(req.input('cmd')))
  {
    const ctx = {
      params: { id: 'safe' },
      request: {
        input: () => 'safe',
        request: { url: '/safe' },
        headers: { 'x-cmd': 'safe' },
      },
    }
    exec(ctx.request.input('cmd'))
    exec(ctx.params.id)
    exec(ctx.request.request.url)
  }
  {
    const request = { input: () => 'safe', headers: { 'x-cmd': 'safe' } }
    exec(request.input('cmd'))
  }
})

export { shadowedRouter }
