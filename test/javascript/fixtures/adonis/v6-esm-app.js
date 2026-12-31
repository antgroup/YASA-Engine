import { exec } from 'child_process'
import router from '@adonisjs/core/services/router'

class UsersController {
  async store({ request, params }) {
    const cmd = String(request.input('cmd') || '')
    exec(cmd)
    const userId = String(params.id || '')
    exec(userId)
    return { ok: true }
  }
}

function namedGetHandler(ctx) {
  const query = ctx.request.qs()
  const cmd = String(query.cmd || '')
  exec(cmd)
}

function authMiddleware(_ctx, next) {
  return next()
}

router.get('/named', namedGetHandler)
router.post('/users/:id', [UsersController, 'store'])

router.put('/update', (ctx) => {
  const body = ctx.request.body()
  const cmd = String(body.script || '')
  exec(cmd)
})

router.patch('/patch', ({ request }) => {
  const payload = request.only(['cmd'])
  const cmd = String(payload.cmd || '')
  exec(cmd)
})

router.delete('/remove', (ctx) => {
  const hdr = String(ctx.request.header('x-cmd') || '')
  exec(hdr)
})

router.any('/any', (ctx) => {
  const cookieVal = String(ctx.request.cookie('cmd') || '')
  exec(cookieVal)
})

router.route('/multi', ['GET', 'POST'], (ctx) => {
  const rawBody = String(ctx.request.raw() || '')
  exec(rawBody)
})

const resourcePrefix = 'items'
router.get(`/${resourcePrefix}/:id`, (ctx) => {
  const id = String(ctx.params.id || '')
  exec(id)
})

router.group(() => {
  router.get('/alias-branch', (ctx) => {
    const c = ctx
    let req = c.request
    if (c.request.header('x-use-internal')) {
      req = { input: () => 'safe' }
    } else {
      req = c.request
    }
    const mergedCmd = String(req.input('cmd') || '')
    exec(mergedCmd)
  })
  router.post('/raw-req', (ctx) => {
    const rawUrl = String(ctx.request.request.url || '')
    eval(rawUrl)
  })
}).prefix('/api').middleware([authMiddleware])

router.get('/sl1', (ctx) => exec(String(ctx.request.input('a') || ''))); router.get('/sl2', (ctx) => exec(String(ctx.request.input('b') || '')))

export { UsersController, namedGetHandler }
