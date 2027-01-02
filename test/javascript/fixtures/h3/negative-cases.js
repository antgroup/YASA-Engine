import { exec } from 'child_process'
import { createApp, defineEventHandler, fromNodeMiddleware, getQuery } from 'h3'

function shadowedFactory(defineEventHandler) {
  return defineEventHandler((event) => {
    exec(event.path)
  })
}

export const validSafeHandler = defineEventHandler((event) => {
  exec('echo static literal')
  const status = String(event.node.res.statusCode || 200)
  exec(status)
  event.context.requestId = 'safe-id'
  exec(event.context.requestId)
  {
    const event = {
      path: '/safe',
      headers: new Headers({ 'x-cmd': 'safe' }),
      node: { req: { url: '/safe', headers: { 'x-cmd': 'safe' } } },
      context: { params: { id: 'safe' } },
    }
    exec(event.path)
    exec(event.node.req.url)
    exec(String(getQuery(event).cmd))
  }
  return 'ok'
})

const nodeMw = fromNodeMiddleware((req, res, next) => {
  exec(req.path || '/legacy')
  next()
})

const app = createApp()
app.use('/legacy', nodeMw)
app.use(
  '/legacy-inline',
  fromNodeMiddleware((req, res, next) => {
    exec(req.path || '/legacy-inline')
    next()
  })
)
app.use('/safe', (event) => {
  const code = String(event.node.res.statusCode || 200)
  exec(code)
  event.context.label = 'safe-const'
  exec(event.context.label)
  exec('safe-const')
})

export { app, shadowedFactory, nodeMw }
