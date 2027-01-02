import { Elysia, Elysia as E } from 'elysia'
import * as ElysiaPkg from 'elysia'
import { exec } from 'child_process'

const plugin = new Elysia().get('/plugin', ({ headers }) => {
  exec(headers['x-plugin'])
})

function makeSubApp() {
  return new E({ prefix: '/factory' }).post('/create', (ctx) => {
    exec(ctx.body.payload)
  })
}

const app = new ElysiaPkg.Elysia()
  .state('version', '1.0')
  .onBeforeHandle(({ headers }) => {
    exec(headers['x-auth'])
  })
  .onParse(({ request, body }) => {
    exec(request.url)
    if (body) {
      exec(body.raw)
    }
  })
  .onTransform((ctx) => {
    if (ctx.params && ctx.params.token) {
      exec(ctx.params.token)
    }
  })
  .onAfterHandle(({ query }) => {
    exec(query.after)
  })
  .get('/q', ({ query }) => {
    exec(query.cmd)
  })
  .post('/b', ({ body }) => {
    exec(body.cmd)
  })
  .put('/p/:id', ({ params }) => {
    exec(params.id)
  })
  .patch('/c', ({ cookie }) => {
    exec(cookie.session.value)
  })
  .delete('/r', ({ request }) => {
    exec(request.url)
  })
  .all('/path', ({ path }) => {
    exec(path)
  })
  .head('/url', (ctx) => {
    eval(ctx.url)
  })
  .options('/ctx', (ctx) => {
    exec(ctx.query.opt)
  })
  .post('/tokens/:token', ({ params }) => {
    exec(params.token)
  })
  .group('/api', { detail: { tags: ['api'] } }, (g) =>
    g.group('/v1', (v1) =>
      v1.get('/nested', ({ query }) => {
        exec(query.nested)
      })
    )
  )
  .use(plugin)
  .use((sub) =>
    sub.post('/inline-plugin', (ctx) => {
      exec(ctx.headers['x-inline'])
    })
  )
  .use(makeSubApp())

export { app }
