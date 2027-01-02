const { Elysia } = require('elysia')
const { exec } = require('child_process')

function namedHandler(ctx) {
  exec(ctx.query.named)
}

const controllers = {
  run(ctx) {
    exec(ctx.body.run)
  },
}

function localPlugin(sub) {
  return sub.get('/local-plugin/:id', ({ params }) => {
    exec(params.id)
  })
}

function createServer() {
  const srv = new Elysia()
  srv.onBeforeHandle({ as: 'global' }, ({ headers }) => {
    exec(headers['x-global'])
  })
  srv.get('/named', namedHandler)
  srv.post('/member', controllers.run)
  return srv
}

const app = createServer()
app.use(localPlugin)

const directApp = new (require('elysia').Elysia)()
directApp.delete('/direct', (ctx) => {
  eval(ctx.cookie.sid.value)
})

module.exports = { app, directApp }
