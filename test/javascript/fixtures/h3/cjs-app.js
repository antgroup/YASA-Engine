const { exec } = require('child_process')
const { createApp, createRouter, defineEventHandler, getQuery: readQ, getCookie } = require('h3')
const h3 = require('h3')

const queryHandler = defineEventHandler((event) => {
  const q = readQ(event)
  exec(String(q.cmd))
  return q
})

const bodyHandler = defineEventHandler(async (event) => {
  const body = await h3.readBody(event)
  exec(String(body.script))
  return { ok: true }
})

const app = createApp()
const router = createRouter()

router.get('/cookie', (event) => {
  const session = getCookie(event, 'session')
  if (session) exec(session)
})

app.use('/raw', h3.eventHandler((event) => {
  eval(event.node.req.url)
}))
app.use(router.handler)

module.exports = { queryHandler, bodyHandler, app, router }
