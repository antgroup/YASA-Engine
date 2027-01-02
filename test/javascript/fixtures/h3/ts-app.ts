import { exec } from 'child_process'
import { createApp, createRouter, defineEventHandler, getQuery, readBody, type H3Event } from 'h3'

interface CmdQuery {
  cmd: string
}

interface CmdBody {
  arg: string
}

export default defineEventHandler((event: H3Event) => {
  const query = getQuery<CmdQuery>(event)
  exec(query.cmd)
  return { query }
})

export const bodyHandler = defineEventHandler(async (event: H3Event) => {
  const body = await readBody<CmdBody>(event)
  exec(body.arg)
  return { ok: true }
})

const app = createApp()
const router = createRouter()

router.post('/typed', (event: H3Event) => {
  const evalHeader = event.headers.get('x-eval')
  if (evalHeader) {
    eval(evalHeader)
  }
})

router.get('/params/:id', (event: H3Event) => {
  const id = event.context.params?.id
  if (id) {
    exec(id)
  }
})

app.use(router.handler)

export { app, router }
