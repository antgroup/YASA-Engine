import { exec } from 'child_process'
import {
  createApp,
  createRouter,
  defineEventHandler,
  eventHandler,
  getQuery,
  readBody,
  readRawBody,
  readMultipartFormData,
  readFormData,
  getRouterParam,
  getRouterParams,
  getValidatedQuery,
  readValidatedBody,
  getHeader,
  getHeaders,
  getRequestHeader,
  getRequestHeaders,
  getCookie,
  parseCookies,
  getRequestURL,
  getRequestPath,
  getRequestIP,
} from 'h3'
import * as h3 from 'h3'

export default defineEventHandler((event) => {
  const q = getQuery(event)
  exec(String(q.cmd))
  return { q }
})

export const jsonBodyHandler = defineEventHandler(async (event) => {
  const b = await readBody(event)
  exec(String(b.cmd))
  return { ok: true }
})

export const rawBodyHandler = defineEventHandler(async (event) => {
  const raw = await readRawBody(event, 'utf8')
  if (raw) {
    exec(raw)
  }
  return { ok: true }
})

export const multipartHandler = defineEventHandler(async (event) => {
  const mp = await readMultipartFormData(event)
  if (mp) {
    for (const part of mp) {
      if (part.name === 'cmd') {
        exec(part.data.toString('utf8'))
      }
    }
  }
  return { ok: true }
})

export const formDataHandler = defineEventHandler(async (event) => {
  const fd = await readFormData(event)
  const value = fd.get('cmd')
  if (typeof value === 'string') {
    exec(value)
  }
  return { ok: true }
})

export const paramHandler = eventHandler((event) => {
  const id = getRouterParam(event, 'id')
  if (id) {
    exec(id)
  }
  const params = getRouterParams(event)
  if (params.slug) {
    exec(params.slug)
  }
  return id
})

export const validatedQueryHandler = eventHandler(async (event) => {
  const vq = await getValidatedQuery(event, (v) => v)
  exec(String(vq.cmd))
  return vq
})

export const validatedBodyHandler = eventHandler(async (event) => {
  const vb = await readValidatedBody(event, (v) => v)
  exec(String(vb.cmd))
  return vb
})

export const headerCookieHandler = defineEventHandler({
  onRequest: (event) => {
    const h = getHeader(event, 'x-cmd')
    if (h) exec(h)
    const hs = getHeaders(event)
    if (hs['x-cmd']) exec(hs['x-cmd'])
    const rh = getRequestHeader(event, 'x-req')
    if (rh) exec(rh)
    const rhs = getRequestHeaders(event)
    if (rhs['x-req']) exec(rhs['x-req'])
  },
  onBeforeResponse: (event) => {
    const c = getCookie(event, 'cmd')
    if (c) exec(c)
    const cs = parseCookies(event)
    if (cs.cmd) exec(cs.cmd)
  },
  handler: (event) => {
    const nsQuery = h3.getQuery(event)
    exec(String(nsQuery.cmd))
    return { ok: true }
  },
})

export const requestUrlHandler = defineEventHandler((event) => {
  const url = getRequestURL(event)
  exec(url.searchParams.get('cmd') ?? '')
  return { ok: true }
})

export const requestPathHandler = defineEventHandler((event) => {
  const reqPath = getRequestPath(event)
  exec(reqPath)
  return { ok: true }
})

export const requestIpHandler = defineEventHandler((event) => {
  const ip = getRequestIP(event)
  if (ip) exec(ip)
  return { ok: true }
})

const app = createApp()
const router = createRouter()

router
  .get('/items/:id/:slug', paramHandler)
  .get('/path', (event) => {
    exec(event.path)
  })
  .post('/submit', (event) => {
    const cmdHeader = event.headers.get('x-cmd')
    if (cmdHeader) {
      exec(cmdHeader)
    }
  })
  .put('/node', (event) => {
    exec(event.node.req.url)
    exec(event.node.req.headers['x-node'])
  })
  .delete('/ctx/:id', (event) => {
    const id = event.context.params?.id
    if (id) exec(id)
  })

app.use('/direct', (event) => {
  eval(String(getQuery(event).expr))
})
app.use(router.handler)

export { app, router }
